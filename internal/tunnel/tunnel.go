// Package tunnel forwards a TCP port over SSH, in either direction, or serves a SOCKS5 proxy
// that connects from the SSH server, and keeps the forward working across SSH disconnects.
//
// Unlike a forward that is torn down and rebuilt on every failure, a local one keeps its
// listening port open for as long as the tunnel runs: only the SSH connection behind it is
// replaced. Connection attempts are serialized and paced (see the RetryDelay constants), and an
// on-demand connection outlives its last client for a while (Config.IdleTimeout), so a burst of
// clients, failing or not, does not cause a burst of SSH logins.
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// ForwardType says in which direction connections are forwarded.
type ForwardType int

const (
	// Local listens on this machine and forwards to an address reachable from the SSH server
	// (like ssh -L).
	Local ForwardType = iota
	// Remote listens on the SSH server and forwards to an address reachable from this machine
	// (like ssh -R).
	Remote
	// Dynamic listens on this machine as a SOCKS5 proxy: every client says which address, as
	// seen from the SSH server, it wants to connect to (like ssh -D).
	Dynamic
)

// ConnectionType says when a Local or Dynamic forward holds its SSH connection.
type ConnectionType int

const (
	// OnDemand connects when the first client connects and disconnects when no client has used
	// the connection for Config.IdleTimeout.
	OnDemand ConnectionType = iota
	// Persistent keeps the SSH connection up all the time and reconnects when it drops.
	Persistent
)

// State is the state of the SSH side of a tunnel.
type State int

const (
	// StateConnecting means an SSH connection attempt is in progress.
	StateConnecting State = iota
	// StateConnected means the SSH connection is up (for Remote: and the remote port listens).
	StateConnected
	// StateDisconnected means the SSH connection is down after a failure, and the pause before
	// the next attempt has not passed yet. An OnDemand tunnel goes back to StateIdle once the
	// pause has passed and no client is waiting.
	StateDisconnected
	// StateIdle (OnDemand only) means no client needs an SSH connection, so none is held.
	StateIdle
)

func (s State) String() string {
	switch s {
	case StateConnecting:
		return "connecting"
	case StateConnected:
		return "connected"
	case StateDisconnected:
		return "disconnected"
	case StateIdle:
		return "idle"
	}
	return fmt.Sprintf("state(%d)", int(s))
}

// Stage says where a tunnel failed.
type Stage int

const (
	// StageListen is binding the local listening port.
	StageListen Stage = iota
	// StageCredentials is loading the credentials, for example reading the key file.
	StageCredentials
	// StageDial is the TCP connection to the SSH server.
	StageDial
	// StageHostKey means the server's host key was rejected.
	StageHostKey
	// StageAuth means the server rejected the credentials.
	StageAuth
	// StageHandshake is any other failure of the SSH handshake.
	StageHandshake
	// StageForward means the server refused to listen on the remote port.
	StageForward
	// StageSession means an established SSH connection was lost.
	StageSession
)

func (s Stage) String() string {
	switch s {
	case StageListen:
		return "listen"
	case StageCredentials:
		return "credentials"
	case StageDial:
		return "dial"
	case StageHostKey:
		return "host key"
	case StageAuth:
		return "authentication"
	case StageHandshake:
		return "handshake"
	case StageForward:
		return "forward"
	case StageSession:
		return "session"
	}
	return fmt.Sprintf("stage(%d)", int(s))
}

// Persistent reports whether retrying soon is unlikely to help: the credentials or the host
// key were rejected, or the credentials could not be loaded. Such failures are retried with
// the long pauses.
func (s Stage) Persistent() bool {
	return s == StageCredentials || s == StageHostKey || s == StageAuth
}

// Error is a tunnel failure together with the stage it happened in.
type Error struct {
	Stage Stage
	Err   error
}

func (e *Error) Error() string {
	return e.Stage.String() + ": " + e.Err.Error()
}

func (e *Error) Unwrap() error {
	return e.Err
}

// ErrNotConnected is given to Hooks.ConnFailed when a client connection arrives while there is
// no SSH connection to forward it through and none can be made yet.
var ErrNotConnected = errors.New("no SSH connection")

// Hooks are called from the tunnel's goroutines, possibly concurrently. They must return
// quickly and must not call back into the tunnel.
type Hooks struct {
	// State is called when the SSH side changes state.
	State func(State)
	// Error is called when a connection attempt fails or an SSH connection is lost. retryIn is
	// the pause before the next attempt; for OnDemand it is the time before a new client can
	// trigger one.
	Error func(err *Error, retryIn time.Duration)
	// ConnOpened is called when a client connection has been forwarded.
	ConnOpened func(from string)
	// ConnClosed is called exactly once for every ConnOpened. err is nil if the connection
	// ended normally; a connection cut because its SSH connection was lost gets that error.
	ConnClosed func(from string, err error)
	// ConnFailed is called when a client connection could not be forwarded.
	ConnFailed func(from string, err error)
}

// Defaults for the optional Config fields.
const (
	DefaultTimeout           = 15 * time.Second
	DefaultKeepAliveInterval = 30 * time.Second
	DefaultIdleTimeout       = 10 * time.Second
)

// tcpKeepAlive is the TCP keepalive period of the connection to the SSH server.
const tcpKeepAlive = 30 * time.Second

// openingPatience is how many times Config.Timeout the server may stay silent after a keepalive
// request while it opens a connection for a client of a Dynamic forward. OpenSSH looks up host
// names one after another and answers nothing on the SSH connection meanwhile, so one client
// asking for a name whose DNS servers are slow would otherwise look like a dead connection, and
// cost all the others theirs. It is limited because a dead network looks the same.
const openingPatience = 4

// Config describes a tunnel.
type Config struct {
	// ServerAddr is the SSH server address, "host:port".
	ServerAddr string
	// SSH holds the user, the host key check (HostKeyCallback and HostKeyAlgorithms) and the
	// algorithm lists. Its Auth field is not used: see Auth.
	SSH *ssh.ClientConfig
	// Auth returns the authentication methods. It is called before every connection attempt,
	// so a key file can be replaced, or mounted late, while the tunnel runs.
	Auth func() ([]ssh.AuthMethod, error)
	// Forward is the direction of the forward.
	Forward ForwardType
	// Connection says when a Local or Dynamic forward holds its SSH connection. Remote
	// forwards are always Persistent.
	Connection ConnectionType
	// LocalAddr is the address on this machine, "host:port": listened on for Local and
	// Dynamic, dialled for Remote.
	LocalAddr string
	// RemoteAddr is the address as seen from the SSH server, "host:port": dialled for Local,
	// listened on for Remote. It must be empty for Dynamic, where every client names its own.
	RemoteAddr string
	// Timeout bounds a connection attempt (the TCP connection to the SSH server and the SSH
	// handshake including authentication, together), how long the server may stay silent
	// after a keepalive request (see also openingPatience), and how long a client of a Dynamic
	// forward may take to say where it wants to connect to. Zero means DefaultTimeout.
	Timeout time.Duration
	// KeepAliveInterval is how often the SSH connection is checked. Zero means
	// DefaultKeepAliveInterval.
	KeepAliveInterval time.Duration
	// IdleTimeout is how long an OnDemand tunnel keeps an SSH connection that no client uses
	// any more, so that clients connecting one after another, or retrying, share one login.
	// Zero means DefaultIdleTimeout.
	IdleTimeout time.Duration
	// Hooks report what the tunnel does.
	Hooks Hooks
}

// Tunnel is a port forward over SSH.
type Tunnel struct {
	cfg Config

	stateMu sync.Mutex
	state   State
	stateOK bool // state has been reported at least once
}

// New checks the configuration and returns a tunnel. Call Run to start it.
func New(cfg Config) (*Tunnel, error) {
	switch {
	case cfg.ServerAddr == "":
		return nil, errors.New("tunnel: ServerAddr is required")
	case cfg.SSH == nil:
		return nil, errors.New("tunnel: SSH is required")
	case cfg.SSH.HostKeyCallback == nil:
		return nil, errors.New("tunnel: SSH.HostKeyCallback is required")
	case cfg.Auth == nil:
		return nil, errors.New("tunnel: Auth is required")
	case cfg.Forward != Local && cfg.Forward != Remote && cfg.Forward != Dynamic:
		return nil, fmt.Errorf("tunnel: unknown forward type %d", cfg.Forward)
	case cfg.LocalAddr == "":
		return nil, errors.New("tunnel: LocalAddr is required")
	case cfg.Forward != Dynamic && cfg.RemoteAddr == "":
		return nil, errors.New("tunnel: RemoteAddr is required")
	case cfg.Forward == Dynamic && cfg.RemoteAddr != "":
		return nil, errors.New("tunnel: RemoteAddr can not be set for a Dynamic forward")
	case cfg.Connection != OnDemand && cfg.Connection != Persistent:
		return nil, fmt.Errorf("tunnel: unknown connection type %d", cfg.Connection)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.KeepAliveInterval <= 0 {
		cfg.KeepAliveInterval = DefaultKeepAliveInterval
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	return &Tunnel{cfg: cfg}, nil
}

// Run forwards connections until ctx is cancelled, then closes everything and returns
// ctx.Err(). Failures are reported through Hooks and retried; Run does not return early.
func (t *Tunnel) Run(ctx context.Context) error {
	switch {
	case t.cfg.Forward == Remote:
		t.runRemote(ctx)
	case t.cfg.Connection == Persistent:
		t.runLocalPersistent(ctx)
	default:
		t.runLocalOnDemand(ctx)
	}
	return ctx.Err()
}

func (t *Tunnel) setState(s State) {
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	if t.stateOK && t.state == s {
		return
	}
	t.state, t.stateOK = s, true
	if t.cfg.Hooks.State != nil {
		t.cfg.Hooks.State(s)
	}
}

func (t *Tunnel) reportError(err *Error, retryIn time.Duration) {
	if t.cfg.Hooks.Error != nil {
		t.cfg.Hooks.Error(err, retryIn)
	}
}

func (t *Tunnel) connOpened(from string) {
	if t.cfg.Hooks.ConnOpened != nil {
		t.cfg.Hooks.ConnOpened(from)
	}
}

func (t *Tunnel) connClosed(from string, err error) {
	if t.cfg.Hooks.ConnClosed != nil {
		t.cfg.Hooks.ConnClosed(from, err)
	}
}

func (t *Tunnel) connFailed(from string, err error) {
	if t.cfg.Hooks.ConnFailed != nil {
		t.cfg.Hooks.ConnFailed(from, err)
	}
}

// sleep waits for d or until ctx is cancelled, and reports whether the full pause elapsed.
func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// session is an established SSH connection.
type session struct {
	*ssh.Client
	started time.Time
	done    chan struct{}   // closed when the connection has ended
	ctx     context.Context // cancelled when the connection has ended
	opening atomic.Int32    // connections being opened for clients of a Dynamic forward

	mu     sync.Mutex
	reason error     // why the connection ended
	ended  time.Time // when the connection ended
}

// fail closes the connection, recording why.
func (s *session) fail(err error) {
	s.mu.Lock()
	if s.reason == nil {
		s.reason = err
	}
	s.mu.Unlock()
	s.Close()
}

// err returns why the connection ended.
func (s *session) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason == nil {
		return errors.New("connection closed")
	}
	return s.reason
}

// alive reports whether the connection has not ended yet.
func (s *session) alive() bool {
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

// healthy reports whether the connection stayed up long enough to count as working.
func (s *session) healthy() bool {
	s.mu.Lock()
	ended := s.ended
	s.mu.Unlock()
	if ended.IsZero() {
		ended = time.Now()
	}
	return ended.Sub(s.started) >= StableUptime
}

// isAuthFailure reports whether a handshake error means that no login was possible with the
// credentials: the server rejected them, or none of them is of a kind the server accepts.
func isAuthFailure(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "unable to authenticate") ||
		strings.Contains(msg, "authentication failures") ||
		strings.Contains(msg, "no common public key signature algorithm") ||
		// SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE
		strings.Contains(msg, "ssh: disconnect, reason 14:")
}

// isHostKeyNegotiationFailure reports whether a handshake error means that the server offered
// no host key of a type on record. That is a host key change like any other (for example the
// server's key was replaced by one of another type), so it is treated as a rejected key.
func isHostKeyNegotiationFailure(err error) bool {
	var negotiation *ssh.AlgorithmNegotiationError
	return errors.As(err, &negotiation) && negotiation.What == "host key"
}

// activityConn records when data last arrived on the connection.
type activityConn struct {
	net.Conn
	lastRead atomic.Int64 // UnixNano
}

func (c *activityConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.lastRead.Store(time.Now().UnixNano())
	}
	return n, err
}

// silentFor returns how long no data has arrived.
func (c *activityConn) silentFor() time.Duration {
	return time.Since(time.Unix(0, c.lastRead.Load()))
}

// connect makes one SSH connection attempt.
func (t *Tunnel) connect(ctx context.Context) (*session, *Error) {
	methods, err := t.cfg.Auth()
	if err != nil {
		return nil, &Error{Stage: StageCredentials, Err: err}
	}

	cfg := *t.cfg.SSH
	cfg.Auth = methods
	// The callback runs in the handshake's own goroutine, hence the atomics.
	var hostKeyAccepted, hostKeyRejected atomic.Bool
	check := t.cfg.SSH.HostKeyCallback
	cfg.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if err := check(hostname, remote, key); err != nil {
			hostKeyRejected.Store(true)
			return fmt.Errorf("server key %s %s rejected: %w", key.Type(), ssh.FingerprintSHA256(key), err)
		}
		hostKeyAccepted.Store(true)
		return nil
	}

	// One deadline for the whole attempt. The handshake needs it too: a server that accepts
	// the TCP connection and then stalls must not block the tunnel.
	deadline := time.Now().Add(t.cfg.Timeout)
	dialer := net.Dialer{Deadline: deadline, KeepAlive: tcpKeepAlive}
	tcpConn, err := dialer.DialContext(ctx, "tcp", t.cfg.ServerAddr)
	if err != nil {
		return nil, &Error{Stage: StageDial, Err: err}
	}
	conn := &activityConn{Conn: tcpConn}

	_ = conn.SetDeadline(deadline)
	stopCancel := context.AfterFunc(ctx, func() { conn.Close() })
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, t.cfg.ServerAddr, &cfg)
	notCancelled := stopCancel()
	if err != nil {
		conn.Close()
		stage := StageHandshake
		switch {
		case hostKeyRejected.Load(), isHostKeyNegotiationFailure(err):
			stage = StageHostKey
		case hostKeyAccepted.Load() && isAuthFailure(err):
			stage = StageAuth
		}
		return nil, &Error{Stage: stage, Err: err}
	}
	if !notCancelled {
		sshConn.Close()
		return nil, &Error{Stage: StageHandshake, Err: ctx.Err()}
	}
	_ = conn.SetDeadline(time.Time{})

	sessionCtx, endSession := context.WithCancel(context.Background())
	s := &session{
		Client:  ssh.NewClient(sshConn, chans, reqs),
		started: time.Now(),
		done:    make(chan struct{}),
		ctx:     sessionCtx,
	}
	go func() {
		err := s.Wait()
		s.mu.Lock()
		if s.reason == nil && err != nil {
			s.reason = err
		}
		s.ended = time.Now()
		s.mu.Unlock()
		close(s.done)
		endSession()
	}()
	go t.keepAlive(s, conn)
	return s, nil
}

// keepAlive checks the connection regularly and closes it when the server stops answering, so
// a connection silently dropped by the network is noticed and replaced.
//
// The answer to a keepalive request can be queued behind data the server is still sending,
// which on a slow link may take longer than the timeout. Data arriving shows just as well that
// the server is alive, so the connection is closed only when the server has been completely
// silent for the timeout since the request, or for longer while it opens a connection for a
// client of a Dynamic forward (see openingPatience).
func (t *Tunnel) keepAlive(s *session, conn *activityConn) {
	interval := time.NewTimer(t.cfg.KeepAliveInterval)
	defer interval.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-interval.C:
		}

		answered := make(chan error, 1)
		go func() {
			// Any answer, even a refusal, shows that the server is alive.
			_, _, err := s.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		if !t.awaitKeepAlive(s, conn, answered) {
			return
		}
		interval.Reset(t.cfg.KeepAliveInterval)
	}
}

// awaitKeepAlive waits for the answer to a keepalive request, and reports whether the
// connection is still alive.
func (t *Tunnel) awaitKeepAlive(s *session, conn *activityConn, answered <-chan error) bool {
	asked := time.Now()
	timer := time.NewTimer(t.cfg.Timeout)
	defer timer.Stop()
	for {
		select {
		case err := <-answered:
			if err != nil {
				s.fail(fmt.Errorf("keepalive failed: %w", err))
				return false
			}
			return true
		case <-timer.C:
			limit := t.cfg.Timeout
			if s.opening.Load() > 0 {
				limit *= openingPatience
			}
			if silent := min(conn.silentFor(), time.Since(asked)); silent < limit {
				// Not longer than the timeout, to notice when nothing is being opened any more.
				timer.Reset(min(limit-silent, t.cfg.Timeout))
				continue
			}
			s.fail(fmt.Errorf("no answer to keepalive and no data within %s", limit))
			return false
		case <-s.done:
			return false
		}
	}
}

// listenLocal binds the local port, retrying until it succeeds or ctx is cancelled.
func (t *Tunnel) listenLocal(ctx context.Context) (net.Listener, bool) {
	var b backoff
	for {
		var lc net.ListenConfig
		listener, err := lc.Listen(ctx, "tcp", t.cfg.LocalAddr)
		if err == nil {
			return listener, true
		}
		if ctx.Err() != nil {
			return nil, false
		}
		wait := withJitter(b.delay(false, false))
		t.reportError(&Error{Stage: StageListen, Err: err}, wait)
		if !sleep(ctx, wait) {
			return nil, false
		}
	}
}

// serve accepts connections until the listener fails or ctx is cancelled, and handles each in
// its own goroutine. temporaryErrors says whether accept errors other than a closed listener
// should be retried (local listener) or end serving (SSH listener: the connection is gone).
// The returned function waits for the handlers to finish.
func serve(ctx context.Context, listener net.Listener, temporaryErrors bool, handle func(net.Conn)) func() {
	stop := context.AfterFunc(ctx, func() { listener.Close() })
	defer stop()

	var handlers sync.WaitGroup
	retry := 5 * time.Millisecond
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || !temporaryErrors || errors.Is(err, net.ErrClosed) {
				break
			}
			// For example too many open files: wait a little and try again, as net/http does.
			if !sleep(ctx, retry) {
				break
			}
			retry = min(retry*2, time.Second)
			continue
		}
		retry = 5 * time.Millisecond
		handlers.Go(func() { handle(conn) })
	}
	return handlers.Wait
}

// clientSource gives local client connections an SSH connection to forward through.
type clientSource interface {
	acquire(ctx context.Context) (*session, error)
	release(*session)
}

// handleLocal forwards conn, a client of a Local or Dynamic forward.
func (t *Tunnel) handleLocal(ctx context.Context, conn net.Conn, source clientSource) {
	from := conn.RemoteAddr().String()
	dynamic := t.cfg.Forward == Dynamic
	fail := func(err error) {
		conn.Close()
		if ctx.Err() == nil {
			t.connFailed(from, err)
		}
	}

	addr := t.cfg.RemoteAddr
	if dynamic {
		// Before an SSH connection is made, so that a client that does not speak SOCKS (a port
		// scan, a wrong proxy setting) does not cause a login.
		var err error
		if addr, err = t.acceptSOCKS(ctx, conn); err != nil {
			fail(err)
			return
		}
	}

	s, err := source.acquire(ctx)
	if err != nil {
		if dynamic {
			_ = writeSOCKSReply(conn, socksReplyFor(err))
		}
		fail(err)
		return
	}
	defer source.release(s)

	if dynamic {
		s.opening.Add(1)
	}
	target, err := s.DialContext(ctx, "tcp", addr)
	if dynamic {
		s.opening.Add(-1)
	}
	if err != nil {
		if dynamic {
			_ = writeSOCKSReply(conn, socksReplyFor(err))
		}
		fail(fmt.Errorf("SSH server could not connect to %s: %w", addr, err))
		return
	}
	if dynamic {
		if err := writeSOCKSReply(conn, socksSucceeded); err != nil {
			target.Close()
			fail(fmt.Errorf("answering the SOCKS request: %w", err))
			return
		}
	}
	t.connOpened(from)
	t.connClosed(from, proxy(ctx, s, conn, target))
}

// handleRemote forwards conn, which arrived over the SSH connection s.
func (t *Tunnel) handleRemote(ctx context.Context, s *session, conn net.Conn) {
	from := conn.RemoteAddr().String()
	// A dial still pending when the SSH connection ends is given up, so that it does not
	// delay the reconnect.
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	dialer := net.Dialer{Timeout: t.cfg.Timeout}
	target, err := dialer.DialContext(dialCtx, "tcp", t.cfg.LocalAddr)
	stop()
	cancel()
	if err != nil {
		conn.Close()
		if ctx.Err() == nil {
			t.connFailed(from, fmt.Errorf("could not connect to %s: %w", t.cfg.LocalAddr, err))
		}
		return
	}
	t.connOpened(from)
	t.connClosed(from, proxy(ctx, s, conn, target))
}

// proxy copies data both ways until both directions have ended, then closes both connections.
// When one side stops sending, the other side is told so (half-close) but can still answer.
// An error in either direction ends the whole connection, and so does the end of the SSH
// connection s: a lost SSH connection reads as a clean end of data on its channels, which
// must not be mistaken for a half-close, or the other direction could wait forever.
func proxy(ctx context.Context, s *session, a, b net.Conn) error {
	closeBoth := func() {
		a.Close()
		b.Close()
	}
	stopOnCancel := context.AfterFunc(ctx, closeBoth)
	defer stopOnCancel()
	var cut atomic.Bool
	stopOnLoss := context.AfterFunc(s.ctx, func() {
		cut.Store(true)
		closeBoth()
	})
	defer stopOnLoss()

	results := make(chan error, 2)
	go func() { results <- pipe(a, b) }()
	go func() { results <- pipe(b, a) }()

	first := <-results
	if first != nil {
		closeBoth()
	}
	second := <-results
	closeBoth()

	if ctx.Err() != nil {
		return nil
	}
	if cut.Load() && (first != nil || second != nil) {
		return fmt.Errorf("SSH connection lost: %w", s.err())
	}
	for _, err := range []error{first, second} {
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			return err
		}
	}
	return nil
}

// pipe copies src to dst, then tells dst that no more data will come.
func pipe(dst, src net.Conn) error {
	_, err := io.Copy(dst, src)
	if closer, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
		_ = closer.CloseWrite()
	} else {
		dst.Close()
	}
	return err
}

// runLocalPersistent keeps one SSH connection up and forwards every local client through it.
func (t *Tunnel) runLocalPersistent(ctx context.Context) {
	listener, ok := t.listenLocal(ctx)
	if !ok {
		return
	}
	pool := &persistentPool{ready: make(chan struct{}), timeout: t.cfg.Timeout}

	var keeper sync.WaitGroup
	keeper.Go(func() { t.keepConnected(ctx, pool) })
	wait := serve(ctx, listener, true, func(conn net.Conn) { t.handleLocal(ctx, conn, pool) })
	wait()
	keeper.Wait()
}

// keepConnected connects, waits for the connection to end, and reconnects, until ctx is
// cancelled.
func (t *Tunnel) keepConnected(ctx context.Context, pool *persistentPool) {
	var b backoff
	for {
		t.setState(StateConnecting)
		s, err := t.connect(ctx)
		if ctx.Err() != nil {
			if s != nil {
				s.Close()
			}
			return
		}
		if err != nil {
			wait := withJitter(b.delay(false, err.Stage.Persistent()))
			t.setState(StateDisconnected)
			t.reportError(err, wait)
			if !sleep(ctx, wait) {
				return
			}
			continue
		}

		pool.set(s)
		t.setState(StateConnected)
		select {
		case <-s.done:
		case <-ctx.Done():
			s.Close()
		}
		pool.clear(s)
		<-s.done
		if ctx.Err() != nil {
			return
		}

		wait := withJitter(b.delay(s.healthy(), false))
		t.setState(StateDisconnected)
		t.reportError(&Error{Stage: StageSession, Err: s.err()}, wait)
		if !sleep(ctx, wait) {
			return
		}
	}
}

// persistentPool hands out the current SSH connection of a Persistent tunnel.
type persistentPool struct {
	timeout time.Duration

	mu      sync.Mutex
	current *session
	ready   chan struct{} // closed while current is set
}

func (p *persistentPool) set(s *session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.current = s
	close(p.ready)
}

func (p *persistentPool) clear(s *session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == s {
		p.current = nil
		p.ready = make(chan struct{})
	}
}

// acquire returns the current SSH connection, waiting up to the timeout for a reconnect.
func (p *persistentPool) acquire(ctx context.Context) (*session, error) {
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	for {
		p.mu.Lock()
		s, ready := p.current, p.ready
		p.mu.Unlock()
		if s != nil && s.alive() {
			return s, nil
		}
		if s != nil {
			// The connection has just ended; wait for keepConnected to replace it.
			select {
			case <-s.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			p.clear(s)
			continue
		}
		select {
		case <-ready:
		case <-timer.C:
			return nil, ErrNotConnected
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (p *persistentPool) release(*session) {}

// runLocalOnDemand connects when the first client arrives and disconnects when no client has
// used the connection for the idle timeout.
func (t *Tunnel) runLocalOnDemand(ctx context.Context) {
	listener, ok := t.listenLocal(ctx)
	if !ok {
		return
	}
	t.setState(StateIdle)
	pool := &onDemandPool{t: t, ctx: ctx}
	wait := serve(ctx, listener, true, func(conn net.Conn) { t.handleLocal(ctx, conn, pool) })
	wait()
	pool.closeAll()
}

// onDemandPool makes an SSH connection when a client needs one and closes it when no client
// has used it for the idle timeout. Only one connection attempt runs at a time, and after a
// failure no new attempt is made until the pause has passed: clients arriving meanwhile are
// turned away instead of each causing an SSH login.
type onDemandPool struct {
	t   *Tunnel
	ctx context.Context

	mu      sync.Mutex
	current *session
	users   int // clients holding a connection, across connections
	attempt *connectAttempt
	retryAt time.Time
	backoff backoff
	timer   *time.Timer // pending settle: see settleLocked
}

type connectAttempt struct {
	done chan struct{}
	err  *Error
}

func (p *onDemandPool) acquire(ctx context.Context) (*session, error) {
	p.mu.Lock()
	for {
		if err := ctx.Err(); err != nil {
			p.mu.Unlock()
			return nil, err
		}
		if s := p.current; s != nil {
			if s.alive() {
				p.users++
				p.stopTimerLocked()
				p.mu.Unlock()
				return s, nil
			}
			p.lostLocked(s)
			continue
		}
		if a := p.attempt; a != nil {
			p.mu.Unlock()
			select {
			case <-a.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if a.err != nil {
				return nil, fmt.Errorf("%w: %w", ErrNotConnected, a.err)
			}
			p.mu.Lock()
			continue
		}
		if wait := time.Until(p.retryAt); wait > 0 {
			p.mu.Unlock()
			return nil, fmt.Errorf("%w: next attempt in %s", ErrNotConnected, wait.Round(100*time.Millisecond))
		}

		a := &connectAttempt{done: make(chan struct{})}
		p.attempt = a
		p.stopTimerLocked()
		p.t.setState(StateConnecting)
		p.mu.Unlock()
		s, err := p.t.connect(p.ctx)
		p.mu.Lock()
		p.attempt = nil
		if err != nil {
			a.err = err
			if p.ctx.Err() == nil {
				wait := withJitter(p.backoff.delay(false, err.Stage.Persistent()))
				p.retryAt = time.Now().Add(wait)
				p.t.setState(StateDisconnected)
				p.t.reportError(err, wait)
				p.settleLocked()
			}
			close(a.done)
			p.mu.Unlock()
			return nil, fmt.Errorf("%w: %w", ErrNotConnected, err)
		}
		p.backoff.reset()
		p.retryAt = time.Time{}
		p.current = s
		p.t.setState(StateConnected)
		go p.watch(s)
		close(a.done)
	}
}

// release is called when a client is done with a connection.
func (p *onDemandPool) release(s *session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == s && !s.alive() {
		// The connection was lost while this client used it, and watch has not handled that
		// yet: report it now, while the client still counts as a user.
		p.lostLocked(s)
	}
	p.users--
	p.settleLocked()
}

// settleLocked arranges for the tunnel to become idle once no client needs it: a connection
// that no client uses is closed after the idle timeout, and after a failure the state goes
// back to idle when the pause has passed. p.mu must be held.
func (p *onDemandPool) settleLocked() {
	p.stopTimerLocked()
	if p.users > 0 || p.attempt != nil || p.ctx.Err() != nil {
		return
	}
	wait := p.t.cfg.IdleTimeout
	if p.current == nil {
		wait = time.Until(p.retryAt)
		if wait <= 0 {
			p.t.setState(StateIdle)
			return
		}
	}
	var timer *time.Timer
	timer = time.AfterFunc(wait, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.timer != timer {
			return // stopped or replaced meanwhile
		}
		p.timer = nil
		if p.users > 0 || p.attempt != nil || p.ctx.Err() != nil {
			return
		}
		if s := p.current; s != nil {
			p.current = nil
			s.Close()
		}
		p.t.setState(StateIdle)
	})
	p.timer = timer
}

func (p *onDemandPool) stopTimerLocked() {
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
}

// watch notices when the current connection ends on its own.
func (p *onDemandPool) watch(s *session) {
	<-s.done
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == s {
		p.lostLocked(s)
	}
}

// lostLocked handles the unexpected end of the current connection. If clients were using it,
// the loss is reported and the next attempt waits for the usual pause; a connection that was
// only kept for the idle timeout is simply forgotten. p.mu must be held.
func (p *onDemandPool) lostLocked(s *session) {
	p.current = nil
	if p.ctx.Err() != nil {
		return
	}
	if p.users == 0 {
		p.stopTimerLocked()
		p.t.setState(StateIdle)
		return
	}
	wait := withJitter(p.backoff.delay(s.healthy(), false))
	p.retryAt = time.Now().Add(wait)
	p.t.setState(StateDisconnected)
	p.t.reportError(&Error{Stage: StageSession, Err: s.err()}, wait)
}

// closeAll closes the current connection when the tunnel stops.
func (p *onDemandPool) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stopTimerLocked()
	if p.current != nil {
		p.current.Close()
		p.current = nil
	}
}

// runRemote connects, asks the server to listen on the remote port, forwards what arrives
// there, and starts over when the connection ends.
func (t *Tunnel) runRemote(ctx context.Context) {
	var b backoff
	for {
		t.setState(StateConnecting)
		s, err := t.connect(ctx)
		if ctx.Err() != nil {
			if s != nil {
				s.Close()
			}
			return
		}
		if err == nil {
			listener, listenErr := s.Listen("tcp", t.cfg.RemoteAddr)
			if listenErr != nil {
				s.Close()
				err = &Error{Stage: StageForward, Err: listenErr}
			} else {
				t.setState(StateConnected)
				stop := context.AfterFunc(ctx, func() { s.Close() })
				wait := serve(ctx, listener, false, func(conn net.Conn) { t.handleRemote(ctx, s, conn) })
				stop()
				listener.Close()
				s.Close()
				<-s.done
				// The handlers end promptly: their connections are closed with the session.
				wait()
				if ctx.Err() != nil {
					return
				}
				delay := withJitter(b.delay(s.healthy(), false))
				t.setState(StateDisconnected)
				t.reportError(&Error{Stage: StageSession, Err: s.err()}, delay)
				if !sleep(ctx, delay) {
					return
				}
				continue
			}
		}

		delay := withJitter(b.delay(false, err.Stage.Persistent()))
		t.setState(StateDisconnected)
		t.reportError(err, delay)
		if !sleep(ctx, delay) {
			return
		}
	}
}

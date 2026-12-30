package tunnel

// Integration tests: real tunnels against an in-process SSH server on 127.0.0.1.
//
// The SSH server (sshServer) is built on golang.org/x/crypto/ssh. It accepts testUser with
// testPassword or with its clientKey, serves "direct-tcpip" channels (local forwards) by
// dialling the requested address, serves "tcpip-forward" requests (remote forwards) by
// listening on loopback and opening "forwarded-tcpip" channels back, and answers keepalives. It
// counts what clients do, so that a test can check, for example, how many logins a burst of
// clients caused.
//
// Every wait is bounded, so a hang fails the test instead of blocking it. Tests wait for hook
// events and server counters rather than for fixed sleeps; the only inherent timing is the
// tunnel's own retry pause (RetryDelayMin, about a second), which some tests sit through.
//
// Tunnels get a tiny IdleTimeout (see clientConfig), so that an on-demand tunnel closes its SSH
// connection as soon as the last client leaves; TestLocalOnDemandIdleTimeout covers the delay.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	testUser     = "tester"
	testPassword = "correct horse battery staple"

	// waitTimeout bounds every wait in these tests.
	waitTimeout = 10 * time.Second
	// stopTimeout is how long Run may take to return after its context is cancelled before
	// the test fails.
	stopTimeout = 3 * time.Second
	// promptly is the limit for things that must happen "right away", such as Run returning
	// after cancel: far below the tunnel's timeouts and retry pauses, far above the real cost.
	promptly = time.Second
)

// ---------------------------------------------------------------------------------------------
// Waiting

// watch lets a test wait for a condition on state that other goroutines change: every change
// calls notify, which wakes the waiters so that they check their condition again.
type watch struct {
	mu sync.Mutex
	ch chan struct{}
}

// changed returns a channel that is closed at the next notify.
func (w *watch) changed() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch == nil {
		w.ch = make(chan struct{})
	}
	return w.ch
}

func (w *watch) notify() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.ch != nil {
		close(w.ch)
		w.ch = nil
	}
}

// waitUntil waits until cond holds, checking it again at every notify, and fails the test
// after waitTimeout.
func (w *watch) waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	for {
		changed := w.changed() // before cond, so that a change in between is not missed
		if cond() {
			return
		}
		select {
		case <-changed:
		case <-timer.C:
			t.Fatalf("timed out after %s waiting for %s", waitTimeout, what)
		}
	}
}

func waitChan(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(waitTimeout):
		t.Fatalf("timed out after %s waiting for %s", waitTimeout, what)
	}
}

func waitGroupTimeout(t *testing.T, wg *sync.WaitGroup, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Errorf("%s: goroutines did not finish within %s", what, waitTimeout)
	}
}

// settledGoroutines returns the goroutine count once it has stopped falling (goroutines of
// earlier tests may still be ending).
func settledGoroutines() int {
	n := runtime.NumGoroutine()
	for range 100 {
		time.Sleep(10 * time.Millisecond)
		m := runtime.NumGoroutine()
		if m >= n {
			return m
		}
		n = m
	}
	return n
}

// checkGoroutines checks that the goroutine count goes back to before (within a few seconds,
// as goroutines take a moment to end) and dumps all stacks if it does not.
func checkGoroutines(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			n := runtime.Stack(buf, true)
			t.Errorf("goroutine leak: %d goroutines, %d before the tunnel ran\n%s", runtime.NumGoroutine(), before, buf[:n])
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------------------------
// Hook recorder

type eventKind int

const (
	evState eventKind = iota
	evError
	evOpened
	evClosed
	evFailed
)

// event is one hook call.
type event struct {
	kind    eventKind
	at      time.Time
	state   State         // evState
	err     *Error        // evError
	retryIn time.Duration // evError
	from    string        // evOpened, evClosed, evFailed
	connErr error         // evClosed, evFailed
}

func (e event) String() string {
	at := e.at.Format("15:04:05.000")
	switch e.kind {
	case evState:
		return fmt.Sprintf("%s state %v", at, e.state)
	case evError:
		return fmt.Sprintf("%s error [%v] %v (retry in %v)", at, e.err.Stage, e.err, e.retryIn)
	case evOpened:
		return fmt.Sprintf("%s opened %s", at, e.from)
	case evClosed:
		return fmt.Sprintf("%s closed %s: %v", at, e.from, e.connErr)
	case evFailed:
		return fmt.Sprintf("%s failed %s: %v", at, e.from, e.connErr)
	}
	return "unknown event"
}

func isKind(k eventKind) func(event) bool {
	return func(e event) bool { return e.kind == k }
}

func isState(s State) func(event) bool {
	return func(e event) bool { return e.kind == evState && e.state == s }
}

// isConn matches the events of kind k about the client connection c.
func isConn(k eventKind, c net.Conn) func(event) bool {
	from := c.LocalAddr().String()
	return func(e event) bool { return e.kind == k && e.from == from }
}

// recorder records the hook calls of a tunnel.
type recorder struct {
	watch
	mu     sync.Mutex
	events []event
}

func (r *recorder) add(e event) {
	e.at = time.Now()
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
	r.notify()
}

func (r *recorder) hooks() Hooks {
	return Hooks{
		State:      func(s State) { r.add(event{kind: evState, state: s}) },
		Error:      func(err *Error, retryIn time.Duration) { r.add(event{kind: evError, err: err, retryIn: retryIn}) },
		ConnOpened: func(from string) { r.add(event{kind: evOpened, from: from}) },
		ConnClosed: func(from string, err error) { r.add(event{kind: evClosed, from: from, connErr: err}) },
		ConnFailed: func(from string, err error) { r.add(event{kind: evFailed, from: from, connErr: err}) },
	}
}

func (r *recorder) snapshot() []event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

// mark returns the index of the next event, to wait for events that happen from now on.
func (r *recorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func (r *recorder) dump() string {
	var b strings.Builder
	for i, e := range r.snapshot() {
		fmt.Fprintf(&b, "  %3d %v\n", i, e)
	}
	return b.String()
}

func (r *recorder) count(since int, match func(event) bool) int {
	n := 0
	for _, e := range r.snapshot()[since:] {
		if match(e) {
			n++
		}
	}
	return n
}

func (r *recorder) lastState() (State, bool) {
	events := r.snapshot()
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].kind == evState {
			return events[i].state, true
		}
	}
	return 0, false
}

// waitEventWithin waits for the first event from index since on that matches, and returns its
// index and the event.
func (r *recorder) waitEventWithin(t *testing.T, since int, timeout time.Duration, what string, match func(event) bool) (int, event) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		changed := r.changed()
		events := r.snapshot()
		for i := since; i < len(events); i++ {
			if match(events[i]) {
				return i, events[i]
			}
		}
		select {
		case <-changed:
		case <-timer.C:
			t.Fatalf("timed out after %s waiting for %s; events:\n%s", timeout, what, r.dump())
		}
	}
}

func (r *recorder) waitEvent(t *testing.T, since int, what string, match func(event) bool) (int, event) {
	t.Helper()
	return r.waitEventWithin(t, since, waitTimeout, what, match)
}

func (r *recorder) waitState(t *testing.T, since int, s State) int {
	t.Helper()
	i, _ := r.waitEvent(t, since, "state "+s.String(), isState(s))
	return i
}

// waitError waits for the next error from index since on and checks its stage.
func (r *recorder) waitError(t *testing.T, since int, stage Stage) (int, event) {
	t.Helper()
	i, e := r.waitEvent(t, since, "a "+stage.String()+" error", isKind(evError))
	if e.err.Stage != stage {
		t.Fatalf("got error %q with stage %v, want stage %v; events:\n%s", e.err, e.err.Stage, stage, r.dump())
	}
	return i, e
}

// waitCount waits until n events from index since on match.
func (r *recorder) waitCount(t *testing.T, since, n int, what string, match func(event) bool) {
	t.Helper()
	r.waitUntil(t, fmt.Sprintf("%d %s", n, what), func() bool { return r.count(since, match) >= n })
	if got := r.count(since, match); got != n {
		t.Fatalf("got %d %s, want %d; events:\n%s", got, what, n, r.dump())
	}
}

// checkRetryIn checks that the pause reported with an error is base +/-20% (the jitter).
func checkRetryIn(t *testing.T, e event, base time.Duration) {
	t.Helper()
	if e.retryIn < base*8/10 || e.retryIn > base*12/10 {
		t.Errorf("error %q: retry in %v, want %v +/-20%%", e.err, e.retryIn, base)
	}
}

// checkPersistentFailure checks an error that retrying soon does not fix: it must be marked
// persistent and be followed by a long pause.
func checkPersistentFailure(t *testing.T, e event) {
	t.Helper()
	if !e.err.Stage.Persistent() {
		t.Errorf("stage %v is not persistent", e.err.Stage)
	}
	checkRetryIn(t, e, LongRetryDelayMin)
}

// checkHookInvariants checks what must hold once Run has returned: a state is reported only
// when it changes, every forwarded connection is reported closed exactly once, and refused
// connections are never reported as opened.
func checkHookInvariants(t *testing.T, events []event) {
	t.Helper()
	open := map[string]bool{}
	var last State
	haveState := false
	for i, e := range events {
		switch e.kind {
		case evState:
			if haveState && e.state == last {
				t.Errorf("event %d: state %v reported twice in a row", i, e.state)
			}
			last, haveState = e.state, true
		case evOpened:
			if open[e.from] {
				t.Errorf("event %d: ConnOpened(%s) while it is already open", i, e.from)
			}
			open[e.from] = true
		case evClosed:
			if !open[e.from] {
				t.Errorf("event %d: ConnClosed(%s) without ConnOpened", i, e.from)
			}
			delete(open, e.from)
		case evFailed:
			if open[e.from] {
				t.Errorf("event %d: ConnFailed(%s) for an open connection", i, e.from)
			}
		}
	}
	for from := range open {
		t.Errorf("ConnOpened(%s) without ConnClosed after Run returned", from)
	}
}

// ---------------------------------------------------------------------------------------------
// Running tunnels

type running struct {
	cfg     Config
	rec     *recorder
	cancel  context.CancelFunc
	done    chan struct{}
	err     error // Run's result, set when done is closed
	stopped bool
}

// startTunnel runs a tunnel with cfg, recording its hooks. It is stopped at the end of the
// test, which fails if Run does not return.
func startTunnel(t *testing.T, cfg Config) *running {
	t.Helper()
	r := &running{rec: &recorder{}, done: make(chan struct{})}
	cfg.Hooks = r.rec.hooks()
	tun, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = cfg
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		r.err = tun.Run(ctx)
		close(r.done)
	}()
	t.Cleanup(func() { r.stop(t) })
	return r
}

// stop cancels the tunnel, waits for Run to return and returns how long that took. Once Run
// has returned, it checks the hook invariants.
func (r *running) stop(t *testing.T) time.Duration {
	t.Helper()
	if r.stopped {
		return 0
	}
	r.stopped = true
	start := time.Now()
	r.cancel()
	select {
	case <-r.done:
	case <-time.After(stopTimeout):
		t.Errorf("Run did not return within %s after cancel; events:\n%s", stopTimeout, r.rec.dump())
		return stopTimeout
	}
	took := time.Since(start)
	if !errors.Is(r.err, context.Canceled) {
		t.Errorf("Run returned %v, want context.Canceled", r.err)
	}
	checkHookInvariants(t, r.rec.snapshot())
	return took
}

func passwordAuth(password string) func() ([]ssh.AuthMethod, error) {
	return func() ([]ssh.AuthMethod, error) { return []ssh.AuthMethod{ssh.Password(password)}, nil }
}

func keyAuth(signer ssh.Signer) func() ([]ssh.AuthMethod, error) {
	return func() ([]ssh.AuthMethod, error) { return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil }
}

// clientConfig returns a configuration for a tunnel through serverAddr that pins hostKeys and
// logs in as testUser with testPassword.
func clientConfig(serverAddr string, hostKeys ...ssh.PublicKey) Config {
	callback, algorithms := FixedHostKeys(hostKeys)
	return Config{
		ServerAddr: serverAddr,
		SSH:        &ssh.ClientConfig{User: testUser, HostKeyCallback: callback, HostKeyAlgorithms: algorithms},
		Auth:       passwordAuth(testPassword),
		Timeout:    5 * time.Second,
		// Close an unused on-demand connection at once, so that tests see each client's own
		// connection; TestLocalOnDemandIdleTimeout sets a real one.
		IdleTimeout: time.Nanosecond,
	}
}

// useKnownHosts makes cfg check the host key against a known_hosts file.
func useKnownHosts(t *testing.T, cfg *Config, path string) {
	t.Helper()
	callback, algorithms, err := KnownHosts(path, cfg.ServerAddr)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SSH.HostKeyCallback, cfg.SSH.HostKeyAlgorithms = callback, algorithms
}

// writeKnownHostsFor writes a known_hosts file with keys for serverAddr.
func writeKnownHostsFor(t *testing.T, serverAddr string, keys ...ssh.PublicKey) string {
	t.Helper()
	var lines []string
	for _, key := range keys {
		lines = append(lines, knownhosts.Line([]string{knownhosts.Normalize(serverAddr)}, key))
	}
	return writeKnownHosts(t, lines...)
}

// recordHostKeys wraps the host key check of cfg to record the types of the keys the server
// presents.
func recordHostKeys(cfg *Config) func() []string {
	var mu sync.Mutex
	var types []string
	check := cfg.SSH.HostKeyCallback
	cfg.SSH.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		mu.Lock()
		types = append(types, key.Type())
		mu.Unlock()
		return check(hostname, remote, key)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(types)
	}
}

// unusedAddr returns a loopback address nothing listens on.
func unusedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// testRSAKey is generated once: RSA key generation is slow.
var testRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })

func rsaSigner(t *testing.T) ssh.Signer {
	t.Helper()
	key, err := testRSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// ---------------------------------------------------------------------------------------------
// Clients

func dialErr(addr string) (*net.TCPConn, error) {
	c, err := net.DialTimeout("tcp", addr, waitTimeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(waitTimeout))
	return c.(*net.TCPConn), nil
}

// dial connects to addr. The connection has a deadline, so that a stuck test fails instead of
// hanging, and is closed at the end of the test.
func dial(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	c, err := dialErr(addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// exchangeErr writes msg and reads it back from an echo target.
func exchangeErr(c net.Conn, msg string) error {
	if _, err := io.WriteString(c, msg); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return fmt.Errorf("read the echo of %q: %w", msg, err)
	}
	if string(buf) != msg {
		return fmt.Errorf("echo = %q, want %q", buf, msg)
	}
	return nil
}

func exchange(t *testing.T, c net.Conn, msg string) {
	t.Helper()
	if err := exchangeErr(c, msg); err != nil {
		t.Fatal(err)
	}
}

// roundTrip sends msg through a new connection to addr, half-closes it, and checks that the
// echo target sends exactly msg back and then closes.
func roundTrip(t *testing.T, addr, msg string) {
	t.Helper()
	c := dial(t, addr)
	defer c.Close()
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read the echo of %q: %v (got %q)", msg, err, got)
	}
	if string(got) != msg {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
}

// expectClosed checks that the other end closes c without sending anything.
func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	switch {
	case n > 0:
		t.Fatalf("connection from %s: got %q, want it closed", c.LocalAddr(), buf[:n])
	case errors.Is(err, os.ErrDeadlineExceeded):
		t.Fatalf("connection from %s is still open after %s", c.LocalAddr(), waitTimeout)
	case err == nil:
		t.Fatalf("connection from %s: empty read, want it closed", c.LocalAddr())
	}
}

// ---------------------------------------------------------------------------------------------
// TCP targets

// closers closes a set of connections and listeners together.
type closers struct {
	mu     sync.Mutex
	closed bool
	items  []io.Closer
}

// add adds x, or closes it right away if closeAll has been called.
func (c *closers) add(x io.Closer) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		x.Close()
		return
	}
	c.items = append(c.items, x)
}

func (c *closers) closeAll() {
	c.mu.Lock()
	items := c.items
	c.items, c.closed = nil, true
	c.mu.Unlock()
	for _, x := range items {
		x.Close()
	}
}

func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	} else {
		c.Close()
	}
}

// startTarget runs a TCP server on loopback that handles every connection with handle (and
// closes it afterwards), and returns its address. Everything is closed at the end of the test.
func startTarget(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var conns closers
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.add(c)
			wg.Go(func() {
				defer c.Close()
				handle(c)
			})
		}
	})
	t.Cleanup(func() {
		ln.Close()
		conns.closeAll()
		waitGroupTimeout(t, &wg, "target server")
	})
	return ln.Addr().String()
}

// echo sends back what it receives, and closes when the client half-closes.
func echo(c net.Conn) {
	_, _ = io.Copy(c, c)
}

// bigBlock makes replyAfterEOF's answer larger than the SSH channel window.
var bigBlock = bytes.Repeat([]byte("0123456789abcdef"), 16<<10) // 256 KiB

// replyAfterEOF reads the whole request and only then answers with a summary of it followed by
// bigBlock: the answer arrives only if the client's half-close went through the tunnel and
// the way back stayed open.
func replyAfterEOF(c net.Conn) {
	h := sha256.New()
	n, err := io.Copy(h, c)
	if err != nil {
		return
	}
	fmt.Fprintf(c, "%d %x\n", n, h.Sum(nil))
	_, _ = c.Write(bigBlock)
}

func wantReplyAfterEOF(request []byte) []byte {
	sum := sha256.Sum256(request)
	return append(fmt.Appendf(nil, "%d %x\n", len(request), sum), bigBlock...)
}

// startStallServer runs a TCP server that accepts connections and never says anything, like a
// hung SSH server. Accepted connections are announced on the returned channel.
func startStallServer(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	accepted := make(chan struct{}, 100)
	addr := startTarget(t, func(c net.Conn) {
		select {
		case accepted <- struct{}{}:
		default:
		}
		_, _ = io.Copy(io.Discard, c)
	})
	return addr, accepted
}

// ---------------------------------------------------------------------------------------------
// SSH test server

// slowName is a host name whose lookup on the server fails after sshServer.lookupDelay.
const slowName = "slow.invalid"

type sshServer struct {
	t            *testing.T
	listener     net.Listener
	serverConfig *ssh.ServerConfig
	hostKeys     []ssh.PublicKey // in the order given; tests pin hostKeys[0]
	clientKey    ssh.Signer      // a key the server accepts for testUser

	denyForward atomic.Bool  // refuse tcpip-forward requests
	denyDirect  atomic.Bool  // refuse direct-tcpip channels, as with AllowTcpForwarding no
	authDelay   atomic.Int64 // how long a password check takes, in nanoseconds
	lookupDelay atomic.Int64 // how long looking up slowName takes, in nanoseconds

	// lookup is held while a name is looked up: like OpenSSH, the server then neither looks up
	// another one nor answers keepalives.
	lookup sync.Mutex

	accepted     atomic.Int32 // TCP connections accepted
	closed       atomic.Int32 // TCP connections ended
	authAttempts atomic.Int32 // authentication requests of any method, "none" included
	passwords    atomic.Int32 // password checks
	logins       atomic.Int32 // completed handshakes, that is successful logins
	keepalives   atomic.Int32 // keepalive@openssh.com requests

	watch // notified when a counter or the forwards change

	mu         sync.Mutex
	closing    bool
	conns      map[net.Conn]struct{}
	forwards   map[string]*remoteForward // by "host:port" as the client knows it
	forwardSeq int
	kex        []string // key exchange negotiated by each login attempt
	wg         sync.WaitGroup
}

// remoteForward is a port the server listens on for a client (tcpip-forward).
type remoteForward struct {
	addr string
	seq  int // order of creation
}

// newSSHServer starts an SSH server on loopback with the given host keys (a new ed25519 key
// if none are given). It is shut down at the end of the test.
func newSSHServer(t *testing.T, hostKeys ...ssh.Signer) *sshServer {
	t.Helper()
	return newSSHServerWith(t, nil, hostKeys...)
}

// newSSHServerWith is newSSHServer with a function that changes the server configuration (for
// example its algorithms) before the server accepts connections.
func newSSHServerWith(t *testing.T, configure func(*ssh.ServerConfig), hostKeys ...ssh.Signer) *sshServer {
	t.Helper()
	if len(hostKeys) == 0 {
		hostKeys = []ssh.Signer{newEd25519Signer(t)}
	}
	s := &sshServer{
		t:         t,
		clientKey: newEd25519Signer(t),
		conns:     map[net.Conn]struct{}{},
		forwards:  map[string]*remoteForward{},
	}
	s.serverConfig = &ssh.ServerConfig{
		PasswordCallback:  s.checkPassword,
		PublicKeyCallback: s.checkPublicKey,
		AuthLogCallback: func(c ssh.ConnMetadata, _ string, _ error) {
			if m, ok := c.(ssh.AlgorithmsConnMetadata); ok {
				s.mu.Lock()
				s.kex = append(s.kex, m.Algorithms().KeyExchange)
				s.mu.Unlock()
			}
			s.bump(&s.authAttempts)
		},
	}
	for _, key := range hostKeys {
		s.serverConfig.AddHostKey(key)
		s.hostKeys = append(s.hostKeys, key.PublicKey())
	}
	if configure != nil {
		configure(s.serverConfig)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.listener = ln
	s.wg.Go(s.acceptLoop)
	t.Cleanup(s.close)
	return s
}

func (s *sshServer) addr() string {
	return s.listener.Addr().String()
}

// keyExchanges returns the key exchange algorithm negotiated by each login attempt so far.
func (s *sshServer) keyExchanges() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.kex)
}

func (s *sshServer) bump(counter *atomic.Int32) {
	counter.Add(1)
	s.notify()
}

// localConfig returns a configuration for a local forward through s to target.
func (s *sshServer) localConfig(t *testing.T, connection ConnectionType, target string) Config {
	cfg := clientConfig(s.addr(), s.hostKeys[0])
	cfg.Forward, cfg.Connection = Local, connection
	cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), target
	return cfg
}

// remoteConfig returns a configuration for a remote forward to target. The server picks the
// port it listens on: see waitForward.
func (s *sshServer) remoteConfig(target string) Config {
	cfg := clientConfig(s.addr(), s.hostKeys[0])
	cfg.Forward, cfg.Connection = Remote, Persistent
	cfg.LocalAddr, cfg.RemoteAddr = target, "127.0.0.1:0"
	return cfg
}

func (s *sshServer) checkPassword(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
	s.bump(&s.passwords)
	if d := time.Duration(s.authDelay.Load()); d > 0 {
		time.Sleep(d)
	}
	if c.User() == testUser && string(password) == testPassword {
		return nil, nil
	}
	return nil, errors.New("wrong password")
}

func (s *sshServer) checkPublicKey(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	if c.User() == testUser && bytes.Equal(key.Marshal(), s.clientKey.PublicKey().Marshal()) {
		return nil, nil
	}
	return nil, errors.New("unknown key")
}

func (s *sshServer) acceptLoop() {
	for {
		nc, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			nc.Close()
			return
		}
		s.conns[nc] = struct{}{}
		s.mu.Unlock()
		s.bump(&s.accepted)
		s.wg.Go(func() { s.serveConn(nc) })
	}
}

// serveConn serves one client connection. Everything opened for it (forwarded connections,
// remote listeners) is closed when it ends, as sshd does.
func (s *sshServer) serveConn(nc net.Conn) {
	var owned closers
	defer func() {
		owned.closeAll()
		nc.Close()
		s.mu.Lock()
		delete(s.conns, nc)
		s.mu.Unlock()
		s.bump(&s.closed)
	}()
	conn, chans, reqs, err := ssh.NewServerConn(nc, s.serverConfig)
	if err != nil {
		return
	}
	defer conn.Close()
	s.bump(&s.logins)
	s.wg.Go(func() { s.handleRequests(conn, reqs, &owned) })
	for nch := range chans {
		if nch.ChannelType() != "direct-tcpip" {
			_ = nch.Reject(ssh.UnknownChannelType, "only direct-tcpip is supported")
			continue
		}
		s.wg.Go(func() { s.handleDirect(nch, &owned) })
	}
}

// RFC 4254 7.1 and 7.2.
type forwardRequest struct {
	Addr string
	Port uint32
}

type tcpipPayload struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func (s *sshServer) handleRequests(conn *ssh.ServerConn, reqs <-chan *ssh.Request, owned *closers) {
	for req := range reqs {
		switch req.Type {
		case "keepalive@openssh.com":
			s.bump(&s.keepalives)
			s.lookup.Lock()
			s.lookup.Unlock() // only waits for a lookup in progress
			// OpenSSH answers with a failure (it does not know the request); any answer counts.
			_ = req.Reply(false, nil)
		case "tcpip-forward":
			s.startForward(conn, req, owned)
		case "cancel-tcpip-forward":
			s.cancelForward(req)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *sshServer) startForward(conn *ssh.ServerConn, req *ssh.Request, owned *closers) {
	var m forwardRequest
	if err := ssh.Unmarshal(req.Payload, &m); err != nil || s.denyForward.Load() {
		_ = req.Reply(false, nil)
		return
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port))))
	if err != nil {
		_ = req.Reply(false, nil)
		return
	}
	owned.add(ln)
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	f := &remoteForward{addr: net.JoinHostPort(m.Addr, strconv.Itoa(int(port)))}
	s.mu.Lock()
	s.forwardSeq++
	f.seq = s.forwardSeq
	s.forwards[f.addr] = f
	s.mu.Unlock()
	var reply []byte
	if m.Port == 0 {
		reply = ssh.Marshal(struct{ Port uint32 }{port})
	}
	_ = req.Reply(true, reply)
	s.notify()

	s.wg.Go(func() {
		defer func() {
			s.mu.Lock()
			if s.forwards[f.addr] == f {
				delete(s.forwards, f.addr)
			}
			s.mu.Unlock()
			s.notify()
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			owned.add(c)
			s.wg.Go(func() { s.forwardConn(conn, m.Addr, port, c) })
		}
	})
}

func (s *sshServer) cancelForward(req *ssh.Request) {
	var m forwardRequest
	if err := ssh.Unmarshal(req.Payload, &m); err != nil {
		_ = req.Reply(false, nil)
		return
	}
	addr := net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port)))
	s.mu.Lock()
	f := s.forwards[addr]
	delete(s.forwards, addr)
	s.mu.Unlock()
	// The listener itself is closed with the connection; the tunnel only cancels a forward
	// right before closing the connection anyway.
	_ = req.Reply(f != nil, nil)
	s.notify()
}

// forwardConn sends a connection that arrived at a remote forward to the client.
func (s *sshServer) forwardConn(conn *ssh.ServerConn, addr string, port uint32, c net.Conn) {
	origin := c.RemoteAddr().(*net.TCPAddr)
	payload := ssh.Marshal(tcpipPayload{Addr: addr, Port: port, OriginAddr: origin.IP.String(), OriginPort: uint32(origin.Port)})
	ch, reqs, err := conn.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		c.Close()
		return
	}
	s.wg.Go(func() { ssh.DiscardRequests(reqs) })
	relay(ch, c)
}

// handleDirect connects a local forward of the client to the requested address.
func (s *sshServer) handleDirect(nch ssh.NewChannel, owned *closers) {
	var m tcpipPayload
	if err := ssh.Unmarshal(nch.ExtraData(), &m); err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, "bad direct-tcpip payload")
		return
	}
	if s.denyDirect.Load() {
		_ = nch.Reject(ssh.Prohibited, "open failed")
		return
	}
	if m.Addr == slowName {
		s.lookup.Lock()
		time.Sleep(time.Duration(s.lookupDelay.Load()))
		s.lookup.Unlock()
		_ = nch.Reject(ssh.ConnectionFailed, "Temporary failure in name resolution")
		return
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port))), waitTimeout)
	if err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	owned.add(target)
	ch, reqs, err := nch.Accept()
	if err != nil {
		target.Close()
		return
	}
	s.wg.Go(func() { ssh.DiscardRequests(reqs) })
	relay(ch, target)
}

// relay copies data both ways between an SSH channel and a TCP connection, passing half-closes
// on, and closes both once both directions have ended.
func relay(ch ssh.Channel, c net.Conn) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(c, ch)
		closeWrite(c)
		close(done)
	}()
	_, _ = io.Copy(ch, c)
	_ = ch.CloseWrite()
	<-done
	ch.Close()
	c.Close()
}

// dropAll closes every client connection, as a server restart would. The server keeps
// listening.
func (s *sshServer) dropAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		c.Close()
	}
}

func (s *sshServer) close() {
	s.listener.Close()
	s.mu.Lock()
	s.closing = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	waitGroupTimeout(s.t, &s.wg, "test SSH server")
}

// waitForward waits for a remote forward created after the one numbered after (0: any) and
// returns the address it listens on and its number.
func (s *sshServer) waitForward(t *testing.T, after int) (string, int) {
	t.Helper()
	var addr string
	var seq int
	s.waitUntil(t, "a remote forward on the server", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, f := range s.forwards {
			if f.seq > after {
				addr, seq = f.addr, f.seq
				return true
			}
		}
		return false
	})
	return addr, seq
}

// ---------------------------------------------------------------------------------------------
// Blackhole proxy

// blackholeProxy relays TCP connections to a target and can make the open ones go silent, like
// a network path that died (a NAT entry dropped, a cable pulled): from then on nothing gets
// through in either direction, not even a close.
type blackholeProxy struct {
	watch
	listener     net.Listener
	clientClosed atomic.Int32 // connections whose client side has ended

	mu      sync.Mutex
	closing bool
	links   []*proxyLink
	wg      sync.WaitGroup
}

type proxyLink struct {
	client, server net.Conn
	dropped        atomic.Bool
}

func startBlackholeProxy(t *testing.T, target string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &blackholeProxy{listener: ln}
	p.wg.Go(func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			server, err := net.DialTimeout("tcp", target, waitTimeout)
			if err != nil {
				client.Close()
				continue
			}
			l := &proxyLink{client: client, server: server}
			p.mu.Lock()
			if p.closing {
				p.mu.Unlock()
				client.Close()
				server.Close()
				return
			}
			p.links = append(p.links, l)
			p.mu.Unlock()
			p.wg.Go(func() {
				l.copy(server, client)
				p.clientClosed.Add(1)
				p.notify()
			})
			p.wg.Go(func() { l.copy(client, server) })
		}
	})
	t.Cleanup(func() {
		ln.Close()
		p.mu.Lock()
		p.closing = true
		for _, l := range p.links {
			l.client.Close()
			l.server.Close()
		}
		p.mu.Unlock()
		waitGroupTimeout(t, &p.wg, "blackhole proxy")
	})
	return p
}

func (p *blackholeProxy) addr() string {
	return p.listener.Addr().String()
}

// blackholeAll makes the open connections lose everything sent in either direction. New
// connections are not affected.
func (p *blackholeProxy) blackholeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, l := range p.links {
		l.dropped.Store(true)
	}
}

func (l *proxyLink) copy(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !l.dropped.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	if !l.dropped.Load() {
		closeWrite(dst)
	}
}

// =============================================================================================
// (1) Local forward, on demand

func TestLocalOnDemandConnectsForClients(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.localConfig(t, OnDemand, target))
	rec, addr := tun.rec, tun.cfg.LocalAddr

	rec.waitState(t, 0, StateIdle)
	if n := srv.accepted.Load(); n != 0 {
		t.Fatalf("the on-demand tunnel connected to the server before any client: %d connections", n)
	}

	// The first client makes the tunnel connect; data flows end to end.
	first := dial(t, addr)
	exchange(t, first, "hello")
	connected := rec.waitState(t, 0, StateConnected)

	// A second client shares the connection.
	second := dial(t, addr)
	exchange(t, second, "world")
	if n := srv.logins.Load(); n != 1 {
		t.Fatalf("two clients made %d SSH logins, want 1", n)
	}

	// The first client leaves: the second one still uses the connection, so it stays up.
	first.Close()
	rec.waitEvent(t, 0, "ConnClosed of the first client", isConn(evClosed, first))
	exchange(t, second, "still there")
	if n := srv.closed.Load(); n != 0 {
		t.Fatal("the SSH connection was closed while a client still used it")
	}
	if s, _ := rec.lastState(); s != StateConnected {
		t.Fatalf("state %v while a client is connected, want connected", s)
	}

	// The last client leaves: the SSH connection is closed and the tunnel is idle.
	second.Close()
	rec.waitState(t, connected, StateIdle)
	srv.waitUntil(t, "the SSH connection to be closed", func() bool { return srv.closed.Load() == 1 })

	// The listener stayed open, and the next client gets a new SSH connection.
	roundTrip(t, addr, "again")
	if n := srv.logins.Load(); n != 2 {
		t.Fatalf("got %d logins, want 2", n)
	}
	if n := rec.count(0, isKind(evError)); n != 0 {
		t.Fatalf("unexpected errors; events:\n%s", rec.dump())
	}
}

func TestLocalOnDemandConcurrentClientsShareOneLogin(t *testing.T) {
	const clients = 10
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	// A slow login, so that all clients arrive while it runs.
	srv.authDelay.Store(int64(300 * time.Millisecond))
	tun := startTunnel(t, srv.localConfig(t, OnDemand, target))
	rec, addr := tun.rec, tun.cfg.LocalAddr
	rec.waitState(t, 0, StateIdle)

	// All clients connect at once. Each checks its echo and keeps its connection open until
	// all are done, so that the SSH connection is never released in between.
	start := make(chan struct{})
	conns := make([]net.Conn, clients)
	errs := make([]error, clients)
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() {
			<-start
			c, err := dialErr(addr)
			if err != nil {
				errs[i] = err
				return
			}
			conns[i] = c
			errs[i] = exchangeErr(c, fmt.Sprintf("client %d", i))
		})
	}
	close(start)
	wg.Wait() // bounded: every dial and read has a deadline
	for i, err := range errs {
		if err != nil {
			t.Errorf("client %d: %v", i, err)
		}
	}
	if a, p, l := srv.accepted.Load(), srv.passwords.Load(), srv.logins.Load(); a != 1 || p != 1 || l != 1 {
		t.Errorf("%d concurrent clients on a cold tunnel caused %d connections, %d password checks, %d logins; want 1 each", clients, a, p, l)
	}
	if n := rec.count(0, isState(StateConnecting)); n != 1 {
		t.Errorf("%d connection attempts, want 1; events:\n%s", n, rec.dump())
	}

	connected := rec.waitState(t, 0, StateConnected)
	for _, c := range conns {
		if c != nil {
			c.Close()
		}
	}
	rec.waitState(t, connected, StateIdle)
	rec.waitCount(t, 0, clients, "ConnClosed", isKind(evClosed))
}

func TestLocalOnDemandFailedLoginPausesAttempts(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	srv.authDelay.Store(int64(300 * time.Millisecond))
	cfg := srv.localConfig(t, OnDemand, target)
	cfg.Auth = passwordAuth("wrong password")
	tun := startTunnel(t, cfg)
	rec, addr := tun.rec, tun.cfg.LocalAddr
	rec.waitState(t, 0, StateIdle)

	// A burst of clients on a cold tunnel: one login attempt, and every client is refused.
	const burst = 5
	var conns []net.Conn
	for range burst {
		conns = append(conns, dial(t, addr))
	}
	for _, c := range conns {
		expectClosed(t, c)
	}
	_, failure := rec.waitError(t, 0, StageAuth)
	checkPersistentFailure(t, failure)
	rec.waitCount(t, 0, burst, "ConnFailed", isKind(evFailed))
	if a, p := srv.accepted.Load(), srv.passwords.Load(); a != 1 || p != 1 {
		t.Fatalf("a burst of %d clients caused %d connections and %d password checks, want 1 each", burst, a, p)
	}

	// Clients arriving during the pause are refused at once, without a login attempt.
	mark := rec.mark()
	for range 3 {
		expectClosed(t, dial(t, addr))
	}
	rec.waitCount(t, mark, 3, "ConnFailed", isKind(evFailed))
	if a, p := srv.accepted.Load(), srv.passwords.Load(); a != 1 || p != 1 {
		t.Fatalf("clients during the pause caused logins: %d connections, %d password checks, want 1 each", a, p)
	}
	for _, e := range rec.snapshot() {
		if e.kind == evFailed && !errors.Is(e.connErr, ErrNotConnected) {
			t.Errorf("ConnFailed(%s, %v): want ErrNotConnected", e.from, e.connErr)
		}
	}
	if _, e := rec.waitEvent(t, mark, "ConnFailed", isKind(evFailed)); !strings.Contains(e.connErr.Error(), "next attempt in") {
		t.Errorf("a client refused during the pause got %q, want it to say when the next attempt is", e.connErr)
	}
	if n := rec.count(0, isState(StateConnecting)); n != 1 {
		t.Errorf("%d connection attempts, want 1; events:\n%s", n, rec.dump())
	}
	if n := rec.count(0, isKind(evOpened)); n != 0 {
		t.Errorf("%d connections forwarded without an SSH connection", n)
	}
}

func TestLocalOnDemandSessionLost(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.localConfig(t, OnDemand, target))
	rec, addr := tun.rec, tun.cfg.LocalAddr
	rec.waitState(t, 0, StateIdle)

	c := dial(t, addr)
	exchange(t, c, "before")
	connected := rec.waitState(t, 0, StateConnected)

	// The server drops the connection while the client uses it.
	srv.dropAll()
	_, lost := rec.waitError(t, connected, StageSession)
	checkRetryIn(t, lost, RetryDelayMin)
	expectClosed(t, c) // the client is told that its connection has ended
	c.Close()
	rec.waitEvent(t, 0, "ConnClosed of the client", isConn(evClosed, c))

	// During the pause, a client is refused without a login attempt.
	mark := rec.mark()
	expectClosed(t, dial(t, addr))
	_, refused := rec.waitEvent(t, mark, "ConnFailed", isKind(evFailed))
	if !errors.Is(refused.connErr, ErrNotConnected) {
		t.Errorf("ConnFailed(%v), want ErrNotConnected", refused.connErr)
	}
	if n := srv.accepted.Load(); n != 1 {
		t.Fatalf("a client during the pause caused a connection attempt (%d connections)", n)
	}

	// After the pause (inherent timing: the tunnel's own retry pause), the next client gets a
	// new SSH connection, and the tunnel is idle again when it leaves.
	time.Sleep(time.Until(lost.at.Add(lost.retryIn + 200*time.Millisecond)))
	mark = rec.mark()
	roundTrip(t, addr, "after the pause")
	if n := srv.logins.Load(); n != 2 {
		t.Fatalf("got %d logins, want 2", n)
	}
	rec.waitState(t, mark, StateIdle)
}

// =============================================================================================
// (2) Local forward, persistent

// TestLocalOnDemandIdleTimeout checks that an on-demand SSH connection outlives its last
// client for IdleTimeout, so that clients connecting one after another share one login.
func TestLocalOnDemandIdleTimeout(t *testing.T) {
	const idle = 500 * time.Millisecond

	t.Run("sequential clients share one login", func(t *testing.T) {
		target := startTarget(t, echo)
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, OnDemand, target)
		cfg.IdleTimeout = idle
		tun := startTunnel(t, cfg)
		rec, addr := tun.rec, cfg.LocalAddr
		rec.waitState(t, 0, StateIdle)

		for i := range 5 {
			roundTrip(t, addr, fmt.Sprintf("client %d", i))
		}
		rec.waitCount(t, 0, 5, "ConnClosed", isKind(evClosed))
		lastClosed := time.Now()
		if n := srv.logins.Load(); n != 1 {
			t.Fatalf("5 clients one after another made %d SSH logins, want 1", n)
		}

		// The connection is closed once nobody has used it for the idle timeout.
		connected := rec.waitState(t, 0, StateConnected)
		idleAt, e := rec.waitEvent(t, connected, "state idle", isState(StateIdle))
		if took := e.at.Sub(lastClosed); took < idle*9/10 {
			t.Errorf("the connection was closed %v after the last client left, want about %v", took, idle)
		}
		srv.waitUntil(t, "the SSH connection to be closed", func() bool { return srv.closed.Load() == 1 })

		// A client during the idle time keeps the connection; the timer starts over when it
		// leaves.
		roundTrip(t, addr, "new login")
		rec.waitState(t, idleAt, StateConnected)
		if n := srv.logins.Load(); n != 2 {
			t.Fatalf("got %d logins, want 2", n)
		}
		if n := rec.count(0, isKind(evError)); n != 0 {
			t.Fatalf("unexpected errors; events:\n%s", rec.dump())
		}
	})

	t.Run("clients retrying an unreachable target share one login", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, OnDemand, unusedAddr(t))
		cfg.IdleTimeout = idle
		tun := startTunnel(t, cfg)
		rec, addr := tun.rec, cfg.LocalAddr
		rec.waitState(t, 0, StateIdle)

		const clients = 10
		for range clients {
			expectClosed(t, dial(t, addr))
		}
		rec.waitCount(t, 0, clients, "ConnFailed", isKind(evFailed))
		if n := srv.logins.Load(); n != 1 {
			t.Errorf("%d clients failing one after another made %d SSH logins, want 1", clients, n)
		}
		rec.waitState(t, 0, StateIdle)
	})

	t.Run("an unused connection lost meanwhile is not an error", func(t *testing.T) {
		target := startTarget(t, echo)
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, OnDemand, target)
		cfg.IdleTimeout = time.Minute
		tun := startTunnel(t, cfg)
		rec, addr := tun.rec, cfg.LocalAddr
		rec.waitState(t, 0, StateIdle)

		roundTrip(t, addr, "hello")
		connected := rec.waitState(t, 0, StateConnected)
		rec.waitEvent(t, 0, "ConnClosed", isKind(evClosed))

		// No client uses the connection when the server drops it: the tunnel is idle, and the
		// next client connects at once, without a pause.
		srv.dropAll()
		idleAt := rec.waitState(t, connected, StateIdle)
		roundTrip(t, addr, "right away")
		rec.waitState(t, idleAt, StateConnected)
		if n := rec.count(0, isKind(evError)); n != 0 {
			t.Fatalf("unexpected errors; events:\n%s", rec.dump())
		}
	})
}

// TestLocalOnDemandIdleAfterFailure checks that an on-demand tunnel reports idle again once
// the pause after a failure has passed, without waiting for a new client.
func TestLocalOnDemandIdleAfterFailure(t *testing.T) {
	t.Run("failed attempt", func(t *testing.T) {
		cfg := clientConfig(unusedAddr(t), newEd25519Signer(t).PublicKey())
		cfg.Forward, cfg.Connection = Local, OnDemand
		cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), "127.0.0.1:9"
		tun := startTunnel(t, cfg)
		rec := tun.rec
		rec.waitState(t, 0, StateIdle)

		expectClosed(t, dial(t, cfg.LocalAddr))
		failedAt, failure := rec.waitError(t, 0, StageDial)
		if s, _ := rec.lastState(); s != StateDisconnected {
			t.Errorf("state %v right after the failure, want disconnected", s)
		}
		_, idle := rec.waitEvent(t, failedAt, "state idle", isState(StateIdle))
		if took := idle.at.Sub(failure.at); took < failure.retryIn*9/10 {
			t.Errorf("idle %v after the failure, before the pause (%v) had passed", took, failure.retryIn)
		}
	})

	t.Run("lost session", func(t *testing.T) {
		target := startTarget(t, echo)
		srv := newSSHServer(t)
		tun := startTunnel(t, srv.localConfig(t, OnDemand, target))
		rec, addr := tun.rec, tun.cfg.LocalAddr
		rec.waitState(t, 0, StateIdle)

		c := dial(t, addr)
		exchange(t, c, "hello")
		connected := rec.waitState(t, 0, StateConnected)
		srv.dropAll()
		lostAt, lost := rec.waitError(t, connected, StageSession)
		rec.waitEvent(t, 0, "ConnClosed of the client", isConn(evClosed, c))
		_, idle := rec.waitEvent(t, lostAt, "state idle", isState(StateIdle))
		if took := idle.at.Sub(lost.at); took < lost.retryIn*9/10 {
			t.Errorf("idle %v after the loss, before the pause (%v) had passed", took, lost.retryIn)
		}
	})
}

// TestSessionLossClosesClientConnections checks that the client connections forwarded through
// an SSH connection are closed when it is lost, even when the client neither sends nor closes
// anything. A lost SSH connection reads as a clean end of data on its channels; taken for a
// half-close, it would leave such a client half-open, and (on demand) counted as a user, for
// as long as the client waits.
func TestSessionLossClosesClientConnections(t *testing.T) {
	for _, connection := range []ConnectionType{OnDemand, Persistent} {
		name := map[ConnectionType]string{OnDemand: "on-demand", Persistent: "persistent"}[connection]
		t.Run(name, func(t *testing.T) {
			target := startTarget(t, echo)
			srv := newSSHServer(t)
			tun := startTunnel(t, srv.localConfig(t, connection, target))
			rec, addr := tun.rec, tun.cfg.LocalAddr
			if connection == Persistent {
				rec.waitState(t, 0, StateConnected)
			} else {
				rec.waitState(t, 0, StateIdle)
			}

			idle := dial(t, addr) // stays silent and open
			exchange(t, idle, "hello")
			connected := rec.waitState(t, 0, StateConnected)

			srv.dropAll()
			rec.waitError(t, connected, StageSession)
			_, closed := rec.waitEvent(t, 0, "ConnClosed of the silent client", isConn(evClosed, idle))
			if closed.connErr == nil || !strings.Contains(closed.connErr.Error(), "SSH connection lost") {
				t.Errorf("ConnClosed(%v), want the loss of the SSH connection", closed.connErr)
			}
			// The client's socket is closed, not just half-closed: writing to it fails.
			waitUntilWriteFails(t, idle)
		})
	}
}

// waitUntilWriteFails writes to c until the write fails, which shows that the other end has
// closed the connection (a half-closed connection still accepts data).
func waitUntilWriteFails(t *testing.T, c net.Conn) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		if _, err := c.Write([]byte("x")); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond) // the reset arrives after the first write
	}
	t.Fatalf("connection from %s still accepts data after %s", c.LocalAddr(), waitTimeout)
}

func TestLocalPersistentReconnects(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.localConfig(t, Persistent, target))
	rec, addr := tun.rec, tun.cfg.LocalAddr

	// It connects without waiting for a client.
	connected := rec.waitState(t, 0, StateConnected)
	// The server counts the login after its side of the handshake, which can end after the
	// client's: wait for it.
	srv.waitUntil(t, "the server to count the login", func() bool { return srv.logins.Load() >= 1 })
	if l := srv.logins.Load(); l != 1 {
		t.Fatalf("got %d logins, want 1", l)
	}
	roundTrip(t, addr, "before")

	// The server drops the connection: the tunnel reports it and reconnects after a short pause.
	srv.dropAll()
	lostAt, lost := rec.waitError(t, connected, StageSession)
	checkRetryIn(t, lost, RetryDelayMin)
	if s, _ := rec.lastState(); s != StateDisconnected {
		t.Errorf("state %v after the connection was lost, want disconnected", s)
	}

	// A client arriving while disconnected waits for the new connection instead of being
	// refused.
	dialedAt := time.Now()
	waiting := dial(t, addr)
	exchange(t, waiting, "waited for the reconnect")
	reconnected := rec.waitState(t, lostAt, StateConnected)
	if at := rec.snapshot()[reconnected].at; !dialedAt.Before(at) {
		t.Fatalf("test problem: the client was dialled at %v, after the reconnect at %v", dialedAt, at)
	}
	if n := rec.count(0, isKind(evFailed)); n != 0 {
		t.Fatalf("a client was refused; events:\n%s", rec.dump())
	}

	// New clients work too.
	roundTrip(t, addr, "after")
	if l := srv.logins.Load(); l != 2 {
		t.Fatalf("got %d logins, want 2", l)
	}
}

func TestLocalPersistentClientWaitsAtMostTimeout(t *testing.T) {
	// Nothing listens at the server address: every attempt fails at once with a dial error.
	cfg := clientConfig(unusedAddr(t), newEd25519Signer(t).PublicKey())
	cfg.Forward, cfg.Connection = Local, Persistent
	cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), "127.0.0.1:9"
	cfg.Timeout = 500 * time.Millisecond
	tun := startTunnel(t, cfg)
	rec := tun.rec

	_, failure := rec.waitError(t, 0, StageDial)
	if failure.err.Stage.Persistent() {
		t.Errorf("a dial error is marked persistent")
	}
	checkRetryIn(t, failure, RetryDelayMin)

	c := dial(t, cfg.LocalAddr)
	start := time.Now()
	expectClosed(t, c)
	waited := time.Since(start)
	_, refused := rec.waitEvent(t, 0, "ConnFailed", isKind(evFailed))
	if !errors.Is(refused.connErr, ErrNotConnected) {
		t.Errorf("ConnFailed(%v), want ErrNotConnected", refused.connErr)
	}
	if waited < cfg.Timeout*8/10 || waited > cfg.Timeout+2*time.Second {
		t.Errorf("the client was refused after %v, want about Timeout (%v)", waited, cfg.Timeout)
	}
}

func TestLocalListenRetries(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	cfg := srv.localConfig(t, OnDemand, target)
	blocker, err := net.Listen("tcp", cfg.LocalAddr) // the local port is taken
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { blocker.Close() })
	tun := startTunnel(t, cfg)

	failedAt, failure := tun.rec.waitError(t, 0, StageListen)
	checkRetryIn(t, failure, RetryDelayMin)
	if n := srv.accepted.Load(); n != 0 {
		t.Errorf("connected to the server without a local port (%d connections)", n)
	}

	// Once the port is free, the tunnel binds it on its next attempt.
	blocker.Close()
	tun.rec.waitState(t, failedAt, StateIdle)
	roundTrip(t, cfg.LocalAddr, "bound after all")
}

// =============================================================================================
// (3) Remote forward

func TestRemoteForwardReconnects(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.remoteConfig(target))
	rec := tun.rec

	connected := rec.waitState(t, 0, StateConnected)
	addr, seq := srv.waitForward(t, 0)
	roundTrip(t, addr, "through the server")
	rec.waitCount(t, 0, 1, "ConnClosed", isKind(evClosed))

	// The session drops: the tunnel reports it, reconnects and asks for the forward again.
	srv.dropAll()
	lostAt, lost := rec.waitError(t, connected, StageSession)
	checkRetryIn(t, lost, RetryDelayMin)
	rec.waitState(t, lostAt, StateConnected)
	addr, _ = srv.waitForward(t, seq)
	roundTrip(t, addr, "after the reconnect")
	if l := srv.logins.Load(); l != 2 {
		t.Fatalf("got %d logins, want 2", l)
	}
}

func TestRemoteForwardDenied(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	srv.denyForward.Store(true)
	tun := startTunnel(t, srv.remoteConfig(target))
	rec := tun.rec

	deniedAt, denied := rec.waitError(t, 0, StageForward)
	if denied.err.Stage.Persistent() {
		t.Errorf("a denied forward is marked persistent")
	}
	checkRetryIn(t, denied, RetryDelayMin)
	if n := rec.count(0, isState(StateConnected)); n != 0 {
		t.Errorf("state connected reported although the forward was denied")
	}
	// The SSH connection of the failed attempt is closed, not leaked (a leaked one would stay
	// open, kept alive by the keepalives).
	srv.waitUntil(t, "the SSH connection of the denied forward to be closed", func() bool { return srv.closed.Load() >= 1 })

	// Once the server allows the forward, the next attempt succeeds.
	srv.denyForward.Store(false)
	rec.waitState(t, deniedAt, StateConnected)
	addr, _ := srv.waitForward(t, 0)
	roundTrip(t, addr, "allowed now")
	srv.waitUntil(t, "only the current SSH connection to be open", func() bool { return srv.accepted.Load()-srv.closed.Load() == 1 })
}

// TestRemoteSessionLossWithLingeringLocalConnection drops the SSH session of a remote forward
// while a forwarded connection is open, and its local end does not close when it is
// half-closed (a server is free to keep the socket open after reading EOF, for example until
// its own idle timeout).
//
// A lost SSH connection reads as a clean EOF on its channels. If proxy took that for a
// half-close, it would wait for the local side forever, and runRemote, which waits for its
// connection handlers before it reconnects, would hang with state "connected".
func TestRemoteSessionLossWithLingeringLocalConnection(t *testing.T) {
	release := make(chan struct{})
	target := startTarget(t, func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c)
		<-release // keep the connection open after EOF, silent
	})
	t.Cleanup(func() { close(release) }) // runs before the target's own cleanup
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.remoteConfig(target))
	rec := tun.rec

	connected := rec.waitState(t, 0, StateConnected)
	addr, seq := srv.waitForward(t, 0)
	c := dial(t, addr)
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	rec.waitEvent(t, 0, "ConnOpened", isKind(evOpened))

	srv.dropAll()
	// The retry pause is about a second; 5s is generous.
	lostAt, _ := rec.waitEventWithin(t, connected, 5*time.Second, "the session loss to be reported", isKind(evError))
	_, closed := rec.waitEvent(t, 0, "ConnClosed of the cut connection", isKind(evClosed))
	if closed.connErr == nil || !strings.Contains(closed.connErr.Error(), "SSH connection lost") {
		t.Errorf("ConnClosed(%v), want the loss of the SSH connection", closed.connErr)
	}
	reconnected := rec.waitState(t, lostAt, StateConnected)

	// The forward works again.
	addr, _ = srv.waitForward(t, seq)
	if _, err := io.WriteString(dial(t, addr), "hello again"); err != nil {
		t.Fatal(err)
	}
	rec.waitEvent(t, reconnected, "ConnOpened after the reconnect", isKind(evOpened))
}

// =============================================================================================
// (4) Host keys

func TestHostKeys(t *testing.T) {
	target := startTarget(t, echo)

	// noCredentialsSent checks that srv saw the whole (failed) connection, and that the client
	// never tried to log in.
	noCredentialsSent := func(t *testing.T, srv *sshServer) {
		t.Helper()
		srv.waitUntil(t, "the rejected connection to end on the server", func() bool { return srv.closed.Load() >= 1 })
		if n := srv.authAttempts.Load(); n != 0 {
			t.Errorf("the server saw %d authentication attempts from a client that did not accept its host key", n)
		}
		if n := srv.passwords.Load(); n != 0 {
			t.Errorf("the password was sent %d times to a server whose host key was not accepted", n)
		}
	}

	t.Run("wrong pinned key", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.SSH.HostKeyCallback, cfg.SSH.HostKeyAlgorithms = FixedHostKeys([]ssh.PublicKey{newEd25519Key(t)})
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageHostKey)
		checkPersistentFailure(t, e)
		noCredentialsSent(t, srv)
		if s, _ := tun.rec.lastState(); s != StateDisconnected {
			t.Errorf("state %v, want disconnected", s)
		}
	})

	t.Run("known_hosts with the server key", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, OnDemand, target)
		useKnownHosts(t, &cfg, writeKnownHostsFor(t, srv.addr(), srv.hostKeys[0]))
		cfg.Auth = keyAuth(srv.clientKey) // and a public key login
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateIdle)
		roundTrip(t, cfg.LocalAddr, "known host")
	})

	t.Run("known_hosts with another key", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, Persistent, target)
		useKnownHosts(t, &cfg, writeKnownHostsFor(t, srv.addr(), newEd25519Key(t)))
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageHostKey)
		checkPersistentFailure(t, e)
		noCredentialsSent(t, srv)
	})

	t.Run("server offers RSA and ed25519, only ed25519 on record", func(t *testing.T) {
		srv := newSSHServer(t, newEd25519Signer(t), rsaSigner(t))
		path := writeKnownHostsFor(t, srv.addr(), srv.hostKeys[0])

		cfg := srv.localConfig(t, Persistent, target)
		useKnownHosts(t, &cfg, path)
		if want := []string{ssh.KeyAlgoED25519}; !slices.Equal(cfg.SSH.HostKeyAlgorithms, want) {
			t.Fatalf("HostKeyAlgorithms = %v, want %v", cfg.SSH.HostKeyAlgorithms, want)
		}
		presented := recordHostKeys(&cfg)
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateConnected)
		roundTrip(t, cfg.LocalAddr, "negotiated ed25519")
		if got, want := presented(), []string{ssh.KeyAlgoED25519}; !slices.Equal(got, want) {
			t.Errorf("server presented %v, want %v", got, want)
		}

		// Control: without the derived algorithm list the client prefers RSA, which the server
		// offers but which is not on record, so the connection fails. This is what the list is
		// for.
		control := srv.localConfig(t, Persistent, target)
		useKnownHosts(t, &control, path)
		control.SSH.HostKeyAlgorithms = nil
		controlPresented := recordHostKeys(&control)
		ctun := startTunnel(t, control)
		ctun.rec.waitError(t, 0, StageHostKey)
		if got, want := controlPresented(), []string{ssh.KeyAlgoRSA}; !slices.Equal(got, want) {
			t.Errorf("control: server presented %v, want %v", got, want)
		}
	})

	t.Run("server offers RSA and ed25519, only RSA on record", func(t *testing.T) {
		srv := newSSHServer(t, newEd25519Signer(t), rsaSigner(t))
		cfg := srv.localConfig(t, Persistent, target)
		useKnownHosts(t, &cfg, writeKnownHostsFor(t, srv.addr(), srv.hostKeys[1]))
		if want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}; !slices.Equal(cfg.SSH.HostKeyAlgorithms, want) {
			t.Fatalf("HostKeyAlgorithms = %v, want %v", cfg.SSH.HostKeyAlgorithms, want)
		}
		presented := recordHostKeys(&cfg)
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateConnected)
		roundTrip(t, cfg.LocalAddr, "negotiated RSA")
		if got, want := presented(), []string{ssh.KeyAlgoRSA}; !slices.Equal(got, want) {
			t.Errorf("server presented %v, want %v", got, want)
		}
	})

	// The server has no key of a type on record (its key was replaced by one of another type):
	// that is a host key rejection like any other key change, although it fails during the
	// algorithm negotiation ("no common algorithm for host key"), before the callback runs.
	t.Run("server key of a type not on record", func(t *testing.T) {
		srv := newSSHServer(t, rsaSigner(t))
		cfg := srv.localConfig(t, Persistent, target)
		cfg.SSH.HostKeyCallback, cfg.SSH.HostKeyAlgorithms = FixedHostKeys([]ssh.PublicKey{newEd25519Key(t)})
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageHostKey)
		checkPersistentFailure(t, e)
		noCredentialsSent(t, srv)
	})

	t.Run("insecure: no check", func(t *testing.T) {
		srv := newSSHServer(t, newEd25519Signer(t), rsaSigner(t))
		cfg := srv.localConfig(t, OnDemand, target)
		cfg.SSH.HostKeyCallback, cfg.SSH.HostKeyAlgorithms = ssh.InsecureIgnoreHostKey(), nil
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateIdle)
		roundTrip(t, cfg.LocalAddr, "unchecked")
	})
}

// =============================================================================================
// (5) Authentication

func TestAuthRejected(t *testing.T) {
	target := startTarget(t, echo)

	t.Run("wrong password", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.Auth = passwordAuth("wrong password")
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageAuth)
		checkPersistentFailure(t, e)
		if n := srv.passwords.Load(); n != 1 {
			t.Errorf("%d password checks, want 1", n)
		}
		if s, _ := tun.rec.lastState(); s != StateDisconnected {
			t.Errorf("state %v, want disconnected", s)
		}
	})

	t.Run("unknown public key", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.Auth = keyAuth(newEd25519Signer(t))
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageAuth)
		checkPersistentFailure(t, e)
	})

	t.Run("credentials can not be loaded", func(t *testing.T) {
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.Auth = func() ([]ssh.AuthMethod, error) { return nil, errors.New("key file missing") }
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageCredentials)
		checkPersistentFailure(t, e)
		if n := srv.accepted.Load(); n != 0 {
			t.Errorf("connected to the server without credentials (%d connections)", n)
		}
	})
}

// =============================================================================================
// (6) Handshake timeout

func TestHandshakeTimeout(t *testing.T) {
	addr, accepted := startStallServer(t)
	cfg := clientConfig(addr, newEd25519Signer(t).PublicKey())
	cfg.Forward, cfg.Connection = Local, Persistent
	cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), "127.0.0.1:9"
	cfg.Timeout = 700 * time.Millisecond
	tun := startTunnel(t, cfg)
	rec := tun.rec

	connecting := rec.waitState(t, 0, StateConnecting)
	waitChan(t, accepted, "the TCP connection to the stalled server")
	_, e := rec.waitError(t, connecting, StageHandshake)
	took := e.at.Sub(rec.snapshot()[connecting].at)
	if took < cfg.Timeout*9/10 || took > cfg.Timeout+2*time.Second {
		t.Errorf("the handshake failed after %v, want about Timeout (%v): %v", took, cfg.Timeout, e.err)
	}
	if e.err.Stage.Persistent() {
		t.Errorf("a handshake timeout is marked persistent")
	}
	checkRetryIn(t, e, RetryDelayMin)
}

// =============================================================================================
// (7) Keepalive

func TestKeepAliveDetectsDeadConnection(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	proxy := startBlackholeProxy(t, srv.addr())
	cfg := srv.localConfig(t, Persistent, target)
	cfg.ServerAddr = proxy.addr()
	cfg.KeepAliveInterval = 200 * time.Millisecond
	cfg.Timeout = time.Second
	tun := startTunnel(t, cfg)
	rec, addr := tun.rec, cfg.LocalAddr

	connected := rec.waitState(t, 0, StateConnected)
	// While the server answers, keepalives keep the connection up. The test server answers
	// with a failure, as OpenSSH does: any answer counts.
	srv.waitUntil(t, "3 keepalives", func() bool { return srv.keepalives.Load() >= 3 })
	if n := rec.count(0, isKind(evError)); n != 0 {
		t.Fatalf("errors while the server answers keepalives; events:\n%s", rec.dump())
	}
	active := dial(t, addr)
	exchange(t, active, "ping")

	// The network path dies silently.
	blackholedAt := time.Now()
	proxy.blackholeAll()
	lostAt, lost := rec.waitError(t, connected, StageSession)
	took := lost.at.Sub(blackholedAt)
	if limit := cfg.KeepAliveInterval + cfg.Timeout; took > limit+time.Second {
		t.Errorf("the dead connection was noticed after %v, want within KeepAliveInterval+Timeout (%v)", took, limit)
	}
	if !strings.Contains(lost.err.Error(), "keepalive") {
		t.Errorf("error %q does not mention the keepalive", lost.err)
	}
	// The tunnel closed its socket, and the forwarded client is told its connection ended.
	proxy.waitUntil(t, "the tunnel to close the dead connection", func() bool { return proxy.clientClosed.Load() >= 1 })
	expectClosed(t, active)

	// The tunnel reconnects (new connections get through) and forwarding works again.
	rec.waitState(t, lostAt, StateConnected)
	roundTrip(t, addr, "after the reconnect")
}

// TestKeepAliveToleratesBusySlowLink checks that the keepalive does not close a connection
// that is busy receiving data over a slow link: the answer to the keepalive request is queued
// behind the data in flight and arrives late, but the data shows that the server is alive.
func TestKeepAliveToleratesBusySlowLink(t *testing.T) {
	block := make([]byte, 32<<10)
	target := startTarget(t, func(c net.Conn) {
		for {
			if _, err := c.Write(block); err != nil {
				return
			}
		}
	})
	srv := newSSHServer(t)
	cfg := srv.localConfig(t, Persistent, target)
	// 256 KiB/s from the server: the channel window (2 MiB) alone takes 8s to drain, far longer
	// than Timeout.
	cfg.ServerAddr = startThrottledProxy(t, srv.addr(), 256<<10)
	cfg.Timeout = time.Second
	cfg.KeepAliveInterval = 200 * time.Millisecond
	tun := startTunnel(t, cfg)
	rec := tun.rec
	connected := rec.waitState(t, 0, StateConnected)

	c := dial(t, cfg.LocalAddr)
	_ = c.SetDeadline(time.Time{})
	var received atomic.Int64
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := c.Read(buf)
			received.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	// Inherent timing: several Timeouts of busy link.
	time.Sleep(4 * cfg.Timeout)
	if n := rec.count(connected, isKind(evError)); n != 0 {
		t.Fatalf("the connection was closed while data was arriving (%d KiB received); events:\n%s", received.Load()>>10, rec.dump())
	}
	if received.Load() < 256<<10 {
		t.Fatalf("only %d KiB received: the link was not busy", received.Load()>>10)
	}
	if srv.keepalives.Load() == 0 {
		t.Fatal("no keepalive was sent")
	}
}

// startThrottledProxy relays TCP connections to target, limiting the data from target to
// rate bytes per second, and returns its address.
func startThrottledProxy(t *testing.T, target string, rate int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var conns closers
	conns.add(ln)
	wg.Go(func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			conns.add(client)
			conns.add(server)
			wg.Go(func() {
				_, _ = io.Copy(server, client)
				server.Close()
			})
			wg.Go(func() {
				defer client.Close()
				buf := make([]byte, 8<<10)
				start, total := time.Now(), 0
				for {
					n, err := server.Read(buf)
					if n > 0 {
						total += n
						time.Sleep(time.Duration(float64(total)/float64(rate)*float64(time.Second)) - time.Since(start))
						if _, err := client.Write(buf[:n]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			})
		}
	})
	t.Cleanup(func() {
		conns.closeAll()
		wg.Wait()
	})
	return ln.Addr().String()
}

// =============================================================================================
// (8) Half-close

func TestHalfClose(t *testing.T) {
	target := startTarget(t, replyAfterEOF)
	request := bytes.Repeat([]byte("request "), 8<<10) // 64 KiB

	check := func(t *testing.T, rec *recorder, addr string) {
		t.Helper()
		c := dial(t, addr)
		if _, err := c.Write(request); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("close write: %v", err)
		}
		reply, err := io.ReadAll(c)
		if err != nil {
			t.Fatalf("read reply: %v (got %d bytes)", err, len(reply))
		}
		if want := wantReplyAfterEOF(request); !bytes.Equal(reply, want) {
			t.Fatalf("got a %d byte reply, want %d bytes (starting %q)", len(reply), len(want), want[:20])
		}
		c.Close()
		_, closed := rec.waitEvent(t, 0, "ConnClosed", isKind(evClosed))
		if closed.connErr != nil {
			t.Errorf("ConnClosed(%v), want nil for a connection that ended normally", closed.connErr)
		}
	}

	t.Run("local", func(t *testing.T) {
		srv := newSSHServer(t)
		tun := startTunnel(t, srv.localConfig(t, OnDemand, target))
		tun.rec.waitState(t, 0, StateIdle)
		check(t, tun.rec, tun.cfg.LocalAddr)
	})

	t.Run("remote", func(t *testing.T) {
		srv := newSSHServer(t)
		tun := startTunnel(t, srv.remoteConfig(target))
		tun.rec.waitState(t, 0, StateConnected)
		addr, _ := srv.waitForward(t, 0)
		check(t, tun.rec, addr)
	})
}

// =============================================================================================
// (9) Connection hooks

func TestConnHooksPairing(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.localConfig(t, Persistent, target))
	rec, addr := tun.rec, tun.cfg.LocalAddr
	connected := rec.waitState(t, 0, StateConnected)

	// Connections that end normally: one ConnOpened and one ConnClosed(nil) each.
	const done = 5
	for i := range done {
		roundTrip(t, addr, fmt.Sprintf("connection %d", i))
	}
	rec.waitCount(t, 0, done, "ConnClosed", isKind(evClosed))
	for _, e := range rec.snapshot() {
		if e.kind == evClosed && e.connErr != nil {
			t.Errorf("ConnClosed(%s, %v), want nil", e.from, e.connErr)
		}
	}
	if n := rec.count(0, isKind(evOpened)); n != done {
		t.Errorf("%d ConnOpened, want %d", n, done)
	}

	// Connections open when the SSH connection is lost are each reported closed once.
	var open []*net.TCPConn
	for i := range 3 {
		c := dial(t, addr)
		exchange(t, c, fmt.Sprintf("open %d", i))
		open = append(open, c)
	}
	mark := rec.mark()
	srv.dropAll()
	rec.waitError(t, connected, StageSession)
	for _, c := range open {
		expectClosed(t, c)
		c.Close()
	}
	rec.waitCount(t, mark, len(open), "ConnClosed", isKind(evClosed))
	// The pairing of all events is checked when the tunnel stops.
}

func TestConnFailed(t *testing.T) {
	t.Run("local target unreachable", func(t *testing.T) {
		srv := newSSHServer(t)
		tun := startTunnel(t, srv.localConfig(t, OnDemand, unusedAddr(t)))
		rec := tun.rec
		rec.waitState(t, 0, StateIdle)

		expectClosed(t, dial(t, tun.cfg.LocalAddr))
		_, failed := rec.waitEvent(t, 0, "ConnFailed", isKind(evFailed))
		if errors.Is(failed.connErr, ErrNotConnected) || !strings.Contains(failed.connErr.Error(), "could not connect") {
			t.Errorf("ConnFailed(%v), want a failure to connect to the target", failed.connErr)
		}
		// The SSH connection made for the client is closed again.
		connected := rec.waitState(t, 0, StateConnected)
		rec.waitState(t, connected, StateIdle)
		srv.waitUntil(t, "the SSH connection to be closed", func() bool { return srv.closed.Load() == 1 })
		if n := rec.count(0, isKind(evOpened)); n != 0 {
			t.Errorf("a connection that failed was reported opened")
		}
	})

	t.Run("remote target unreachable", func(t *testing.T) {
		srv := newSSHServer(t)
		tun := startTunnel(t, srv.remoteConfig(unusedAddr(t)))
		rec := tun.rec
		rec.waitState(t, 0, StateConnected)
		addr, _ := srv.waitForward(t, 0)

		expectClosed(t, dial(t, addr))
		_, failed := rec.waitEvent(t, 0, "ConnFailed", isKind(evFailed))
		if errors.Is(failed.connErr, ErrNotConnected) || !strings.Contains(failed.connErr.Error(), "could not connect") {
			t.Errorf("ConnFailed(%v), want a failure to connect to the target", failed.connErr)
		}
		if n := rec.count(0, isKind(evOpened)); n != 0 {
			t.Errorf("a connection that failed was reported opened")
		}
		// The forward keeps working: the session is not affected.
		if n := rec.count(0, isKind(evError)); n != 0 {
			t.Errorf("errors; events:\n%s", rec.dump())
		}
	})
}

// =============================================================================================
// (10) README examples: a jump host, post-quantum key exchange

// TestThroughJumpHost chains two tunnels the way the README describes for a jump host: the
// hop forwards a local port, through the jump host, to the SSH port of the target server, and
// the tunnel itself connects to the target server through that port.
func TestThroughJumpHost(t *testing.T) {
	target := startTarget(t, echo)

	// startInner starts the tunnel itself: through the hop's port, pinning pinned.
	startInner := func(t *testing.T, hop *running, connection ConnectionType, pinned ssh.PublicKey) *running {
		t.Helper()
		cfg := clientConfig(hop.cfg.LocalAddr, pinned)
		cfg.Forward, cfg.Connection = Local, connection
		cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), target
		return startTunnel(t, cfg)
	}

	t.Run("on demand", func(t *testing.T) {
		jumpHost, server := newSSHServer(t), newSSHServer(t)
		// The hop can be on demand: it connects when the inner tunnel does, and goes idle after
		// its own idle timeout once the inner connection has ended.
		const hopIdle = 300 * time.Millisecond
		hopConfig := jumpHost.localConfig(t, OnDemand, server.addr())
		hopConfig.IdleTimeout = hopIdle
		hop := startTunnel(t, hopConfig)
		hop.rec.waitState(t, 0, StateIdle)
		inner := startInner(t, hop, OnDemand, server.hostKeys[0])
		inner.rec.waitState(t, 0, StateIdle)

		roundTrip(t, inner.cfg.LocalAddr, "through the jump host")
		if a, b := jumpHost.logins.Load(), server.logins.Load(); a != 1 || b != 1 {
			t.Errorf("logins: jump host %d, target server %d; want 1 each", a, b)
		}

		// Once the client has left, the inner tunnel closes its SSH connection, and the hop,
		// which then has no client either, follows after its idle timeout.
		connected := inner.rec.waitState(t, 0, StateConnected)
		_, innerIdle := inner.rec.waitEvent(t, connected, "inner tunnel idle", isState(StateIdle))
		connected = hop.rec.waitState(t, 0, StateConnected)
		_, hopIdleAt := hop.rec.waitEvent(t, connected, "hop idle", isState(StateIdle))
		if gap := hopIdleAt.at.Sub(innerIdle.at); gap < hopIdle*2/3 {
			t.Errorf("the hop went idle %v after the inner tunnel, want about its idle timeout (%v)", gap, hopIdle)
		}
		for _, r := range []*running{hop, inner} {
			if n := r.rec.count(0, isKind(evError)); n != 0 {
				t.Errorf("unexpected errors; events:\n%s", r.rec.dump())
			}
		}
	})

	t.Run("the jump host key is not the target server key", func(t *testing.T) {
		jumpHost, server := newSSHServer(t), newSSHServer(t)
		hop := startTunnel(t, jumpHost.localConfig(t, OnDemand, server.addr()))
		hop.rec.waitState(t, 0, StateIdle)
		// The inner tunnel checks the key of the server at the end of the hop, which is the
		// target server, not the jump host.
		inner := startInner(t, hop, Persistent, jumpHost.hostKeys[0])
		_, e := inner.rec.waitError(t, 0, StageHostKey)
		checkPersistentFailure(t, e)
		server.waitUntil(t, "the rejected connection to end on the target server", func() bool { return server.closed.Load() >= 1 })
		if n := server.authAttempts.Load(); n != 0 {
			t.Errorf("the target server saw %d authentication attempts after its key was rejected", n)
		}
	})

	t.Run("jump host rejects the login", func(t *testing.T) {
		jumpHost, server := newSSHServer(t), newSSHServer(t)
		hopConfig := jumpHost.localConfig(t, OnDemand, server.addr())
		hopConfig.Auth = passwordAuth("wrong password")
		hop := startTunnel(t, hopConfig)
		hop.rec.waitState(t, 0, StateIdle)
		inner := startInner(t, hop, Persistent, server.hostKeys[0])

		// The inner tunnel keeps retrying (its attempts fail at the handshake), but during the
		// hop's pause they are refused without another login on the jump host.
		_, failure := hop.rec.waitError(t, 0, StageAuth)
		checkPersistentFailure(t, failure)
		first, _ := inner.rec.waitError(t, 0, StageHandshake)
		next, start := inner.rec.waitEvent(t, first+1, "the next attempt", isState(StateConnecting))
		_, refused := inner.rec.waitError(t, next, StageHandshake)
		if took := refused.at.Sub(start.at); took > time.Second {
			t.Errorf("the hop took %v to refuse the inner tunnel during its pause, want at once", took)
		}
		if p := jumpHost.passwords.Load(); p != 1 {
			t.Errorf("the jump host checked %d passwords, want 1", p)
		}
		if n := server.accepted.Load(); n != 0 {
			t.Errorf("the target server got %d connections", n)
		}
	})
}

// TestPostQuantumKeyExchange checks the key exchange settings of the README example.
func TestPostQuantumKeyExchange(t *testing.T) {
	target := startTarget(t, echo)
	onlyClassical := func(c *ssh.ServerConfig) { c.KeyExchanges = []string{ssh.KeyExchangeCurve25519} }
	classicalFirst := func(c *ssh.ServerConfig) {
		c.KeyExchanges = []string{ssh.KeyExchangeCurve25519, ssh.KeyExchangeMLKEM768X25519}
	}

	t.Run("required", func(t *testing.T) {
		srv := newSSHServerWith(t, classicalFirst)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.SSH.KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519}
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateConnected)
		roundTrip(t, cfg.LocalAddr, "post-quantum")
		if got := srv.keyExchanges(); len(got) == 0 || got[0] != ssh.KeyExchangeMLKEM768X25519 {
			t.Errorf("negotiated %v, want %s", got, ssh.KeyExchangeMLKEM768X25519)
		}
	})

	t.Run("required, server without it", func(t *testing.T) {
		srv := newSSHServerWith(t, onlyClassical)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.SSH.KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519}
		tun := startTunnel(t, cfg)
		_, e := tun.rec.waitError(t, 0, StageHandshake)
		if !strings.Contains(e.err.Error(), "no common algorithm for key exchange") {
			t.Errorf("error %q, want no common key exchange", e.err)
		}
		srv.waitUntil(t, "the failed connection to end on the server", func() bool { return srv.closed.Load() >= 1 })
		if n := srv.authAttempts.Load(); n != 0 {
			t.Errorf("the server saw %d authentication attempts", n)
		}
	})

	t.Run("preferred by default", func(t *testing.T) {
		// The server prefers a classical key exchange, but the client's preference decides.
		srv := newSSHServerWith(t, classicalFirst)
		cfg := srv.localConfig(t, Persistent, target)
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateConnected)
		roundTrip(t, cfg.LocalAddr, "default")
		if got := srv.keyExchanges(); len(got) == 0 || got[0] != ssh.KeyExchangeMLKEM768X25519 {
			t.Errorf("negotiated %v, want %s", got, ssh.KeyExchangeMLKEM768X25519)
		}
	})

	t.Run("falls back by default", func(t *testing.T) {
		srv := newSSHServerWith(t, onlyClassical)
		cfg := srv.localConfig(t, Persistent, target)
		tun := startTunnel(t, cfg)
		tun.rec.waitState(t, 0, StateConnected)
		roundTrip(t, cfg.LocalAddr, "classical")
		if got := srv.keyExchanges(); len(got) == 0 || got[0] != ssh.KeyExchangeCurve25519 {
			t.Errorf("negotiated %v, want %s", got, ssh.KeyExchangeCurve25519)
		}
	})
}

// =============================================================================================
// (11) Cancellation

func TestCancelStopsPromptly(t *testing.T) {
	modes := []struct {
		name       string
		forward    ForwardType
		connection ConnectionType
	}{
		{"local on-demand", Local, OnDemand},
		{"local persistent", Local, Persistent},
		{"remote", Remote, Persistent},
	}
	for _, m := range modes {
		t.Run(m.name+" with an open connection", func(t *testing.T) {
			target := startTarget(t, echo)
			srv := newSSHServer(t)
			cfg := srv.remoteConfig(target)
			if m.forward == Local {
				cfg = srv.localConfig(t, m.connection, target)
			}
			before := settledGoroutines()
			tun := startTunnel(t, cfg)

			addr := cfg.LocalAddr
			switch {
			case m.forward == Remote:
				tun.rec.waitState(t, 0, StateConnected)
				addr, _ = srv.waitForward(t, 0)
			case m.connection == OnDemand:
				tun.rec.waitState(t, 0, StateIdle)
			default:
				tun.rec.waitState(t, 0, StateConnected)
			}
			c := dial(t, addr)
			exchange(t, c, "open while stopping")

			if took := tun.stop(t); took > promptly {
				t.Errorf("Run took %v to return after cancel, want less than %v", took, promptly)
			}
			expectClosed(t, c)
			c.Close()
			if m.forward == Local {
				ln, err := net.Listen("tcp", cfg.LocalAddr)
				if err != nil {
					t.Fatalf("the local port was not released: %v", err)
				}
				ln.Close()
			}
			srv.waitUntil(t, "the server to see every SSH connection end", func() bool { return srv.accepted.Load() == srv.closed.Load() })
			checkGoroutines(t, before)
		})
	}

	t.Run("persistent during the retry pause", func(t *testing.T) {
		target := startTarget(t, echo)
		srv := newSSHServer(t)
		cfg := srv.localConfig(t, Persistent, target)
		cfg.Auth = passwordAuth("wrong password") // the pause is a minute long
		before := settledGoroutines()
		tun := startTunnel(t, cfg)
		tun.rec.waitError(t, 0, StageAuth)
		if took := tun.stop(t); took > promptly {
			t.Errorf("Run took %v to return after cancel, want less than %v", took, promptly)
		}
		checkGoroutines(t, before)
	})

	for _, forward := range []ForwardType{Local, Remote} {
		name := map[ForwardType]string{Local: "local persistent", Remote: "remote"}[forward]
		t.Run(name+" while the handshake hangs", func(t *testing.T) {
			addr, accepted := startStallServer(t)
			cfg := clientConfig(addr, newEd25519Signer(t).PublicKey())
			cfg.Forward, cfg.Connection = forward, Persistent
			cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), "127.0.0.1:9"
			if forward == Remote {
				cfg.LocalAddr, cfg.RemoteAddr = "127.0.0.1:9", "127.0.0.1:0"
			}
			cfg.Timeout = 5 * time.Second
			before := settledGoroutines()
			tun := startTunnel(t, cfg)
			waitChan(t, accepted, "the TCP connection to the stalled server")
			if took := tun.stop(t); took > promptly {
				t.Errorf("Run took %v to return after cancel, want less than %v", took, promptly)
			}
			checkGoroutines(t, before)
		})
	}
}

// TestLocalOnDemandCancelWhileConnecting cancels an on-demand tunnel while the SSH connection
// attempt of a client is in progress (for example Ctrl-C while the server does not answer).
//
// The attempt fails because of the cancellation, which sets no retry pause; the client must
// then give up rather than start another attempt, or the handler would loop forever (each new
// attempt failing at once) and Run would never return.
//
// Auth counts the attempts made after cancel; should that loop come back, it blocks forever
// after 1000 of them so that the test binary does not keep spinning (the blocked goroutines
// leak, which is why this test is the last one in the file).
func TestLocalOnDemandCancelWhileConnecting(t *testing.T) {
	addr, accepted := startStallServer(t)
	cfg := clientConfig(addr, newEd25519Signer(t).PublicKey())
	cfg.Forward, cfg.Connection = Local, OnDemand
	cfg.LocalAddr, cfg.RemoteAddr = unusedAddr(t), "127.0.0.1:9"

	const spinLimit = 1000
	var cancelled atomic.Bool
	var cancelledAt atomic.Int64
	var afterCancel atomic.Int64
	var spinTook atomic.Int64
	cfg.Auth = func() ([]ssh.AuthMethod, error) {
		if cancelled.Load() {
			if n := afterCancel.Add(1); n >= spinLimit {
				spinTook.Store(time.Now().UnixNano() - cancelledAt.Load())
				select {} // park this goroutine for good instead of spinning
			}
		}
		return []ssh.AuthMethod{ssh.Password(testPassword)}, nil
	}
	tun := startTunnel(t, cfg)
	tun.rec.waitState(t, 0, StateIdle)

	dial(t, cfg.LocalAddr)
	waitChan(t, accepted, "the TCP connection to the stalled server")

	cancelledAt.Store(time.Now().UnixNano())
	cancelled.Store(true)
	tun.stop(t)
	if n := afterCancel.Load(); n > 0 {
		msg := fmt.Sprintf("%d new connection attempts (Auth calls) after the context was cancelled", n)
		if d := spinTook.Load(); d > 0 {
			msg += fmt.Sprintf("; the first %d took %v (a busy loop, stopped here by the test)", spinLimit, time.Duration(d))
		}
		t.Error(msg)
	}
}

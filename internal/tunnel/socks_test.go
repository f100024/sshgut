package tunnel

// Tests of Dynamic forwards (SOCKS5 proxy). The SSH server, targets and helpers are the ones
// of tunnel_integration_test.go.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// dynamicConfig returns a configuration for a dynamic forward through s.
func (s *sshServer) dynamicConfig(t *testing.T, connection ConnectionType) Config {
	cfg := s.localConfig(t, connection, "")
	cfg.Forward = Dynamic
	return cfg
}

// socksRequestFor returns the CONNECT request for addr: by address if the host is an IP address,
// by name otherwise.
func socksRequestFor(t *testing.T, addr string) []byte {
	t.Helper()
	host, portString, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portString, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	request := []byte{5, 1, 0}
	if ip, err := netip.ParseAddr(host); err != nil {
		request = append(request, 3, byte(len(host)))
		request = append(request, host...)
	} else if ip.Is4() {
		request = append(append(request, 1), ip.AsSlice()...)
	} else {
		request = append(append(request, 4), ip.AsSlice()...)
	}
	return binary.BigEndian.AppendUint16(request, uint16(port))
}

func readN(t *testing.T, c net.Conn, n int, what string) []byte {
	t.Helper()
	buf := make([]byte, n)
	if got, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %s: %v (got % x)", what, err, buf[:got])
	}
	return buf
}

// socksGreet connects to the proxy and negotiates "no authentication".
func socksGreet(t *testing.T, proxyAddr string) *net.TCPConn {
	t.Helper()
	c := dial(t, proxyAddr)
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, c, 2, "the method"); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatalf("method = % x, want 05 00", got)
	}
	return c
}

// socksDial asks the proxy for a connection to addr and returns the reply code.
func socksDial(t *testing.T, proxyAddr, addr string) (*net.TCPConn, byte) {
	t.Helper()
	c := socksGreet(t, proxyAddr)
	if _, err := c.Write(socksRequestFor(t, addr)); err != nil {
		t.Fatal(err)
	}
	return c, readSOCKSReply(t, c)
}

func readSOCKSReply(t *testing.T, c net.Conn) byte {
	t.Helper()
	reply := readN(t, c, 10, "the reply")
	code := reply[1]
	if want := []byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}; !bytes.Equal(reply, want) {
		t.Fatalf("reply = % x, want % x", reply, want)
	}
	return code
}

func TestReadSOCKSRequest(t *testing.T) {
	const hello = "\x05\x01\x00"
	longName := strings.Repeat("a", 255)
	reply := func(code byte) string { return string([]byte{5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }

	tests := []struct {
		name    string
		in      string
		want    string // the address
		wantErr string
		out     string // what the client gets
		rest    string // what is left unread
	}{
		{name: "IPv4", in: hello + "\x05\x01\x00\x01\xc0\x00\x02\x0a\x00\x50", want: "192.0.2.10:80", out: "\x05\x00"},
		{name: "IPv6", in: hello + "\x05\x01\x00\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x01\xbb", want: "[2001:db8::1]:443", out: "\x05\x00"},
		{name: "name", in: hello + "\x05\x01\x00\x03\x0bexample.com\x01\xbb", want: "example.com:443", out: "\x05\x00"},
		{name: "longest name", in: hello + "\x05\x01\x00\x03\xff" + longName + "\xff\xff", want: longName + ":65535", out: "\x05\x00"},
		{name: "IPv6 address as name", in: hello + "\x05\x01\x00\x03\x03::1\x00\x50", want: "[::1]:80", out: "\x05\x00"},
		{name: "one of several methods", in: "\x05\x03\x02\x01\x00\x05\x01\x00\x03\x01a\x00\x50", want: "a:80", out: "\x05\x00"},
		{name: "early data is not read", in: hello + "\x05\x01\x00\x03\x01a\x00\x50GET /", want: "a:80", out: "\x05\x00", rest: "GET /"},

		{name: "nothing", in: "", wantErr: "EOF"},
		{name: "cut greeting", in: "\x05\x02\x00", wantErr: "unexpected EOF"},
		{name: "HTTP proxy client", in: "CONNECT example.com:443 HTTP/1.1\r\n", wantErr: "not a SOCKS5 client (first byte 0x43)", rest: "NNECT example.com:443 HTTP/1.1\r\n"},
		{name: "SOCKS4", in: "\x04\x01\x00\x50", wantErr: "not a SOCKS5 client (first byte 0x04)", rest: "\x00\x50"},
		{name: "no methods", in: "\x05\x00", wantErr: "insists on authentication", out: "\x05\xff"},
		{name: "password only", in: "\x05\x01\x02", wantErr: "insists on authentication", out: "\x05\xff"},
		{name: "no request", in: hello, wantErr: "reading the SOCKS request", out: "\x05\x00"},
		{name: "cut request", in: hello + "\x05\x01\x00\x03\x0bexample", wantErr: "unexpected EOF", out: "\x05\x00"},
		{name: "bad request version", in: hello + "\x04\x01\x00\x01", wantErr: "version 4", out: "\x05\x00"},
		{name: "BIND", in: hello + "\x05\x02\x00\x01\xc0\x00\x02\x0a\x00\x50", wantErr: "command 2 is not supported", out: reply(7)},
		{name: "UDP ASSOCIATE", in: hello + "\x05\x03\x00\x03\x01a\x00\x50", wantErr: "command 3 is not supported", out: reply(7)},
		{name: "unknown address type", in: hello + "\x05\x01\x00\x02", wantErr: "address type 2 is not supported", out: reply(8)},
		{name: "empty name", in: hello + "\x05\x01\x00\x03\x00\x00\x50", wantErr: "bad host name", out: reply(1)},
		{name: "NUL in name", in: hello + "\x05\x01\x00\x03\x03a\x00b\x00\x50", wantErr: `bad host name "a\x00b"`, out: reply(1)},
		{name: "newline in name", in: hello + "\x05\x01\x00\x03\x03a\nb\x00\x50", wantErr: `bad host name "a\nb"`, out: reply(1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := strings.NewReader(tt.in)
			var out bytes.Buffer
			got, err := readSOCKSRequest(struct {
				io.Reader
				io.Writer
			}{in, &out})
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("address = %q, want %q", got, tt.want)
			}
			if out.String() != tt.out {
				t.Errorf("answered % x, want % x", out.String(), tt.out)
			}
			if rest, _ := io.ReadAll(in); string(rest) != tt.rest {
				t.Errorf("left %q unread, want %q", rest, tt.rest)
			}
		})
	}
}

func TestSOCKSReplyFor(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want byte
	}{
		{&ssh.OpenChannelError{Reason: ssh.Prohibited}, 2},
		{&ssh.OpenChannelError{Reason: ssh.ConnectionFailed}, 4},
		{fmt.Errorf("wrapped: %w", &ssh.OpenChannelError{Reason: ssh.ConnectionFailed}), 4},
		{&ssh.OpenChannelError{Reason: ssh.ResourceShortage}, 1},
		{ErrNotConnected, 1},
		{io.EOF, 1},
	} {
		if got := socksReplyFor(tt.err); got != tt.want {
			t.Errorf("socksReplyFor(%v) = %d, want %d", tt.err, got, tt.want)
		}
	}
}

func TestNewChecksRemoteAddr(t *testing.T) {
	cfg := clientConfig("127.0.0.1:22", newEd25519Signer(t).PublicKey())
	cfg.LocalAddr = "127.0.0.1:1080"
	for _, tt := range []struct {
		forward ForwardType
		remote  string
		ok      bool
	}{
		{Local, "192.0.2.1:80", true},
		{Local, "", false},
		{Remote, "", false},
		{Dynamic, "", true},
		{Dynamic, "192.0.2.1:80", false},
		{Dynamic + 1, "192.0.2.1:80", false},
	} {
		cfg.Forward, cfg.RemoteAddr = tt.forward, tt.remote
		if _, err := New(cfg); (err == nil) != tt.ok {
			t.Errorf("forward type %d with RemoteAddr %q: error = %v, want ok = %v", tt.forward, tt.remote, err, tt.ok)
		}
	}
}

// TestDynamicForward reaches different targets, by address and by name, through one tunnel
// and one SSH login.
func TestDynamicForward(t *testing.T) {
	for _, connection := range []ConnectionType{OnDemand, Persistent} {
		t.Run(map[ConnectionType]string{OnDemand: "on-demand", Persistent: "persistent"}[connection], func(t *testing.T) {
			echoAddr := startTarget(t, echo)
			_, echoPort, _ := net.SplitHostPort(echoAddr)
			replyAddr := startTarget(t, replyAfterEOF)
			srv := newSSHServer(t)
			cfg := srv.dynamicConfig(t, connection)
			cfg.IdleTimeout = time.Minute
			tun := startTunnel(t, cfg)
			rec := tun.rec
			if connection == OnDemand {
				rec.waitState(t, 0, StateIdle)
			} else {
				rec.waitState(t, 0, StateConnected)
			}

			byAddr, code := socksDial(t, cfg.LocalAddr, echoAddr)
			if code != 0 {
				t.Fatalf("reply code %d", code)
			}
			exchange(t, byAddr, "by address")
			byName, code := socksDial(t, cfg.LocalAddr, net.JoinHostPort("localhost", echoPort))
			if code != 0 {
				t.Fatalf("reply code %d", code)
			}
			exchange(t, byName, "by name")
			exchange(t, byAddr, "both at once")

			// A half-close goes through, and the way back stays open.
			request := bytes.Repeat([]byte("request "), 8<<10)
			c, code := socksDial(t, cfg.LocalAddr, replyAddr)
			if code != 0 {
				t.Fatalf("reply code %d", code)
			}
			if _, err := c.Write(request); err != nil {
				t.Fatal(err)
			}
			if err := c.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(c); err != nil || !bytes.Equal(got, wantReplyAfterEOF(request)) {
				t.Fatalf("got a %d byte reply, error %v", len(got), err)
			}

			if n := srv.logins.Load(); n != 1 {
				t.Errorf("%d SSH logins, want 1", n)
			}
			if n := rec.count(0, isKind(evOpened)); n != 3 {
				t.Errorf("%d ConnOpened, want 3", n)
			}
		})
	}
}

// TestDynamicEarlyData sends everything at once, without waiting for any answer.
func TestDynamicEarlyData(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.dynamicConfig(t, OnDemand))
	tun.rec.waitState(t, 0, StateIdle)

	c := dial(t, tun.cfg.LocalAddr)
	message := append([]byte{5, 1, 0}, socksRequestFor(t, target)...)
	if _, err := c.Write(append(message, "early"...)); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, c, 2, "the method"); !bytes.Equal(got, []byte{5, 0}) {
		t.Fatalf("method = % x, want 05 00", got)
	}
	if code := readSOCKSReply(t, c); code != 0 {
		t.Fatalf("reply code %d", code)
	}
	if got := readN(t, c, 5, "the echo"); string(got) != "early" {
		t.Fatalf("echo = %q, want %q", got, "early")
	}
}

// TestDynamicConnectFails checks that a target that can not be reached fails only its own
// client, which is told why.
func TestDynamicConnectFails(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.dynamicConfig(t, Persistent))
	rec := tun.rec
	rec.waitState(t, 0, StateConnected)
	open, code := socksDial(t, tun.cfg.LocalAddr, target)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}

	unreachable := unusedAddr(t)
	c, code := socksDial(t, tun.cfg.LocalAddr, unreachable)
	if code != 4 {
		t.Errorf("unreachable target: reply code %d, want 4 (host unreachable)", code)
	}
	expectClosed(t, c)
	_, failed := rec.waitEvent(t, 0, "ConnFailed", isConn(evFailed, c))
	if !strings.Contains(failed.connErr.Error(), "could not connect to "+unreachable) {
		t.Errorf("ConnFailed(%v), want the target in it", failed.connErr)
	}

	srv.denyDirect.Store(true)
	c, code = socksDial(t, tun.cfg.LocalAddr, target)
	if code != 2 {
		t.Errorf("forwarding prohibited: reply code %d, want 2 (not allowed)", code)
	}
	expectClosed(t, c)

	exchange(t, open, "still working")
	if n := rec.count(0, isKind(evError)); n != 0 {
		t.Errorf("%d tunnel errors, want none; events:\n%s", n, rec.dump())
	}
}

// TestDynamicBadClients checks that clients that do not get as far as a valid request cause no
// SSH login.
func TestDynamicBadClients(t *testing.T) {
	srv := newSSHServer(t)
	cfg := srv.dynamicConfig(t, OnDemand)
	cfg.Timeout = 300 * time.Millisecond
	tun := startTunnel(t, cfg)
	tun.rec.waitState(t, 0, StateIdle)

	http := dial(t, cfg.LocalAddr)
	if _, err := io.WriteString(http, "GET http://example.com/ HTTP/1.1\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, http)
	tun.rec.waitEvent(t, 0, "ConnFailed", isConn(evFailed, http))

	bad := socksGreet(t, cfg.LocalAddr)
	if _, err := bad.Write([]byte("\x05\x01\x00\x03\x03a\x00b\x00\x50")); err != nil {
		t.Fatal(err)
	}
	if code := readSOCKSReply(t, bad); code != 1 {
		t.Errorf("NUL in the name: reply code %d, want 1", code)
	}
	expectClosed(t, bad)

	silent := dial(t, cfg.LocalAddr)
	halfway := socksGreet(t, cfg.LocalAddr)
	for _, c := range []net.Conn{silent, halfway} {
		expectClosed(t, c)
		_, failed := tun.rec.waitEvent(t, 0, "ConnFailed", isConn(evFailed, c))
		if !errors.Is(failed.connErr, os.ErrDeadlineExceeded) {
			t.Errorf("ConnFailed(%v), want a timeout", failed.connErr)
		}
	}

	if n := srv.accepted.Load(); n != 0 {
		t.Errorf("%d SSH connections, want none", n)
	}
}

// TestDynamicTimeoutEndsWithRequest checks that the time limit for the request does not apply to
// the forwarded connection.
func TestDynamicTimeoutEndsWithRequest(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	cfg := srv.dynamicConfig(t, Persistent)
	cfg.Timeout = 500 * time.Millisecond
	tun := startTunnel(t, cfg)
	tun.rec.waitState(t, 0, StateConnected)
	c, code := socksDial(t, cfg.LocalAddr, target)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}
	time.Sleep(2 * cfg.Timeout)
	exchange(t, c, "after the timeout")
}

func TestDynamicNoSSHConnection(t *testing.T) {
	srv := newSSHServer(t)
	cfg := srv.dynamicConfig(t, OnDemand)
	cfg.Auth = passwordAuth("wrong password")
	tun := startTunnel(t, cfg)
	tun.rec.waitState(t, 0, StateIdle)

	// The first client causes the login that fails, the second one comes during the pause.
	for range 2 {
		c, code := socksDial(t, cfg.LocalAddr, "example.com:80")
		if code != 1 {
			t.Errorf("reply code %d, want 1 (general failure)", code)
		}
		expectClosed(t, c)
		_, failed := tun.rec.waitEvent(t, 0, "ConnFailed", isConn(evFailed, c))
		if !errors.Is(failed.connErr, ErrNotConnected) {
			t.Errorf("ConnFailed(%v), want ErrNotConnected", failed.connErr)
		}
	}
	if n := srv.passwords.Load(); n != 1 {
		t.Errorf("%d password checks, want 1", n)
	}
}

func TestDynamicSessionLost(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	tun := startTunnel(t, srv.dynamicConfig(t, Persistent))
	connected := tun.rec.waitState(t, 0, StateConnected)
	c, code := socksDial(t, tun.cfg.LocalAddr, target)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}
	exchange(t, c, "before")
	srv.dropAll()
	expectClosed(t, c)

	// The next client waits for the reconnect.
	tun.rec.waitError(t, connected, StageSession)
	c, code = socksDial(t, tun.cfg.LocalAddr, target)
	if code != 0 {
		t.Fatalf("after the reconnect: reply code %d", code)
	}
	exchange(t, c, "after")
}

// TestDynamicSlowLookup checks that a name that takes the SSH server longer than the timeout to
// look up, during which it answers no keepalive, does not cost the other clients the connection.
func TestDynamicSlowLookup(t *testing.T) {
	target := startTarget(t, echo)
	srv := newSSHServer(t)
	cfg := srv.dynamicConfig(t, Persistent)
	cfg.Timeout, cfg.KeepAliveInterval = time.Second, 100*time.Millisecond
	srv.lookupDelay.Store(int64(2 * cfg.Timeout)) // openingPatience allows twice as much
	tun := startTunnel(t, cfg)
	tun.rec.waitState(t, 0, StateConnected)
	other, code := socksDial(t, cfg.LocalAddr, target)
	if code != 0 {
		t.Fatalf("reply code %d", code)
	}
	exchange(t, other, "before")

	if _, code := socksDial(t, cfg.LocalAddr, net.JoinHostPort(slowName, "80")); code != 4 {
		t.Errorf("slow name: reply code %d, want 4 (host unreachable)", code)
	}
	exchange(t, other, "after")
	if n := tun.rec.count(0, isKind(evError)); n != 0 {
		t.Errorf("%d tunnel errors, want none; events:\n%s", n, tun.rec.dump())
	}
}

// TestDynamicDeadConnectionWhileOpening checks that a dead connection is still noticed when a
// client waits for a connection to be opened.
func TestDynamicDeadConnectionWhileOpening(t *testing.T) {
	srv := newSSHServer(t)
	network := startBlackholeProxy(t, srv.addr())
	cfg := srv.dynamicConfig(t, Persistent)
	cfg.ServerAddr = network.addr()
	cfg.Timeout, cfg.KeepAliveInterval = 300*time.Millisecond, 100*time.Millisecond
	tun := startTunnel(t, cfg)
	connected := tun.rec.waitState(t, 0, StateConnected)
	c := socksGreet(t, cfg.LocalAddr)
	network.blackholeAll()
	if _, err := c.Write(socksRequestFor(t, "example.com:80")); err != nil {
		t.Fatal(err)
	}
	if code := readSOCKSReply(t, c); code != 1 {
		t.Errorf("reply code %d, want 1 (general failure)", code)
	}
	if _, e := tun.rec.waitError(t, connected, StageSession); !strings.Contains(e.err.Error(), "no answer to keepalive") {
		t.Errorf("error %q, want a missing keepalive answer", e.err)
	}
}

// TestDynamicCancelStopsPromptly cancels a tunnel that has clients in every phase.
func TestDynamicCancelStopsPromptly(t *testing.T) {
	for _, connection := range []ConnectionType{OnDemand, Persistent} {
		t.Run(map[ConnectionType]string{OnDemand: "on-demand", Persistent: "persistent"}[connection], func(t *testing.T) {
			target := startTarget(t, echo)
			srv := newSSHServer(t)
			cfg := srv.dynamicConfig(t, connection)
			before := settledGoroutines()
			tun := startTunnel(t, cfg)
			if connection == OnDemand {
				tun.rec.waitState(t, 0, StateIdle)
			} else {
				tun.rec.waitState(t, 0, StateConnected)
			}

			open, code := socksDial(t, cfg.LocalAddr, target)
			if code != 0 {
				t.Fatalf("reply code %d", code)
			}
			exchange(t, open, "open while stopping")
			halfway := socksGreet(t, cfg.LocalAddr)

			if took := tun.stop(t); took > promptly {
				t.Errorf("Run took %v to return after cancel, want less than %v", took, promptly)
			}
			for _, c := range []net.Conn{open, halfway} {
				expectClosed(t, c)
				c.Close()
			}
			srv.waitUntil(t, "the server to see every SSH connection end", func() bool { return srv.accepted.Load() == srv.closed.Load() })
			checkGoroutines(t, before)
		})
	}
}

// TestDynamicConcurrentClients has many clients at once, each with its own target.
func TestDynamicConcurrentClients(t *testing.T) {
	srv := newSSHServer(t)
	cfg := srv.dynamicConfig(t, OnDemand)
	cfg.IdleTimeout = time.Minute
	tun := startTunnel(t, cfg)
	tun.rec.waitState(t, 0, StateIdle)

	const clients = 30
	requests := make([][]byte, clients)
	for i := range clients {
		requests[i] = append([]byte{5, 1, 0}, socksRequestFor(t, startTarget(t, func(c net.Conn) {
			fmt.Fprintf(c, "target %02d", i)
		}))...)
	}
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() {
			c, err := dialErr(cfg.LocalAddr)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			if _, err := c.Write(requests[i]); err != nil {
				t.Error(err)
				return
			}
			got, err := io.ReadAll(c)
			want := "\x05\x00" + "\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00" + fmt.Sprintf("target %02d", i)
			if err != nil || string(got) != want {
				t.Errorf("client %d: got %q, error %v, want %q", i, got, err, want)
			}
		})
	}
	wg.Wait()
	if n := srv.logins.Load(); n != 1 {
		t.Errorf("%d SSH logins, want 1", n)
	}
}

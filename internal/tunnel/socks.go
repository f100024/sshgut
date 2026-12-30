package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// The part of SOCKS version 5 (RFC 1928) that a Dynamic tunnel speaks: the CONNECT command
// without authentication.
const (
	socksVersion = 5

	socksNoAuth              = 0x00
	socksNoAcceptableMethods = 0xff

	socksConnect = 0x01

	socksIPv4   = 0x01
	socksDomain = 0x03
	socksIPv6   = 0x04
)

// Reply codes of RFC 1928, section 6.
const (
	socksSucceeded               = 0x00
	socksGeneralFailure          = 0x01
	socksNotAllowed              = 0x02
	socksHostUnreachable         = 0x04
	socksCommandNotSupported     = 0x07
	socksAddressTypeNotSupported = 0x08
)

// acceptSOCKS reads which address the client of a Dynamic tunnel wants to connect to, within
// the timeout. If that fails, the client has been answered as far as the protocol allows; if
// not, it still waits for the reply (see writeSOCKSReply).
func (t *Tunnel) acceptSOCKS(ctx context.Context, conn net.Conn) (string, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(t.cfg.Timeout))
	addr, err := readSOCKSRequest(conn)
	_ = conn.SetDeadline(time.Time{})
	return addr, err
}

// readSOCKSRequest negotiates the authentication method and returns the "host:port" of the
// client's CONNECT request. It reads no further than the request: a client may send its first
// data without waiting for the reply.
func readSOCKSRequest(rw io.ReadWriter) (string, error) {
	var buf [255 + 2]byte // the longest part: a domain name and a port

	greeting := buf[:2]
	if _, err := io.ReadFull(rw, greeting); err != nil {
		return "", fmt.Errorf("reading the SOCKS greeting: %w", err)
	}
	if greeting[0] != socksVersion {
		return "", fmt.Errorf("not a SOCKS5 client (first byte 0x%02x): "+
			"the client must use this port as a SOCKS5 proxy, not as an HTTP or SOCKS4 one", greeting[0])
	}
	methods := buf[:greeting[1]]
	if _, err := io.ReadFull(rw, methods); err != nil {
		return "", fmt.Errorf("reading the SOCKS greeting: %w", err)
	}
	if !slices.Contains(methods, socksNoAuth) {
		_, _ = rw.Write([]byte{socksVersion, socksNoAcceptableMethods})
		return "", errors.New("the SOCKS client insists on authentication, which is not supported")
	}
	if _, err := rw.Write([]byte{socksVersion, socksNoAuth}); err != nil {
		return "", fmt.Errorf("answering the SOCKS greeting: %w", err)
	}

	request := buf[:4] // version, command, reserved, address type
	if _, err := io.ReadFull(rw, request); err != nil {
		return "", fmt.Errorf("reading the SOCKS request: %w", err)
	}
	version, command, addressType := request[0], request[1], request[3]
	if version != socksVersion {
		return "", fmt.Errorf("bad SOCKS request: version %d", version)
	}
	var size int
	switch addressType {
	case socksIPv4:
		size = net.IPv4len
	case socksIPv6:
		size = net.IPv6len
	case socksDomain:
		if _, err := io.ReadFull(rw, buf[:1]); err != nil {
			return "", fmt.Errorf("reading the SOCKS request: %w", err)
		}
		size = int(buf[0])
	default:
		_ = writeSOCKSReply(rw, socksAddressTypeNotSupported)
		return "", fmt.Errorf("SOCKS address type %d is not supported", addressType)
	}
	address := buf[:size+2]
	if _, err := io.ReadFull(rw, address); err != nil {
		return "", fmt.Errorf("reading the SOCKS request: %w", err)
	}
	// Checked only now, so that nothing of the request is left unread: closing a connection
	// with unread data resets it, and the client might never see the reply.
	if command != socksConnect {
		_ = writeSOCKSReply(rw, socksCommandNotSupported)
		return "", fmt.Errorf("SOCKS command %d is not supported, only CONNECT is", command)
	}

	host := string(address[:size])
	if addressType != socksDomain {
		ip, _ := netip.AddrFromSlice(address[:size])
		host = ip.String()
	} else if !validSOCKSDomain(host) {
		_ = writeSOCKSReply(rw, socksGeneralFailure)
		return "", fmt.Errorf("bad host name %q in the SOCKS request", host)
	}
	port := binary.BigEndian.Uint16(address[size:])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// validSOCKSDomain rejects names that can not be host names. It matters for more than the one
// client: OpenSSH takes a NUL byte in the name for a protocol error and closes the whole SSH
// connection, with every other client's connections in it.
func validSOCKSDomain(name string) bool {
	return name != "" && !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r == 0x7f })
}

// writeSOCKSReply answers a CONNECT request. The address the SSH server connected from is not
// known, so the reply has a zero one, as with ssh -D.
func writeSOCKSReply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{socksVersion, code, 0, socksIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// socksReplyFor returns the reply code for a connection that could not be made.
func socksReplyFor(err error) byte {
	var refused *ssh.OpenChannelError
	if errors.As(err, &refused) {
		switch refused.Reason {
		case ssh.Prohibited:
			return socksNotAllowed
		case ssh.ConnectionFailed:
			return socksHostUnreachable
		}
	}
	return socksGeneralFailure
}

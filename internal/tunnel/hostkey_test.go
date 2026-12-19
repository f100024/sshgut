package tunnel

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func newEd25519Key(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newECDSAKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newRSAKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var anyAddr = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 22}

func TestKnownHosts(t *testing.T) {
	ed, ec, rsaKey, other := newEd25519Key(t), newECDSAKey(t), newRSAKey(t), newEd25519Key(t)
	path := writeKnownHosts(t,
		knownhosts.Line([]string{"server.example"}, ed),
		knownhosts.Line([]string{"server.example"}, ec),
		knownhosts.Line([]string{knownhosts.Normalize("server.example:2222")}, rsaKey),
		knownhosts.Line([]string{knownhosts.HashHostname("hashed.example")}, ed),
	)

	callback, algorithms, err := KnownHosts(path, "server.example:22")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256}; !reflect.DeepEqual(algorithms, want) {
		t.Fatalf("algorithms = %v, want %v", algorithms, want)
	}
	if err := callback("server.example:22", anyAddr, ec); err != nil {
		t.Fatalf("known key rejected: %v", err)
	}
	if err := callback("server.example:22", anyAddr, other); err == nil {
		t.Fatal("unknown key accepted")
	}

	// A non-standard port is looked up as [host]:port; RSA keys are offered with SHA-2 only.
	_, algorithms, err = KnownHosts(path, "server.example:2222")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}; !reflect.DeepEqual(algorithms, want) {
		t.Fatalf("port 2222 algorithms = %v, want %v", algorithms, want)
	}

	// Hashed host names work.
	if _, _, err := KnownHosts(path, "hashed.example:22"); err != nil {
		t.Fatalf("hashed entry: %v", err)
	}

	// Unknown host, missing file and a broken file are errors.
	if _, _, err := KnownHosts(path, "unknown.example:22"); err == nil || !strings.Contains(err.Error(), "has no key for unknown.example") {
		t.Fatalf("unknown host: error = %v", err)
	}
	if _, _, err := KnownHosts(filepath.Join(t.TempDir(), "missing"), "server.example:22"); err == nil {
		t.Fatal("missing file: expected an error")
	}
	if _, _, err := KnownHosts(writeKnownHosts(t, "server.example ssh-ed25519 !!!"), "server.example:22"); err == nil {
		t.Fatal("broken file: expected an error")
	}
}

func TestKnownHostsRevoked(t *testing.T) {
	ed, rsaKey := newEd25519Key(t), newRSAKey(t)
	revoke := func(key ssh.PublicKey) string {
		return "@revoked * " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	}

	// A revoked key does not count: neither its algorithm nor as a key for the server.
	path := writeKnownHosts(t,
		knownhosts.Line([]string{"server.example"}, rsaKey),
		knownhosts.Line([]string{"server.example"}, ed),
		revoke(rsaKey),
	)
	callback, algorithms, err := KnownHosts(path, "server.example:22")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{ssh.KeyAlgoED25519}; !reflect.DeepEqual(algorithms, want) {
		t.Fatalf("algorithms = %v, want %v", algorithms, want)
	}
	if err := callback("server.example:22", anyAddr, rsaKey); err == nil {
		t.Fatal("revoked key accepted")
	}
	if err := callback("server.example:22", anyAddr, ed); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}

	// A host whose only key is revoked has no key.
	path = writeKnownHosts(t, knownhosts.Line([]string{"server.example"}, ed), revoke(ed))
	if _, _, err := KnownHosts(path, "server.example:22"); err == nil || !strings.Contains(err.Error(), "has no key for server.example") {
		t.Fatalf("only key revoked: error = %v", err)
	}
}

func TestKnownHostsCertAuthority(t *testing.T) {
	ca, ed := newRSAKey(t), newEd25519Key(t)
	caLine := "@cert-authority * " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca)))

	// A CA line (not supported) is skipped: its key type is not offered, so the server's
	// plain key on record is used.
	path := writeKnownHosts(t, caLine, knownhosts.Line([]string{"server.example"}, ed))
	_, algorithms, err := KnownHosts(path, "server.example:22")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{ssh.KeyAlgoED25519}; !reflect.DeepEqual(algorithms, want) {
		t.Fatalf("algorithms = %v, want %v", algorithms, want)
	}

	// A CA line alone is no key for the server.
	path = writeKnownHosts(t, "# corporate CA", caLine)
	if _, _, err := KnownHosts(path, "server.example:22"); err == nil || !strings.Contains(err.Error(), "@cert-authority") {
		t.Fatalf("CA line only: error = %v", err)
	}
}

func TestHostKeyAlgorithmsRSACertificate(t *testing.T) {
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: newRSAKey(t), CertType: ssh.HostCert, ValidPrincipals: []string{"server.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		t.Fatal(err)
	}
	want := []string{ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01}
	if got := hostKeyAlgorithms([]ssh.PublicKey{cert}); !reflect.DeepEqual(got, want) {
		t.Fatalf("algorithms = %v, want %v (no SHA-1)", got, want)
	}
}

func TestFixedHostKeys(t *testing.T) {
	ed, rsaKey, other := newEd25519Key(t), newRSAKey(t), newEd25519Key(t)
	callback, algorithms := FixedHostKeys([]ssh.PublicKey{ed, rsaKey})
	if want := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}; !reflect.DeepEqual(algorithms, want) {
		t.Fatalf("algorithms = %v, want %v", algorithms, want)
	}
	for _, key := range []ssh.PublicKey{ed, rsaKey} {
		if err := callback("server.example:22", anyAddr, key); err != nil {
			t.Fatalf("pinned %s key rejected: %v", key.Type(), err)
		}
	}
	if err := callback("server.example:22", anyAddr, other); err == nil {
		t.Fatal("a key that is not pinned was accepted")
	}
}

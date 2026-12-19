package tunnel

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// A host key check needs both a callback and the list of host key algorithms it can accept.
// The list must be passed to the SSH client (ssh.ClientConfig.HostKeyAlgorithms): otherwise the
// server may present a key of a different type than the one on record, and the connection
// fails even though the right key is known.

// KnownHosts returns a host key check for serverAddr ("host:port") based on a known_hosts
// file. Hosts on a port other than 22 are looked up as "[host]:port", as OpenSSH writes them.
// It fails if the file can not be read or parsed, or has no usable key for the server.
// @cert-authority lines are not supported (host certificates are not accepted), and revoked
// keys do not count.
func KnownHosts(path, serverAddr string) (ssh.HostKeyCallback, []string, error) {
	callback, err := knownhosts.New(path)
	if err != nil {
		return nil, nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	keys, err := knownKeys(callback, serverAddr)
	if err != nil {
		return nil, nil, err
	}
	authorities := certAuthorityLines(data)
	usable := keys[:0]
	for _, known := range keys {
		// The callback lists the keys of @cert-authority lines too, and revoked keys.
		if known.Filename == path && authorities[known.Line] {
			continue
		}
		var revoked *knownhosts.RevokedError
		if err := callback(serverAddr, &net.TCPAddr{IP: net.IPv4zero}, known.Key); errors.As(err, &revoked) {
			continue
		}
		usable = append(usable, known)
	}
	if len(usable) == 0 {
		msg := fmt.Sprintf("%s has no key for %s", path, knownhosts.Normalize(serverAddr))
		if len(keys) > 0 {
			msg += " (only revoked keys or @cert-authority lines, which are not supported)"
		}
		return nil, nil, errors.New(msg)
	}
	publicKeys := make([]ssh.PublicKey, 0, len(usable))
	for _, known := range usable {
		publicKeys = append(publicKeys, known.Key)
	}
	return callback, hostKeyAlgorithms(publicKeys), nil
}

// certAuthorityLines returns the numbers of the @cert-authority lines of a known_hosts file,
// counted from 1 as knownhosts.KnownKey.Line counts them.
func certAuthorityLines(data []byte) map[int]bool {
	lines := make(map[int]bool)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; scanner.Scan(); n++ {
		if fields := bytes.Fields(scanner.Bytes()); len(fields) > 0 && string(fields[0]) == "@cert-authority" {
			lines[n] = true
		}
	}
	return lines
}

// knownKeys returns the keys on record for serverAddr in a known_hosts callback. The callback
// has no lookup function, so it is asked to check a random key: the error lists the keys.
func knownKeys(callback ssh.HostKeyCallback, serverAddr string) ([]knownhosts.KnownKey, error) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	probe, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}

	err = callback(serverAddr, &net.TCPAddr{IP: net.IPv4zero}, probe)
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		if err == nil {
			err = errors.New("known_hosts accepted a random key")
		}
		return nil, err
	}
	return keyErr.Want, nil
}

// FixedHostKeys returns a host key check that accepts only the given keys.
func FixedHostKeys(keys []ssh.PublicKey) (ssh.HostKeyCallback, []string) {
	keys = slices.Clone(keys)
	callback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		for _, known := range keys {
			if bytes.Equal(known.Marshal(), key.Marshal()) {
				return nil
			}
		}
		return errors.New("key is not one of the configured host keys")
	}
	return callback, hostKeyAlgorithms(keys)
}

// hostKeyAlgorithms returns the host key algorithms that can produce the given keys. RSA keys
// (and RSA certificates) are accepted only with SHA-2 signatures: SHA-1 is not offered.
func hostKeyAlgorithms(keys []ssh.PublicKey) []string {
	var algorithms []string
	add := func(names ...string) {
		for _, name := range names {
			if !slices.Contains(algorithms, name) {
				algorithms = append(algorithms, name)
			}
		}
	}
	for _, key := range keys {
		switch key.Type() {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		case ssh.CertAlgoRSAv01:
			add(ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01)
		default:
			add(key.Type())
		}
	}
	return algorithms
}

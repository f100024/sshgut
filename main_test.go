package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"gopkg.in/yaml.v3"
)

const testHostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF998bSfpEQjFAbskhImggxSvkwC9jWZEQlt11Zk86eL"

// testHostCert is a host certificate for a new key, in authorized_keys format.
var testHostCert = func() string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	ca, err := ssh.NewSignerFromKey(caKey)
	if err != nil {
		panic(err)
	}
	cert := &ssh.Certificate{Key: key, CertType: ssh.HostCert, ValidPrincipals: []string{"server.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
}()

func TestGetConfig(t *testing.T) {
	configPath := "test/test_config.yaml"
	cfg := YamlConfig{}
	cfg.getconfig(configPath)

	expectedConfig := YamlConfig{
		Version: "3",
		Configs: []ItemConfig{
			{
				Name:   "server_name_1",
				Local:  Local{Host: "127.0.0.1", Port: 8080},
				Remote: Remote{Host: "192.0.2.1", Port: 11111},
				SSH: SSH{
					Host: "198.51.100.11",
					User: "user1",
					Port: 22,
					Auth: Auth{Method: "password", Password: "1"},
				},
			},
			{
				Name:   "server_name_2",
				Local:  Local{Host: "127.0.0.1", Port: 8080},
				Remote: Remote{Host: "192.0.2.2", Port: 22222},
				SSH: SSH{
					ConnectionType: "persistent",
					Host:           "198.51.100.22",
					User:           "user2",
					Port:           22,
					KnownHosts:     "hosts/known_hosts",
					Auth:           Auth{Method: "key", Key: Key{Path: "/home/user2/.ssh/ssh.key"}},
				},
			},
			{
				Name:   "server_name_3",
				Local:  Local{Host: "127.0.0.1", Port: 8888},
				Remote: Remote{Host: "192.0.2.3", Port: 33333},
				SSH: SSH{
					Host:     "198.51.100.33",
					User:     "user3",
					Port:     22,
					HostKeys: []string{testHostKey},
					Auth:     Auth{Method: "embedKey"},
				},
			},
			{
				Name:   "server_name_4",
				Local:  Local{Host: "127.0.0.1", Port: 8888},
				Remote: Remote{Host: "192.0.2.4", Port: 44444},
				SSH: SSH{
					ForwardType: "remote",
					Host:        "198.51.100.44",
					User:        "user4",
					Port:        2222,
					Auth:        Auth{Method: "key-encrypted", Key: Key{Path: "/home/user4/.ssh/ssh.key", Password: "1234"}},
				},
			},
			{
				Name:   "server_name_5",
				Local:  Local{Host: "127.0.0.1", Port: 8888},
				Remote: Remote{Host: "192.0.2.5", Port: 55555},
				SSH: SSH{
					Host:                  "198.51.100.55",
					User:                  "user5",
					Port:                  22,
					InsecureIgnoreHostKey: true,
					Auth:                  Auth{Method: "embedKey-encrypted", Key: Key{Path: "/home/user5/.ssh/ssh.key", Password: "1234"}},
				},
			},
		},
	}

	if !reflect.DeepEqual(expectedConfig, cfg) {
		t.Fatalf("got %+v", cfg)
	}
}

func TestMetricsRegistered(t *testing.T) {
	// Initialize metrics with a test label to make them visible in Gather()
	// (Vec metrics don't appear until WithLabelValues is called at least once)
	tunnelState.WithLabelValues("test", "starting")
	tunnelStateTransitions.WithLabelValues("test", "starting")
	tunneledConnectionsTotal.WithLabelValues("test")
	tunneledConnectionsActive.WithLabelValues("test")
	tunneledConnectionErrors.WithLabelValues("test")
	tunnelErrors.WithLabelValues("test")
	tunnelRestarts.WithLabelValues("test")

	metrics, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("Failed to gather metrics: %v", err)
	}

	expected := map[string]bool{
		"sshgut_tunnel_state":                     false,
		"sshgut_tunnel_state_transitions_total":   false,
		"sshgut_tunneled_connections_total":       false,
		"sshgut_tunneled_connections_active":      false,
		"sshgut_tunneled_connection_errors_total": false,
		"sshgut_tunnel_errors_total":              false,
		"sshgut_tunnel_restarts_total":            false,
	}

	for _, m := range metrics {
		if _, ok := expected[m.GetName()]; ok {
			expected[m.GetName()] = true
		}
	}

	for name, found := range expected {
		if !found {
			t.Errorf("Metric %s not registered", name)
		}
	}
}

func validItem(name string) ItemConfig {
	return ItemConfig{
		Name:   name,
		Local:  Local{Host: "127.0.0.1", Port: 8080},
		Remote: Remote{Host: "127.0.0.1", Port: 5432},
		SSH: SSH{
			Host: "192.0.2.10",
			Port: 22,
			User: "user",
			Auth: Auth{Method: "password", Password: "secret"},
		},
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*ItemConfig)
		wantErr string
	}{
		{name: "valid", modify: func(*ItemConfig) {}},
		{name: "remote forward", modify: func(i *ItemConfig) { i.SSH.ForwardType = "remote" }},
		{name: "remote forward, persistent", modify: func(i *ItemConfig) { i.SSH.ForwardType, i.SSH.ConnectionType = "remote", "persistent" }},
		{name: "local forward", modify: func(i *ItemConfig) { i.SSH.ForwardType = "local" }},
		{name: "on-demand", modify: func(i *ItemConfig) { i.SSH.ConnectionType = "on-demand" }},
		{name: "persistent", modify: func(i *ItemConfig) { i.SSH.ConnectionType = "persistent" }},
		{name: "dynamic forward", modify: func(i *ItemConfig) { i.SSH.ForwardType, i.Remote = "dynamic", Remote{} }},
		{name: "dynamic forward, on-demand", modify: func(i *ItemConfig) {
			i.SSH.ForwardType, i.SSH.ConnectionType, i.Remote = "dynamic", "on-demand", Remote{}
		}},
		{name: "dynamic forward, persistent", modify: func(i *ItemConfig) {
			i.SSH.ForwardType, i.SSH.ConnectionType, i.Remote = "dynamic", "persistent", Remote{}
		}},
		{name: "dynamic forward with remote.port", modify: func(i *ItemConfig) { i.SSH.ForwardType, i.Remote = "dynamic", Remote{Port: 80} }, wantErr: "remote can not be set with forward_type dynamic"},
		{name: "dynamic forward with remote.host", modify: func(i *ItemConfig) { i.SSH.ForwardType, i.Remote = "dynamic", Remote{Host: "*"} }, wantErr: "remote can not be set with forward_type dynamic"},
		{name: "local forward without remote", modify: func(i *ItemConfig) { i.Remote = Remote{} }, wantErr: "remote.port must be between 1 and 65535"},
		{name: "key with path", modify: func(i *ItemConfig) { i.SSH.Auth = Auth{Method: "key", Key: Key{Path: "/k"}} }},
		{name: "known_hosts", modify: func(i *ItemConfig) { i.SSH.KnownHosts = "/etc/ssh/ssh_known_hosts" }},
		{name: "host_keys", modify: func(i *ItemConfig) { i.SSH.HostKeys = []string{testHostKey} }},
		{name: "host_keys in ssh-keyscan format", modify: func(i *ItemConfig) { i.SSH.HostKeys = []string{"[192.0.2.10]:2222 " + testHostKey} }},
		{name: "insecure", modify: func(i *ItemConfig) { i.SSH.InsecureIgnoreHostKey = true }},
		{name: "empty name", modify: func(i *ItemConfig) { i.Name = "" }, wantErr: "name is required"},
		{name: "name with spaces", modify: func(i *ItemConfig) { i.Name = " db" }, wantErr: "name must not contain commas"},
		{name: "name with comma", modify: func(i *ItemConfig) { i.Name = "a,b" }, wantErr: "name must not contain commas"},
		{name: "empty method", modify: func(i *ItemConfig) { i.SSH.Auth.Method = "" }, wantErr: "ssh.auth.method is required"},
		{name: "typo method", modify: func(i *ItemConfig) { i.SSH.Auth.Method = "Password" }, wantErr: `ssh.auth.method "Password" is not supported`},
		{name: "key without path", modify: func(i *ItemConfig) { i.SSH.Auth = Auth{Method: "key"} }, wantErr: "ssh.auth.key.path is required"},
		{name: "encrypted key without path", modify: func(i *ItemConfig) { i.SSH.Auth = Auth{Method: "key-encrypted"} }, wantErr: "ssh.auth.key.path is required"},
		{name: "typo forward type", modify: func(i *ItemConfig) { i.SSH.ForwardType = "remtoe" }, wantErr: `ssh.forward_type "remtoe" is not supported`},
		{name: "typo connection type", modify: func(i *ItemConfig) { i.SSH.ConnectionType = "ondemand" }, wantErr: `ssh.connection_type "ondemand" is not supported`},
		{name: "remote on-demand", modify: func(i *ItemConfig) { i.SSH.ForwardType, i.SSH.ConnectionType = "remote", "on-demand" }, wantErr: "only supported with forward_type local or dynamic"},
		{name: "insecure and host_keys", modify: func(i *ItemConfig) { i.SSH.InsecureIgnoreHostKey, i.SSH.HostKeys = true, []string{testHostKey} }, wantErr: "can not be combined"},
		{name: "insecure and known_hosts", modify: func(i *ItemConfig) { i.SSH.InsecureIgnoreHostKey, i.SSH.KnownHosts = true, "kh" }, wantErr: "can not be combined"},
		{name: "host_keys and known_hosts", modify: func(i *ItemConfig) { i.SSH.HostKeys, i.SSH.KnownHosts = []string{testHostKey}, "kh" }, wantErr: "either ssh.host_keys or ssh.known_hosts"},
		{name: "bad host key", modify: func(i *ItemConfig) { i.SSH.HostKeys = []string{"ssh-ed25519 notbase64"} }, wantErr: "ssh.host_keys[0]"},
		{name: "two keys in one entry", modify: func(i *ItemConfig) { i.SSH.HostKeys = []string{testHostKey + "\n" + testHostKey} }, wantErr: "one key per entry"},
		{name: "empty user", modify: func(i *ItemConfig) { i.SSH.User = "" }, wantErr: "ssh.user is required"},
		{name: "empty ssh host", modify: func(i *ItemConfig) { i.SSH.Host = "" }, wantErr: "ssh.host is required"},
		{name: "ssh port zero", modify: func(i *ItemConfig) { i.SSH.Port = 0 }, wantErr: "ssh.port must be between 1 and 65535"},
		{name: "local port too big", modify: func(i *ItemConfig) { i.Local.Port = 70000 }, wantErr: "local.port must be between 1 and 65535"},
		{name: "remote port negative", modify: func(i *ItemConfig) { i.Remote.Port = -1 }, wantErr: "remote.port must be between 1 and 65535"},
		{name: "algorithms", modify: func(i *ItemConfig) {
			i.SSH.KeyExchanges = []string{"mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group14-sha1"}
			i.SSH.Ciphers = []string{"chacha20-poly1305@openssh.com", "aes128-cbc"}
			i.SSH.MACs = []string{"hmac-sha2-256-etm@openssh.com"}
		}},
		{name: "Go constant as key exchange", modify: func(i *ItemConfig) { i.SSH.KeyExchanges = []string{"kexAlgoCurve25519SHA256"} }, wantErr: `ssh.key_exchanges: "kexAlgoCurve25519SHA256" is not supported`},
		{name: "post-quantum key exchange not implemented", modify: func(i *ItemConfig) { i.SSH.KeyExchanges = []string{"sntrup761x25519-sha512@openssh.com"} }, wantErr: `ssh.key_exchanges: "sntrup761x25519-sha512@openssh.com" is not supported`},
		{name: "unknown cipher", modify: func(i *ItemConfig) { i.SSH.Ciphers = []string{"aes256-cbc"} }, wantErr: `ssh.ciphers: "aes256-cbc" is not supported`},
		{name: "unknown MAC", modify: func(i *ItemConfig) { i.SSH.MACs = []string{"umac-128@openssh.com"} }, wantErr: `ssh.macs: "umac-128@openssh.com" is not supported`},
		{name: "host certificate", modify: func(i *ItemConfig) { i.SSH.HostKeys = []string{testHostCert} }, wantErr: "certificates are not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			item := validItem("a")
			tt.modify(&item)
			cfg := YamlConfig{Version: ConfigVersion, Configs: []ItemConfig{item}}
			err := cfg.validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestDocumentedExamples checks that the example configurations in README.md, and
// config.yaml.example, are valid.
func TestDocumentedExamples(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	var examples []string
	var block []string
	inBlock := false
	for _, line := range strings.Split(string(readme), "\n") {
		switch {
		case strings.HasPrefix(line, "```") && !inBlock:
			inBlock, block = true, nil
		case strings.HasPrefix(line, "```"):
			inBlock = false
			if text := strings.Join(block, "\n"); strings.Contains(text, "\nconfigs:") {
				examples = append(examples, text)
			}
		case inBlock:
			block = append(block, line)
		}
	}
	if len(examples) < 3 {
		t.Fatalf("found %d example configurations in README.md, want at least 3", len(examples))
	}
	example, err := os.ReadFile("config.yaml.example")
	if err != nil {
		t.Fatal(err)
	}
	examples = append(examples, string(example))
	items := map[string]ItemConfig{}
	for i, example := range examples {
		cfg := YamlConfig{}
		if err := cfg.parse([]byte(example)); err != nil {
			t.Errorf("example %d: %v\n%s", i+1, err, example)
		}
		for _, item := range cfg.Configs {
			items[item.Name] = item
		}
	}

	// The jump host example: the inner tunnel connects through the hop's local port and pins
	// the target server's key.
	jump, okJump := items["jump"]
	db, okDB := items["db"]
	pq, okPQ := items["db_post_quantum"]
	proxy, okProxy := items["proxy"]
	if !okJump || !okDB || !okPQ || !okProxy {
		t.Fatalf("README examples jump, db, db_post_quantum and proxy not all found (got %d tunnels)", len(items))
	}
	if db.SSH.Host != jump.Local.Host || db.SSH.Port != jump.Local.Port || len(db.SSH.HostKeys) != 1 {
		t.Errorf("jump host example: db connects to %s:%d with %d host keys, want the hop's %s:%d and 1 key",
			db.SSH.Host, db.SSH.Port, len(db.SSH.HostKeys), jump.Local.Host, jump.Local.Port)
	}

	if proxy.SSH.ForwardType != "dynamic" || !isLoopbackHost(proxy.Local.Host) {
		t.Errorf("proxy example: forward type %q on %q, want dynamic on a loopback address", proxy.SSH.ForwardType, proxy.Local.Host)
	}

	// The post-quantum example: its lists reach the SSH client unchanged.
	got := sshClientConfig(&pq, hostKeyCheck{callback: ssh.InsecureIgnoreHostKey()})
	if want := []string{"mlkem768x25519-sha256"}; !reflect.DeepEqual(got.KeyExchanges, want) {
		t.Errorf("post-quantum example: key exchanges %q, want %q", got.KeyExchanges, want)
	}
	if want := []string{"aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"}; !reflect.DeepEqual(got.Ciphers, want) {
		t.Errorf("post-quantum example: ciphers %q, want %q", got.Ciphers, want)
	}
}

func TestValidateDuplicateNamesAndEmpty(t *testing.T) {
	cfg := YamlConfig{Version: ConfigVersion, Configs: []ItemConfig{validItem("a"), validItem("a")}}
	if err := cfg.validate(); err == nil || !strings.Contains(err.Error(), "more than one tunnel") {
		t.Fatalf("duplicate names: error = %v", err)
	}
	empty := YamlConfig{Version: ConfigVersion}
	if err := empty.validate(); err == nil {
		t.Fatal("empty configs: expected an error")
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	data := []byte(`
version: "3"
configs:
  - name: a
    local: {host: 127.0.0.1, port: 8080}
    remote: {host: 127.0.0.1, port: 5432}
    ssh:
      host: 192.0.2.10
      port: 22
      user: user
      auth:
        methd: password
`)
	cfg := YamlConfig{}
	err := cfg.parse(data)
	if err == nil || !strings.Contains(err.Error(), "methd") {
		t.Fatalf("error = %v, want unknown field methd", err)
	}
}

func TestParseEmptyAndWrongVersion(t *testing.T) {
	cfg := YamlConfig{}
	if err := cfg.parse(nil); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty file: error = %v", err)
	}
	cfg = YamlConfig{}
	if err := cfg.parse([]byte(`version: "1"`)); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("wrong version: error = %v", err)
	}
}

func TestParseVersion2ExplainsMigration(t *testing.T) {
	v2 := []byte(`
version: "2"
configs:
  - name: a
    local: {host: 127.0.0.1, port: 8080}
    remote: {host: 127.0.0.1, port: 5432}
    ssh: {host: 192.0.2.10, port: 22, user: u, auth: {method: password, password: x}}
`)
	cfg := YamlConfig{}
	err := cfg.parse(v2)
	if err == nil || !strings.Contains(err.Error(), "host key") || !strings.Contains(err.Error(), `version: "3"`) {
		t.Fatalf("error = %v, want a migration hint", err)
	}
}

func TestShowConfigRedactsSecrets(t *testing.T) {
	item := validItem("a")
	item.SSH.Auth = Auth{Method: "key-encrypted", Password: "top-secret-1", Key: Key{Path: "/k", Password: "top-secret-2"}}
	cfg := YamlConfig{Version: ConfigVersion, Configs: []ItemConfig{item}}
	out, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "top-secret") {
		t.Fatalf("secrets leaked into output:\n%s", out)
	}
	if strings.Count(string(out), redacted) != 2 {
		t.Fatalf("expected 2 redacted values:\n%s", out)
	}
	if !strings.Contains(string(out), "path: /k") {
		t.Fatalf("non-secret fields must be kept:\n%s", out)
	}
	// Marshalling must not change the configuration itself.
	if cfg.Configs[0].SSH.Auth.Key.Password != "top-secret-2" {
		t.Fatal("marshalling modified the configuration")
	}
}

func TestSelectConfigs(t *testing.T) {
	configs := []ItemConfig{validItem("a"), validItem("b"), validItem("c")}

	got, err := selectConfigs(configs, " c , a ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "c" {
		t.Fatalf("got %+v", got)
	}
	if _, err := selectConfigs(configs, "a,typo"); err == nil || !strings.Contains(err.Error(), "typo") {
		t.Fatalf("unknown name: error = %v", err)
	}
	if _, err := selectConfigs(configs, " , "); err == nil {
		t.Fatal("no names: expected an error")
	}
}

func TestCheckEmbeddedKey(t *testing.T) {
	saved := embedKey
	t.Cleanup(func() { embedKey = saved })

	item := validItem("a")
	item.SSH.Auth = Auth{Method: "embedKey-encrypted", Key: Key{Password: "x"}}

	embedKey = nil
	if err := checkEmbeddedKey([]ItemConfig{validItem("b"), item}); err == nil {
		t.Fatal("empty embedded key: expected an error")
	}
	if err := checkEmbeddedKey([]ItemConfig{validItem("b")}); err != nil {
		t.Fatalf("no embedKey tunnels: unexpected error %v", err)
	}
	embedKey = []byte("-----BEGIN OPENSSH PRIVATE KEY-----")
	if err := checkEmbeddedKey([]ItemConfig{item}); err != nil {
		t.Fatalf("non-empty embedded key: unexpected error %v", err)
	}
}

func TestMetricsListenAddr(t *testing.T) {
	cases := map[string]struct {
		addr      string
		defaulted bool
	}{
		":9090":           {"127.0.0.1:9090", true},
		"0.0.0.0:9090":    {"0.0.0.0:9090", false},
		"localhost:9090":  {"localhost:9090", false},
		"[::1]:9090":      {"[::1]:9090", false},
		"192.0.2.10:9090": {"192.0.2.10:9090", false},
	}
	for in, want := range cases {
		got, defaulted, err := metricsListenAddr(in)
		if err != nil || got != want.addr || defaulted != want.defaulted {
			t.Errorf("metricsListenAddr(%q) = %q, %v, %v; want %q, %v", in, got, defaulted, err, want.addr, want.defaulted)
		}
	}
	if _, _, err := metricsListenAddr("9090"); err == nil {
		t.Error("an address without a port separator must be rejected")
	}
}

func TestMetricsServerTimeouts(t *testing.T) {
	srv := newMetricsServer()
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("metrics server must have timeouts: %+v", srv)
	}
	if srv.WriteTimeout <= metricsHandlerTimeout {
		t.Fatal("write timeout must be longer than the handler timeout, or slow scrapes get cut without a 503")
	}
}

// testKey returns a new ed25519 private key in OpenSSH PEM format, encrypted when passphrase is set.
func testKey(t *testing.T, passphrase string) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func TestCheckKeys(t *testing.T) {
	saved := embedKey
	t.Cleanup(func() { embedKey = saved })

	dir := t.TempDir()
	plainPath := filepath.Join(dir, "plain")
	encryptedPath := filepath.Join(dir, "encrypted")
	if err := os.WriteFile(plainPath, testKey(t, ""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(encryptedPath, testKey(t, "right"), 0o600); err != nil {
		t.Fatal(err)
	}
	embedKey = testKey(t, "right")

	withAuth := func(auth Auth) []ItemConfig {
		item := validItem("a")
		item.SSH.Auth = auth
		return []ItemConfig{item}
	}
	cases := []struct {
		name    string
		auth    Auth
		wantErr bool
	}{
		{"password", Auth{Method: "password", Password: "x"}, false},
		{"plain key", Auth{Method: "key", Key: Key{Path: plainPath}}, false},
		{"encrypted key, right passphrase", Auth{Method: "key-encrypted", Key: Key{Path: encryptedPath, Password: "right"}}, false},
		{"encrypted key, wrong passphrase", Auth{Method: "key-encrypted", Key: Key{Path: encryptedPath, Password: "wrong"}}, true},
		{"encrypted key used as plain", Auth{Method: "key", Key: Key{Path: encryptedPath}}, true},
		{"missing key file is retried later", Auth{Method: "key", Key: Key{Path: filepath.Join(dir, "missing")}}, false},
		{"embedded key, right passphrase", Auth{Method: "embedKey-encrypted", Key: Key{Password: "right"}}, false},
		{"embedded key, wrong passphrase", Auth{Method: "embedKey-encrypted", Key: Key{Password: "wrong"}}, true},
	}
	for _, tc := range cases {
		err := checkKeys(withAuth(tc.auth))
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: error = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
}

func TestAuthFunc(t *testing.T) {
	saved := embedKey
	t.Cleanup(func() { embedKey = saved })

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")

	// The key file is read on every call, so it may appear or change after startup.
	get, err := authFunc(Auth{Method: "key", Key: Key{Path: keyPath}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := get(); err == nil {
		t.Fatal("missing key file: expected an error")
	}
	if err := os.WriteFile(keyPath, testKey(t, ""), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if methods, err := get(); err != nil || len(methods) != 1 {
			t.Fatalf("call %d: methods %v, error %v", i, methods, err)
		}
	}

	// The embedded key can be used for every connection attempt, not only the first.
	embedKey = testKey(t, "pass")
	get, err = authFunc(Auth{Method: "embedKey-encrypted", Key: Key{Password: "pass"}})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if methods, err := get(); err != nil || len(methods) != 1 {
			t.Fatalf("embedded key, call %d: methods %v, error %v", i, methods, err)
		}
	}
	if _, err := authFunc(Auth{Method: "embedKey-encrypted", Key: Key{Password: "wrong"}}); err == nil {
		t.Fatal("embedded key with a wrong passphrase: expected an error")
	}
	if _, err := authFunc(Auth{Method: "Password"}); err == nil {
		t.Fatal("unknown method: expected an error")
	}
}

func TestKnownHostsPath(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("no home directory")
	}
	cases := map[string]string{
		"":                   filepath.Join("/etc/sshgut", "known_hosts"),
		"hosts":              filepath.Join("/etc/sshgut", "hosts"),
		"/var/lib/hosts":     "/var/lib/hosts",
		"~/.ssh/known_hosts": filepath.Join(home, ".ssh", "known_hosts"),
	}
	for in, want := range cases {
		if got := knownHostsPath(in, "/etc/sshgut"); got != want {
			t.Errorf("knownHostsPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewHostKeyCheck(t *testing.T) {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(testHostKey))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	line := knownhosts.Line([]string{knownhosts.Normalize("192.0.2.10:2222")}, key)
	if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	remote := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 2222}

	cfg := validItem("a").SSH
	cfg.Port = 2222

	// Default: known_hosts next to the configuration file.
	check, err := newHostKeyCheck(cfg, dir)
	if err != nil {
		t.Fatalf("known_hosts next to the config: %v", err)
	}
	if err := check.callback("192.0.2.10:2222", remote, key); err != nil {
		t.Fatalf("known key rejected: %v", err)
	}
	if !reflect.DeepEqual(check.algorithms, []string{ssh.KeyAlgoED25519}) {
		t.Fatalf("algorithms = %v", check.algorithms)
	}

	// The server is not in the file: the error says how to add it.
	other := cfg
	other.Host = "192.0.2.99"
	if _, err := newHostKeyCheck(other, dir); err == nil || !strings.Contains(err.Error(), "ssh-keyscan -p 2222 192.0.2.99") {
		t.Fatalf("unknown host: error = %v", err)
	}

	// No known_hosts file at all.
	if _, err := newHostKeyCheck(cfg, t.TempDir()); err == nil {
		t.Fatal("missing known_hosts: expected an error")
	}

	// Pinned keys.
	pinned := cfg
	pinned.HostKeys = []string{testHostKey}
	check, err = newHostKeyCheck(pinned, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := check.callback("192.0.2.10:2222", remote, key); err != nil {
		t.Fatalf("pinned key rejected: %v", err)
	}
	otherKey, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	if err := check.callback("192.0.2.10:2222", remote, otherKey); err == nil {
		t.Fatal("a key that is not pinned was accepted")
	}

	// Turned off.
	insecure := cfg
	insecure.InsecureIgnoreHostKey = true
	check, err = newHostKeyCheck(insecure, t.TempDir())
	if err != nil || check.callback("x:22", remote, otherKey) != nil {
		t.Fatalf("insecure: error %v", err)
	}
}

func TestBuildTunnelDefaults(t *testing.T) {
	check := hostKeyCheck{callback: ssh.InsecureIgnoreHostKey()}

	item := validItem("a")
	item.Local.Host, item.Remote.Host = "", ""
	if _, err := buildTunnel(&item, check); err != nil {
		t.Fatal(err)
	}
	if item.Local.Host != defaultLocalHost || item.Remote.Host != defaultRemoteHost {
		t.Fatalf("defaults not applied: local %q, remote %q", item.Local.Host, item.Remote.Host)
	}

	// A dynamic forward has no remote address, so it must not get the default one.
	item = validItem("a")
	item.Local.Host, item.Remote, item.SSH.ForwardType = "", Remote{}, "dynamic"
	if _, err := buildTunnel(&item, check); err != nil {
		t.Fatal(err)
	}
	if item.Local.Host != defaultLocalHost || item.Remote != (Remote{}) {
		t.Fatalf("dynamic: local %q, remote %+v", item.Local.Host, item.Remote)
	}
	if got, want := describe(&item), "SOCKS5 proxy through 192.0.2.10 available on 127.0.0.1:8080"; got != want {
		t.Errorf("describe = %q, want %q", got, want)
	}

	for _, modify := range []func(*ItemConfig){
		func(i *ItemConfig) { i.SSH.ConnectionType = "persistent" },
		func(i *ItemConfig) { i.SSH.ConnectionType = "on-demand" },
		func(i *ItemConfig) { i.SSH.ForwardType = "remote" },
	} {
		item := validItem("a")
		modify(&item)
		if _, err := buildTunnel(&item, check); err != nil {
			t.Fatalf("%+v: %v", item.SSH, err)
		}
	}
}

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"": true, "localhost": true, "127.0.0.1": true, "127.0.0.2": true, "::1": true,
		"0.0.0.0": false, "::": false, "192.0.2.10": false, "server.example": false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// TestBuildTunnelDynamicSpeaksSOCKS runs the tunnel made from a configuration with forward_type
// dynamic. The SOCKS greeting is answered before any SSH connection is made, so no server is needed.
func TestBuildTunnelDynamicSpeaksSOCKS(t *testing.T) {
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	item := validItem("a")
	item.Local.Port = free.Addr().(*net.TCPAddr).Port
	item.Remote, item.SSH.ForwardType = Remote{}, "dynamic"
	free.Close()
	tun, err := buildTunnel(&item, hostKeyCheck{callback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = tun.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	addr := net.JoinHostPort(item.Local.Host, strconv.Itoa(item.Local.Port))
	deadline := time.Now().Add(10 * time.Second)
	conn, err := net.Dial("tcp", addr)
	for err != nil && time.Now().Before(deadline) { // until the tunnel listens
		time.Sleep(10 * time.Millisecond)
		conn, err = net.Dial("tcp", addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 2)
	if _, err := io.ReadFull(conn, answer); err != nil || answer[0] != 5 || answer[1] != 0 {
		t.Fatalf("answer % x, error %v, want 05 00", answer, err)
	}
}

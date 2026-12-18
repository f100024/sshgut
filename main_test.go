package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/rgzr/sshtun"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

func TestGetConfig(t *testing.T) {
	configPath := "test/test_config.yaml"
	cfg := YamlConfig{}
	cfg.getconfig(configPath)

	expectedConfig := YamlConfig{
		Version: "2",
		Configs: []ItemConfig{
			{
				Name: "server_name_1",
				Local: Local{
					Host: "127.0.0.1",
					Port: 8080,
				},
				Remote: Remote{
					Host: "1.1.1.1",
					Port: 11111,
				},
				SSH: SSH{
					Host: "11.11.11.11",
					User: "user1",
					Port: 22,
					Auth: Auth{
						Method:   "password",
						Password: "1",
						Key: Key{
							Path:     "",
							Password: "",
						},
					},
				},
			},
			{
				Name: "server_name_2",
				Local: Local{
					Host: "127.0.0.1",
					Port: 8080,
				},
				Remote: Remote{
					Host: "2.2.2.2",
					Port: 22222,
				},
				SSH: SSH{
					Host: "22.22.22.22",
					User: "user2",
					Port: 22,
					Auth: Auth{
						Method:   "key",
						Password: "",
						Key: Key{
							Path:     "/home/user2/.ssh/ssh.key",
							Password: "",
						},
					},
				},
			},
			{
				Name: "server_name_3",
				Local: Local{
					Host: "127.0.0.1",
					Port: 8888,
				},
				Remote: Remote{
					Host: "3.3.3.3",
					Port: 33333,
				},
				SSH: SSH{
					Host: "33.33.33.33",
					User: "user3",
					Port: 22,
					Auth: Auth{
						Method:   "embedKey",
						Password: "",
						Key: Key{
							Path:     "",
							Password: "",
						},
					},
				},
			},
			{
				Name: "server_name_4",
				Local: Local{
					Host: "127.0.0.1",
					Port: 8888,
				},
				Remote: Remote{
					Host: "4.4.4.4",
					Port: 44444,
				},
				SSH: SSH{
					Host: "44.44.44.44",
					User: "user4",
					Port: 22,
					Auth: Auth{
						Method:   "key-encrypted",
						Password: "",
						Key: Key{
							Path:     "/home/user4/.ssh/ssh.key",
							Password: "1234",
						},
					},
				},
			},
			{
				Name: "server_name_5",
				Local: Local{
					Host: "127.0.0.1",
					Port: 8888,
				},
				Remote: Remote{
					Host: "5.5.5.5",
					Port: 55555,
				},
				SSH: SSH{
					Host: "55.55.55.55",
					User: "user5",
					Port: 22,
					Auth: Auth{
						Method:   "embedKey-encrypted",
						Password: "",
						Key: Key{
							Path:     "/home/user5/.ssh/ssh.key",
							Password: "1234",
						},
					},
				},
			},
		},
	}

	if !reflect.DeepEqual(expectedConfig, cfg) {
		t.Fatal()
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
		{name: "local forward", modify: func(i *ItemConfig) { i.SSH.ForwardType = "local" }},
		{name: "key with path", modify: func(i *ItemConfig) { i.SSH.Auth = Auth{Method: "key", Key: Key{Path: "/k"}} }},
		{name: "empty name", modify: func(i *ItemConfig) { i.Name = "" }, wantErr: "name is required"},
		{name: "name with spaces", modify: func(i *ItemConfig) { i.Name = " db" }, wantErr: "name must not contain commas"},
		{name: "name with comma", modify: func(i *ItemConfig) { i.Name = "a,b" }, wantErr: "name must not contain commas"},
		{name: "empty method", modify: func(i *ItemConfig) { i.SSH.Auth.Method = "" }, wantErr: "ssh.auth.method is required"},
		{name: "typo method", modify: func(i *ItemConfig) { i.SSH.Auth.Method = "Password" }, wantErr: `ssh.auth.method "Password" is not supported`},
		{name: "key without path", modify: func(i *ItemConfig) { i.SSH.Auth = Auth{Method: "key"} }, wantErr: "ssh.auth.key.path is required"},
		{name: "encrypted key without path", modify: func(i *ItemConfig) { i.SSH.Auth = Auth{Method: "key-encrypted"} }, wantErr: "ssh.auth.key.path is required"},
		{name: "typo forward type", modify: func(i *ItemConfig) { i.SSH.ForwardType = "remtoe" }, wantErr: `ssh.forward_type "remtoe" is not supported`},
		{name: "empty user", modify: func(i *ItemConfig) { i.SSH.User = "" }, wantErr: "ssh.user is required"},
		{name: "empty ssh host", modify: func(i *ItemConfig) { i.SSH.Host = "" }, wantErr: "ssh.host is required"},
		{name: "ssh port zero", modify: func(i *ItemConfig) { i.SSH.Port = 0 }, wantErr: "ssh.port must be between 1 and 65535"},
		{name: "local port too big", modify: func(i *ItemConfig) { i.Local.Port = 70000 }, wantErr: "local.port must be between 1 and 65535"},
		{name: "remote port negative", modify: func(i *ItemConfig) { i.Remote.Port = -1 }, wantErr: "remote.port must be between 1 and 65535"},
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
version: "2"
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

func TestConfigureAuthRejectsUnknownMethod(t *testing.T) {
	tun := sshtun.New(8080, "192.0.2.10", 22)
	if err := configureAuth(tun, Auth{Method: "Password"}); err == nil {
		t.Fatal("expected an error for an unknown method")
	}
	for _, method := range authMethods {
		if err := configureAuth(tun, Auth{Method: method, Key: Key{Path: "/k"}}); err != nil {
			t.Fatalf("method %q: unexpected error %v", method, err)
		}
	}
}

func TestIsCredentialError(t *testing.T) {
	cases := map[string]bool{
		"ssh dial tcp to 192.0.2.10:22 failed: ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain": true,
		"ssh config failed: reading from SSH key reader: parsing encrypted key: x509: decryption password incorrect":                                               true,
		"ssh dial tcp to 192.0.2.10:22 failed: dial tcp 192.0.2.10:22: connect: connection refused":                                                                false,
	}
	for msg, want := range cases {
		if got := isCredentialError(errors.New(msg)); got != want {
			t.Errorf("isCredentialError(%q) = %v, want %v", msg, got, want)
		}
	}
	if isCredentialError(nil) {
		t.Error("nil error must not be a credential error")
	}
}

func TestRestartBackoff(t *testing.T) {
	b := restartBackoff{}
	var got []time.Duration
	for range 9 {
		got = append(got, b.delay(false, false))
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60, 60}
	for i := range want {
		if got[i] != want[i]*time.Second {
			t.Fatalf("step %d: got %v, want %v (all: %v)", i, got[i], want[i]*time.Second, got)
		}
	}

	if d := b.delay(true, false); d != restartDelayMin {
		t.Fatalf("healthy start must reset the pause, got %v", d)
	}
	if d := b.delay(false, false); d != 2*time.Second {
		t.Fatalf("after reset: got %v, want 2s", d)
	}

	// Rejected credentials: 1m, 2m, 4m, then 5m. That is 4 logins in 10 minutes, below
	// fail2ban's default of 5.
	c := restartBackoff{}
	var cred []time.Duration
	for range 6 {
		cred = append(cred, c.delay(false, true))
	}
	wantCred := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	if !reflect.DeepEqual(cred, wantCred) {
		t.Fatalf("credential errors: got %v, want %v", cred, wantCred)
	}
	// A credential error right after short ordinary failures still waits at least a minute.
	m := restartBackoff{}
	m.delay(false, false)
	if d := m.delay(false, true); d != credentialRestartDelayMin {
		t.Fatalf("first credential error: got %v, want %v", d, credentialRestartDelayMin)
	}
	// Back to an ordinary error: the pause drops to the ordinary limit right away.
	if d := c.delay(false, false); d != restartDelayMax {
		t.Fatalf("ordinary error after credential errors: got %v, want %v", d, restartDelayMax)
	}
}

func TestWithJitter(t *testing.T) {
	for _, d := range []time.Duration{time.Second, time.Minute, credentialRestartDelayMax} {
		for range 200 {
			got := withJitter(d)
			if got < d*8/10 || got >= d*12/10 {
				t.Fatalf("withJitter(%v) = %v, outside +/-20%%", d, got)
			}
		}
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

func TestStartWasHealthy(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name    string
		loginAt time.Time
		remote  bool
		want    bool
	}{
		{"no login, local", time.Time{}, false, false},
		{"no login, remote", time.Time{}, true, false},
		{"login, local", now.Add(-time.Second), false, true},
		{"short remote session", now.Add(-5 * time.Second), true, false},
		{"stable remote session", now.Add(-stableUptime), true, true},
	}
	for _, tc := range cases {
		if got := startWasHealthy(tc.loginAt, tc.remote, now); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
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

// closedLoopbackPort returns a loopback port that nothing listens on.
func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

// Regression test: sshtun reads the key reader to the end on every Start, so the embedded key
// must be given as a new reader each time, or every restart fails with "ssh: no key found".
func TestEmbedKeySurvivesRestarts(t *testing.T) {
	saved := embedKey
	t.Cleanup(func() { embedKey = saved })

	for _, auth := range []Auth{
		{Method: "embedKey"},
		{Method: "embedKey-encrypted", Key: Key{Password: "pass"}},
	} {
		embedKey = testKey(t, auth.Key.Password)
		tun := sshtun.New(8080, "127.0.0.1", 9)
		tun.SetForwardType(sshtun.Remote)
		tun.SetPort(closedLoopbackPort(t))
		for i := range 3 {
			if err := configureAuth(tun, auth); err != nil {
				t.Fatal(err)
			}
			err := tun.Start(context.Background())
			if err == nil || strings.HasPrefix(err.Error(), "ssh config failed") {
				t.Fatalf("%s start %d: key not usable: %v", auth.Method, i, err)
			}
		}
	}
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

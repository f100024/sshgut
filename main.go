// Package main is a build entry point of sshgut.
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"sshgut/internal/tunnel"
)

// Version is sshgut current version.
var Version = "0.0.0"

// ConfigVersion is a version of supported configuration files.
var ConfigVersion = "3"
var wg sync.WaitGroup

//go:embed embedKey.ssh
var embedKey []byte

var (
	debugMode       = kingpin.Flag("debug", "Add debug logs").Bool()
	configPath      = kingpin.Flag("config", "Path to the configuration file").Default("config.yaml").ExistingFile()
	configShow      = kingpin.Flag("config-show", "Show configuration file (passwords are redacted)").Bool()
	configShowNames = kingpin.Flag("config-show-names", "Show names from configuration file").Bool()
	runCustomNames  = kingpin.Flag("run-custom-names", "Establish connection to custom names from config. Delimiter:','").String()
	metricsAddr     = kingpin.Flag("metrics-addr", "Address for Prometheus metrics endpoint (e.g. :9090, which listens on 127.0.0.1:9090; use 0.0.0.0:9090 for all interfaces). Disabled if empty.").Default("").String()
)

const (
	maxPassphraseAttempts = 3

	// defaultLocalHost is used when local.host is empty.
	defaultLocalHost = "127.0.0.1"
	// defaultRemoteHost is used when remote.host is empty. For a remote forward it is the bind
	// address on the server: an empty one would let the server listen on all interfaces.
	defaultRemoteHost = "localhost"
	// knownHostsFile is the known_hosts file looked up next to the configuration file.
	knownHostsFile = "known_hosts"
)

// Metrics HTTP server limits, so slow or numerous clients cannot exhaust the process.
const (
	metricsDefaultHost        = "127.0.0.1"
	metricsReadHeaderTimeout  = 5 * time.Second
	metricsReadTimeout        = 10 * time.Second
	metricsWriteTimeout       = 15 * time.Second
	metricsIdleTimeout        = time.Minute
	metricsHandlerTimeout     = 10 * time.Second
	metricsMaxHeaderBytes     = 8 << 10
	metricsMaxRequestInFlight = 10
)

const redacted = "<redacted>"

var (
	authMethods     = []string{"password", "key", "key-encrypted", "embedKey", "embedKey-encrypted"}
	forwardTypes    = []string{"local", "remote", "dynamic"}
	connectionTypes = []string{"on-demand", "persistent"}
)

var (
	tunnelState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "sshgut_tunnel_state",
		Help: "Current state of SSH tunnel (1 = current state). States: starting, started, stopped, idle.",
	}, []string{"name", "state"})

	tunnelStateTransitions = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "sshgut_tunnel_state_transitions_total",
		Help: "Total number of tunnel state transitions.",
	}, []string{"name", "state"})

	tunneledConnectionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "sshgut_tunneled_connections_total",
		Help: "Total number of tunneled connections established.",
	}, []string{"name"})

	tunneledConnectionsActive = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "sshgut_tunneled_connections_active",
		Help: "Number of currently active tunneled connections.",
	}, []string{"name"})

	tunneledConnectionErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "sshgut_tunneled_connection_errors_total",
		Help: "Total number of tunneled connection errors.",
	}, []string{"name"})

	tunnelErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "sshgut_tunnel_errors_total",
		Help: "Total number of SSH tunnel errors (failed connection attempts and lost connections).",
	}, []string{"name"})

	tunnelRestarts = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "sshgut_tunnel_restarts_total",
		Help: "Total number of SSH connection attempts.",
	}, []string{"name"})
)

// stateLabels are the sshgut_tunnel_state label values of the tunnel states.
var stateLabels = map[tunnel.State]string{
	tunnel.StateConnecting:   "starting",
	tunnel.StateConnected:    "started",
	tunnel.StateDisconnected: "stopped",
	tunnel.StateIdle:         "idle",
}

// Key is a struct with data about ssh key.
type Key struct {
	Path     string `yaml:"path"`
	Password string `yaml:"password"`
}

// MarshalYAML hides the key passphrase when the configuration is printed.
func (k Key) MarshalYAML() (any, error) {
	type plain Key
	out := plain(k)
	if out.Password != "" {
		out.Password = redacted
	}
	return out, nil
}

// Auth is a struct containing authorization data.
type Auth struct {
	Method   string `yaml:"method"`
	Password string `yaml:"password"`
	Key      Key    `yaml:"key"`
}

// MarshalYAML hides the password when the configuration is printed.
func (a Auth) MarshalYAML() (any, error) {
	type plain Auth
	out := plain(a)
	if out.Password != "" {
		out.Password = redacted
	}
	return out, nil
}

// SSH is a struct with ssh connection properties.
type SSH struct {
	ForwardType    string   `yaml:"forward_type"`
	ConnectionType string   `yaml:"connection_type"`
	KeyExchanges   []string `yaml:"key_exchanges"`
	Ciphers        []string `yaml:"ciphers"`
	MACs           []string `yaml:"macs"`
	Host           string   `yaml:"host"`
	Port           int      `yaml:"port"`
	User           string   `yaml:"user"`
	// KnownHosts is the known_hosts file with the server's host key. Empty means the
	// known_hosts file next to the configuration file.
	KnownHosts string `yaml:"known_hosts"`
	// HostKeys pins the server's host keys instead of using a known_hosts file.
	HostKeys []string `yaml:"host_keys"`
	// InsecureIgnoreHostKey turns off host key verification.
	InsecureIgnoreHostKey bool `yaml:"insecure_ignore_host_key"`
	Auth                  Auth `yaml:"auth"`
}

// Remote is a struct containing the remote `Host' and `Port' should be mapped locally.
// It is not used with forward type dynamic.
type Remote struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

// Local is a struct containing the local `Host` and `Port` where will be mapped to the local host.
type Local struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

// ItemConfig struct describes `item` in the configuration file.
type ItemConfig struct {
	Name   string `yaml:"name"`
	Local  Local  `yaml:"local"`
	Remote Remote `yaml:"remote"`
	SSH    SSH    `yaml:"ssh"`
}

// YamlConfig describes version and configuration of the connection
type YamlConfig struct {
	Version string       `yaml:"version"`
	Configs []ItemConfig `yaml:"configs"`
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// getPassword reads a secret from the terminal. The prompt goes to stderr, so redirecting
// stdout does not capture it.
func getPassword(prompt string) string {
	fmt.Fprintf(os.Stderr, "%s: ", prompt)
	bytepwd, err := term.ReadPassword(int(syscall.Stdin))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		log.Fatal().Str("status", "not started").Msgf("Can not read password input: %v", err)
	}
	strpwd := string(bytepwd)
	clearBytes(bytepwd)
	return strpwd
}

func (configData *YamlConfig) showConfig() {
	data, err := yaml.Marshal(configData)
	if err != nil {
		log.Fatal().Str("status", "error").Msgf("Can not marshal config data: %v", err)
	}
	fmt.Println(string(data))
}

func (configData *YamlConfig) showConfigNames() {
	for _, config := range configData.Configs {
		fmt.Println(config.Name)
	}
}

// getconfig reads and validates the configuration file. It does not ask for passwords:
// see promptSecrets.
func (configData *YamlConfig) getconfig(configPath string) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		log.Fatal().Str("status", "not started").Msgf("Can not read file: %v", err)
	}
	if err := configData.parse(data); err != nil {
		log.Fatal().Str("status", "not started").Msgf("Invalid configuration: %v", err)
	}
}

// parse decodes the configuration strictly (unknown keys are an error) and validates it.
func (configData *YamlConfig) parse(data []byte) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(configData); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("configuration file is empty")
		}
		if configData.Version != "" && configData.Version != ConfigVersion {
			// An older file can fail on keys this version no longer knows; report the version.
			return versionError(configData.Version)
		}
		return fmt.Errorf("can not unmarshal yaml config: %w", err)
	}

	if ConfigVersion != configData.Version {
		return versionError(configData.Version)
	}

	return configData.validate()
}

func versionError(version string) error {
	if version == "2" {
		return fmt.Errorf("configuration version 2 is not supported: version %s checks the SSH server's host key. "+
			"Set version: %q and give every tunnel ssh.known_hosts (default: a known_hosts file next to the configuration file), "+
			"ssh.host_keys or ssh.insecure_ignore_host_key; see the README", ConfigVersion, ConfigVersion)
	}
	return fmt.Errorf("configuration version %s is not supported. Current config version is %s", version, ConfigVersion)
}

// The algorithm names golang.org/x/crypto/ssh implements. Unknown names in a list would be
// dropped silently by the SSH library, and a list left empty that way makes every handshake
// fail, so they are rejected.
var (
	supportedAlgorithms = ssh.SupportedAlgorithms()
	insecureAlgorithms  = ssh.InsecureAlgorithms()
	// acceptedAliases are names the library implements but does not list.
	acceptedAliases = map[string]bool{"curve25519-sha256@libssh.org": true}
)

func validPort(port int) bool {
	return port >= 1 && port <= 65535
}

// validate rejects values that would otherwise be replaced with silent defaults, such as an
// empty auth method or an empty user, and contradictory host key settings.
func (configData *YamlConfig) validate() error {
	if len(configData.Configs) == 0 {
		return errors.New("no tunnels defined in configs")
	}

	var problems []string
	seen := map[string]bool{}
	for index, item := range configData.Configs {
		var itemProblems []string
		add := func(format string, args ...any) {
			itemProblems = append(itemProblems, fmt.Sprintf(format, args...))
		}

		switch {
		case item.Name == "":
			add("name is required")
		case strings.TrimSpace(item.Name) != item.Name || strings.Contains(item.Name, ","):
			add("name must not contain commas or start or end with spaces")
		case seen[item.Name]:
			add("name is used by more than one tunnel")
		}
		seen[item.Name] = true

		if !validPort(item.Local.Port) {
			add("local.port must be between 1 and 65535, got %d", item.Local.Port)
		}
		if item.SSH.ForwardType == "dynamic" {
			if item.Remote != (Remote{}) {
				add("remote can not be set with forward_type dynamic: every client of the SOCKS5 proxy says where to connect to")
			}
		} else if !validPort(item.Remote.Port) {
			add("remote.port must be between 1 and 65535, got %d", item.Remote.Port)
		}
		if item.SSH.Host == "" {
			add("ssh.host is required")
		}
		if !validPort(item.SSH.Port) {
			add("ssh.port must be between 1 and 65535, got %d", item.SSH.Port)
		}
		if item.SSH.User == "" {
			add("ssh.user is required")
		}
		if item.SSH.ForwardType != "" && !slices.Contains(forwardTypes, item.SSH.ForwardType) {
			add("ssh.forward_type %q is not supported (allowed: %s)",
				item.SSH.ForwardType, strings.Join(forwardTypes, ", "))
		}
		switch {
		case item.SSH.ConnectionType != "" && !slices.Contains(connectionTypes, item.SSH.ConnectionType):
			add("ssh.connection_type %q is not supported (allowed: %s)",
				item.SSH.ConnectionType, strings.Join(connectionTypes, ", "))
		case item.SSH.ForwardType == "remote" && item.SSH.ConnectionType == "on-demand":
			add("ssh.connection_type on-demand is only supported with forward_type local or dynamic")
		}

		switch {
		case item.SSH.InsecureIgnoreHostKey && (len(item.SSH.HostKeys) > 0 || item.SSH.KnownHosts != ""):
			add("ssh.insecure_ignore_host_key can not be combined with ssh.host_keys or ssh.known_hosts")
		case len(item.SSH.HostKeys) > 0 && item.SSH.KnownHosts != "":
			add("use either ssh.host_keys or ssh.known_hosts, not both")
		case len(item.SSH.HostKeys) > 0:
			if _, err := parseHostKeys(item.SSH.HostKeys); err != nil {
				add("%v", err)
			}
		}

		for _, list := range []struct {
			field      string
			names      []string
			known      []string
			deprecated []string
		}{
			{"ssh.key_exchanges", item.SSH.KeyExchanges, supportedAlgorithms.KeyExchanges, insecureAlgorithms.KeyExchanges},
			{"ssh.ciphers", item.SSH.Ciphers, supportedAlgorithms.Ciphers, insecureAlgorithms.Ciphers},
			{"ssh.macs", item.SSH.MACs, supportedAlgorithms.MACs, insecureAlgorithms.MACs},
		} {
			for _, name := range list.names {
				if !slices.Contains(list.known, name) && !slices.Contains(list.deprecated, name) && !acceptedAliases[name] {
					add("%s: %q is not supported (supported: %s)", list.field, name, strings.Join(list.known, ", "))
				}
			}
		}

		switch method := item.SSH.Auth.Method; method {
		case "password", "embedKey", "embedKey-encrypted":
		case "key", "key-encrypted":
			if item.SSH.Auth.Key.Path == "" {
				add("ssh.auth.key.path is required for method %q", method)
			}
		case "":
			add("ssh.auth.method is required (allowed: %s)", strings.Join(authMethods, ", "))
		default:
			add("ssh.auth.method %q is not supported (allowed: %s)", method, strings.Join(authMethods, ", "))
		}

		if len(itemProblems) > 0 {
			problems = append(problems,
				fmt.Sprintf("configs[%d] %q: %s", index, item.Name, strings.Join(itemProblems, "; ")))
		}
	}

	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// selectConfigs returns the tunnels named in a comma-separated list. Every name must exist.
func selectConfigs(configs []ItemConfig, names string) ([]ItemConfig, error) {
	var wanted []string
	for name := range strings.SplitSeq(names, ",") {
		if name = strings.TrimSpace(name); name != "" {
			wanted = append(wanted, name)
		}
	}

	var selected []ItemConfig
	var found []string
	for _, item := range configs {
		if slices.Contains(wanted, item.Name) {
			selected = append(selected, item)
			found = append(found, item.Name)
		}
	}

	var unknown []string
	for _, name := range wanted {
		if !slices.Contains(found, name) {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown tunnel names: %s", strings.Join(unknown, ", "))
	}
	if len(selected) == 0 {
		return nil, errors.New("no tunnel names given")
	}
	return selected, nil
}

// checkEmbeddedKey fails when a selected tunnel uses an embedKey method but the binary was
// built without a key (official builds embed an empty embedKey.ssh).
func checkEmbeddedKey(items []ItemConfig) error {
	if len(bytes.TrimSpace(embedKey)) > 0 {
		return nil
	}
	for _, item := range items {
		if method := item.SSH.Auth.Method; method == "embedKey" || method == "embedKey-encrypted" {
			return fmt.Errorf("tunnel %q uses auth method %q, but this binary was built without an embedded key",
				item.Name, method)
		}
	}
	return nil
}

func isEncryptedKeyMethod(method string) bool {
	return method == "key-encrypted" || method == "embedKey-encrypted"
}

// keyData returns the private key of a tunnel that authenticates with a key.
func keyData(auth Auth) ([]byte, error) {
	if auth.Method == "key" || auth.Method == "key-encrypted" {
		return os.ReadFile(auth.Key.Path)
	}
	return embedKey, nil
}

// parseSigner parses a private key with the configured passphrase.
func parseSigner(data []byte, auth Auth) (ssh.Signer, error) {
	if isEncryptedKeyMethod(auth.Method) {
		return ssh.ParsePrivateKeyWithPassphrase(data, []byte(auth.Key.Password))
	}
	return ssh.ParsePrivateKey(data)
}

// promptSecrets asks for the passwords and key passphrases that the configuration leaves empty.
// It is called only for the tunnels that will be started. A mistyped passphrase is asked again.
func promptSecrets(items []ItemConfig) {
	for index := range items {
		item := &items[index]
		target := fmt.Sprintf("%s (%s@%s)", item.Name, item.SSH.User, item.SSH.Host)
		auth := &item.SSH.Auth
		switch {
		case auth.Method == "password" && auth.Password == "":
			auth.Password = getPassword("Enter SSH password for " + target)
		case isEncryptedKeyMethod(auth.Method) && auth.Key.Password == "":
			data, readErr := keyData(*auth)
			for attempt := 1; ; attempt++ {
				auth.Key.Password = getPassword("Enter key passphrase for " + target)
				if readErr != nil || attempt == maxPassphraseAttempts {
					break
				}
				if _, err := parseSigner(data, *auth); !errors.Is(err, x509.IncorrectPasswordError) {
					break
				}
				fmt.Fprintln(os.Stderr, "Wrong passphrase, try again.")
			}
		}
	}
}

// checkKeys parses every key once at startup, so a wrong passphrase or a broken key stops
// sshgut with a clear error instead of failing again and again in the retry loop. A key file
// that can not be read yet is only a warning, because it may be mounted later.
func checkKeys(items []ItemConfig) error {
	for _, item := range items {
		if item.SSH.Auth.Method == "password" {
			continue
		}
		data, err := keyData(item.SSH.Auth)
		if err != nil {
			log.Warn().Str("name", item.Name).Msgf("Can not read SSH key, will retry when connecting: %v", err)
			continue
		}
		if _, err := parseSigner(data, item.SSH.Auth); err != nil {
			return fmt.Errorf("tunnel %q can not use its SSH key: %w", item.Name, err)
		}
	}
	return nil
}

// authFunc returns the function that gives the tunnel its authentication methods. A key file
// is read again for every connection attempt, so it can be replaced while sshgut runs.
func authFunc(auth Auth) (func() ([]ssh.AuthMethod, error), error) {
	switch auth.Method {
	case "password":
		methods := []ssh.AuthMethod{ssh.Password(auth.Password)}
		return func() ([]ssh.AuthMethod, error) { return methods, nil }, nil
	case "key", "key-encrypted":
		return func() ([]ssh.AuthMethod, error) {
			data, err := os.ReadFile(auth.Key.Path)
			if err != nil {
				return nil, err
			}
			signer, err := parseSigner(data, auth)
			if err != nil {
				return nil, fmt.Errorf("parsing %s: %w", auth.Key.Path, err)
			}
			return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
		}, nil
	case "embedKey", "embedKey-encrypted":
		signer, err := parseSigner(embedKey, auth)
		if err != nil {
			return nil, fmt.Errorf("parsing the embedded key: %w", err)
		}
		methods := []ssh.AuthMethod{ssh.PublicKeys(signer)}
		return func() ([]ssh.AuthMethod, error) { return methods, nil }, nil
	}
	return nil, fmt.Errorf("unsupported auth method %q", auth.Method)
}

// parseHostKeys parses ssh.host_keys entries. An entry is a public key as in an
// authorized_keys or *.pub file ("ssh-ed25519 AAAA..."), or a line printed by ssh-keyscan
// ("host ssh-ed25519 AAAA...").
func parseHostKeys(entries []string) ([]ssh.PublicKey, error) {
	keys := make([]ssh.PublicKey, 0, len(entries))
	for index, entry := range entries {
		key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(entry))
		if err != nil {
			return nil, fmt.Errorf("ssh.host_keys[%d]: %w", index, err)
		}
		if len(bytes.TrimSpace(rest)) > 0 {
			return nil, fmt.Errorf("ssh.host_keys[%d]: one key per entry", index)
		}
		if _, ok := key.(*ssh.Certificate); ok {
			return nil, fmt.Errorf("ssh.host_keys[%d]: certificates are not supported, give the server's public key", index)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// knownHostsPath resolves ssh.known_hosts: empty means the file next to the configuration
// file, "~/" is the home directory, and other relative paths are relative to the
// configuration file's directory.
func knownHostsPath(path, configDir string) string {
	switch {
	case path == "":
		return filepath.Join(configDir, knownHostsFile)
	case strings.HasPrefix(path, "~/"):
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, path[2:])
		}
	case !filepath.IsAbs(path):
		return filepath.Join(configDir, path)
	}
	return path
}

// hostKeyCheck is how a tunnel verifies the SSH server.
type hostKeyCheck struct {
	callback   ssh.HostKeyCallback
	algorithms []string
}

// newHostKeyCheck sets up the host key verification of a tunnel. With known_hosts, the file
// must exist and have a key for the server.
func newHostKeyCheck(cfg SSH, configDir string) (hostKeyCheck, error) {
	switch {
	case cfg.InsecureIgnoreHostKey:
		return hostKeyCheck{callback: ssh.InsecureIgnoreHostKey()}, nil
	case len(cfg.HostKeys) > 0:
		keys, err := parseHostKeys(cfg.HostKeys)
		if err != nil {
			return hostKeyCheck{}, err
		}
		callback, algorithms := tunnel.FixedHostKeys(keys)
		return hostKeyCheck{callback: callback, algorithms: algorithms}, nil
	}

	path := knownHostsPath(cfg.KnownHosts, configDir)
	serverAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	callback, algorithms, err := tunnel.KnownHosts(path, serverAddr)
	if err != nil {
		return hostKeyCheck{}, fmt.Errorf("can not verify the SSH server with %s: %w. "+
			"Add its key with `ssh-keyscan -p %d %s >> %s` and compare the fingerprints "+
			"(`ssh-keygen -lf %s`) with the ones the server's administrator gives you",
			path, err, cfg.Port, cfg.Host, path, path)
	}
	return hostKeyCheck{callback: callback, algorithms: algorithms}, nil
}

// isLoopbackHost reports whether a port that listens on host can be reached from this machine
// only. Host names other than localhost are not resolved: they count as reachable.
func isLoopbackHost(host string) bool {
	if host == "" { // defaultLocalHost
		return true
	}
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// describe returns the log message for a tunnel.
func describe(item *ItemConfig) string {
	switch item.SSH.ForwardType {
	case "remote":
		return fmt.Sprintf("Local %s:%d available on %s as %s:%d",
			item.Local.Host, item.Local.Port, item.SSH.Host, item.Remote.Host, item.Remote.Port)
	case "dynamic":
		return fmt.Sprintf("SOCKS5 proxy through %s available on %s:%d",
			item.SSH.Host, item.Local.Host, item.Local.Port)
	}
	return fmt.Sprintf("Host %v port %v available on %v:%v",
		item.Remote.Host, item.Remote.Port, item.Local.Host, item.Local.Port)
}

// tunnelHooks reports what a tunnel does through logs and metrics.
func tunnelHooks(item *ItemConfig) tunnel.Hooks {
	name := item.Name
	message := describe(item)
	return tunnel.Hooks{
		State: func(state tunnel.State) {
			label := stateLabels[state]
			if state == tunnel.StateConnecting {
				tunnelRestarts.WithLabelValues(name).Inc()
			}
			for _, other := range stateLabels {
				value := 0.0
				if other == label {
					value = 1
				}
				tunnelState.WithLabelValues(name, other).Set(value)
			}
			tunnelStateTransitions.WithLabelValues(name, label).Inc()
			log.Info().Str("status", label).Str("name", name).Msg(message)
		},
		Error: func(err *tunnel.Error, retryIn time.Duration) {
			tunnelErrors.WithLabelValues(name).Inc()
			event := log.Error().Str("status", "error").Str("name", name).Str("stage", err.Stage.String())
			if retryIn > 0 {
				event = event.Str("retry_in", retryIn.Round(100*time.Millisecond).String())
			}
			switch err.Stage {
			case tunnel.StageAuth, tunnel.StageCredentials:
				event = event.Bool("credentials_rejected", true)
			case tunnel.StageHostKey:
				event = event.Bool("host_key_rejected", true)
			}
			event.Msgf("SSH tunnel error: %v", err.Err)
		},
		ConnOpened: func(from string) {
			tunneledConnectionsTotal.WithLabelValues(name).Inc()
			tunneledConnectionsActive.WithLabelValues(name).Inc()
			if *debugMode {
				log.Debug().Str("status", "ok").Str("name", name).Msgf("connection from %s established", from)
			}
		},
		ConnClosed: func(from string, err error) {
			tunneledConnectionsActive.WithLabelValues(name).Dec()
			if err != nil {
				tunneledConnectionErrors.WithLabelValues(name).Inc()
			}
			if *debugMode {
				log.Debug().Str("status", "ok").Str("name", name).AnErr("error", err).Msgf("connection from %s closed", from)
			}
		},
		ConnFailed: func(from string, err error) {
			tunneledConnectionErrors.WithLabelValues(name).Inc()
			if errors.Is(err, tunnel.ErrNotConnected) {
				// Expected while the SSH connection is down; the tunnel error is logged already.
				if *debugMode {
					log.Debug().Str("status", "error").Str("name", name).Msgf("connection from %s refused: %v", from, err)
				}
				return
			}
			log.Warn().Str("status", "error").Str("name", name).Msgf("connection from %s failed: %v", from, err)
		},
	}
}

// sshClientConfig returns the SSH client settings of a configuration item: the user, the host
// key check and the algorithm lists.
func sshClientConfig(item *ItemConfig, check hostKeyCheck) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:              item.SSH.User,
		HostKeyCallback:   check.callback,
		HostKeyAlgorithms: check.algorithms,
		// Supported, forbidden and preferred values
		// are in https://pkg.go.dev/golang.org/x/crypto/ssh#Config
		Config: ssh.Config{
			KeyExchanges: item.SSH.KeyExchanges,
			Ciphers:      item.SSH.Ciphers,
			MACs:         item.SSH.MACs,
		},
	}
}

// buildTunnel creates the tunnel of a configuration item. Secrets must have been prompted for.
func buildTunnel(item *ItemConfig, check hostKeyCheck) (*tunnel.Tunnel, error) {
	if item.Local.Host == "" {
		item.Local.Host = defaultLocalHost
	}
	if item.Remote.Host == "" && item.SSH.ForwardType != "dynamic" {
		item.Remote.Host = defaultRemoteHost
	}

	auth, err := authFunc(item.SSH.Auth)
	if err != nil {
		return nil, err
	}

	forward, connection := tunnel.Local, tunnel.OnDemand
	if item.SSH.ConnectionType == "persistent" {
		connection = tunnel.Persistent
	}
	remoteAddr := net.JoinHostPort(item.Remote.Host, strconv.Itoa(item.Remote.Port))
	switch item.SSH.ForwardType {
	case "remote":
		forward, connection = tunnel.Remote, tunnel.Persistent
	case "dynamic":
		forward, remoteAddr = tunnel.Dynamic, ""
	}

	return tunnel.New(tunnel.Config{
		ServerAddr: net.JoinHostPort(item.SSH.Host, strconv.Itoa(item.SSH.Port)),
		SSH:        sshClientConfig(item, check),
		Auth:       auth,
		Forward:    forward,
		Connection: connection,
		LocalAddr:  net.JoinHostPort(item.Local.Host, strconv.Itoa(item.Local.Port)),
		RemoteAddr: remoteAddr,
		Hooks:      tunnelHooks(item),
	})
}

// metricsListenAddr returns the address to listen on. An address without a host part, such
// as ":9090", listens on loopback only; hostDefaulted reports that case.
func metricsListenAddr(addr string) (listenAddr string, hostDefaulted bool, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false, fmt.Errorf("invalid metrics address %q: %w", addr, err)
	}
	if host == "" {
		return net.JoinHostPort(metricsDefaultHost, port), true, nil
	}
	return net.JoinHostPort(host, port), false, nil
}

func newMetricsServer() *http.Server {
	handler := promhttp.InstrumentMetricHandler(prometheus.DefaultRegisterer,
		promhttp.HandlerFor(prometheus.DefaultGatherer, promhttp.HandlerOpts{
			MaxRequestsInFlight: metricsMaxRequestInFlight,
			Timeout:             metricsHandlerTimeout,
		}))
	mux := http.NewServeMux()
	mux.Handle("/metrics", handler)
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: metricsReadHeaderTimeout,
		ReadTimeout:       metricsReadTimeout,
		WriteTimeout:      metricsWriteTimeout,
		IdleTimeout:       metricsIdleTimeout,
		MaxHeaderBytes:    metricsMaxHeaderBytes,
	}
}

// startMetricsServer binds the metrics listener before passwords are asked and before any
// tunnel starts, so a busy port or a bad address fails at once instead of killing running tunnels.
func startMetricsServer(addr string) {
	listenAddr, hostDefaulted, err := metricsListenAddr(addr)
	if err != nil {
		log.Fatal().Str("status", "not started").Msgf("Metrics server error: %v", err)
	}
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatal().Str("status", "not started").Msgf("Metrics server error: %v", err)
	}
	if hostDefaulted {
		log.Info().Msgf("Metrics address %q has no host, so it listens on %s only; use 0.0.0.0%s to listen on all interfaces",
			addr, metricsDefaultHost, addr[strings.LastIndex(addr, ":"):])
	}
	if tcpAddr, ok := listener.Addr().(*net.TCPAddr); ok && !tcpAddr.IP.IsLoopback() {
		log.Warn().Msgf("Metrics endpoint %s is reachable from the network and has no authentication", listener.Addr())
	}
	log.Info().Msgf("Starting metrics server on %s", listener.Addr())

	server := newMetricsServer()
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error().Str("status", "error").Msgf("Metrics server error: %v", err)
		}
	}()
}

func main() {
	kingpin.Version(Version)
	kingpin.Parse()

	cfg := YamlConfig{}
	cfg.getconfig(*configPath)
	finalConfigs := cfg.Configs

	switch {
	case *configShow:
		cfg.showConfig()
		os.Exit(0)
	case *configShowNames:
		cfg.showConfigNames()
		os.Exit(0)
	case len(*runCustomNames) > 0:
		selected, err := selectConfigs(finalConfigs, *runCustomNames)
		if err != nil {
			log.Fatal().Str("status", "not started").Msgf("Can not select tunnels: %v", err)
		}
		finalConfigs = selected
	}

	if err := checkEmbeddedKey(finalConfigs); err != nil {
		log.Fatal().Str("status", "not started").Msgf("%v", err)
	}

	// Host keys are checked before passwords are asked, so a missing known_hosts entry does
	// not waste the typing.
	configDir := filepath.Dir(*configPath)
	checks := make([]hostKeyCheck, len(finalConfigs))
	for index, item := range finalConfigs {
		check, err := newHostKeyCheck(item.SSH, configDir)
		if err != nil {
			log.Fatal().Str("status", "not started").Str("name", item.Name).Msgf("%v", err)
		}
		if item.SSH.InsecureIgnoreHostKey {
			log.Warn().Str("name", item.Name).Msg("SSH host key verification is turned off: " +
				"anyone who can intercept the connection can impersonate the server and read the password and the traffic")
		}
		if item.SSH.ForwardType == "dynamic" && !isLoopbackHost(item.Local.Host) {
			log.Warn().Str("name", item.Name).Msgf("SOCKS5 proxy %s:%d can be reachable from the network and has no authentication: "+
				"whoever reaches it can connect to everything the SSH server can", item.Local.Host, item.Local.Port)
		}
		checks[index] = check
	}

	if *metricsAddr != "" {
		startMetricsServer(*metricsAddr)
	}

	// Ask all passwords before start connection if any
	promptSecrets(finalConfigs)
	if err := checkKeys(finalConfigs); err != nil {
		log.Fatal().Str("status", "not started").Msgf("%v", err)
	}

	tunnels := make([]*tunnel.Tunnel, len(finalConfigs))
	for index := range finalConfigs {
		tun, err := buildTunnel(&finalConfigs[index], checks[index])
		if err != nil {
			log.Fatal().Str("status", "not started").Str("name", finalConfigs[index].Name).Msgf("%v", err)
		}
		tunnels[index] = tun
	}

	for _, tun := range tunnels {
		wg.Go(func() { _ = tun.Run(context.Background()) })
	}
	wg.Wait()
}

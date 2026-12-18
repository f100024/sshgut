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
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alecthomas/kingpin/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/rgzr/sshtun"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

// Version is sshgut current version.
var Version = "0.0.0"

// ConfigVersion is a version of supported configuration files.
var ConfigVersion = "2"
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

// Restart pauses: the pause doubles after every failed start, up to a limit, and goes back
// to the minimum once the tunnel has worked. Rejected or unreadable credentials start at a
// longer pause and have a higher limit, because retrying them quickly only gets the account
// locked or the address banned (fail2ban bans after 5 failures in 10 minutes by default).
const (
	restartDelayMin           = time.Second
	restartDelayMax           = time.Minute
	credentialRestartDelayMin = time.Minute
	credentialRestartDelayMax = 5 * time.Minute

	// stableUptime is how long a remote forward must stay up for its start to count as healthy.
	// Without it, a server that drops the connection right after login would be retried every second.
	stableUptime = 30 * time.Second

	maxPassphraseAttempts = 3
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
	authMethods  = []string{"password", "key", "key-encrypted", "embedKey", "embedKey-encrypted"}
	forwardTypes = []string{"local", "remote"}
)

var (
	tunnelState = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "sshgut_tunnel_state",
		Help: "Current state of SSH tunnel (1 = active, 0 = inactive). States: starting, started, stopped.",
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
		Help: "Total number of SSH tunnel start errors.",
	}, []string{"name"})

	tunnelRestarts = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "sshgut_tunnel_restarts_total",
		Help: "Total number of tunnel restart attempts.",
	}, []string{"name"})
)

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
	ForwardType  string   `yaml:"forward_type"`
	KeyExchanges []string `yaml:"key_exchanges"`
	Ciphers      []string `yaml:"ciphers"`
	MACs         []string `yaml:"macs"`
	Host         string   `yaml:"host"`
	Port         int      `yaml:"port"`
	User         string   `yaml:"user"`
	Auth         Auth     `yaml:"auth"`
}

// Remote is a struct containing the remote `Host' and `Port' should be mapped locally.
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
		return fmt.Errorf("can not unmarshal yaml config: %w", err)
	}

	if ConfigVersion != configData.Version {
		return fmt.Errorf("configuration version %s is not supported. Current config version is %s",
			configData.Version, ConfigVersion)
	}

	return configData.validate()
}

func validPort(port int) bool {
	return port >= 1 && port <= 65535
}

// validate rejects values that the tunnel library would otherwise replace with silent
// defaults, such as an empty auth method (which makes it try every default key and ssh-agent
// identity) or an empty user (which becomes root).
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
		if !validPort(item.Remote.Port) {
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

// parseKey checks that the key can be used with the configured passphrase, the same way
// sshtun parses it when the tunnel starts.
func parseKey(data []byte, auth Auth) error {
	var err error
	if isEncryptedKeyMethod(auth.Method) {
		_, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(auth.Key.Password))
	} else {
		_, err = ssh.ParsePrivateKey(data)
	}
	return err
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
				if readErr != nil || attempt == maxPassphraseAttempts ||
					!errors.Is(parseKey(data, *auth), x509.IncorrectPasswordError) {
					break
				}
				fmt.Fprintln(os.Stderr, "Wrong passphrase, try again.")
			}
		}
	}
}

// checkKeys parses every key once at startup, so a wrong passphrase or a broken key stops
// sshgut with a clear error instead of failing again and again in the restart loop. A key file
// that can not be read yet is only a warning, because it may be mounted later.
func checkKeys(items []ItemConfig) error {
	for _, item := range items {
		if item.SSH.Auth.Method == "password" {
			continue
		}
		data, err := keyData(item.SSH.Auth)
		if err != nil {
			log.Warn().Str("name", item.Name).Msgf("Can not read SSH key, will retry when the tunnel starts: %v", err)
			continue
		}
		if err := parseKey(data, item.SSH.Auth); err != nil {
			return fmt.Errorf("tunnel %q can not use its SSH key: %w", item.Name, err)
		}
	}
	return nil
}

// configureAuth sets the authentication method of the tunnel. It must be called before every
// Start: sshtun reads a key reader to the end on each Start, so the embedded key needs a new one.
func configureAuth(sshTun *sshtun.SSHTun, auth Auth) error {
	switch auth.Method {
	case "password":
		sshTun.SetPassword(auth.Password)
	case "key":
		sshTun.SetKeyFile(auth.Key.Path)
	case "key-encrypted":
		sshTun.SetEncryptedKeyFile(auth.Key.Path, auth.Key.Password)
	case "embedKey":
		sshTun.SetKeyReader(bytes.NewReader(embedKey))
	case "embedKey-encrypted":
		sshTun.SetEncryptedKeyReader(bytes.NewReader(embedKey), auth.Key.Password)
	default:
		return fmt.Errorf("unsupported auth method %q", auth.Method)
	}
	return nil
}

// isCredentialError reports whether the server rejected the credentials, or the key could not
// be loaded. Neither goes away by retrying.
func isCredentialError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "ssh: unable to authenticate") || strings.HasPrefix(msg, "ssh config failed")
}

// restartBackoff computes the pause before a tunnel is started again.
type restartBackoff struct {
	next time.Duration
}

// delay returns the pause after a start that ended. healthy means the tunnel reached and
// authenticated to the SSH server during that start; credentialError means it was refused.
func (b *restartBackoff) delay(healthy, credentialError bool) time.Duration {
	limit := restartDelayMax
	if credentialError {
		limit = credentialRestartDelayMax
	}
	if healthy || b.next == 0 {
		b.next = restartDelayMin
	}
	if credentialError {
		b.next = max(b.next, credentialRestartDelayMin)
	}
	current := min(b.next, limit)
	b.next = min(current*2, limit)
	return current
}

// startWasHealthy reports whether a start that ended at now counts as working. loginAt is when
// the start first reached and authenticated to the SSH server (zero if it never did). In local
// mode every start is driven by client connections, so one successful login is enough; a remote
// forward logs in on its own, so it must also have stayed up for stableUptime.
func startWasHealthy(loginAt time.Time, remoteForward bool, now time.Time) bool {
	if loginAt.IsZero() {
		return false
	}
	return !remoteForward || now.Sub(loginAt) >= stableUptime
}

// withJitter spreads the pause by +/-20%, so tunnels that failed together do not retry in step.
func withJitter(d time.Duration) time.Duration {
	spread := d * 2 / 5
	if spread <= 0 {
		return d
	}
	return d - spread/2 + rand.N(spread)
}

func createConnection(item *ItemConfig, waitGroup *sync.WaitGroup) {
	defer waitGroup.Done()

	// We make available remoteHostConfig.Server which uses port remoteHostConfig.RemotePort
	// on localhost with port remoteHostConfig.LocalPort via sshConfig.Host using user sshConfig.User
	// and port sshConfig.Port to connect to it.
	sshTun := sshtun.New(item.Local.Port, item.SSH.Host, item.Remote.Port)
	sshTun.SetRemoteHost(item.Remote.Host)
	sshTun.SetUser(item.SSH.User)
	sshTun.SetPort(item.SSH.Port)

	// Bind tunnel in the most obvious way and cover cases where `localHost` is not set in the remote config
	if item.Local.Host != "" {
		sshTun.SetLocalHost(item.Local.Host)
	} else {
		item.Local.Host = "127.0.0.1"
		sshTun.SetLocalHost(item.Local.Host)
	}

	remoteForward := item.SSH.ForwardType == "remote"
	if remoteForward {
		sshTun.SetForwardType(sshtun.Remote)
	}

	// Supported, forbidden and preferred values
	// are in https://pkg.go.dev/golang.org/x/crypto/ssh#Config
	sshTun.SetKeyExchanges(item.SSH.KeyExchanges)
	sshTun.SetCiphers(item.SSH.Ciphers)
	sshTun.SetMACs(item.SSH.MACs)

	// loginAt holds the time (UnixNano) when the current start first reached and authenticated
	// to the SSH server, or 0. It decides whether the restart pause goes back to the minimum.
	var loginAt atomic.Int64
	markLogin := func() { loginAt.CompareAndSwap(0, time.Now().UnixNano()) }

	// We print each tunneled state to see the connections status
	sshTun.SetTunneledConnState(func(tun *sshtun.SSHTun, state *sshtun.TunneledConnState) {
		if *debugMode {
			log.Debug().Str("status", "ok").Str("name", item.Name).Msgf("%+v", state)
		}
		if state.Ready {
			markLogin()
			tunneledConnectionsTotal.WithLabelValues(item.Name).Inc()
			tunneledConnectionsActive.WithLabelValues(item.Name).Inc()
		}
		if state.Closed {
			tunneledConnectionsActive.WithLabelValues(item.Name).Dec()
		}
		if state.Error != nil {
			tunneledConnectionErrors.WithLabelValues(item.Name).Inc()
		}
	})

	// We set a callback to know when the tunnel is ready
	sshTun.SetConnState(func(tun *sshtun.SSHTun, state sshtun.ConnState) {
		switch state {
		case sshtun.StateStarting:
			log.Info().Str("status", "starting").Str("name", item.Name).Msgf("Host %v port %v available on %v:%v",
				item.Remote.Host, item.Remote.Port, item.Local.Host, item.Local.Port)
			tunnelState.WithLabelValues(item.Name, "starting").Set(1)
			tunnelState.WithLabelValues(item.Name, "started").Set(0)
			tunnelState.WithLabelValues(item.Name, "stopped").Set(0)
			tunnelStateTransitions.WithLabelValues(item.Name, "starting").Inc()
		case sshtun.StateStarted:
			// In remote mode the SSH login and the remote listen have both succeeded by now.
			// In local mode only the local listener is up; the SSH login happens per connection.
			if remoteForward {
				markLogin()
			}
			log.Info().Str("status", "started").Str("name", item.Name).Msgf("Host %v port %v available on %v:%v",
				item.Remote.Host, item.Remote.Port, item.Local.Host, item.Local.Port)
			tunnelState.WithLabelValues(item.Name, "starting").Set(0)
			tunnelState.WithLabelValues(item.Name, "started").Set(1)
			tunnelState.WithLabelValues(item.Name, "stopped").Set(0)
			tunnelStateTransitions.WithLabelValues(item.Name, "started").Inc()
		case sshtun.StateStopped:
			log.Info().Str("status", "stopped").Str("name", item.Name).Msgf("Host %v port %v available on %v:%v",
				item.Remote.Host, item.Remote.Port, item.Local.Host, item.Local.Port)
			tunnelState.WithLabelValues(item.Name, "starting").Set(0)
			tunnelState.WithLabelValues(item.Name, "started").Set(0)
			tunnelState.WithLabelValues(item.Name, "stopped").Set(1)
			tunnelStateTransitions.WithLabelValues(item.Name, "stopped").Inc()
		}
	})

	// We start the tunnel (and restart it every time it is stopped, with a growing pause)
	backoff := restartBackoff{}
	for {
		if err := configureAuth(sshTun, item.SSH.Auth); err != nil {
			log.Fatal().Str("status", "error").Str("name", item.Name).Msgf("Can not configure SSH auth: %v", err)
		}
		loginAt.Store(0)
		tunnelRestarts.WithLabelValues(item.Name).Inc()
		err := sshTun.Start(context.Background())

		var login time.Time
		if nanos := loginAt.Load(); nanos != 0 {
			login = time.Unix(0, nanos)
		}
		healthy := startWasHealthy(login, remoteForward, time.Now())
		credentialError := isCredentialError(err)
		wait := withJitter(backoff.delay(healthy, credentialError))
		if err != nil {
			tunnelErrors.WithLabelValues(item.Name).Inc()
			event := log.Error().Str("status", "error").Str("name", item.Name).
				Str("retry_in", wait.Round(100*time.Millisecond).String())
			if credentialError {
				event = event.Bool("credentials_rejected", true)
			}
			event.Msgf("SSH tunnel error: %v", err)
		}
		time.Sleep(wait)
	}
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

	if *metricsAddr != "" {
		startMetricsServer(*metricsAddr)
	}

	// Ask all passwords before start connection if any
	promptSecrets(finalConfigs)
	if err := checkKeys(finalConfigs); err != nil {
		log.Fatal().Str("status", "not started").Msgf("%v", err)
	}

	wg.Add(len(finalConfigs))
	for index := range finalConfigs {
		go createConnection(&finalConfigs[index], &wg)
	}
	wg.Wait()
}

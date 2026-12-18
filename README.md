# SSHGUT

The project is used to set up ssh tunnels and is essentially a wrapper around https://github.com/rgzr/sshtun.


## Configuration
Example of the configuration file `config.yaml.example`

```
---
version: "2"
configs:
  # Server name id
  - name: server_name_1
    local: 
      # Local interface for mapping
      host: 127.0.0.1
      # Local port for mapping
      port: 8080
    remote:
      # Remote host for the mapping to the local host
      host: 1.1.1.1
      # Remote port for the mapping to the local host
      port: 11111
    ssh:
      # Forward type. Allowed values local | remote, default: local.
      forward_type: local
      key_exchanges: # Optional
        - kexAlgoCurve25519SHA256
        - kexAlgoCurve25519SHA256LibSSH
      ciphers: # Optional
        # - chacha20Poly1305ID4321
        - aes256-ctr
        - aes256-cbc
      macs: # Optional
        - hmac-sha2-256-etm@openssh.com
        - hmac-sha2-512-etm@openssh.com
      host: 11.11.11.11
      user: user1
      port: 22
      auth:
        # Auth method. Allowed values password | key | key-encrypted | embedKey | embedKey-encrypted. If set *encrypted or password, but password was not set, it will asked.
        method: password 
        password: 1
        key:
          path:
          password: 
```

The configuration is checked at startup, and sshgut refuses to start if it finds:
- unknown keys (for example a misspelled `pasword`);
- an empty or unsupported `ssh.auth.method` or `ssh.forward_type`;
- an empty `name`, a `name` with commas or leading/trailing spaces, a `name` used by more than one tunnel, or an empty `ssh.host` or `ssh.user`;
- a `local.port`, `remote.port` or `ssh.port` outside 1-65535;
- `key` or `key-encrypted` without `ssh.auth.key.path`;
- a key that can not be parsed, or a wrong key passphrase (a key file that can not be read yet only gives a warning).

Because unknown keys are rejected, YAML anchors must be defined inside `configs` (for example `ssh: &ssh ...` in the first tunnel and `ssh: *ssh` in the others), not under an extra top-level key.

Passwords and key passphrases left empty are asked for only for the tunnels that will be started. A mistyped key passphrase is asked again, up to 3 times.

## How to use
```
./sshgut --help
usage: sshgut [<flags>]

Flags:
  --[no-]help               Show context-sensitive help (also try --help-long and --help-man).
  --[no-]debug              Add debug logs
  --config=config.yaml      Path to the configuration file
  --[no-]config-show        Show configuration file (passwords are redacted)
  --[no-]config-show-names  Show names from configuration file
  --run-custom-names=RUN-CUSTOM-NAMES  
                            Establish connection to custom names from config.
                            Delimiter:','
  --metrics-addr=""         Address for Prometheus metrics endpoint (e.g. :9090,
                            which listens on 127.0.0.1:9090; use 0.0.0.0:9090
                            for all interfaces). Disabled if empty.
  --[no-]version            Show application version.

```
### Prometheus Metrics

To enable the Prometheus metrics endpoint, use the `--metrics-addr` flag:

```bash
./sshgut --metrics-addr=:9090
```

Metrics are available at `http://localhost:9090/metrics`.

An address without a host, such as `:9090`, listens on `127.0.0.1` only. To expose the endpoint on all interfaces, give the host explicitly (`--metrics-addr=0.0.0.0:9090`); the endpoint has no authentication, so sshgut logs a warning when it is reachable from the network.

If a tunnel fails, sshgut restarts it after a pause that doubles with every failure, from 1 second up to 1 minute. When the SSH server rejects the credentials or the key can not be read, the pause goes from 1 minute up to 5 minutes, to stay below typical fail2ban and account lockout limits. The pause goes back to 1 second once the tunnel has connected successfully (for `forward_type: remote`, once it has stayed connected for 30 seconds).

| Metric | Type | Description |
|--------|------|-------------|
| `sshgut_tunnel_state` | Gauge | Current tunnel state (starting/started/stopped) |
| `sshgut_tunnel_state_transitions_total` | Counter | Total state transitions |
| `sshgut_tunneled_connections_total` | Counter | Total tunneled connections established |
| `sshgut_tunneled_connections_active` | Gauge | Currently active tunneled connections |
| `sshgut_tunneled_connection_errors_total` | Counter | Total tunneled connection errors |
| `sshgut_tunnel_errors_total` | Counter | Total tunnel start errors |
| `sshgut_tunnel_restarts_total` | Counter | Total tunnel restart attempts |

### Docker
Add configuration file to the container.

```bash
$ docker run -it \
-v ${PWD}/config.yaml:/app/config.yaml \
-v ./ssh-key:/app/ssh-key \
-p 127.0.0.1:8080:8080 f100024/sshgut:latest
```

docker-compose.yaml
```yaml
---
version: '2'
services:
  sshgut:
    image: f100024/sshgut:latest
    command: '--metrics-addr=0.0.0.0:9090'
    ports:
      - 127.0.0.1:8080:8080
      - 127.0.0.1:9090:9090
    volumes:
      - ./config.yaml:/app/config.yaml
      - ./ssh-key:/app/ssh-key
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
```
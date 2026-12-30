# SSHGUT

The project is used to set up ssh tunnels (local and remote port forwarding, and dynamic forwarding: a SOCKS5 proxy) described in a configuration file. It is built on [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh).


## Configuration
Example of the configuration file `config.yaml.example`

```
---
version: "3"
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
      host: 192.0.2.10
      # Remote port for the mapping to the local host
      port: 5432
    ssh:
      # Forward type. Allowed values local | remote | dynamic, default: local.
      forward_type: local
      # When a local or dynamic forward holds its SSH connection. Allowed values on-demand | persistent, default: on-demand.
      connection_type: on-demand
      key_exchanges: # Optional
        - mlkem768x25519-sha256
        - curve25519-sha256
      ciphers: # Optional
        - chacha20-poly1305@openssh.com
        - aes256-gcm@openssh.com
        - aes256-ctr
      macs: # Optional
        - hmac-sha2-256-etm@openssh.com
        - hmac-sha2-512-etm@openssh.com
      host: 198.51.100.20
      user: user1
      port: 22
      # Server host key verification: known_hosts (default), host_keys or insecure_ignore_host_key.
      known_hosts: known_hosts
      auth:
        # Auth method. Allowed values password | key | key-encrypted | embedKey | embedKey-encrypted. If set *encrypted or password, but password was not set, it will asked.
        method: password 
        password:
        key:
          path:
          password: 
```

The names in `key_exchanges`, `ciphers` and `macs` are SSH algorithm names, as OpenSSH uses them (`ssh -Q kex`, `ssh -Q cipher`, `ssh -Q mac`), limited to the ones [golang.org/x/crypto/ssh](https://pkg.go.dev/golang.org/x/crypto/ssh#pkg-constants) implements. sshgut refuses to start on a name it does not know, and the error lists the supported ones. A list that is not set means the library's defaults, which prefer the post-quantum `mlkem768x25519-sha256` (see [Post-quantum key exchange](#post-quantum-key-exchange)). `curve25519-sha256@libssh.org` is added automatically with `curve25519-sha256`.

### Server host key verification

sshgut checks the SSH server's host key before it sends the password or uses the key, so a server that is impersonated (for example after DNS or ARP spoofing) is rejected. Every tunnel uses one of:

- **`known_hosts`** (default): a known_hosts file in the OpenSSH format. When `ssh.known_hosts` is not set, sshgut uses the file `known_hosts` next to the configuration file. A relative path is relative to the configuration file's directory, and `~/` is the home directory. Hashed entries and `@revoked` lines are supported (a revoked key does not count as a key for the server). `@cert-authority` lines are ignored: host certificates are not accepted. A server on a port other than 22 is looked up as `[host]:port`, as `ssh-keyscan -p` writes it.
- **`host_keys`**: the server's public keys, one per entry, as in `/etc/ssh/ssh_host_ed25519_key.pub` on the server or as printed by `ssh-keyscan`. Certificates are not accepted.
- **`insecure_ignore_host_key: true`**: no verification. Anyone who can intercept the connection can then read the password and the traffic, so sshgut logs a warning. Use it only for testing.

Only one of them can be set. sshgut refuses to start if the known_hosts file is missing or has no key for the server. Only the key types on record are asked for: if the server no longer has a key of such a type, the connection fails like for a changed key.

To create the known_hosts file next to the configuration:

```bash
ssh-keyscan -p 22 198.51.100.20 >> known_hosts
ssh-keygen -lf known_hosts
```

Compare the fingerprints that `ssh-keygen -lf` prints with the ones of the server (run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server, or ask its administrator): `ssh-keyscan` itself does not verify anything.

### Connection types

For `forward_type: local` and `forward_type: dynamic`, `ssh.connection_type` says when the SSH connection is held:

- **`on-demand`** (default): sshgut connects when the first client connects to the local port (for a dynamic forward: when the client has sent a valid SOCKS5 request), and disconnects when no client has used the connection for 10 seconds. Clients that connect one after another, or retry, share one SSH login.
- **`persistent`**: sshgut keeps the SSH connection up all the time, so clients do not wait for a connection to be set up.

`forward_type: remote` is always persistent: the server must keep listening on the remote port.

In both cases the local port stays open while sshgut runs; only the SSH connection behind it is replaced. SSH connections are checked with a keepalive every 30 seconds and closed if the server then sends nothing for 15 seconds (data still arriving counts as an answer, so a busy slow link is not cut; for the exception with dynamic forwards, see [Slow DNS](#dynamic-forwarding-socks5-proxy)). A connection attempt (TCP connection, handshake and authentication together) times out after 15 seconds. When an SSH connection is lost, the client connections forwarded through it are closed.

### Dynamic forwarding (SOCKS5 proxy)

A local forward leads to one address. With `forward_type: dynamic`, sshgut is a SOCKS5 proxy instead, like `ssh -D`: every client says which address it wants, and the SSH server connects to it. This is how to browse websites through the SSH server. There is no `remote` section:

```yaml
---
version: "3"
configs:
  - name: proxy
    local:
      host: 127.0.0.1
      port: 1080
    ssh:
      forward_type: dynamic
      host: 198.51.100.20
      port: 22
      user: user1
      auth:
        method: key
        key:
          path: /home/user/.ssh/id_ed25519
```

```bash
curl -x socks5h://127.0.0.1:1080 https://example.com
```

- **Browsers.** Set `127.0.0.1` port `1080` as the SOCKS5 proxy (in Firefox: "SOCKS Host", "SOCKS v5"), not as the HTTP or HTTPS proxy. A client that speaks another protocol is disconnected, and sshgut logs `not a SOCKS5 client`.
- **Host names.** A client can send the host name to the proxy, and the SSH server then looks it up, or look it up itself and send the address. Names that only the SSH server's network knows need the first, and it also keeps the DNS queries inside the tunnel. In curl that is `socks5h://` (not `socks5://`), in Firefox "Proxy DNS when using SOCKS v5".
- **Access.** The proxy has no authentication. Whoever can connect to its port reaches everything the SSH server can, including services on the server's own `127.0.0.1`, so keep `local.host` on `127.0.0.1`; the other users of the machine can still use it. sshgut logs a warning if `local.host` is not a loopback address. The server can limit the destinations with `PermitOpen` in `sshd_config`, and must not forbid forwarding (`AllowTcpForwarding`).
- **Limits.** Only TCP connections (the SOCKS5 command CONNECT) are supported: no UDP, so no HTTP/3, and no SOCKS4.
- **Unreachable addresses.** If the SSH server can not connect to an address, that client's connection fails, and the address is logged. The other connections go on.
- **Slow DNS.** OpenSSH looks up host names one after another, and everything else in the same SSH connection waits meanwhile (with `ssh -D` too). A name whose DNS servers do not answer can therefore stall all clients for some seconds. While a client waits for its connection, sshgut gives the server 60 seconds instead of 15 to answer a keepalive; if the lookups take even longer, the SSH connection is closed with all client connections in it, and made again.

### Connecting through a jump host

sshgut has no separate jump host option (like `ssh -J`): a jump host is two tunnels in the same configuration. The first one, the hop, connects to the jump host and forwards a local port to the SSH port of the target server. The second one connects to the target server through that local port and forwards the port you need.

```yaml
---
version: "3"
configs:
  # The hop: the target server's SSH port (10.0.0.5:22, as seen from the jump host)
  # on 127.0.0.1:2222, through the jump host 198.51.100.20.
  - name: jump
    local:
      host: 127.0.0.1
      port: 2222
    remote:
      host: 10.0.0.5
      port: 22
    ssh:
      host: 198.51.100.20
      port: 22
      user: jumpuser
      # Checked against the known_hosts file next to the configuration (the default).
      auth:
        method: key
        key:
          path: /home/user/.ssh/id_ed25519
  # The tunnel itself: PostgreSQL on the target server, reached through the hop.
  - name: db
    local:
      host: 127.0.0.1
      port: 5432
    remote:
      # As seen from the target server.
      host: 127.0.0.1
      port: 5432
    ssh:
      # The hop's local port.
      host: 127.0.0.1
      port: 2222
      user: dbuser
      # The target server's key (replace with yours): see below.
      host_keys:
        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdQ4tRDzYgN0P5W/UElmK+DWFoKYoO3QA2X4xIEZfG7
      auth:
        method: key
        key:
          path: /home/user/.ssh/id_ed25519
```

- **Encryption and host keys.** The inner SSH connection, to the target server, runs inside the hop and is encrypted end to end: the jump host only relays it and sees neither the target server's credentials nor the traffic. Each tunnel checks its own server's host key: the hop checks the jump host, and the inner tunnel checks the target server.
- **The target server's key.** sshgut reaches the target server at `127.0.0.1:2222`, so the simplest is to pin its key with `host_keys`, as above. Take the key from `/etc/ssh/ssh_host_ed25519_key.pub` on the target server, or ask its administrator. To use the known_hosts file instead, add an entry for `[127.0.0.1]:2222`. sshgut does not start the inner tunnel while that entry is missing, so start the hop alone first (`./sshgut --config config.yaml --run-custom-names=jump`). In another terminal, run `ssh-keyscan -T 15 -p 2222 127.0.0.1 >> known_hosts` (`-T 15` leaves time for the hop's login on the jump host), compare the fingerprints as described above, then stop sshgut and start both tunnels.
- **Connection types.** The hop can stay `on-demand`: it connects when the inner tunnel does and, like any on-demand tunnel, disconnects 10 seconds after its only client, the inner tunnel's SSH connection, has ended. If the inner tunnel is `persistent`, the hop stays connected too.
- **Selecting tunnels.** Run both tunnels, normally in the same sshgut process. Separate processes on the same machine work too, but separate containers do not, since each has its own `127.0.0.1`. With `--run-custom-names`, name both, for example `--run-custom-names=jump,db`.
- **The hop's port.** Keep it on `127.0.0.1`, in Docker too (only the inner tunnel's own port needs `0.0.0.0` there): only the inner tunnel uses it. Like any local forward, it is open to the other users of the machine. Through it they reach the target server's SSH port without the jump host's credentials (the hop logs in for them), but they still have to log in to the target server.
- **Failures.** If the jump host can not be reached, rejects the login or refuses to forward to the target server, the inner tunnel's attempts fail at the handshake (for example with `connection reset by peer`). The cause is logged under the hop's name (`"name":"jump"`). The inner tunnel tries again as after any failed attempt: a persistent one after its pause, an on-demand one when a client connects after its pause. While the hop waits for its own pause, it refuses these attempts at once, so they do not cause logins on the jump host. The inner tunnel's 15-second attempt timeout includes the hop's login on the jump host. If a persistent inner tunnel tries before the hop listens, at startup, it tries again after about a second.
- **Variations.** The inner tunnel can also be a remote forward (`forward_type: remote`); the port then opens on the target server. Or it can be a dynamic one (`forward_type: dynamic`), to connect to any address from the target server. For more jump hosts, chain more tunnels the same way: each one connects through the local port of the previous one.

### Post-quantum key exchange

sshgut supports the hybrid post-quantum key exchange `mlkem768x25519-sha256`, which combines ML-KEM-768 with X25519. OpenSSH supports it since version 9.9 and uses it by default since 10.0. When `key_exchanges` is not set, sshgut already prefers it and falls back to a classical key exchange if the server does not support it. To require it, so that sshgut never connects without it, list only it:

```yaml
---
version: "3"
configs:
  - name: db_post_quantum
    local:
      host: 127.0.0.1
      port: 5432
    remote:
      host: 127.0.0.1
      port: 5432
    ssh:
      host: 198.51.100.20
      port: 22
      user: user1
      # Only the hybrid ML-KEM-768 + X25519 key exchange: no connection without it.
      key_exchanges:
        - mlkem768x25519-sha256
      # Ciphers with 256-bit keys. Both are AEAD ciphers, so macs is not needed.
      ciphers:
        - aes256-gcm@openssh.com
        - chacha20-poly1305@openssh.com
      auth:
        method: key
        key:
          path: /home/user/.ssh/id_ed25519
```

- **Server support.** The server must support `mlkem768x25519-sha256` (OpenSSH 9.9 or later). Otherwise every attempt fails with `no common algorithm for key exchange`, and the client connections are closed. To check a server with OpenSSH 9.9 or later on your machine: `ssh -o KexAlgorithms=mlkem768x25519-sha256 -p 22 user1@198.51.100.20 true`; without support it fails with `no matching key exchange method found`.
- **Other names.** Other post-quantum names that `ssh -Q kex` or the system crypto policy may list, such as `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`, `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`, are not implemented by golang.org/x/crypto/ssh, and sshgut refuses them at startup. Only `mlkem768x25519-sha256` is supported.
- **What it protects.** Only the key exchange is post-quantum in this example. It protects the traffic recorded today from being decrypted later with a quantum computer ("harvest now, decrypt later"). The host key and the login key keep their own algorithms, and Ed25519, ECDSA and RSA keys are classical. Post-quantum signatures (`ssh-mldsa44-ed25519`) are newer: OpenSSH enables them since 10.6 (experimental in 10.4), and the server needs such a host key. sshgut has not been tested with them yet.
- **Through a jump host.** Set `key_exchanges` in both tunnels, so that both connections require it.

### Validation

The configuration is checked at startup, and sshgut refuses to start if it finds:
- unknown keys (for example a misspelled `pasword`);
- an empty or unsupported `ssh.auth.method`, `ssh.forward_type` or `ssh.connection_type`, or `connection_type: on-demand` with `forward_type: remote`;
- an empty `name`, a `name` with commas or leading/trailing spaces, a `name` used by more than one tunnel, or an empty `ssh.host` or `ssh.user`;
- a `local.port`, `remote.port` or `ssh.port` outside 1-65535;
- a `remote` section with `forward_type: dynamic`;
- `key` or `key-encrypted` without `ssh.auth.key.path`;
- more than one of `ssh.known_hosts`, `ssh.host_keys` and `ssh.insecure_ignore_host_key`, a `host_keys` entry that is not a public key (or is a certificate), or a known_hosts file that is missing or has no key for the server;
- an unknown name in `ssh.key_exchanges`, `ssh.ciphers` or `ssh.macs`;
- a key that can not be parsed, or a wrong key passphrase (a key file that can not be read yet only gives a warning).

An empty `local.host` means `127.0.0.1` and an empty `remote.host` means `localhost`.

Because unknown keys are rejected, YAML anchors must be defined inside `configs` (for example `ssh: &ssh ...` in the first tunnel and `ssh: *ssh` in the others), not under an extra top-level key.

Passwords and key passphrases left empty are asked for only for the tunnels that will be started. A mistyped key passphrase is asked again, up to 3 times.

### Migrating from version 2

Version 3 adds host key verification. To migrate a version 2 file:

1. Set `version: "3"`.
2. Create a `known_hosts` file next to the configuration (see above), or add `ssh.known_hosts` or `ssh.host_keys` to every tunnel.
3. Optionally set `ssh.connection_type: persistent` for local forwards that should stay connected; the default `on-demand` is how version 2 worked.
4. Check `ssh.key_exchanges`, `ssh.ciphers` and `ssh.macs`: unknown names, such as the Go constant names (`kexAlgoCurve25519SHA256`) of older examples, are now an error. Use the SSH names, for example `curve25519-sha256`.
5. Check alerts on `sshgut_tunnel_state`: an on-demand tunnel without clients now reports `idle` (version 2 reported `started`), and `stopped` means that the last attempt failed or the connection was lost and the pause before the next attempt has not passed yet.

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

### Reconnecting

If an SSH connection can not be made or is lost, sshgut tries again after a pause that doubles with every failure, from 1 second up to 1 minute. When the SSH server rejects the credentials or the host key, or the key can not be read, the pause goes from 1 minute up to 5 minutes, to stay below typical fail2ban and account lockout limits. The pause goes back to 1 second once a connection has worked (for persistent connections, once it has stayed up for 30 seconds).

Only one connection attempt runs at a time per tunnel. With `on-demand`, clients that connect during a pause are refused instead of each causing an SSH login, and the tunnel reports `idle` again once the pause has passed; with `persistent`, a client waits up to 15 seconds for the connection to come back.

### Prometheus Metrics

To enable the Prometheus metrics endpoint, use the `--metrics-addr` flag:

```bash
./sshgut --metrics-addr=:9090
```

Metrics are available at `http://localhost:9090/metrics`.

An address without a host, such as `:9090`, listens on `127.0.0.1` only. To expose the endpoint on all interfaces, give the host explicitly (`--metrics-addr=0.0.0.0:9090`); the endpoint has no authentication, so sshgut logs a warning when it is reachable from the network.

| Metric | Type | Description |
|--------|------|-------------|
| `sshgut_tunnel_state` | Gauge | Current tunnel state: starting (connecting), started (connected), stopped (an attempt failed or the connection was lost; waiting for the pause before the next attempt), idle (on-demand, no SSH connection needed) |
| `sshgut_tunnel_state_transitions_total` | Counter | Total state transitions |
| `sshgut_tunneled_connections_total` | Counter | Total tunneled connections established |
| `sshgut_tunneled_connections_active` | Gauge | Currently active tunneled connections |
| `sshgut_tunneled_connection_errors_total` | Counter | Total tunneled connection errors |
| `sshgut_tunnel_errors_total` | Counter | Total SSH tunnel errors (failed connection attempts and lost connections) |
| `sshgut_tunnel_restarts_total` | Counter | Total SSH connection attempts |

### Docker
Add the configuration file and the known_hosts file to the container. Inside the container, a local or dynamic forward must listen on `0.0.0.0` (`local.host: 0.0.0.0`) for the published port to reach it; publish it on the host's `127.0.0.1` as below to keep it private to the host.

```bash
$ docker run -it \
-v ${PWD}/config.yaml:/app/config.yaml:ro \
-v ${PWD}/known_hosts:/app/known_hosts:ro \
-v ./ssh-key:/app/ssh-key:ro \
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
      - ./config.yaml:/app/config.yaml:ro
      - ./known_hosts:/app/known_hosts:ro
      - ./ssh-key:/app/ssh-key:ro
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
```

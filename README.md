# tunix

Tunix forwards public TCP connections and UDP datagrams to services reachable from one client per tunnel. Each named tunnel runs in its own server process. Run the server where public traffic arrives. Run the client where the destination services are reachable. The client initiates all carrier connections and gets its configuration from the join link.

## Build and run

Requires Go 1.25 or later.

```sh
go build -o tunix ./cmd/tunix
go test ./...
./tunix run -c ./server.yaml
```

On successful startup, stdout contains one `tunix://` join link. Transfer it privately to the client and run:

```sh
./tunix join '<link>'
```

Replace `<link>` with the entire link. It contains a bearer credential. Keep it out of shared logs, shell history and tickets. Where other users can inspect process arguments, use a dedicated account or host. Client reconnects use bounded backoff with jitter. Each tunnel allows one authenticated session. SIGINT and SIGTERM stop either process.

### Install and update on Linux

For Linux amd64 and arm64, GitHub Actions tests and builds every branch push and pull request. The latest successful build on `master` is published with its SHA-256 manifest and a semantic version. The first release is `v1.0.0`, and subsequent automatic releases increment the patch version.

```sh
curl -fsSL https://raw.githubusercontent.com/LordDeveloper/tunix/master/install.sh | sudo sh
```

The installer uses `curl`, `sha256sum`, and standard Linux shell utilities. The system install places the binary at `/usr/local/bin/tunix` and creates the private `/etc/tunix/tunnels` directory. Run the installer with `sh` directly when already logged in as root.

```sh
tunix version
sudo tunix update
```

When upgrading from the older commit-named releases, rerun the installer once. Then stop and start existing managed servers, and join again using newly generated links. Remove the obsolete `state_dir` entry from older standalone YAML files. To keep an existing standalone pinned certificate, place its `identity.pem` in `certificates/` beside `server.yaml` before starting.

Run the update with an account that can write to the executable's directory. It checks GitHub's latest release, verifies the binary's SHA-256 checksum, and replaces the file atomically. Restart any running server or client afterward. A replacement binary needs any file capabilities, such as `CAP_NET_BIND_SERVICE`, reapplied if your setup uses them.

If the GitHub API returns HTTP 403, the updater also checks GitHub’s public latest-release URL. If release assets themselves are unreachable, download the binary for your architecture and `SHA256SUMS` from the same release on a machine that can reach GitHub. Copy both files and this repository’s `install.sh` to the server, then run:

```sh
sudo sh ./install.sh /path/to/release-files
```

The installer checks the SHA-256 digest before replacing the binary. Restart running tunnel processes to load the update.

### Manage named tunnels

Run `sudo tunix` to open the terminal menu. It displays the installed version and offers **Manage Tunnels**, **Create Tunnel**, **Join tunnel**, **Service**, and **Update**. Use the arrow keys and Enter to navigate. **Create Tunnel** prompts for the name, transport, listen port and the address reachable by the client. Press Enter at the name prompt to accept the random suggestion, or type a custom name. The address prompt suggests the IP of the server’s outgoing interface. For servers behind NAT, enter the public IP address or DNS name that the client can reach. **Join tunnel** prompts for a join link and uses the same workflow as the join command. **Edit tunnel** opens the selected configuration in `nano` and automatically requests a service restart after you save a valid change and exit with Ctrl+X. **View logs** shows the last 25 buffered lines from the tunnel process and follows new output. Press q to return to the menu. If the process is stopped, the viewer shows the most recent invocation when available. **Stop/Start** changes the service state. **Delete** removes the selected role and its service after confirmation. A numbered menu is available for plain terminals.

**Service** applies **Start**, **Stop**, or **Restart** to every managed server and client service on the current host. Starts are queued even when a peer is offline. The same bulk actions are available as `tunix service start`, `tunix service stop`, and `tunix service restart`.

The same operations are available from the command line:

```sh
sudo tunix create office tcpmux
sudo tunix create backup tcp
sudo tunix list
sudoedit /etc/tunix/tunnels/office/server.yaml
sudo tunix restart office
sudo tunix status office
sudo tunix link office
sudo tunix stop office
```

Set the forwarding destinations before starting a remote deployment. Use `tunix link office HOST:PORT` to specify the reachable carrier address when generating the join link, or set `advertise` for a persistent override. New tunnels are given TCP ports distinct from those in valid managed configuration files. Choose different carrier and forwarding bind addresses or ports for concurrent tunnels, including services managed outside tunix. Copy the output of `tunix link office` privately to the matching client. On the client host, run `sudo tunix join '<link>'` using the current release. The command reads the name from the link, writes private `client.yaml` under `/etc/tunix/tunnels/NAME/`, registers the client unit and starts it. It prints `Client joined to NAME tunnel` as soon as the local client service is queued. The service performs the handshake and retries network failures in the background. Check `tunix status NAME` or the service logs for actual connection state. A duplicate active or pending local service is rejected immediately. If the remote server rejects a second client, the client service records `EOF` in its logs. Legacy unnamed links still run a foreground client.

Named tunnels use persistent units in `/etc/systemd/system` on systemd 240 or newer. `create` registers and starts the server unit immediately with `forwarders: []`. The tunnel can connect with an empty rule list. Use `tunix restart NAME` after editing from an external editor. `join` registers and starts the client unit. View diagnostics with `sudo tunix logs office`. To enable a unit at boot explicitly, run `sudo systemctl enable tunix-office.service` on the server or `sudo systemctl enable tunix-client.office.service` on the client. For a foreground process, use `sudo tunix run office`, which emits the link directly to stdout. An existing standalone config can still be run with `tunix run -c ./server.yaml`.

**Restart** sends an authenticated control request to the connected peer. The managed server and client each exit once and systemd restarts both processes. Use the server or client management menu, or run `sudo tunix restart NAME`. If both roles live on one host, specify `server` or `client` as the final argument. If the peer is unreachable, Restart restarts the local service. The client keeps trying with bounded exponential backoff during outages and while waiting for its first connection. A healthy session still rejects another client's initial join. After each connection, both logs include `rtt_us`, the round-trip time in microseconds measured over the control connection. Upgrade both peers before using coordinated restart.

```text
/etc/tunix/
└── tunnels/
    └── office/
        ├── server.yaml            # Server host
        ├── client.yaml            # Client host
        └── certificates/
            └── identity.pem       # Pinned server certificate and key
```

Creating a tunnel prints its join link. Retrieve it later with **Get join link** in the server menu or with `tunix link NAME`. Use **TLS Certificates** to show, generate, or rotate the pinned certificate. If the generated link uses a loopback address, use `tunix link NAME HOST:PORT` to generate one for the remote client. In public-certificate mode, put the PEM files under `certificates/` and reference them relative to `server.yaml`, for example `certificates/fullchain.pem` and `certificates/privkey.pem`.

The join link is `tunix://` followed by standard Base64 of a JSON object. It contains the format version, authentication data, and the name for a managed tunnel. Endpoint, transport, carrier and path are included when they differ from the default template. The client applies missing fields as `127.0.0.1:8443`, `tcp`, `wss`, and `/tunix` for WSS. Direct TLS uses no path.

### Generate a TLS certificate

```sh
sudo tunix tls generate office
```

This creates the pinned TLS identity if missing, then prints its SHA-256 fingerprint. To replace it, stop the tunnel, run `sudo tunix tls generate office --rotate`, start it again, and deliver the new join link to the client. To use a publicly trusted certificate, provision it in `certificates/` and select `carrier.certificate: public`.

### Source layout

- `cmd/tunix` is the binary entry point.
- `internal/cli` holds the command dispatcher and terminal menu.
- `internal/manager` manages named configurations and systemd services.
- `internal/tunnel` contains the forwarding protocol and transports.
- `internal/release` handles checksum-verified updates.

### Dedicated TCP connections over WSS

Replace `tunnel.example.com` with the public hostname or IP. The example uses an automatically generated certificate pinned by the join link.

```yaml
listen: "0.0.0.0:443"
advertise: "tunnel.example.com:443"
transport: tcp

carrier:
  type: wss
  path: "/tunix"
  certificate: auto

forwarders:
  - "tcp://15400=15041?pp=1"
  - "udp://10295"
  - "udp://1010=1011"
  - "tcp://500"
```

### Multiplexed TCP streams over direct TLS

```yaml
listen: "0.0.0.0:4443"
advertise: "tunnel.example.com:4443"
transport: tcpmux

carrier:
  type: tls
  certificate: auto

forwarders:
  - "tcp://15400=15041?pp=1"
  - "udp://10295"
  - "udp://1010=1011"
  - "tcp://500"
```

`listen` binds the carrier only. Each forwarder chooses its own listen address. The carrier can use any free TCP port. Forwarded TCP and UDP payloads may be from any application protocol. The carrier options describe the link between tunix peers. Binding ports below 1024 may require privileges such as Linux `CAP_NET_BIND_SERVICE`.

### Forwarder syntax

A mapping has the form `[tcp://|udp://]LOCAL[=REMOTE][?pp=0|1]`. The protocol defaults to TCP. Use a port alone or an explicit `IP:PORT` for either side, with brackets for IPv6. Local and remote addresses independently default to `0.0.0.0`. When the remote destination is omitted, it uses the same port as the local listener.

| Rule | Server listener | Destination dialed by the client |
| --- | --- | --- |
| `udp://192.0.2.10:1234=127.0.0.1:4321` | UDP `192.0.2.10:1234` | UDP `127.0.0.1:4321` |
| `udp://1234` | UDP `0.0.0.0:1234` | UDP `0.0.0.0:1234` |
| `1234=4321` | TCP `0.0.0.0:1234` | TCP `0.0.0.0:4321` |
| `tcp://[::1]:1234=[::1]:4321?pp=1` | TCP `[::1]:1234` | TCP `[::1]:4321` with PROXY v2 |

An explicit local IP must exist on the server. TCP and UDP may share a numeric port. Multiple rules of the same protocol can share a port on distinct local IPs, unless one of the addresses is an overlapping wildcard. On Linux a dial to the default IPv4 destination resolves locally. Specify a concrete destination IP to control which interface or remote host receives the connection.

For TCP rules, `pp` means PROXY protocol. `pp=1` places one PROXY v2 header before the original TCP payload, carrying the original source and destination addresses. The backend application must support PROXY v2 for that rule. `pp=0` and omission both disable it. Half-close works in both directions across both carriers.

### Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `listen` | Required | Local carrier host and port. Wildcards are allowed. |
| `advertise` | Derived from `listen` | Optional client-reachable host and port. Wildcard binds fall back to loopback in generated links. Use an explicit endpoint for NAT, proxies, or remote clients when needed. |
| `transport` | Required | `tcp` or `tcpmux`. |
| `carrier.type` | Required | `tls` or `wss`, both using TLS 1.3. |
| `carrier.path` | `/tunix` for WSS | Exact WebSocket upgrade path. Leave absent for TLS. |
| `carrier.certificate` | `auto` | `auto` pins the generated certificate. `public` uses system trust on the client. |
| `carrier.cert_file` | Required for `public` | PEM leaf certificate and any required intermediate certificates. |
| `carrier.key_file` | Required for `public` | PEM private key. |
| `forwarders` | `[]` | List of up to 256 TCP or UDP forwarding strings. |
| `handshake_timeout` | `10s` | Server carrier authentication and session setup budget. The client starts with a 10-second connection budget before receiving server settings. |
| `pair_timeout` | `10s` | Time allowed to pair an inbound flow or complete a stream handshake. |
| `dial_timeout` | `5s` | Backend dial budget, subject to any earlier flow deadline. |
| `write_timeout` | `15s` | Budget for a carrier or backend write. |
| `keepalive` | `10s` | Control heartbeat interval. A control read times out after three intervals. |
| `udp_idle` | `180s` | Idle expiry for a UDP association. |
| `max_flows` | `1024` | Concurrent pending and active TCP flows per session. Range is 1–8192. |
| `max_udp_associations` | `1024` | UDP associations per side per session. Range is 1–8192. |

Durations use Go units such as `250ms`, `15s`, and `1m`. Configuration rejects unknown keys and duplicate listeners. The carrier listener must bind before the join link is emitted. If a forwarding socket cannot bind, tunix logs the failed rule, serves the remaining rules and retries the failed socket with backoff. Once the socket becomes available, that rule starts forwarding without restarting the tunnel.

### WSS on port 443 with a publicly trusted certificate

Use the first server example with these carrier settings. Point the advertised hostname at the public endpoint and use a certificate with that name in its SANs.

```yaml
listen: "0.0.0.0:443"
advertise: "tunnel.example.com:443"
transport: tcp
carrier:
  type: wss
  path: "/tunix"
  certificate: public
  cert_file: "/etc/letsencrypt/live/tunnel.example.com/fullchain.pem"
  key_file: "/etc/letsencrypt/live/tunnel.example.com/privkey.pem"
forwarders:
  - "tcp://15400=15041?pp=1"
  - "udp://10295"
  - "udp://1010=1011"
  - "tcp://500"
```

Ordinary HTTPS requests receive a small `200 OK` text response. WSS carries binary WebSocket traffic over HTTPS and can be useful on routes where ordinary HTTPS is reachable and custom TLS protocols are unreliable. Reachability through restrictive networks, including the GFW, varies.

For a TLS-terminating reverse proxy, keep `advertise` at the public address, set tunix's `listen` to an origin port such as `0.0.0.0:8443`, and protect that origin carrier port with a firewall. Forward the HTTPS traffic and preserve the HTTP/1.1 WebSocket upgrade on the exact path. Forwarded application ports continue to terminate at tunix. For example, inside an nginx HTTPS server configured with the public certificate:

```nginx
location = /tunix {
    proxy_pass https://127.0.0.1:8443;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_ssl_server_name on;
    proxy_ssl_name tunnel.example.com;
    proxy_ssl_verify on;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
}
```

This example assumes tunix also serves a certificate trusted by nginx for `tunnel.example.com`. Choose proxy idle timeouts for the longest expected idle data connection. The join client's hostname and certificate checks apply to the certificate presented **by the public proxy**. With `auto`, the public endpoint must present the exact pinned leaf, so use TLS passthrough if the proxy cannot serve that identity. For direct TLS, use `carrier.type: tls` and omit the path. An HTTP reverse proxy cannot forward the direct TLS protocol as an HTTP route.

### Identity and rotation

Auto mode creates `certificates/identity.pem` next to the server configuration and verifies the exact leaf fingerprint and certificate validity period on the client. In public mode, the client verifies the certificate chain and advertised hostname with system trust. Tunix derives a per-tunnel join credential from the TLS private key, tunnel name and advertised endpoint.

- To revoke a link, rotate the server's TLS private key and distribute the new join string after restarting. For a named tunnel using auto certificates, run `tunix tls generate NAME --rotate` while it is stopped. For a standalone auto server, move its old `identity.pem` aside before restarting.
- To renew a publicly trusted certificate, update the PEM files on the endpoint and restart or reload the component serving them. If you change the private key used by tunix, generate and distribute a new join string.

### Transport and diagnostics

In `tcp` mode, each forwarded TCP flow gets its own authenticated reverse connection. A new handshake adds setup latency, and loss on one data connection doesn't block the others. In `tcpmux` mode, yamux opens a logical stream for each flow on a shared authenticated connection. This avoids per-flow TLS and WSS handshakes. TCP retransmissions on the shared carrier can delay multiple streams. Both modes use a separate control connection. UDP uses a separate data connection in `tcp` and a dedicated stream in `tcpmux`.

UDP reply routing uses the forwarder and the original sender address and port. The backend sees traffic from the client machine's local UDP socket. This application-level relay does not preserve the original source tuple for transparent IPsec or L2TP gateway operation. UDP can be delayed by TCP retransmissions, and capacity or expiry can drop datagrams. Payloads up to 65,507 bytes are supported. Tunix does not create TUN devices or route IP traffic. When no client is online, TCP is closed promptly and UDP is counted and discarded.

#### L2TP/IPsec and multiple devices

For an IPsec backend that supports NAT Traversal (NAT-T) and multiple peers behind the same translated address, forward IKE and NAT-T to the same backend. The example assumes the backend listens on the client machine's IPv4 loopback. Substitute the actual backend address if needed.

```yaml
forwarders:
  - "udp://500=127.0.0.1:500"
  - "udp://4500=127.0.0.1:4500"
```

Permit UDP 500 and 4500 on the public server firewall. L2TP protected by IPsec travels inside the IPsec payload. Leave UDP 1701 private for this setup. The UDP relay keeps independent backend sockets for different senders, including devices sharing a public IP with distinct source ports. Tests exercise six concurrent senders across both forwarding rules and verify distinct backend source tuples.

On a wildcard UDP listener, Linux packet information lets tunix reply from the destination IP each peer originally contacted. An explicit listener IP is also supported. The UDP worker queues preserve per-association order, and transient ICMP port-unreachable errors keep the translated backend socket open. Tunix creates no network interface and assigns no local tunnel IPv4 address. `127.0.0.1` is only an existing backend destination. Native ESP (IP protocol 50) requires an IP-layer path. NAT-T-encapsulated ESP can pass through UDP 4500, but whether multiple IPsec/L2TP sessions can connect depends on how the backend handles IKE identities and overlapping IPsec policies behind one translated address. The tunix tests verify UDP forwarding and isolation. They do not negotiate real IPsec sessions.

On current server and client versions, the client logs each configured remote forwarder with its listen address, backend target, and whether the server bound the socket. Bind status changes are logged when the server retries a socket. Process logs use structured fields and the menu excludes systemd unit-manager messages.

Startup logs on stderr identify `transport`, `carrier`, `certificate_mode` and each forwarding mapping. Session transitions, retry events and cumulative counters are also logged on stderr. Set `TUNIX_LOG_LEVEL=debug` for per-flow pairing and backend dial latencies, slow writes of at least 50 ms, rejected authentication and Linux physical carrier TCP statistics, when the underlying socket is available. TCP RTT is reported in microseconds, and retransmissions are the kernel counter delta across the carrier's lifetime. The delta does not measure a packet loss percentage. The default log level emits periodic aggregate counters every 30 seconds. Queue and UDP association limits bound work even while a carrier is backpressured.

### Loopback load test

```sh
TUNIX_LOAD=1 go test -count=1 -run '^TestLoad$' -v -timeout 120s ./internal/tunnel
```

The test compares unencrypted direct TCP forwarding with both tunix transports over pinned TLS. Each of three trials per mode runs four simultaneous bulk upload streams and 16 workers that repeatedly open a TCP connection, send 64 bytes, half-close, and validate the reply. It measures bytes reaching the bulk backends during a three-second window and nearest-rank request latency percentiles. Each trial then sends 1,000 numbered UDP probes at roughly 1,000/s and counts unique replies separately. The baseline UDP probes contact the UDP backend directly. See [LOAD-RESULTS.md](LOAD-RESULTS.md) for the measured results and limitations.


### Diagnose EOF on forwarded TCP ports

Warnings from either tunnel process include the forwarding addresses and a stage, such as
`client_offline`, `backend_dial`, `backend_rejected`, `pair_timeout`, or
`backend_closed_without_reply`. Repeated warnings for the same rule and stage
are rate-limited. For `pp=1`, verify that the destination application's exact
listener accepts the binary PROXY v2 header. A backend may close its connection
before sending a reply if it cannot parse that header.

Capture the incoming forwarded port on the tunix server and the destination
port on the tunix client while reproducing the problem. On Linux use
`tcpdump -ni any 'tcp port PORT'` to include loopback. If using containers or
network namespaces, run the capture in the namespace that owns the relevant
interface. The encrypted link between tunix processes uses the carrier port
rather than either forwarding port.

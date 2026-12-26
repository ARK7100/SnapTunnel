# Architecture

Snap Tunnel has two programs:

| Program | Runs on | Job |
| --- | --- | --- |
| `snaptunnel` (`cmd/client`) | your PC | Control Panel on `127.0.0.1:4040`, request inspector, built-in file server, dials the relay |
| `relay` (`cmd/relay`) | a VM, VPS, or your PC | accepts tunnel connections on `:9000`, serves visitors on the HTTP edge `:8080` |

Behind a reverse proxy such as Caddy, the relay's HTTP edge listens on loopback only and Caddy terminates HTTPS.

<p align="center">
  <img src="images/architecture.svg" alt="Snap Tunnel architecture: client on your PC, encrypted TLS 1.3 control channel on port 9000, self-hosted relay, Caddy with wildcard HTTPS via DuckDNS, public browser" width="100%">
</p>

## Request path

1. On **Start**, the client dials the relay's control port, completes TLS 1.3, checks that the certificate's SHA-256
   fingerprint matches the pinned one, and sends a registration frame with the token and the subdomain it wants.
2. The relay checks the token in constant time (`crypto/subtle`), reserves the name and replies with the public URL.
3. A visitor's request for `demo.yourname.duckdns.org` reaches Caddy, then the relay's HTTP edge. The relay reads the
   `Host` header, finds the tunnel named `demo`, and opens a **new stream** on that tunnel's connection.
4. The client accepts the stream, connects to the local app, and copies bytes both ways. It records the request and
   response for the inspector as they pass.

## Wire protocol (`protocol/`)

- **Frames** (`frame.go`): a 9-byte big-endian header (stream id, type, payload length) followed by a payload. There are five
  types: `OPEN` (new stream), `DATA`, `CLOSE` (half or full close), `PING` and `PONG`.
- **Multiplexing** (`mux.go`): one TCP connection carries many independent streams. Each stream's unread buffer is
  capped, so one slow reader cannot exhaust memory or stall the others.
- **Heartbeat**: PING/PONG measures round-trip time (shown as the RTT chip in the Control Panel) and detects dead
  connections. The client reconnects automatically with the same client id, so the relay replaces its own stale session.

## Design decisions

- **Why an outbound relay at all.** Home and mobile networks sit behind NAT or carrier-grade NAT, which block inbound
  connections. A PC can only dial out, so a publicly reachable relay must hold the other end.
- **Pinning instead of a CA.** The control channel accepts TLS 1.3 only, and the client pins the relay's leaf
  certificate fingerprint from the pairing link. A self-signed relay certificate is therefore safe, and the certificate
  is persistent so the pin survives restarts and reboots.
- **Managed local relay.** For *This PC* and *Local Wi-Fi*, the client starts a private relay with a random in-memory
  token and a fresh certificate and injects both itself. Nothing is typed, saved or written to disk, and settings left
  from earlier runs can never point it at a dead address.
- **Rate limiting behind a proxy.** `-trust-proxy` trusts `X-Forwarded-For` only from loopback and private peers, so
  the per-visitor limit sees real client addresses behind Caddy and cannot be spoofed from the internet. That is why
  port 8080 must never be public in HTTPS mode.
- **Wildcard-only DuckDNS certificate.** DuckDNS keeps one TXT record per domain, so the apex and wildcard DNS-01
  challenges would overwrite each other. Snap Tunnel requests `*.yourname.duckdns.org` only; every tunnel is a subdomain.
- **TLS termination at the edge vs SNI passthrough.** With Caddy, the browser's TLS ends at the relay VM, so the relay
  can route by `Host`, limit per IP and add forwarding headers, and the operator (you) can read the traffic. SNI
  passthrough would keep traffic encrypted to the PC but loses `Host` routing and per-IP limits, and every PC would
  need its own certificate. See the design note in [`deploy-docker.md`](deploy-docker.md).
- **HTTP and HTTPS in the Control Panel.** The protocol and relay also contain a raw TCP (layer 4) forwarding path,
  covered by tests. The Control Panel does not offer it, and the deployment templates bind that edge to `127.0.0.1` and open
  no firewall port for it.
- **Standard library only.** `net`, `crypto/tls`, `net/http` and `embed` (the Control Panel is one embedded HTML
  file). There is no third-party code to audit.

## Desktop behaviour (Windows)

- The release binary is built with `-H=windowsgui`, so no console window appears. Started from a terminal, it attaches
  to that terminal's console, so `snaptunnel -help` still prints.
- Logs always go to `%LocalAppData%\snaptunnel\snaptunnel.log` as well, and startup errors also show a message box.
- Launching it a second time opens the Control Panel of the instance that is already running.
- **Quit** (`POST /api/shutdown`) stops any tunnel and exits. With no tunnel running, the app also exits about 20
  seconds after the last Control Panel tab closes. The open tab is detected by its `/api/events` stream, which
  browsers keep open even in background tabs.

## Repository layout

```
cmd/client/        snaptunnel: Control Panel API, tunnel manager, inspector, file server, QR codes
cmd/relay/         relay: control port, HTTP edge, routing, rate limiting, public error pages
protocol/          frame codec and stream multiplexer
internal/pairlink/ pairing link format (mytunnel://...)
web/index.html     the Control Panel (embedded into the client)
deploy/            Docker Compose, Caddyfiles, Azure template and installer
docs/              guides
scripts/           optional Windows link handler
```

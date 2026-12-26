<div align="center">

<img src="docs/images/logo.svg" alt="Snap Tunnel logo" width="96" height="96">

# Snap Tunnel

**Put a site running on your PC on the internet in one click: a real `https://` URL, from your own relay.**

[![Release](https://img.shields.io/github/v/release/ARK7100/SnapTunnel?sort=semver&display_name=tag)](https://github.com/ARK7100/SnapTunnel/releases/latest)
[![Build](https://img.shields.io/github/actions/workflow/status/ARK7100/SnapTunnel/release.yml?label=build)](https://github.com/ARK7100/SnapTunnel/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/github/license/ARK7100/SnapTunnel)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/ARK7100/SnapTunnel?logo=go)](go.mod)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-informational)](https://github.com/ARK7100/SnapTunnel/releases/latest)

[![Download for Windows](https://img.shields.io/badge/Download-Windows%20(.exe)-0078D6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/ARK7100/SnapTunnel/releases/download/v1.0.0/snaptunnel-windows-amd64.exe)

<sub>Linux x64 / arm64 builds and the relay are on the <a href="https://github.com/ARK7100/SnapTunnel/releases/latest">Releases</a> page.</sub>

</div>

## What it does

Snap Tunnel turns a local port, a folder or a single file into a public web address. You need no router
settings, no port forwarding and no account with a third-party tunnel service. Your PC only ever dials **out** to a
small relay that **you** control, so it works behind home NAT, campus Wi-Fi and mobile carrier-grade NAT.

- **Instant HTTP/HTTPS tunnels.** Pick a port, folder or file, press **Start**, and copy the URL.
- **Wildcard HTTPS on your own domain.** A free DuckDNS name and Caddy issue one `*.yourname.duckdns.org`
  certificate; every tunnel gets `https://<name>.yourname.duckdns.org`.
- **Your relay, anywhere.** Docker on any Linux VPS (free arm64 machines included) or an optional one-click Azure
  template. Your traffic never touches someone else's service.
- **Local web Control Panel.** Live request inspector, edit-and-replay, throughput and latency charts, built-in file server.
- **Zero-config sharing.** Every URL has a QR code. Local Wi-Fi mode serves phones on the same network without any relay setup.
- **Secure by default.** TLS 1.3 control channel with certificate pinning, constant-time token auth, opt-in saved credentials.
- **Small and auditable.** Pure Go, standard library only, no third-party dependencies.

## Screenshots

<p align="center">
  <img src="docs/images/control-panel.png" alt="Snap Tunnel Control Panel with a live tunnel and the request inspector" width="880">
</p>

<!-- Live HTTPS tunnel: save docs/images/live-https-tunnel.png, then uncomment.
<p align="center">
  <img src="docs/images/live-https-tunnel.png" alt="A live HTTPS tunnel on yourname.duckdns.org" width="880">
</p>
-->

## Quickstart

1. Click **Download for Windows** above and run `snaptunnel-windows-amd64.exe` (rename it to `snaptunnel.exe` if you
   like). No console window appears: the Control Panel opens in your browser at `http://127.0.0.1:4040`.
2. For **This PC** or **Local Wi-Fi** mode, also download
   [`relay-windows-amd64.exe`](https://github.com/ARK7100/SnapTunnel/releases/download/v1.0.0/relay-windows-amd64.exe)
   and save it in the **same folder** (the name `relay.exe` works too). You never run it yourself: Snap Tunnel
   starts it. Pairing with a remote relay needs only the client.
3. Choose a port, folder or file and press **Start**.

The binaries are not code-signed, so Windows SmartScreen may say it does not recognise the app: choose
**More info → Run anyway**. Check your download against
[`SHA256SUMS.txt`](https://github.com/ARK7100/SnapTunnel/releases/download/v1.0.0/SHA256SUMS.txt). On Linux, use
`snaptunnel-linux-<arch>` and `relay-linux-<arch>` from [Releases](https://github.com/ARK7100/SnapTunnel/releases/latest),
in the same folder.

## Four ways to run it

You do **not** need a cloud account to use Snap Tunnel. Pick the option that fits:

| | Option | You need | Who can open your URL |
| --- | --- | --- | --- |
| 1 | **Local Wi-Fi mode** | nothing: no account, no server | phones and laptops on your network (or just you, with **This PC**) |
| 2 | **Join a shared relay** | a pairing link from a friend or teammate who runs a relay | anyone on the internet |
| 3 | **Self-host with Docker** | any Linux VPS: Oracle Cloud Always Free (arm64, runs natively), DigitalOcean, Hetzner… | anyone, over `https://` on your domain |
| 4 | **One-click Azure** (optional) | an Azure subscription; Free or Student credits are enough | anyone, over `https://` on your domain |

- **Local Wi-Fi:** pick **Local Wi-Fi**, press **Start**, scan the QR code. Snap Tunnel starts a private relay itself,
  with a random per-run token that is never written to disk. Windows may ask once to allow it through the firewall.
- **Shared relay:** open **Remote relay**, paste the `mytunnel://…` pairing link, press **Apply**, then **Start**.
  Tick **Remember this relay** to keep it for next time; **Forget** removes it and **Reset to local** goes back.
- **Docker** and **Azure** give you your own relay: see the next section.

## Set up your own relay server

Want your own permanent `https://<name>.yourname.duckdns.org` addresses? It takes three steps:

1. **Deploy the relay.** Either click **Deploy to Azure** below, or run the Docker Compose stack on any Linux VPS
   ([`docs/deploy-docker.md`](docs/deploy-docker.md)). The Azure template opens ports 80, 443 and 9000 for you; on a
   VPS, open them in its firewall.

   [![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FARK7100%2FSnapTunnel%2Fmain%2Fdeploy%2Fazure%2Fazuredeploy.json)

2. **Point a DuckDNS domain at the VM.** Create a free subdomain at [duckdns.org](https://www.duckdns.org/), set its
   IP to your VM's public IP and copy your DuckDNS token (never commit or share it). Give the domain and token to the
   Azure form or to the Docker `.env`; Caddy then gets a wildcard certificate for `*.yourname.duckdns.org`.
3. **Pair Snap Tunnel with it.** Copy the pairing link from the relay (the Azure `pairingLink` output, or
   `docker compose logs relay | grep 'mytunnel://'`), paste it into **Remote relay → Pairing link → Apply**, and
   press **Start**. Share that link only with people you trust: it contains the relay token.

Full walkthroughs, including Azure for Students notes, cost tips and troubleshooting:
[`docs/deploy-azure.md`](docs/deploy-azure.md) and [`docs/deploy-docker.md`](docs/deploy-docker.md). Token rotation
and firewall rules: [`docs/operations.md`](docs/operations.md).

## Architecture

<p align="center">
  <img src="docs/images/architecture.svg" alt="Snap Tunnel architecture: the Snap Tunnel client on your PC dials out over an encrypted TLS 1.3 control channel on port 9000 to a self-hosted relay; Caddy on the relay server serves wildcard HTTPS with a DuckDNS certificate to the public browser" width="100%">
</p>

1. The client opens **one outbound TLS 1.3 connection** to the relay and registers a subdomain.
2. Caddy terminates HTTPS with a wildcard certificate and forwards plain HTTP to the relay on loopback.
3. The relay maps `demo.yourname.duckdns.org` to the tunnel named `demo` and opens a new stream inside the
   multiplexed connection (`protocol/`). The client forwards that stream to your app.

More detail, including the wire protocol and design trade-offs, is in [`docs/architecture.md`](docs/architecture.md).

## Security and configuration

- **TLS pinning.** The control channel accepts TLS 1.3 only. The client pins the SHA-256 fingerprint of the relay's
  certificate from the pairing link, so a self-signed relay certificate is safe and no CA is trusted.
- **Pairing links** (`mytunnel://host:9000?token=…&fp=…&domain=…&scheme=https`) carry the relay token. Treat them like
  passwords.
- **Token rotation.** Generate a new token on the relay, restart it, and re-pair. Step-by-step commands, including
  DuckDNS token rotation and firewall rules, are in [`docs/operations.md`](docs/operations.md).
- **Saved relays** are opt-in, stored user-only (0600) in `%AppData%\snaptunnel\saved-relay.json`
  (`~/.config/snaptunnel/` on Linux) and written atomically. The API never returns the token.
- **Local API protection.** The Control Panel API rejects foreign `Host` headers (DNS rebinding) and cross-site
  requests (CSRF), so a web page you visit cannot drive it.
- **Logs** go to `%LocalAppData%\snaptunnel\snaptunnel.log` (`~/.cache/snaptunnel/` on Linux), rotated at 2 MiB. Tokens are never logged.

### Command line

```text
snaptunnel -pair "mytunnel://…"                       pair with a relay and open the Control Panel
snaptunnel -relay host:9000 -token … -cert-fp …       the same, flag by flag
snaptunnel -public-domain yourname.duckdns.org -public-scheme https
snaptunnel -ui 127.0.0.1:4040 -no-browser -auto-exit=false
```

On Windows, run it from a terminal to see its output there. Optional: `scripts/register-snaptunnel-uri.ps1` makes
pairing links clickable (per user, undo with `-Unregister`).

### Quitting

Click **Quit** in the Control Panel header. Closing the tab also exits Snap Tunnel after about 20 seconds, **unless a
tunnel is live**: then the browser asks before the tab closes, and the tunnel keeps serving until you reopen the
panel (run `snaptunnel.exe` again) and press **Stop** or **Quit**.

## Development

```sh
gofmt -l .                       # must print nothing
go vet ./...
go test -race -count=1 ./...
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H=windowsgui" -o snaptunnel.exe ./cmd/client
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w"               -o relay.exe      ./cmd/relay
```

`web/index.html` is embedded into the client with `//go:embed`, so rebuild after editing it. The Windows client's icon
and version info come from `cmd/client/rsrc_windows_amd64.syso` (Windows/amd64 builds only); to change them, see
[`cmd/client/winres/README.md`](cmd/client/winres/README.md). Pushing a `v*` tag runs
[`release.yml`](.github/workflows/release.yml): tests, template checks, cross-compiled binaries, `SHA256SUMS.txt`, and
a `ghcr.io` relay image.

**Forking?** Replace `ARK7100/SnapTunnel` (and the URL-encoded `ARK7100%2FSnapTunnel`) in this README,
`docs/deploy-azure.md`, `docs/deploy-docker.md`, `docs/operations.md`, `deploy/azure/main.bicep` and
`deploy/azure/azuredeploy.json`. Keep the fork public, then push a `v*` tag so the VM can download the relay binary.

## License

[MIT](LICENSE)

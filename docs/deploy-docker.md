# Self-host a Snap Tunnel relay with Docker and automatic HTTPS

The files in [`deploy/`](../deploy/) turn any small VPS into your own tunnel service, so a site on your PC is
reachable at `https://<name>.your-domain` with a real certificate, with no third-party
tunnel provider in between.

```
 visitor ──HTTPS──▶ Caddy (80/443, wildcard certificate) ──HTTP, internal only──▶ relay :8080
                                                                                   ▲
 your PC: Snap Tunnel ────────────── TLS 1.3, pinned certificate + token ──▶ relay :9000
```

* **Caddy** terminates HTTPS and renews certificates by itself.
* **The relay** routes by hostname (`demo.yourname.duckdns.org` → the tunnel named `demo`).
* **Your PC** dials *out* to the relay's control port, so it needs no open port and no router setup.

Nothing in this folder contains a secret. Everything private lives in `deploy/.env`, which you create.

## What you need

* A VPS with Docker and the Compose plugin (any 1 vCPU / 512 MB machine is enough).
  The image is built from source on the VPS, so arm64 machines such as Oracle Cloud's Always Free Ampere VMs
  run it natively, as do x64 droplets on DigitalOcean, Hetzner and others.
* A domain whose **wildcard** (`*.yourname.duckdns.org`, or `*.example.org`) points at the VPS's IP address.
  For a free DuckDNS name: create `yourname` at duckdns.org, set its IP to the VPS, and copy your DuckDNS token.
* Ports **80, 443 and 9000** open in the VPS firewall. (**Not 8080**, see "Security notes".)
  On Oracle Cloud, open them both in the VCN security list and in the instance's own firewall: Oracle's Ubuntu
  images ship with `iptables` rules that drop new inbound connections.

## One-command setup (DuckDNS, wildcard certificate)

```sh
git clone https://github.com/ARK7100/SnapTunnel.git snaptunnel && cd snaptunnel/deploy
cp .env.example .env
$EDITOR .env          # set DOMAIN, DUCKDNS_API_TOKEN and MYTUNNEL_TOKEN (openssl rand -hex 24)
docker compose --profile wildcard up -d --build   # or set COMPOSE_PROFILES=wildcard in .env
docker compose logs relay | grep 'mytunnel://'
```

The last command prints the **pairing link**, for example

```
mytunnel://yourname.duckdns.org:9000?token=…&fp=…&domain=yourname.duckdns.org&scheme=https
```

On first start a one-shot `certgen` container creates a long-lived (10 year) ECDSA **P-256** certificate
for the control channel and stores it in the `relay-certs` volume. Because it is persistent, the
fingerprint in the link **does not change** when the relay restarts or the VPS reboots, so a link you
shared once keeps working. (Without `-cert-file` the relay would make a fresh certificate on every start
and every client pin would break.)

## Using it from a PC

Share the pairing link with whoever may publish sites through your relay. It contains the token, so treat
it like a password.

* **UI:** open Snap Tunnel, paste the link into the *Pairing link* box, press **Apply**, choose a folder, file
  or port, and press Start. The public address shown is the real `https://…` URL; the QR button next to it
  gives a code for a phone.
* **Command line:** `snaptunnel -pair "mytunnel://…"`, then Start in the UI.
  `-public-domain` and `-public-scheme` override what the link or the relay says.

Snap Tunnel never writes the token to disk unless you tick **Remember this relay**.

## Why the DuckDNS certificate is wildcard-only

DuckDNS stores **one** TXT record per domain. A certificate for `yourname.duckdns.org` *and*
`*.yourname.duckdns.org` needs two different values at `_acme-challenge.yourname.duckdns.org` at once, so the two
DNS-01 challenges overwrite each other and one fails. `Caddyfile.duckdns` therefore requests only
`*.{$DOMAIN}`; every tunnel is a subdomain, so nothing is lost. The plugin line is exactly
`tls { dns duckdns {env.DUCKDNS_API_TOKEN}  resolvers 8.8.8.8 8.8.4.4 }`.

## Choosing a mode (profiles)

| `COMPOSE_PROFILES` | Public URLs | Needs |
| --- | --- | --- |
| *(empty)* "MODE B" | `http://<name>.<VPS-IP>.nip.io:8080`, plain HTTP, no domain, no Caddy | uncomment the `8080:8080` port line in `docker-compose.yml`, open that port |
| `wildcard` | `https://<name>.<DOMAIN>`, wildcard certificate via DuckDNS DNS-01 | `DOMAIN`, `DUCKDNS_API_TOKEN` |
| `cloudflare` | same, via Cloudflare DNS-01 (`Caddyfile.cloudflare`, built with `DNS_PLUGIN=github.com/caddy-dns/cloudflare`, already set in the compose file) | `DOMAIN` on Cloudflare, `CLOUDFLARE_API_TOKEN` |
| `http01` | `https://<name>.<DOMAIN>` per explicitly listed name (`Caddyfile.vps`), no wildcard | stock Caddy, names edited in the file |

For any other DNS provider, swap the plugin with `DNS_PLUGIN` in `Dockerfile.caddy` and copy a wildcard-only Caddyfile.

Caddy keeps its certificates and account in the persistent volumes `caddy-data` (`/data`) and `caddy-config`
(`/config`); do not delete them, or Caddy asks Let's Encrypt for new certificates and can hit rate limits.

## Variant: no Docker (bare metal)

1. Build the relay: `go build -o relay ./cmd/relay`.
2. Run it bound to loopback so only the local Caddy can reach the HTTP edge:

   ```sh
   MYTUNNEL_TOKEN=… ./relay -tunnel-addr :9000 -http-addr 127.0.0.1:8080 -tcp-addr 127.0.0.1:8081 \
        -public-domain example.org -trust-proxy -cert-file relay.crt -key-file relay.key
   ```
3. Use `Caddyfile.vps` with the upstream changed to `127.0.0.1:8080`.

Create the persistent certificate once with
`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout relay.key -out relay.crt -days 3650 -subj "/CN=snaptunnel-relay"`.
(`entrypoint.sh` does the same inside Docker, only when no certificate exists, and never prints a secret.)

For a ready-made installer for an Azure VM, see [`deploy-azure.md`](deploy-azure.md).

## Settings (`.env`)

| Variable | Meaning |
| --- | --- |
| `DOMAIN` | Base domain. Becomes the relay's `-public-domain`. |
| `MYTUNNEL_TOKEN` | Shared secret clients present. Required. |
| `COMPOSE_PROFILES` | `wildcard` (DuckDNS), `cloudflare`, `http01`, or empty for HTTP-only MODE B. |
| `DUCKDNS_API_TOKEN` | DuckDNS token (`wildcard` profile). |
| `CLOUDFLARE_API_TOKEN` | Cloudflare token with *Zone:DNS:Edit* (`cloudflare` profile). |
| `TRUST_PROXY` | `1` (default): believe `X-Forwarded-For` from Caddy. Set `0` only without a reverse proxy. |
| `BASIC_AUTH` | Optional `user:pass` required on every public site (relay `-basic-auth`). |
| `RATE_LIMIT` | Public requests per second per visitor IP; `0` turns it off. |

## Security notes

* **Never publish port 8080.** The relay runs with `-trust-proxy`, which believes `X-Forwarded-For` from
  loopback and private addresses only. Inside Docker, 8080 is `expose`d to Caddy and not mapped to the host,
  so only Caddy can send those headers; Caddy *sets* the header instead of appending to what the visitor
  sent, so visitors cannot pick their own rate-limit identity. If you add `8080:8080` to the compose file,
  you remove that protection.
* Port 9000 is safe to expose: TLS 1.3, certificate pinning and the token are all required to register a tunnel.
* The token appears in the relay's start-up log (that is how you read the pairing link). Keep `docker compose logs` private.
* Back up the `relay-certs` volume if you want the same fingerprint after rebuilding the VPS; otherwise
  delete it to rotate the certificate and re-share the new link.
* `.env` holds the relay token and the DNS-provider key. It is git-ignored and excluded from the image build context; do not commit it.
* The token reaches the relay through the `MYTUNNEL_TOKEN` environment variable (not a `-token` argument), so it does not show up in `ps`.
* The builder image is `golang:1.22-alpine` (`GO_IMAGE` build argument): bump it to the newest patched Go release when rebuilding; the module itself stays `go 1.22` and needs nothing newer.

## Troubleshooting

* *Browser shows a certificate warning right after the first start:* Caddy is still obtaining the wildcard
  certificate; `docker compose logs caddy-wildcard` shows progress (DNS-01 can take a minute).
* *Caddy exits with "unknown directive dns":* the image was built without the DNS plugin; rebuild with `docker compose build --no-cache caddy-wildcard`.
* *"unknown tunnel" page:* the name is not registered; check that Snap Tunnel shows Connected and that the name matches.
* *Client says "fingerprint mismatch":* the pinned fingerprint is not the relay's; paste a fresh link from the relay log.
* *Everyone appears to have the same IP in the logs:* `-trust-proxy` is off, or the request did not come through Caddy.

## Design note: why Caddy terminates TLS, and how that differs from SNI end-to-end TLS

In this setup the browser's TLS session ends at **Caddy**. Caddy holds the wildcard certificate, decrypts the
request, and hands plain HTTP to the relay over the private Docker network, adding `X-Forwarded-For` and
`X-Forwarded-Proto`. That makes certificates, renewal, HTTP/2 and per-visitor rate limiting simple, at the cost
that the *relay operator's* machine sees the traffic in clear text (you are the operator, so you trust it).

The alternative is **SNI-based end-to-end TLS**: the relay reads only the unencrypted server name (SNI) in the TLS
ClientHello, picks the matching tunnel, and copies the still-encrypted bytes to the user's PC, where the *PC*
holds the certificate and terminates TLS. Then even the relay cannot read the traffic, which is a stronger
privacy property, but every PC must obtain and renew its own certificate, the relay can no longer see HTTP
(no `Host` routing for plain requests, no per-IP request limiting or `X-Forwarded-*`), and wildcard certificates
cannot be shared safely. Snap Tunnel uses the first model so the relay can route, limit and
authenticate; the pinned TLS 1.3 control channel still protects the tunnel between the relay and your PC.

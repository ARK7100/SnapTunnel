#!/usr/bin/env bash
# install-relay.sh - install (or upgrade) a personal Snap Tunnel relay on an Ubuntu/Debian VM.
#
# Two modes, chosen by DOMAIN:
#
#   DOMAIN blank   zero-domain mode. The relay listens directly on :8080 (HTTP edge)
#                  and :9000 (control, TLS 1.3). Public URLs look like
#                  http://<name>.<VM-public-IP>.nip.io:8080  (plain HTTP, no certificate, no DNS).
#
#   DOMAIN set     HTTPS mode (DuckDNS). DOMAIN is e.g. yourname.duckdns.org and DUCKDNS_API_TOKEN
#                  is your DuckDNS token. Caddy (with the caddy-dns/duckdns plugin) obtains ONE
#                  wildcard certificate for *.DOMAIN by DNS-01 and proxies to the relay, whose HTTP
#                  edge then listens on 127.0.0.1:8080 only. URLs: https://<name>.DOMAIN
#
# Safe to run again: the TLS certificate and the auth token are created once and never replaced;
# the relay binary, unit files and Caddyfile are refreshed; services are restarted when needed.
#
# Parameters (environment variables, or the flags below; the DuckDNS token is environment-only so it
# never shows up in `ps`):
#   DOMAIN             optional  base domain, e.g. yourname.duckdns.org      (--domain)
#   DUCKDNS_API_TOKEN  optional  required when DOMAIN is set
#   RELEASE_BASE_URL   required  where the Linux relay binary lives, e.g.
#                                https://github.com/<OWNER>/<REPO>/releases/latest/download  (--release-base-url)
#                                expects relay-linux-amd64 / relay-linux-arm64 and, if present,
#                                SHA256SUMS.txt for an integrity check (set REQUIRE_CHECKSUM=1 to insist)
#   TCP_PORT           optional  port of the dormant raw TCP edge, bound to 127.0.0.1 only (default 8081)
#   RATE_LIMIT         optional  public requests/second per client IP, default 100 (--rate-limit)
#   CADDY_BINARY_URL   optional  HTTPS mode: URL of a Caddy binary that already contains the duckdns
#                                plugin (skips the Caddy download API; see the xcaddy fallback below)
#   PUBLIC_IP          optional  override the detected public IPv4
#
# Last lines of output (captured by the Azure CustomScript extension):
#   PAIR_LINK=...   PUBLIC_URL_PATTERN=...   CERT_FP=...
set -euo pipefail

DOMAIN="${DOMAIN:-}"
DUCKDNS_API_TOKEN="${DUCKDNS_API_TOKEN:-}"
RELEASE_BASE_URL="${RELEASE_BASE_URL:-}"
TCP_PORT="${TCP_PORT:-8081}"
RATE_LIMIT="${RATE_LIMIT:-100}"
CADDY_BINARY_URL="${CADDY_BINARY_URL:-}"
PUBLIC_IP="${PUBLIC_IP:-}"
REQUIRE_CHECKSUM="${REQUIRE_CHECKSUM:-0}"

ETC_DIR=/etc/mytunnel
BIN=/usr/local/bin/mytunnel-relay
UNIT=/etc/systemd/system/mytunnel-relay.service
SVC_USER=mytunnel
CADDY_BIN=/usr/local/bin/caddy
CADDY_DIR=/etc/caddy
LOG=/var/log/mytunnel-install.log

log() { printf '[install-relay] %s\n' "$*"; }
die() { printf '[install-relay] ERROR: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:?--domain needs a value}"; shift 2 ;;
    --release-base-url) RELEASE_BASE_URL="${2:?--release-base-url needs a value}"; shift 2 ;;
    --tcp-port) TCP_PORT="${2:?--tcp-port needs a value}"; shift 2 ;;
    --rate-limit) RATE_LIMIT="${2:?--rate-limit needs a value}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done

# ------------------------------------------------------------------ checks
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || die "run as root (sudo bash install-relay.sh)"
  exec sudo -E bash "$0" "$@"
fi
umask 077
: >>"$LOG"; chmod 0600 "$LOG"
if [ -z "${SNAPTUNNEL_INSTALL_LOGGING:-}" ]; then
  # run again with the output also appended to $LOG (root-only: it contains the pairing link)
  SNAPTUNNEL_INSTALL_LOGGING=1; export SNAPTUNNEL_INSTALL_LOGGING
  bash "$0" "$@" 2>&1 | tee -a "$LOG"
  exit $?   # with pipefail: the script's own exit status
fi

[ -n "$RELEASE_BASE_URL" ] || die "RELEASE_BASE_URL is required (e.g. https://github.com/<OWNER>/<REPO>/releases/latest/download)"
RELEASE_BASE_URL="${RELEASE_BASE_URL%/}"
case "$RELEASE_BASE_URL" in
  https://*|http://127.0.0.1*|http://localhost*) ;;
  *) die "RELEASE_BASE_URL must start with https://" ;;
esac
case "$RELEASE_BASE_URL" in
  *'<'*|*'>'*) die "RELEASE_BASE_URL still contains an <OWNER>/<REPO> placeholder: put your GitHub repository there" ;;
esac
case "$TCP_PORT" in ''|*[!0-9]*) die "TCP_PORT must be a number" ;; esac
[ "$TCP_PORT" -ge 1 ] && [ "$TCP_PORT" -le 65535 ] || die "TCP_PORT must be 1-65535"
[ "$TCP_PORT" -ne 9000 ] && [ "$TCP_PORT" -ne 8080 ] || die "TCP_PORT must differ from 9000 and 8080"
case "$RATE_LIMIT" in ''|*[!0-9.]*) die "RATE_LIMIT must be a number (0 = off)" ;; esac

HTTPS_MODE=0
if [ -n "$DOMAIN" ]; then
  HTTPS_MODE=1
  DOMAIN="$(printf '%s' "$DOMAIN" | tr 'A-Z' 'a-z' | sed -e 's#^https\?://##' -e 's#^\*\.##' -e 's#/*$##')"
  printf '%s' "$DOMAIN" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' \
    || die "DOMAIN '$DOMAIN' is not a valid DNS name (example: yourname.duckdns.org)"
  if [ -z "$DUCKDNS_API_TOKEN" ] && [ -r "$CADDY_DIR/caddy.env" ]; then
    # re-run without the secret: keep the one stored by the previous run
    DUCKDNS_API_TOKEN="$(sed -n 's/^DUCKDNS_API_TOKEN=//p' "$CADDY_DIR/caddy.env" | head -n1)"
  fi
  [ -n "$DUCKDNS_API_TOKEN" ] || die "HTTPS mode needs DUCKDNS_API_TOKEN (your DuckDNS token)"
  printf '%s' "$DUCKDNS_API_TOKEN" | grep -Eq '^[A-Za-z0-9._-]+$' || die "DUCKDNS_API_TOKEN contains unexpected characters"
fi

case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) die "unsupported CPU architecture: $(uname -m)" ;;
esac

# ------------------------------------------------------------------ packages
need_pkgs=""
for c in curl openssl; do command -v "$c" >/dev/null 2>&1 || need_pkgs="$need_pkgs $c"; done
if [ ! -d /etc/ssl/certs ] || [ -z "$(ls -A /etc/ssl/certs 2>/dev/null)" ]; then need_pkgs="$need_pkgs ca-certificates"; fi
if [ -n "$need_pkgs" ]; then
  command -v apt-get >/dev/null 2>&1 || die "missing$need_pkgs and no apt-get to install them"
  log "installing$need_pkgs"
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 update -qq
  # shellcheck disable=SC2086  # the names are a fixed, space-separated list
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq $need_pkgs
fi

fetch() { curl -fsSL --retry 5 --retry-delay 3 --retry-connrefused --connect-timeout 15 "$@"; }

# ------------------------------------------------------------------ relay binary
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
asset="relay-linux-$ARCH"
log "downloading $asset from $RELEASE_BASE_URL"
fetch -o "$tmp/$asset" "$RELEASE_BASE_URL/$asset" || die "could not download $RELEASE_BASE_URL/$asset"
if fetch -o "$tmp/SHA256SUMS.txt" "$RELEASE_BASE_URL/SHA256SUMS.txt" 2>/dev/null; then
  want="$(awk -v f="$asset" '($2==f || $2=="*" f){print $1; exit}' "$tmp/SHA256SUMS.txt")"
  if [ -n "$want" ]; then
    got="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
    [ "$want" = "$got" ] || die "SHA-256 mismatch for $asset (expected $want, got $got)"
    log "SHA-256 verified"
  elif [ "$REQUIRE_CHECKSUM" = 1 ]; then die "SHA256SUMS.txt has no entry for $asset"
  else log "WARNING: SHA256SUMS.txt has no entry for $asset; not verified"; fi
elif [ "$REQUIRE_CHECKSUM" = 1 ]; then die "could not download SHA256SUMS.txt"
else log "WARNING: no SHA256SUMS.txt at the release URL; binary not verified"; fi
chmod 0755 "$tmp/$asset"
"$tmp/$asset" -h >/dev/null 2>&1 || [ $? -eq 2 ] || die "the downloaded relay does not run on this machine"

RESTART_RELAY=0
if ! cmp -s "$tmp/$asset" "$BIN" 2>/dev/null; then
  install -m 0755 "$tmp/$asset" "$BIN.new" && mv -f "$BIN.new" "$BIN"
  RESTART_RELAY=1
  log "installed $BIN"
fi

# ------------------------------------------------------------------ user, certificate, token
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$SVC_USER"
install -d -m 0750 -o root -g "$SVC_USER" "$ETC_DIR"

# Persistent P-256 control certificate: created ONCE, never overwritten (the fingerprint inside the
# pairing link must survive re-runs, restarts and reboots).
if [ ! -s "$ETC_DIR/cert.pem" ] || [ ! -s "$ETC_DIR/key.pem" ]; then
  if [ -e "$ETC_DIR/cert.pem" ] || [ -e "$ETC_DIR/key.pem" ]; then
    die "$ETC_DIR holds only one of cert.pem / key.pem: refusing to overwrite it (remove both to generate a new pair)"
  fi
  log "generating the relay's P-256 certificate"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=snaptunnel-relay" -keyout "$tmp/key.pem" -out "$tmp/cert.pem" >/dev/null 2>&1
  install -m 0640 -o root -g "$SVC_USER" "$tmp/key.pem" "$ETC_DIR/key.pem"
  install -m 0644 -o root -g "$SVC_USER" "$tmp/cert.pem" "$ETC_DIR/cert.pem"
  RESTART_RELAY=1
fi
chmod 0640 "$ETC_DIR/key.pem"; chown root:"$SVC_USER" "$ETC_DIR/key.pem" "$ETC_DIR/cert.pem"

# Random 32-hex auth token: created ONCE. relay.env is read by systemd (as root) only.
TOKEN=""
if [ -r "$ETC_DIR/relay.env" ]; then
  TOKEN="$(sed -n 's/^MYTUNNEL_TOKEN=//p' "$ETC_DIR/relay.env" | head -n1)"
fi
if ! printf '%s' "$TOKEN" | grep -Eq '^[0-9a-f]{32}$'; then
  TOKEN="$(openssl rand -hex 16)"
  ( umask 077; printf 'MYTUNNEL_TOKEN=%s\n' "$TOKEN" >"$ETC_DIR/relay.env.new" )
  mv -f "$ETC_DIR/relay.env.new" "$ETC_DIR/relay.env"
  RESTART_RELAY=1
  log "generated a new auth token"
fi
chmod 0600 "$ETC_DIR/relay.env"; chown root:root "$ETC_DIR/relay.env"

CERT_FP="$(openssl x509 -in "$ETC_DIR/cert.pem" -noout -fingerprint -sha256 | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f')"
printf '%s' "$CERT_FP" | grep -Eq '^[0-9a-f]{64}$' || die "could not compute the certificate fingerprint"

# ------------------------------------------------------------------ relay service
if [ "$HTTPS_MODE" = 1 ]; then
  FLAGS="-tunnel-addr :9000 -http-addr 127.0.0.1:8080 -tcp-addr 127.0.0.1:$TCP_PORT -rate-limit $RATE_LIMIT -public-domain $DOMAIN -public-scheme https -trust-proxy"
else
  FLAGS="-tunnel-addr :9000 -http-addr :8080 -tcp-addr 127.0.0.1:$TCP_PORT -rate-limit $RATE_LIMIT"
fi
FLAGS="$FLAGS -cert-file $ETC_DIR/cert.pem -key-file $ETC_DIR/key.pem"

cat >"$tmp/relay.service" <<UNIT
[Unit]
Description=Snap Tunnel relay (public edge for tunnels)
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_USER
EnvironmentFile=$ETC_DIR/relay.env
ExecStart=$BIN $FLAGS
Restart=always
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
UNIT
if ! cmp -s "$tmp/relay.service" "$UNIT" 2>/dev/null; then
  install -m 0644 "$tmp/relay.service" "$UNIT"
  RESTART_RELAY=1
fi
systemctl daemon-reload
systemctl enable mytunnel-relay.service >/dev/null 2>&1 || true
if [ "$RESTART_RELAY" = 1 ] || ! systemctl is-active --quiet mytunnel-relay.service; then
  systemctl restart mytunnel-relay.service
fi
for _ in $(seq 1 30); do
  if (exec 3<>/dev/tcp/127.0.0.1/9000) 2>/dev/null; then break; fi
  sleep 1
done
(exec 3<>/dev/tcp/127.0.0.1/9000) 2>/dev/null || die "the relay did not open :9000 (journalctl -u mytunnel-relay)"

# ------------------------------------------------------------------ public IP
detect_ip() {
  local ip
  if [ -n "$PUBLIC_IP" ]; then printf '%s' "$PUBLIC_IP"; return; fi
  for url in \
    'http://169.254.169.254/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text'; do
    ip="$(curl -fsS --max-time 5 -H 'Metadata: true' "$url" 2>/dev/null || true)"
    if printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then printf '%s' "$ip"; return; fi
  done
  for url in https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip; do
    ip="$(curl -4 -fsS --max-time 8 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
    if printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then printf '%s' "$ip"; return; fi
  done
}
PUBLIC_IP="$(detect_ip || true)"
if ! printf '%s' "$PUBLIC_IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
  [ "$HTTPS_MODE" = 1 ] || log "WARNING: could not detect this VM's public IPv4; replace <PUBLIC_IP> below yourself"
  PUBLIC_IP="<PUBLIC_IP>"
fi

# ------------------------------------------------------------------ HTTPS mode: Caddy + DuckDNS
if [ "$HTTPS_MODE" = 1 ]; then
  # Point the DuckDNS name at this VM (best effort): <label>.duckdns.org, wildcard included.
  label="${DOMAIN%.duckdns.org}"
  if [ "$label" != "$DOMAIN" ] && ! printf '%s' "$label" | grep -q '\.' && [ "$PUBLIC_IP" != "<PUBLIC_IP>" ]; then
    # the token goes in through curl's stdin config, never on a command line
    res="$(printf 'url = "https://www.duckdns.org/update?domains=%s&token=%s&ip=%s"\n' "$label" "$DUCKDNS_API_TOKEN" "$PUBLIC_IP" \
           | curl -fsS --max-time 20 -K - 2>/dev/null || true)"
    case "$res" in OK*) log "DuckDNS: $DOMAIN now points at $PUBLIC_IP" ;; *) log "WARNING: DuckDNS update answered '${res:-nothing}'; set the IP of $label to $PUBLIC_IP at duckdns.org" ;; esac
  else
    log "NOTE: make sure *.$DOMAIN resolves to $PUBLIC_IP"
  fi

  id caddy >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/caddy --shell /usr/sbin/nologin caddy
  install -d -m 0755 "$CADDY_DIR"
  install -d -m 0700 -o caddy -g caddy /var/lib/caddy      # certificates + ACME account: persistent across restarts

  # Caddy needs the caddy-dns/duckdns module, which the stock release lacks. Order: an existing caddy
  # that lists the module -> CADDY_BINARY_URL -> Caddy's download API (builds it on demand) -> xcaddy.
  if ! { [ -x "$CADDY_BIN" ] && "$CADDY_BIN" list-modules 2>/dev/null | grep -q 'dns.providers.duckdns'; }; then
    ok=0
    if [ -n "$CADDY_BINARY_URL" ]; then
      log "downloading Caddy from CADDY_BINARY_URL"
      fetch -o "$tmp/caddy" "$CADDY_BINARY_URL" && ok=1
    else
      log "downloading Caddy with the duckdns plugin from the Caddy download API"
      fetch -o "$tmp/caddy" "https://caddyserver.com/api/download?os=linux&arch=$ARCH&p=github.com/caddy-dns/duckdns" && ok=1
    fi
    if [ "$ok" = 0 ] && command -v xcaddy >/dev/null 2>&1; then
      log "download failed; building Caddy with xcaddy"
      xcaddy build --with github.com/caddy-dns/duckdns --output "$tmp/caddy" && ok=1
    fi
    [ "$ok" = 1 ] || die "could not get a Caddy binary with the duckdns plugin. Build one anywhere with:
    xcaddy build --with github.com/caddy-dns/duckdns        (https://github.com/caddyserver/xcaddy)
  host it, and re-run with CADDY_BINARY_URL=<url> (or install it as $CADDY_BIN)"
    chmod 0755 "$tmp/caddy"
    "$tmp/caddy" list-modules 2>/dev/null | grep -q 'dns.providers.duckdns' || die "the Caddy binary has no dns.providers.duckdns module"
    install -m 0755 "$tmp/caddy" "$CADDY_BIN.new" && mv -f "$CADDY_BIN.new" "$CADDY_BIN"
    setcap cap_net_bind_service=+ep "$CADDY_BIN" 2>/dev/null || true
    RESTART_CADDY=1
  fi
  RESTART_CADDY="${RESTART_CADDY:-0}"

  # Wildcard ONLY. DuckDNS stores a single TXT value per domain, so a certificate for both DOMAIN and
  # *.DOMAIN would have its two _acme-challenge records overwrite each other.
  cat >"$tmp/Caddyfile" <<'CADDYFILE'
# Managed by install-relay.sh. DOMAIN and DUCKDNS_API_TOKEN come from /etc/caddy/caddy.env.
*.{$DOMAIN} {
	tls {
		dns duckdns {env.DUCKDNS_API_TOKEN}
		resolvers 8.8.8.8 8.8.4.4
	}

	# Host is preserved (the relay routes on it); the forwarding headers are SET so visitors cannot forge them.
	reverse_proxy 127.0.0.1:8080 {
		header_up Host {host}
		header_up X-Forwarded-For {remote_host}
		header_up X-Forwarded-Proto {scheme}
	}
}
CADDYFILE
  ( umask 077; printf 'DOMAIN=%s\nDUCKDNS_API_TOKEN=%s\n' "$DOMAIN" "$DUCKDNS_API_TOKEN" >"$tmp/caddy.env" )
  for f in Caddyfile caddy.env; do
    if ! cmp -s "$tmp/$f" "$CADDY_DIR/$f" 2>/dev/null; then
      install -m 0600 "$tmp/$f" "$CADDY_DIR/$f"; RESTART_CADDY=1
    fi
  done
  chmod 0644 "$CADDY_DIR/Caddyfile"
  ( set -a; . "$CADDY_DIR/caddy.env"; set +a; "$CADDY_BIN" validate --config "$CADDY_DIR/Caddyfile" --adapter caddyfile >/dev/null 2>&1 ) \
    || die "the generated Caddyfile does not validate (run: set -a; . $CADDY_DIR/caddy.env; set +a; $CADDY_BIN validate --config $CADDY_DIR/Caddyfile --adapter caddyfile)"

  cat >"$tmp/caddy.service" <<UNIT
[Unit]
Description=Caddy (HTTPS for Snap Tunnel)
After=network-online.target mytunnel-relay.service
Wants=network-online.target

[Service]
User=caddy
Group=caddy
Environment=HOME=/var/lib/caddy
EnvironmentFile=$CADDY_DIR/caddy.env
ExecStart=$CADDY_BIN run --config $CADDY_DIR/Caddyfile --adapter caddyfile
ExecReload=$CADDY_BIN reload --config $CADDY_DIR/Caddyfile --adapter caddyfile
Restart=always
RestartSec=2
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
UNIT
  if ! cmp -s "$tmp/caddy.service" /etc/systemd/system/caddy.service 2>/dev/null; then
    install -m 0644 "$tmp/caddy.service" /etc/systemd/system/caddy.service; RESTART_CADDY=1
  fi
  systemctl daemon-reload
  systemctl enable caddy.service >/dev/null 2>&1 || true
  if [ "$RESTART_CADDY" = 1 ] || ! systemctl is-active --quiet caddy.service; then
    systemctl restart caddy.service
  fi
else
  # zero-domain mode: no Caddy. A previous HTTPS install is switched off, not deleted.
  if [ -f /etc/systemd/system/caddy.service ]; then
    systemctl disable --now caddy.service >/dev/null 2>&1 || true
    log "Caddy stopped (zero-domain mode)"
  fi
fi

# ------------------------------------------------------------------ result
if [ "$HTTPS_MODE" = 1 ]; then
  PAIR_LINK="mytunnel://$DOMAIN:9000?token=$TOKEN&fp=$CERT_FP&domain=$DOMAIN&scheme=https"
  PUBLIC_URL_PATTERN="https://<subdomain>.$DOMAIN"
else
  PAIR_LINK="mytunnel://$PUBLIC_IP:9000?token=$TOKEN&fp=$CERT_FP"
  PUBLIC_URL_PATTERN="http://<subdomain>.$PUBLIC_IP.nip.io:8080"
fi
( umask 077; printf 'PAIR_LINK=%s\nPUBLIC_URL_PATTERN=%s\nCERT_FP=%s\n' "$PAIR_LINK" "$PUBLIC_URL_PATTERN" "$CERT_FP" >"$ETC_DIR/pairing.txt" )
chmod 0600 "$ETC_DIR/pairing.txt"

echo "===== SNAP TUNNEL RELAY READY ====="
echo "PAIR_LINK=$PAIR_LINK"
echo "PUBLIC_URL_PATTERN=$PUBLIC_URL_PATTERN"
echo "CERT_FP=$CERT_FP"
# machine-readable copy for the Azure template (no newlines needed to parse it)
echo "@@PAIRLINK@@${PAIR_LINK}@@END@@"
echo "===== paste PAIR_LINK into Snap Tunnel (Pairing link > Apply); it is also in $ETC_DIR/pairing.txt (root only) ====="

#!/bin/sh
# rotate-secrets.sh - rotate a Snap Tunnel relay's secrets on the VM, in place.
#
#   * always: a new random relay token (/etc/mytunnel/relay.env), relay restarted, a new pairing link
#     written to /etc/mytunnel/pairing.txt (root only). Every old pairing link stops working.
#   * if DUCKDNS_API_TOKEN is set: Caddy's DuckDNS token (/etc/caddy/caddy.env) is replaced, checked
#     against duckdns.org, and Caddy restarted.
#   * always: removes /tmp/install-relay.sh and empties the install log (it holds the OLD pairing link).
#
# It prints no secret: read the new link afterwards with
#   az vm run-command invoke -g <rg> -n <vm> --command-id RunShellScript --scripts "cat /etc/mytunnel/pairing.txt"
#
# Meant to run through the VM's CustomScript extension with the DuckDNS token inside the encrypted
# protectedSettings (see docs/operations.md), or as root on the VM:  sudo DUCKDNS_API_TOKEN=... sh rotate-secrets.sh
# POSIX sh: the CustomScript extension runs it with /bin/sh.
set -eu
umask 077

ETC_DIR=/etc/mytunnel
CADDY_ENV=/etc/caddy/caddy.env
RELAY_UNIT=mytunnel-relay.service
DUCKDNS_API_TOKEN="${DUCKDNS_API_TOKEN:-}"

log() { printf '[rotate] %s\n' "$*"; }
die() { printf '[rotate] ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root"
[ -s "$ETC_DIR/cert.pem" ] || die "$ETC_DIR/cert.pem not found: is the relay installed here?"
command -v openssl >/dev/null 2>&1 || die "openssl is required"

# ---------------------------------------------------------------- relay token
TOKEN="$(openssl rand -hex 16)"
printf 'MYTUNNEL_TOKEN=%s\n' "$TOKEN" >"$ETC_DIR/relay.env.new"
chmod 0600 "$ETC_DIR/relay.env.new"
chown root:root "$ETC_DIR/relay.env.new"
mv -f "$ETC_DIR/relay.env.new" "$ETC_DIR/relay.env"
systemctl restart "$RELAY_UNIT"
log "relay token rotated, $RELAY_UNIT restarted"

# ---------------------------------------------------------------- DuckDNS token (HTTPS mode)
DOMAIN=""
if [ -r "$CADDY_ENV" ]; then
  DOMAIN="$(sed -n 's/^DOMAIN=//p' "$CADDY_ENV" | head -n1)"
fi
if [ -n "$DUCKDNS_API_TOKEN" ]; then
  [ -f "$CADDY_ENV" ] || die "$CADDY_ENV not found: put the new DuckDNS token where your Caddy reads it (systemctl cat caddy)"
  { grep -v '^DUCKDNS_API_TOKEN=' "$CADDY_ENV" || true; printf 'DUCKDNS_API_TOKEN=%s\n' "$DUCKDNS_API_TOKEN"; } >"$CADDY_ENV.new"
  chmod 0600 "$CADDY_ENV.new"
  mv -f "$CADDY_ENV.new" "$CADDY_ENV"
  label="${DOMAIN%.duckdns.org}"
  if [ -n "$DOMAIN" ] && [ "$label" != "$DOMAIN" ]; then
    # Check the new token by refreshing the record to this VM's IP. The token goes through curl's
    # stdin config, never onto a command line.
    res="$(printf 'url = "https://www.duckdns.org/update?domains=%s&token=%s"\n' "$label" "$DUCKDNS_API_TOKEN" \
           | curl -fsS --max-time 20 -K - 2>/dev/null || true)"
    case "$res" in
      OK*) log "DuckDNS accepted the new token" ;;
      *) log "WARNING: DuckDNS answered '${res:-nothing}': check the token and the domain name" ;;
    esac
  fi
  systemctl restart caddy.service
  log "Caddy restarted with the new DuckDNS token"
fi

# ---------------------------------------------------------------- new pairing link
CERT_FP="$(openssl x509 -in "$ETC_DIR/cert.pem" -noout -fingerprint -sha256 | sed -e 's/^.*=//' -e 's/://g' | tr 'A-F' 'a-f')"
if [ -n "$DOMAIN" ]; then
  PAIR_LINK="mytunnel://$DOMAIN:9000?token=$TOKEN&fp=$CERT_FP&domain=$DOMAIN&scheme=https"
  PATTERN="https://<subdomain>.$DOMAIN"
else
  IP="$(curl -fsS --max-time 5 -H 'Metadata: true' \
    'http://169.254.169.254/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text' 2>/dev/null || echo '<PUBLIC_IP>')"
  PAIR_LINK="mytunnel://$IP:9000?token=$TOKEN&fp=$CERT_FP"
  PATTERN="http://<subdomain>.$IP.nip.io:8080"
fi
printf 'PAIR_LINK=%s\nPUBLIC_URL_PATTERN=%s\nCERT_FP=%s\n' "$PAIR_LINK" "$PATTERN" "$CERT_FP" >"$ETC_DIR/pairing.txt"
chmod 0600 "$ETC_DIR/pairing.txt"
log "new pairing link written to $ETC_DIR/pairing.txt"

# ---------------------------------------------------------------- cleanup
rm -f /tmp/install-relay.sh
[ -f /var/log/mytunnel-install.log ] && : >/var/log/mytunnel-install.log
for unit in "$RELAY_UNIT" caddy.service; do
  if systemctl list-unit-files "$unit" >/dev/null 2>&1 && systemctl is-enabled --quiet "$unit" 2>/dev/null; then
    systemctl is-active --quiet "$unit" && log "$unit: active" || log "WARNING: $unit is not active (journalctl -u $unit)"
  fi
done
# The copy of this script that the CustomScript extension wrote to disk holds the DuckDNS token.
rm -f /var/lib/waagent/custom-script/download/*/script.sh
log "done"

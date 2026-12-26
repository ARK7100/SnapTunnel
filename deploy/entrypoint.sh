#!/bin/sh
# Builds the relay command line from environment variables so the compose file
# stays free of conditional flags.
#
# Secrets: MYTUNNEL_TOKEN and BASIC_AUTH are never echoed here and never put on
# the command line (the relay reads MYTUNNEL_TOKEN from its environment), so
# they do not show up in `ps` or `docker inspect` args. The relay itself prints
# the pairing link once at startup: that is how you read it (`docker compose logs relay`).
set -eu

: "${MYTUNNEL_TOKEN:?MYTUNNEL_TOKEN must be set (see deploy/.env.example)}"
export MYTUNNEL_TOKEN

RELAY_BIN="${RELAY_BIN:-/usr/local/bin/relay}"
CERT_DIR="${CERT_DIR:-/certs}"
CRT="$CERT_DIR/relay.crt"
KEY="$CERT_DIR/relay.key"

# Persistent control-channel identity (ECDSA P-256). It is created ONCE and
# never overwritten, so the fingerprint inside your pairing link survives
# restarts. Under docker compose the one-shot `certgen` service has already
# created it (this container then sees /certs read-only); with a plain
# `docker run -v relay-certs:/certs` the first start creates it here.
if [ -e "$CRT" ] || [ -e "$KEY" ]; then
  if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
    echo "entrypoint: $CRT and $KEY must both exist; refusing to overwrite a partial certificate pair" >&2
    exit 1
  fi
elif [ -d "$CERT_DIR" ] && [ -w "$CERT_DIR" ] && command -v openssl >/dev/null 2>&1; then
  umask 077
  tmp_key="$CERT_DIR/.relay.key.$$"
  tmp_crt="$CERT_DIR/.relay.crt.$$"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$tmp_key" -out "$tmp_crt" -days 3650 -subj "/CN=snaptunnel-relay" >/dev/null 2>&1
  chmod 600 "$tmp_key"
  chmod 644 "$tmp_crt"
  mv "$tmp_key" "$KEY"
  mv "$tmp_crt" "$CRT"
  echo "entrypoint: created a persistent relay certificate in $CERT_DIR"
fi

set -- \
  -tunnel-addr ":9000" \
  -http-addr ":8080" \
  -tcp-addr "127.0.0.1:8081" \
  -rate-limit "${RATE_LIMIT:-100}"

# DOMAIN blank = zero-domain mode: public URLs are http://<name>.<ip>.nip.io:8080
if [ -n "${DOMAIN:-}" ]; then
  set -- "$@" -public-domain "$DOMAIN" -public-scheme "${PUBLIC_SCHEME:-https}"
fi
# With a reverse proxy in front, the HTTP edge is only reachable through it and
# the client IP comes from the proxy's X-Forwarded-For. NEVER publish :8080 when
# this is on (zero-domain mode sets TRUST_PROXY=0 because :8080 is public there).
if [ "${TRUST_PROXY:-1}" = "1" ]; then
  set -- "$@" -trust-proxy
fi
if [ -s "$CRT" ] && [ -s "$KEY" ]; then
  set -- "$@" -cert-file "$CRT" -key-file "$KEY"
else
  echo "entrypoint: WARNING no persistent certificate: the relay will use a new one at every start, so the fingerprint in pairing links changes on restart" >&2
fi
if [ -n "${BASIC_AUTH:-}" ]; then
  set -- "$@" -basic-auth "$BASIC_AUTH"
fi

exec "$RELAY_BIN" "$@"

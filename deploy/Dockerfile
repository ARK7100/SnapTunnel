# Snap Tunnel relay: static Go binary on a small non-root Alpine image.
# Build context is the repository root:  docker build -f deploy/Dockerfile .
#
# BUILDER IMAGE VERSION: go.mod says `go 1.22` (the language level; it stays
# there), and golang:1.22-alpine is the oldest toolchain that builds the relay.
# Go 1.22 no longer receives security fixes, so before exposing a relay to the
# internet bump the next line to a currently supported release, e.g.
#     FROM golang:1.24-alpine AS build
# (or pass `--build-arg GO_IMAGE=golang:1.24-alpine`). The relay uses only the
# standard library, so a newer toolchain needs no other change.
ARG GO_IMAGE=golang:1.22-alpine
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/relay ./cmd/relay

FROM alpine:3.20
# openssl: lets entrypoint.sh create the persistent certificate on the first
# start of a plain `docker run` (docker compose does it with its certgen service).
RUN apk add --no-cache ca-certificates openssl \
 && adduser -D -H -u 10001 snaptunnel \
 && mkdir /certs && chown 10001:10001 /certs
COPY --from=build /out/relay /usr/local/bin/relay
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh
USER 10001:10001
VOLUME ["/certs"]
# 9000 control (TLS, pinned + token)   8080 HTTP edge (behind the proxy only)
EXPOSE 9000 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

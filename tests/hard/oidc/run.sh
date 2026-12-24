#!/usr/bin/env bash
# Hard OIDC tests: real Dex v2.46.1 + real pacp controllers over HTTPS.
# State in var/hard-oidc, binary bin/pacp-oidc, main controller 127.0.0.1:28543.
# Extra controllers (own DBs): 28544 session-ttl 3s, 28545 session-idle 3s,
# 28546 oidc-admin-freshness 3s. Exit code != 0 if any check FAILs.
set -euo pipefail
cd "$(dirname "$0")/../../.."
DIR=var/hard-oidc
ISSUER=http://127.0.0.1:5556/dex
DEX=${DEX_BIN:-var/dex/dex}
[[ -x "$DEX" ]] || { echo "Dex binary $DEX missing: run 'make live-oidc' once"; exit 2; }
rm -rf "$DIR"; mkdir -p "$DIR"
go build -o bin/pacp-oidc ./cmd/pacp
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

"$DEX" serve tests/hard/oidc/dex.yaml >"$DIR/dex.log" 2>&1 & PIDS+=($!)
for _ in $(seq 100); do curl -fsS "$ISSUER/.well-known/openid-configuration" >/dev/null 2>&1 && break; sleep 0.1; done
curl -fsS "$ISSUER/.well-known/openid-configuration" >/dev/null || { echo "Dex did not start"; cat "$DIR/dex.log"; exit 2; }

start() { # name port extra-flags...
  local name=$1 port=$2; shift 2
  local d=$DIR/$name; mkdir -p "$d"
  bin/pacp-oidc seed -db "$d/pacp.db" -out "$d/seed.json" -tls-dir "$d/tls" -url "https://127.0.0.1:$port" >/dev/null
  bin/pacp-oidc serve -db "$d/pacp.db" -addr "127.0.0.1:$port" -tls-dir "$d/tls" \
    -oidc-issuer "$ISSUER" -oidc-client-secret-file dev/dex/client-secret.txt "$@" >"$d/controller.log" 2>&1 & PIDS+=($!)
  for _ in $(seq 100); do curl -fsS --cacert "$d/tls/cert.pem" "https://127.0.0.1:$port/" >/dev/null 2>&1 && return; sleep 0.1; done
  echo "controller $name did not start"; cat "$d/controller.log"; exit 2
}
start main  28543
start ttl   28544 -session-ttl 3s
start idle  28545 -session-idle 3s
start fresh 28546 -oidc-admin-freshness 3s

python3 -I tests/hard/oidc/check.py "$DIR" "$ISSUER" dev/dex/client-secret.txt

#!/usr/bin/env bash
# Live OIDC sign-in check with a REAL Dex (v2.46.1) and a REAL pacp controller
# over HTTPS: admin / engineer / no-group logins, CSRF, logout, PKCE enforced.
# Dex binary: $DEX_BIN if set, else var/dex/dex, else built from the pinned
# source tag (needs Go; Dex v2.46.1 asks for Go 1.27, fetched by GOTOOLCHAIN=auto).
# Exit code is non-zero if any check fails.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=var/live-oidc
CTRL=127.0.0.1:28443
DEX_TAG=v2.46.1
DEX_COMMIT=75eb19238e10fc4750e7efb05a4031b254b04029
ISSUER=http://127.0.0.1:5556/dex
rm -rf "$DIR"; mkdir -p "$DIR"

if command -v go >/dev/null; then go build -o bin/pacp ./cmd/pacp
  elif [[ ! -x bin/pacp ]]; then echo "No Go and no bin/pacp: put the prebuilt pacp-linux-amd64 at bin/pacp (see docs/INSTALL.md)"; exit 2; fi

DEX=${DEX_BIN:-var/dex/dex}
if [[ ! -x "$DEX" ]]; then
  echo "== building Dex $DEX_TAG from source (one time, into var/dex/)"
  rm -rf var/dex/src; mkdir -p var/dex
  git clone -q --depth 1 -b "$DEX_TAG" https://github.com/dexidp/dex var/dex/src
  got=$(git -C var/dex/src rev-parse HEAD)
  [[ "$got" == "$DEX_COMMIT" ]] || { echo "Dex $DEX_TAG is commit $got, expected $DEX_COMMIT"; exit 1; }
  (cd var/dex/src && GOTOOLCHAIN=auto CGO_ENABLED=0 go build -o ../dex ./cmd/dex)
  DEX=var/dex/dex
fi

cleanup() { kill "${DEX_PID:-}" "${CTRL_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT
"$DEX" serve dev/dex/config.yaml >"$DIR/dex.log" 2>&1 & DEX_PID=$!
for _ in $(seq 50); do curl -fsS "$ISSUER/.well-known/openid-configuration" >/dev/null 2>&1 && break; sleep 0.1; done

bin/pacp seed -db "$DIR/pacp.db" -out "$DIR/seed.json" -tls-dir "$DIR/tls" -url "https://$CTRL" >/dev/null
bin/pacp serve -db "$DIR/pacp.db" -addr "$CTRL" -tls-dir "$DIR/tls" \
  -oidc-issuer "$ISSUER" -oidc-client-secret-file dev/dex/client-secret.txt >"$DIR/controller.log" 2>&1 & CTRL_PID=$!
for _ in $(seq 50); do curl -fsS --cacert "$DIR/tls/cert.pem" "https://$CTRL/" >/dev/null 2>&1 && break; sleep 0.1; done

python3 -I scripts/live_oidc_check.py "https://$CTRL" "$DIR/tls/cert.pem" "$ISSUER"

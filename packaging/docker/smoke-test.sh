#!/usr/bin/env bash
# End-to-end check of the Docker setup (docker-compose.yml): builds the image,
# starts controller + simulated agent, issues and revokes one grant over the
# HTTPS API, restarts the controller container and checks state survived.
# Needs docker (with compose), curl and python3. Cleans up after itself.
# Exit code is non-zero if any check fails.
set -euo pipefail
cd "$(dirname "$0")/../.."
P=pacp-smoke
dc() { docker compose -p "$P" "$@"; }
PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "    PASS  $1: $3"; else FAIL=$((FAIL+1)); echo "    FAIL  $1: want '$2' got '$3'"; fi; }
cleanup() { dc down -v --remove-orphans >/dev/null 2>&1 || true; rm -rf "$TMP"; }
TMP=$(mktemp -d); trap cleanup EXIT

if [[ "${SKIP_BUILD:-}" != "1" ]]; then dc build; fi
dc up -d --wait
dc exec -T controller cat /data/seed.json > "$TMP/seed.json"
seedv() { python3 -c "import json,sys; print(json.load(open('$TMP/seed.json'))$1)"; }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
seedv "['controller_cert_pem']" > "$TMP/ctrl.pem"
TOKEN=$(seedv "['admin_token']"); ADMIN=$(seedv "['admin_email']")
LAPTOP=$(seedv "['device_pubkeys']['sam-maint-laptop']"); HIST=$(seedv "['service_ids']['plant-historian']")
CTRL=https://127.0.0.1:8443; AGENT=http://127.0.0.1:8081
# --cacert with the controller's own certificate = the same pinning the agent does
api() { curl -sS --cacert "$TMP/ctrl.pem" -H "Authorization: Bearer $TOKEN" -H "X-PACP-Actor: $ADMIN" -H 'Content-Type: application/json' "$@"; }
status() { api "$CTRL/api/grants/$1" | j "d['status']"; }
decision() { curl -sS -X POST "$AGENT/check" -d "{\"device_key\":\"$LAPTOP\",\"service_id\":\"$HIST\"}" | j "d['decision']"; }
waitfor() { # desc want grant-id: poll up to 20 s (agent syncs every 2 s)
  local got=""; for _ in $(seq 40); do got=$(status "$3"); [[ "$got" == "$2" ]] && break; sleep 0.5; done; check "$1" "$2" "$got"; }

echo "== console over HTTPS with the pinned certificate"
check "GET / (console)" "200" "$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$TMP/ctrl.pem" "$CTRL/")"
check "agent reached controller" "True" "$(curl -sS "$AGENT/status" | j "d['last_sync_ok']")"
check "agent backend is simulated" "True" "$(curl -sS "$AGENT/status" | j "d['simulated']")"

echo "== issue a 10 minute grant, agent in another container confirms it"
G=$(api -X POST "$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"10m","reason":"docker smoke test"}' | j "d['id']")
waitfor "grant confirmed by agent" "ACTIVE (agent confirmed)" "$G"
check "[SIMULATED] laptop -> historian" "ALLOW" "$(decision)"

echo "== restart the controller container: state lives in the volume"
dc restart controller >/dev/null
dc up -d --wait >/dev/null
check "grant after controller restart" "ACTIVE (agent confirmed)" "$(status "$G")"

echo "== revoke"
api -X POST "$CTRL/api/grants/$G/revoke" -d '{"reason":"smoke test done"}' >/dev/null
waitfor "revocation confirmed by agent" "REVOKED (agent confirmed removal)" "$G"
check "[SIMULATED] laptop -> historian after revoke" "DENY" "$(decision)"

echo; echo "docker smoke test: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]

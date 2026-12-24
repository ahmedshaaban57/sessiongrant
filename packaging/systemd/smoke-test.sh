#!/usr/bin/env bash
# Check an installed systemd setup end to end (run as root after install.sh):
# both services active, hardening applied, one grant issued, confirmed by the
# agent, survives a controller restart, then revoked and confirmed.
# Uses the default addresses from pacp.env. Needs curl and python3.
set -euo pipefail
SEED=${PACP_SEED:-/var/lib/pacp/seed.json}
CTRL=https://127.0.0.1:8443; AGENT=http://127.0.0.1:8081
PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "    PASS  $1: $3"; else FAIL=$((FAIL+1)); echo "    FAIL  $1: want '$2' got '$3'"; fi; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
seedv() { python3 -c "import json,sys; print(json.load(open('$SEED'))$1)"; }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
seedv "['controller_cert_pem']" > "$TMP/ctrl.pem"
TOKEN=$(seedv "['admin_token']"); ADMIN=$(seedv "['admin_email']")
LAPTOP=$(seedv "['device_pubkeys']['sam-maint-laptop']"); HIST=$(seedv "['service_ids']['plant-historian']")
api() { curl -sS --cacert "$TMP/ctrl.pem" -H "Authorization: Bearer $TOKEN" -H "X-PACP-Actor: $ADMIN" -H 'Content-Type: application/json' "$@"; }
status() { api "$CTRL/api/grants/$1" | j "d['status']"; }
decision() { curl -sS -X POST "$AGENT/check" -d "{\"device_key\":\"$LAPTOP\",\"service_id\":\"$HIST\"}" | j "d['decision']"; }
waitfor() { local got=""; for _ in $(seq 40); do got=$(status "$3" 2>/dev/null || true); [[ "$got" == "$2" ]] && break; sleep 0.5; done; check "$1" "$2" "$got"; }
waithttp() { for _ in $(seq 50); do curl -sS -o /dev/null --cacert "$TMP/ctrl.pem" "$1" 2>/dev/null && return; sleep 0.2; done; }

echo "== services"
check "pacp-controller" "active" "$(systemctl is-active pacp-controller.service)"
check "pacp-agent" "active" "$(systemctl is-active pacp-agent.service)"
check "controller runs as" "pacp" "$(ps -o user= -p "$(systemctl show -p MainPID --value pacp-controller.service)" | tr -d ' ')"
check "state dir mode" "700" "$(stat -c %a /var/lib/pacp)"
check "seed.json mode" "600" "$(stat -c %a "$SEED")"
check "controller has no capabilities" "0000000000000000" "$(awk '/^CapEff/{print $2}' /proc/"$(systemctl show -p MainPID --value pacp-controller.service)"/status)"
check "console over pinned HTTPS" "200" "$(curl -sS -o /dev/null -w '%{http_code}' --cacert "$TMP/ctrl.pem" "$CTRL/")"

echo "== grant confirmed by the agent service"
G=$(api -X POST "$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"10m","reason":"systemd smoke test"}' | j "d['id']")
waitfor "grant confirmed" "ACTIVE (agent confirmed)" "$G"
check "[SIMULATED] laptop -> historian" "ALLOW" "$(decision)"

echo "== systemctl restart pacp-controller"
systemctl restart pacp-controller.service; waithttp "$CTRL/"
check "grant after restart" "ACTIVE (agent confirmed)" "$(status "$G")"

echo "== controller crash (SIGKILL) is restarted by systemd"
systemctl kill -s KILL pacp-controller.service; sleep 3; waithttp "$CTRL/"
check "pacp-controller after kill" "active" "$(systemctl is-active pacp-controller.service)"

echo "== revoke"
api -X POST "$CTRL/api/grants/$G/revoke" -d '{"reason":"smoke test done"}' >/dev/null
waitfor "revocation confirmed" "REVOKED (agent confirmed removal)" "$G"
check "[SIMULATED] laptop -> historian after revoke" "DENY" "$(decision)"

echo; echo "systemd smoke test: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]

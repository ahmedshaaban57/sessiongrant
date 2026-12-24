#!/usr/bin/env bash
# Live end-to-end demo with REAL processes and REAL clocks:
#   controller (pacp serve) + simulated enforcement agent (pacp agent) over HTTP.
# Grants are seconds long so expiry can be watched in real time.
# Exit code is non-zero if any check fails.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=var/live
CTRL=127.0.0.1:28080
AGENT=127.0.0.1:28081
rm -rf "$DIR"; mkdir -p "$DIR"
if command -v go >/dev/null; then go build -o bin/pacp ./cmd/pacp
  elif [[ ! -x bin/pacp ]]; then echo "No Go and no bin/pacp: put the prebuilt pacp-linux-amd64 at bin/pacp (see docs/INSTALL.md)"; exit 2; fi

PASS=0; FAIL=0
check() { # desc want got
  if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "    PASS  $1: $3"; else FAIL=$((FAIL+1)); echo "    FAIL  $1: want '$2' got '$3'"; fi
}
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
seedv() { python3 -c "import json,sys; print(json.load(open('$DIR/seed.json'))$1)"; }

bin/pacp seed -db "$DIR/pacp.db" -out "$DIR/seed.json" -url "http://$CTRL"
TOKEN=$(seedv "['admin_token']"); ADMIN=$(seedv "['admin_email']")
LAPTOP=$(seedv "['device_pubkeys']['sam-maint-laptop']"); PHONE=$(seedv "['device_pubkeys']['sam-phone']")
HIST=$(seedv "['service_ids']['plant-historian']"); SCADA=$(seedv "['service_ids']['scada-hmi']")

start_ctrl() { bin/pacp serve -db "$DIR/pacp.db" -addr "$CTRL" >>"$DIR/controller.log" 2>&1 & CTRL_PID=$!; for _ in $(seq 50); do curl -fsS "http://$CTRL/" >/dev/null 2>&1 && return; sleep 0.1; done; echo "controller did not start"; exit 1; }
stop_ctrl() { kill "$CTRL_PID"; wait "$CTRL_PID" 2>/dev/null || true; }
cleanup() { kill "${CTRL_PID:-}" "${AGENT_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT

api() { curl -sS -H "Authorization: Bearer $TOKEN" -H "X-PACP-Actor: $ADMIN" -H 'Content-Type: application/json' "$@"; }
status() { api "http://$CTRL/api/grants/$1" | j "d['status']"; }
probe() { curl -sS -X POST "http://$AGENT/check" -d "{\"device_key\":\"$1\",\"service_id\":\"$2\"}"; }
decision() { probe "$1" "$2" | j "d['decision']"; }
partition() { curl -sS -X POST "http://$AGENT/partition" -d "{\"on\":$1}" >/dev/null; }
say() { echo; echo "== $(date -u +%H:%M:%S)Z $*"; }

start_ctrl
bin/pacp agent -seed "$DIR/seed.json" -listen "$AGENT" -sync 1s >>"$DIR/agent.log" 2>&1 & AGENT_PID=$!
sleep 1.5

say "Scenario L0: engineer requests access, a different admin approves"
SAMTOK=$(seedv "['user_tokens']['sam.engineer@example.com']"); LEETOK=$(seedv "['user_tokens']['lee.secops@example.com']")
R0=$(curl -sS -H "Authorization: Bearer $SAMTOK" -H "X-PACP-Actor: sam.engineer@example.com" -X POST "http://$CTRL/api/requests" -d '{"device":"sam-maint-laptop","service":"plant-historian","duration":"2h","reason":"WO-4470 request"}' | j "d['id']")
check "request status" "pending" "$(curl -sS -H "Authorization: Bearer $SAMTOK" -H "X-PACP-Actor: sam.engineer@example.com" "http://$CTRL/api/requests" | j "d['requests'][0]['status']")"
check "engineer cannot approve own request (HTTP)" "403" "$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $SAMTOK" -H "X-PACP-Actor: sam.engineer@example.com" -X POST "http://$CTRL/api/requests/$R0/approve")"
G0=$(curl -sS -H "Authorization: Bearer $LEETOK" -H "X-PACP-Actor: lee.secops@example.com" -X POST "http://$CTRL/api/requests/$R0/approve" -d '{"reason":"WO verified"}' | j "d['grant_id']")
sleep 2.5
check "approved grant status" "ACTIVE (agent confirmed)" "$(status "$G0")"
api -X POST "http://$CTRL/api/grants/$G0/revoke" -d '{"reason":"L0 done"}' >/dev/null
sleep 2.5
check "L0 grant revoked and confirmed" "REVOKED (agent confirmed removal)" "$(status "$G0")"

say "Scenario L1: 20s grant, controller process killed before expiry"
G1=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"20s","reason":"WO-4471 live demo"}' | j "d['id']")
echo "    issued $G1 by $ADMIN"
check "status right after issue" "PENDING ENFORCEMENT ACK" "$(status "$G1")"
sleep 2.5
check "status after agent sync" "ACTIVE (agent confirmed)" "$(status "$G1")"
check "[SIMULATED] laptop -> historian" "ALLOW" "$(decision "$LAPTOP" "$HIST")"
check "[SIMULATED] phone -> historian" "DENY" "$(decision "$PHONE" "$HIST")"
check "[SIMULATED] laptop -> scada" "DENY" "$(decision "$LAPTOP" "$SCADA")"
stop_ctrl; echo "    controller process STOPPED"
sleep 3
check "[SIMULATED] laptop -> historian, controller down, before expiry" "ALLOW" "$(decision "$LAPTOP" "$HIST")"
echo "    waiting for the 20s grant to expire on the agent..."
sleep 15
check "[SIMULATED] laptop -> historian, controller down, after expiry" "DENY" "$(decision "$LAPTOP" "$HIST")"
start_ctrl; echo "    controller process RESTARTED from SQLite"
sleep 2.5
check "status after restart + agent report" "EXPIRED (agent confirmed)" "$(status "$G1")"

say "Scenario L2: revocation while the agent is partitioned, then reconnect"
G2=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"10m","reason":"WO-4480 live demo"}' | j "d['id']")
sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G2")"
partition true; echo "    agent<->controller network PARTITIONED (simulated)"
sleep 1.5
api -X POST "http://$CTRL/api/grants/$G2/revoke" -d '{"reason":"work order cancelled"}' >/dev/null
check "status right after revoke" "REVOCATION PENDING" "$(status "$G2")"
check "[SIMULATED] laptop -> historian while partitioned (agent not told yet)" "ALLOW" "$(decision "$LAPTOP" "$HIST")"
sleep 3
check "status still pending while partitioned" "REVOCATION PENDING" "$(status "$G2")"
partition false; echo "    partition healed"
sleep 2.5
check "status after reconnect" "REVOKED (agent confirmed removal)" "$(status "$G2")"
check "[SIMULATED] laptop -> historian after revocation ack" "DENY" "$(decision "$LAPTOP" "$HIST")"

say "Scenario L3: revocation while partitioned until the grant expires locally"
G3=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"15s","reason":"WO-4492 live demo"}' | j "d['id']")
sleep 2.5
partition true; echo "    PARTITIONED"
api -X POST "http://$CTRL/api/grants/$G3/revoke" -d '{"reason":"engineer reassigned"}' >/dev/null
check "status after revoke" "REVOCATION PENDING" "$(status "$G3")"
sleep 14
check "[SIMULATED] laptop -> historian after local expiry, still partitioned" "DENY" "$(decision "$LAPTOP" "$HIST")"
check "status within 2m grace after expiry (agent silent)" "REVOCATION PENDING" "$(status "$G3")"
partition false
sleep 2.5
check "status after reconnect" "REVOKED; agent confirmed grant expired locally" "$(status "$G3")"

say "Scenario L4: strict mode (max offline 6s) bounds a pending revocation"
api -X POST "http://$CTRL/api/services/$HIST/mode" -d '{"max_offline":"6s"}' >/dev/null
G4=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"10m","reason":"WO-4501 live demo"}' | j "d['id']")
check "grant carries strict bound" "6s" "$(api "http://$CTRL/api/grants/$G4" | j "d['max_offline']")"
sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G4")"
partition true; echo "    PARTITIONED"
api -X POST "http://$CTRL/api/grants/$G4/revoke" -d '{"reason":"fix done early"}' >/dev/null
check "status after revoke" "REVOCATION PENDING" "$(status "$G4")"
echo "    worst-case stop stated by controller: $(api "http://$CTRL/api/grants/$G4" | j "d['worst_case_enforced_by']") (grant expiry: $(api "http://$CTRL/api/grants/$G4" | j "d['recorded']['expires_at']"))"
check "[SIMULATED] laptop -> historian right after revoke (agent not told yet)" "ALLOW" "$(decision "$LAPTOP" "$HIST")"
sleep 7
check "[SIMULATED] laptop -> historian after 6s+ without contact (strict)" "DENY" "$(decision "$LAPTOP" "$HIST")"
partition false; sleep 2.5
check "status after reconnect" "REVOKED (agent confirmed removal)" "$(status "$G4")"
api -X POST "http://$CTRL/api/services/$HIST/mode" -d '{"max_offline":"0"}' >/dev/null

say "Audit trail (persisted in $DIR/pacp.db)"
bin/pacp audit -db "$DIR/pacp.db" | tail -n +1 | cut -c1-220
echo
echo "Live checks: $PASS passed, $FAIL failed  (enforcement SIMULATED; clocks REAL)"
[[ $FAIL -eq 0 ]]

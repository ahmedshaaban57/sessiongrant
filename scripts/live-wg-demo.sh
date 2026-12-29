#!/usr/bin/env bash
# Live end-to-end demo with REAL enforcement:
#   controller (pacp serve) + agent with the WireGuard backend (pacp agent
#   -backend wireguard) + a WireGuard test network (pacp wglab), all inside a
#   throwaway network + mount namespace. Access attempts are real TCP
#   connections from each device's own WireGuard client, through the
#   encrypted tunnel, filtered by kernel nftables rules the agent installs.
# Needs root (namespaces, TUN, nftables). Nothing outside the namespace is
# touched: the namespace has its own interfaces, firewall and /run.
# Exit code is non-zero if any check fails.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${PACP_IN_NETNS:-}" != "1" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "needs root (network namespace, TUN, nftables)"; exit 2; }
  if command -v go >/dev/null; then go build -o bin/pacp ./cmd/pacp
  elif [[ ! -x bin/pacp ]]; then echo "No Go and no bin/pacp: put the prebuilt pacp-linux-amd64 at bin/pacp (see docs/INSTALL.md)"; exit 2; fi
  exec unshare -n -m -- env PACP_IN_NETNS=1 "$0" "$@"
fi
mount -t tmpfs tmpfs /run   # private /run for the WireGuard UAPI socket
bin/pacp netns-lo-up       # fresh namespace: lo starts down (the lab used to bring it up; the controller now starts first)

DIR=var/live-wg
CTRL=127.0.0.1:28180; AGENT=127.0.0.1:28181; LAB=127.0.0.1:28182
rm -rf "$DIR" "$DIR-restored"; mkdir -p "$DIR"
PASS=0; FAIL=0
check() { if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); echo "    PASS  $1: $3"; else FAIL=$((FAIL+1)); echo "    FAIL  $1: want '$2' got '$3'"; fi; }
j() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
seedv() { python3 -c "import json,sys; print(json.load(open('$DIR/seed.json'))$1)"; }
say() { echo; echo "== $(date -u +%H:%M:%S)Z $*"; }
wait_http() { for _ in $(seq 100); do curl -s -o /dev/null "$1" && return; sleep 0.1; done; echo "$1 did not start"; exit 1; }

bin/pacp seed -db "$DIR/pacp.db" -out "$DIR/seed.json" -url "http://$CTRL" >/dev/null
TOKEN=$(seedv "['admin_token']"); ADMIN=$(seedv "['admin_email']")
LAPTOP=$(seedv "['device_pubkeys']['sam-maint-laptop']")
HIST=$(seedv "['service_ids']['plant-historian']")

start_ctrl() { bin/pacp serve -db "${DATA:-$DIR}/pacp.db" -addr "$CTRL" >>"$DIR/controller.log" 2>&1 & CTRL_PID=$!; wait_http "http://$CTRL/"; }
stop_ctrl() { kill "$CTRL_PID"; wait "$CTRL_PID" 2>/dev/null || true; }
# no address file: each signed grant carries its device's controller-assigned tunnel address
start_agent() { bin/pacp agent -seed "$DIR/seed.json" -listen "$AGENT" -sync 1s -backend wireguard -test-api -wg-iface pacpwg0 >>"$DIR/agent.log" 2>&1 & AGENT_PID=$!; wait_http "http://$AGENT/status"; }
cleanup() { kill "${CTRL_PID:-}" "${AGENT_PID:-}" "${LAB_PID:-}" 2>/dev/null || true; }
trap cleanup EXIT

api() { curl -sS -H "Authorization: Bearer $TOKEN" -H "X-PACP-Actor: $ADMIN" -H 'Content-Type: application/json' "$@"; }
status() { api "http://$CTRL/api/grants/$1" | j "d['status']"; }
grant() { api -X POST "http://$CTRL/api/grants" -d "{\"user_email\":\"sam.engineer@example.com\",\"device\":\"sam-maint-laptop\",\"service\":\"plant-historian\",\"duration\":\"$1\",\"reason\":\"$2\"}" | j "d['id']"; }
# real TCP attempt through the tunnel: try DEVICE ADDR TIMEOUT_MS
# (allowed paths get 20s: after the agent removes and re-adds a peer, the
# client keeps using its old session until WireGuard's ~15s no-reply timer
# forces a new handshake; the time taken is printed for every attempt)
try() { curl -sS -X POST "http://$LAB/try" -d "{\"device\":\"$1\",\"addr\":\"$2\",\"timeout_ms\":$3}" | j "(__import__('sys').stderr.write('      %s -> %s: %s in %d ms %s\\n' % ('$1','$2',d['result'],d['took_ms'],d['reply'] or d['error'])), d['result'])[1]"; }
# like try, but also says whether it connected within 3 s (a kept/parked WireGuard session) or slower (new handshake)
tryspeed() { curl -sS -X POST "http://$LAB/try" -d "{\"device\":\"$1\",\"addr\":\"$2\",\"timeout_ms\":$3}" | j "(__import__('sys').stderr.write('      %s -> %s: %s in %d ms\\n' % ('$1','$2',d['result'],d['took_ms'])), d['result'] + (' within 3s' if d['took_ms'] < 3000 else ' slow (%d ms)' % d['took_ms']))[1]"; }
parked() { curl -sS "http://$AGENT/status" | j "len(d['parked_peers'] or [])"; }
agentview() { curl -sS -X POST "http://$AGENT/check" -d "{\"device_key\":\"$LAPTOP\",\"service_id\":\"$HIST\"}" | j "d['decision']"; }
kernel() { curl -sS "http://$AGENT/status" | j "' | '.join('%s %s timeout_left=%ds peer=%s' % (k['grant_id'], k['nft_element'] or '(gone from kernel)', k['kernel_timeout_left_ns']//10**9, k['wg_peer_ok']) for k in (d['kernel'] or [])) or '(none)'"; }
partition() { curl -sS -X POST "http://$AGENT/partition" -d "{\"on\":$1}" >/dev/null; }
H=10.20.0.15:443; S=10.20.0.30:8443

start_ctrl
# the lab's clients take the tunnel addresses the controller assigned (each engineer reads their own device config)
bin/pacp wglab -seed "$DIR/seed.json" -iface pacpwg0 -listen "$LAB" >>"$DIR/wglab.log" 2>&1 & LAB_PID=$!
wait_http "http://$LAB/"
start_agent; sleep 1.5
echo "agent: $(grep -o '\[REAL ENFORCEMENT[^]]*\]' "$DIR/agent.log" | head -1)"
echo "lab:   $(grep -o 'clients (controller-assigned addresses) [^;]*' "$DIR/wglab.log")"
ENGTOK=$(seedv "['user_tokens']['sam.engineer@example.com']")
devconf() { curl -sS -H "Authorization: Bearer $ENGTOK" -H "X-PACP-Actor: sam.engineer@example.com" "http://$CTRL/api/devices/$1/config"; }

say "W0: addresses come from the controller; no grant"
check "controller-assigned laptop address" "100.64.0.2/24" "$(devconf sam-maint-laptop | j "d['address']")"
check "controller-assigned phone address" "100.64.0.3/24" "$(devconf sam-phone | j "d['address']")"

check "[REAL] laptop -> historian with no grant" "BLOCKED" "$(try sam-maint-laptop $H 2500)"

say "W0b: a new device joins with the WireGuard file the controller writes for it"
LABGW=$(curl -sS "http://$LAB/gateway"); GWID=$(seedv "['agent_id']")
api -X POST "http://$CTRL/api/agents/$GWID/wireguard" -d "$(echo "$LABGW" | j "json.dumps({'public_key':d['public_key'],'endpoint':d['endpoint']})")" >/dev/null
SAM=$(api "http://$CTRL/api/directory" | j "[u['ID'] for u in d['users'] if u['Email']=='sam.engineer@example.com'][0]")
api -X POST "http://$CTRL/api/devices" -d "$(echo "$LABGW" | j "json.dumps({'user_id':'$SAM','name':'sam-file-laptop','wg_public_key':d['new_public_key']})")" >/dev/null
WGFILE=$(curl -sS -H "Authorization: Bearer $ENGTOK" -H "X-PACP-Actor: sam.engineer@example.com" "http://$CTRL/api/devices/sam-file-laptop/wireguard")
check "the server's file holds no private key" "True" "$(echo "$WGFILE" | j "'PrivateKey = ' + d['private_key_placeholder'] in d['config']")"
PRIV=$(echo "$LABGW" | j "d['new_private_key']")
if command -v wg-quick >/dev/null; then
  echo "$WGFILE" | j "d['config'].replace(d['private_key_placeholder'], '$PRIV')" >"$DIR/samfile.conf"; chmod 600 "$DIR/samfile.conf"
  check "wg-quick reads the file" "ok" "$(wg-quick strip "$DIR/samfile.conf" 2>/dev/null | grep -q AllowedIPs && echo ok)"
fi
curl -sS -X POST "http://$LAB/client" -d "$(echo "$WGFILE" | j "json.dumps({'device':d['device'],'config':d['config'].replace(d['private_key_placeholder'], '$PRIV')})")" >/dev/null
check "[REAL] new device, no grant" "BLOCKED" "$(try sam-file-laptop $H 2500)"
G0=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-file-laptop","service":"plant-historian","duration":"10m","reason":"WO-5100 live-wg file"}' | j "d['id']"); sleep 2.5
check "[REAL] new device with its file, granted" "CONNECTED" "$(try sam-file-laptop $H 20000)"
check "[REAL] new device, service not granted" "BLOCKED" "$(try sam-file-laptop $S 2500)"
api -X POST "http://$CTRL/api/grants/$G0/revoke" -d '{"reason":"file check done"}' >/dev/null; sleep 2.5
check "[REAL] new device after revoke" "BLOCKED" "$(try sam-file-laptop $H 2500)"

say "W1: 75s grant; controller killed; grant expires while it is down"
T0=$(date +%s); G1=$(grant 75s "WO-5101 live-wg")
sleep 2.5
check "status after agent sync" "ACTIVE (agent confirmed)" "$(status "$G1")"
echo "    kernel: $(kernel)"
check "[REAL] laptop -> historian" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
check "[REAL] laptop -> scada (not granted)" "BLOCKED" "$(try sam-maint-laptop $S 2500)"
check "[REAL] phone -> historian (other device)" "BLOCKED" "$(try sam-phone $H 2500)"
stop_ctrl; echo "    controller process STOPPED"
check "[REAL] laptop -> historian, controller down, before expiry" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
sleep $(( T0 + 76 - $(date +%s) ))
check "[REAL] laptop -> historian, controller down, after expiry" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
check "agent view (kernel read-back)" "DENY" "$(agentview)"
echo "    kernel: $(kernel)"
start_ctrl; echo "    controller RESTARTED from SQLite"; sleep 2.5
check "status after restart + agent report" "EXPIRED (agent confirmed)" "$(status "$G1")"

say "W2: revoke while the agent is partitioned; an open connection survives until the ack, then is cut"
G2=$(grant 10m "WO-5102 live-wg"); sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G2")"
OPEN=$(curl -sS -X POST "http://$LAB/open" -d "{\"device\":\"sam-maint-laptop\",\"addr\":\"$H\",\"timeout_ms\":20000}")
CONN=$(echo "$OPEN" | j "d['conn']"); check "[REAL] open long-lived connection" "CONNECTED" "$(echo "$OPEN" | j "d['result']")"
partition true; echo "    agent<->controller PARTITIONED (simulated cut of the control channel only)"; sleep 1.5
api -X POST "http://$CTRL/api/grants/$G2/revoke" -d '{"reason":"work order cancelled"}' >/dev/null
check "status right after revoke" "REVOCATION PENDING" "$(status "$G2")"
check "[REAL] open connection while revocation pending" "CONNECTED" "$(curl -sS -X POST "http://$LAB/echo" -d "{\"conn\":\"$CONN\",\"timeout_ms\":2500}" | j "d['result']")"
check "[REAL] new connection while revocation pending" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
partition false; echo "    partition healed"; sleep 2.5
check "status after reconnect" "REVOKED (agent confirmed removal)" "$(status "$G2")"
check "[REAL] same open connection after removal" "BLOCKED" "$(curl -sS -X POST "http://$LAB/echo" -d "{\"conn\":\"$CONN\",\"timeout_ms\":2500}" | j "d['result']")"
check "[REAL] new connection after removal" "BLOCKED" "$(try sam-maint-laptop $H 2500)"

say "W3: agent process killed (SIGKILL) holding a 40s grant; the kernel timeout still ends access"
T3=$(date +%s); G3=$(grant 40s "WO-5103 live-wg"); sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G3")"
echo "    kernel: $(kernel)"
kill -9 "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null || true; echo "    agent process KILLED"
check "[REAL] laptop -> historian, no agent running, before expiry" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
sleep $(( T3 + 41 - $(date +%s) ))
check "[REAL] laptop -> historian, no agent running, after expiry" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
echo "    controller status with the agent gone (observed, not asserted): $(status "$G3")"
start_agent; echo "    agent RESTARTED (fresh nftables table, reinstalls from the controller snapshot)"; sleep 2.5
check "[REAL] laptop -> historian after agent restart (grant expired)" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
check "status after agent restart (agent checked its data plane)" "EXPIRED (agent confirmed after restart: not in data plane)" "$(status "$G3")"
echo "    explanation: $(api "http://$CTRL/api/grants/$G3" | j "d['explanation']")"

say "W3b: grant revoked while the agent process is dead; the restarted agent checks the kernel before confirming"
G3B=$(grant 10m "WO-5103b live-wg"); sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G3B")"
kill -9 "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null || true; echo "    agent process KILLED"
api -X POST "http://$CTRL/api/grants/$G3B/revoke" -d '{"reason":"revoked while agent down"}' >/dev/null
check "status with the agent dead" "REVOCATION PENDING" "$(status "$G3B")"
# Honest limitation: with no agent running nothing removes the kernel rule before its timeout (10 min here).
check "[REAL] laptop -> historian, revoked but no agent running (kernel rule still live)" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
start_agent; echo "    agent RESTARTED"; sleep 2.5
check "[REAL] laptop -> historian after agent restart (grant revoked)" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
check "status after agent restart (agent checked its data plane)" "REVOKED (agent confirmed after restart: not in data plane)" "$(status "$G3B")"
check "revoked device's leftover WireGuard peer removed, not parked" "0" "$(parked)"
echo "    explanation: $(api "http://$CTRL/api/grants/$G3B" | j "d['explanation']")"

say "W3c: grant issued and revoked while the agent process is dead (never sent); the agent still checks the kernel"
kill -9 "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null || true; echo "    agent process KILLED"
G3C=$(grant 10m "WO-5103c live-wg")
api -X POST "http://$CTRL/api/grants/$G3C/revoke" -d '{"reason":"revoked before any agent saw it"}' >/dev/null
check "status with the agent dead" "REVOCATION PENDING" "$(status "$G3C")"
start_agent; echo "    agent RESTARTED"; sleep 2.5
check "[REAL] laptop -> historian (grant never sent, revoked)" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
check "status: confirmed by a data-plane check, not a bare 'never installed'" "REVOKED (never sent to an agent; agent confirmed not in data plane)" "$(status "$G3C")"
echo "    explanation: $(api "http://$CTRL/api/grants/$G3C" | j "d['explanation']")"

say "W4: strict mode (max offline 6s) takes the rule off the data plane while partitioned"
api -X POST "http://$CTRL/api/services/$HIST/mode" -d '{"max_offline":"6s"}' >/dev/null
G4=$(grant 10m "WO-5104 live-wg"); sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G4")"
check "[REAL] laptop -> historian" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
partition true; echo "    PARTITIONED"; sleep 7.5
check "[REAL] laptop -> historian after 6s+ without controller contact" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
echo "    kernel: $(kernel)"
check "laptop's WireGuard peer parked (kept, no AllowedIPs), not removed" "1" "$(parked)"
partition false; echo "    partition healed"; sleep 2.5
check "[REAL] laptop -> historian after contact restored (session kept: no 15s re-handshake)" "CONNECTED within 3s" "$(tryspeed sam-maint-laptop $H 20000)"
api -X POST "http://$CTRL/api/grants/$G4/revoke" -d '{"reason":"done"}' >/dev/null; sleep 2.5
check "status after revoke" "REVOKED (agent confirmed removal)" "$(status "$G4")"
check "[REAL] laptop -> historian after revoke" "BLOCKED" "$(try sam-maint-laptop $H 2500)"

say "W5: a lost laptop is retired; its live grant is revoked through the agent; its address is never reused"
G5=$(grant 10m "WO-5105 live-wg"); sleep 2.5
check "status" "ACTIVE (agent confirmed)" "$(status "$G5")"
check "[REAL] laptop -> historian" "CONNECTED" "$(try sam-maint-laptop $H 20000)"
partition true; echo "    PARTITIONED (so the pending state is visible)"; sleep 1
RET=$(api -X POST "http://$CTRL/api/devices/sam-maint-laptop/retire" -d '{"reason":"laptop stolen from service van"}')
check "retire revoked the live grant" "['$G5']" "$(echo "$RET" | j "d['revoked_grants']")"
check "status right after retirement" "REVOCATION PENDING" "$(status "$G5")"
partition false; echo "    partition healed"; sleep 2.5
check "status after agent sync" "REVOKED (agent confirmed removal)" "$(status "$G5")"
check "[REAL] retired laptop -> historian" "BLOCKED" "$(try sam-maint-laptop $H 2500)"
check "new grant for the retired laptop refused" "400" "$(api -o /dev/null -w '%{http_code}' -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"5m","reason":"retry"}')"
check "retired laptop keeps its address (never reassigned)" "True 100.64.0.2" "$(devconf sam-maint-laptop | j "'%s %s' % (d['retired'], d['tunnel_ip'])")"
GP=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-phone","service":"plant-historian","duration":"5m","reason":"WO-5106 phone"}' | j "d['id']"); sleep 2.5
check "phone grant (other device unaffected)" "ACTIVE (agent confirmed)" "$(status "$GP")"
check "[REAL] phone -> historian" "CONNECTED" "$(try sam-phone $H 20000)"

say "W6: the server is lost and restored from a backup while the gateway keeps running; nothing may stay open"
bin/pacp backup -dir "$DIR" -out "$DIR/backup.zip" >/dev/null
G6=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-file-laptop","service":"plant-historian","duration":"10m","reason":"WO-5107 after the backup"}' | j "d['id']"); sleep 2.5
check "[REAL] access given after the backup" "CONNECTED" "$(try sam-file-laptop $H 20000)"
stop_ctrl; DATA="$DIR-restored"
TOKEN=$(bin/pacp restore -from "$DIR/backup.zip" -dir "$DATA" | sed -n 's/.*Your new token ([^)]*): //p')
check "[REAL] server gone, access still runs" "CONNECTED" "$(try sam-phone $H 20000)"
start_ctrl; echo "    controller STARTED from the restored backup; the agent was not restarted"; sleep 3
check "[REAL] access given after the backup, unknown to the restored server" "BLOCKED" "$(try sam-file-laptop $H 2500)"
check "[REAL] access from before the backup" "BLOCKED" "$(try sam-phone $H 2500)"
check "status of the access from before the backup" "REVOKED (agent confirmed after restart: not in data plane)" "$(status "$GP")"
check "token from before the backup" "401" "$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $ENGTOK" -H "X-PACP-Actor: sam.engineer@example.com" "http://$CTRL/api/me")"
G7=$(api -X POST "http://$CTRL/api/grants" -d '{"user_email":"sam.engineer@example.com","device":"sam-phone","service":"plant-historian","duration":"5m","reason":"WO-5108 after the restore"}' | j "d['id']"); sleep 2.5
check "[REAL] access given after the restore" "CONNECTED" "$(try sam-phone $H 20000)"

echo
echo "Live WireGuard checks: $PASS passed, $FAIL failed  (enforcement REAL: WireGuard tunnel + kernel nftables in a network namespace; clocks REAL)"
[[ $FAIL -eq 0 ]]

#!/usr/bin/env bash
# Shared harness for tests/hard/enforcement and tests/hard/chaos.
# Needs: root, python3, nft, unshare. Everything runs in a throwaway network+mount namespace.
# Sourced by run.sh; the caller sets AREA and DIR before sourcing, then calls hard_init "$@".
BIN=${BIN:-bin/pacp-chaos}
LABBIN=bin/pacp-lab
SEEDX=bin/pacp-hard-seedx
PASS=0; FAIL=0; SKIP=0
CTRL=127.0.0.1:29180; AGENT=127.0.0.1:29181; LAB=127.0.0.1:29182
CTRL_PORT=29180

hard_init() {   # re-exec inside the namespace
  cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
  if [[ "${PACP_IN_NETNS:-}" != "1" ]]; then
    [[ $(id -u) -eq 0 ]] || { echo "SKIP $AREA all: needs root (netns, TUN, nftables) (oracle: n/a)"; exit 0; }
    for t in nft python3 unshare; do command -v $t >/dev/null || { echo "SKIP $AREA all: $t missing (oracle: n/a)"; exit 0; }; done
    go build -o bin/pacp-chaos ./cmd/pacp
    go build -o $LABBIN ./tests/lab
    go build -tags hard -o bin/pacp-hard-seedx ./tests/hard/enforcement/seedx
    exec unshare -n -m -- env PACP_IN_NETNS=1 "$ORIG_SCRIPT" "$@"
  fi
  mount -t tmpfs tmpfs /run
  $LABBIN lo-up
  rm -rf "$DIR"; mkdir -p "$DIR"
  trap hard_cleanup EXIT
}
hard_cleanup() { kill "${CTRL_PID:-}" "${AGENT_PID:-}" "${LAB_PID:-}" "${ECHO_PID:-}" 2>/dev/null || true; }
# emit PASS|FAIL|SKIP NAME WHAT ORACLE
emit() { echo "$1 $AREA $2: $3 (oracle: $4)"; case $1 in PASS) PASS=$((PASS+1));; FAIL) FAIL=$((FAIL+1));; SKIP) SKIP=$((SKIP+1));; esac; }
# check NAME WANT GOT WHAT ORACLE
check() { if [[ "$2" == "$3" ]]; then emit PASS "$1" "$4 = '$3'" "$5"; else emit FAIL "$1" "$4: want '$2' got '$3'" "$5"; fi; }
# check_in NAME WHAT ORACLE VALUE ALTERNATIVES... (value must contain/equal prefix)
check_has() { if [[ "$3" == *"$2"* ]]; then emit PASS "$1" "$4 contains '$2' (got '$3')" "$5"; else emit FAIL "$1" "$4: want containing '$2' got '$3'" "$5"; fi; }
totals() { echo "TOTALS $AREA: PASS=$PASS FAIL=$FAIL SKIP=$SKIP"; [[ $FAIL -eq 0 ]]; }

j() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1]))" "$1"; }
seedv() { python3 -c "import json,sys; print(json.load(open('$DIR/seed.json'))$1)"; }
now_ms() { echo $(( $(date +%s%N) / 1000000 )); }
wait_http() { for _ in $(seq 100); do curl -s -o /dev/null "$1" && return; sleep 0.1; done; echo "$1 did not start"; exit 1; }

hard_seed() {
  $SEEDX -db "$DIR/pacp.db" -out "$DIR/seed.json" -url "http://$CTRL"
  TOKEN=$(seedv "['admin_token']"); ADMIN=$(seedv "['admin_email']")
  LAPTOP=$(seedv "['device_pubkeys']['laptop']")
}
start_ctrl() { $BIN serve -db "$DIR/pacp.db" -addr "$CTRL" >>"$DIR/controller.log" 2>&1 & CTRL_PID=$!; wait_http "http://$CTRL/"; }
stop_ctrl() { kill "$CTRL_PID" 2>/dev/null; wait "$CTRL_PID" 2>/dev/null || true; }
kill9_ctrl() { kill -9 "$CTRL_PID" 2>/dev/null; wait "$CTRL_PID" 2>/dev/null || true; }
start_agent() { $BIN agent -seed "$DIR/seed.json" -listen "$AGENT" -sync "${SYNC:-1s}" -backend wireguard -test-api -wg-iface pacpwg0 >>"$DIR/agent.log" 2>&1 & AGENT_PID=$!; wait_http "http://$AGENT/status"; }
kill9_agent() { kill -9 "$AGENT_PID" 2>/dev/null; wait "$AGENT_PID" 2>/dev/null || true; }
start_lab() {
  $LABBIN run -seed "$DIR/seed.json" -iface pacpwg0 -listen "$LAB" >>"$DIR/wglab.log" 2>&1 & LAB_PID=$!
  wait_http "http://$LAB/"
  # extra listeners: ports on the lab's service IPs (the lab itself only listens on 10.20.0.15:443 and 10.20.0.30:8443)
  python3 - <<'PY' >>"$DIR/echo.log" 2>&1 &
import socket, threading
def serve(addr):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(addr); s.listen(16)
    name = "%s:%d" % addr
    def h(c):
        f = c.makefile("rwb")
        for line in f:
            c.sendall(("%s says " % name).encode() + line)
        c.close()
    while True:
        c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
for a in [("10.20.0.15",22),("10.20.0.15",8443),("10.20.0.30",443),("10.20.0.30",22)]:
    threading.Thread(target=serve, args=(a,), daemon=True).start()
threading.Event().wait()
PY
  ECHO_PID=$!; sleep 0.5
}

api() { curl -sS -H "Authorization: Bearer $TOKEN" -H "X-PACP-Actor: $ADMIN" -H 'Content-Type: application/json' "$@"; }
status() { api "http://$CTRL/api/grants/$1" | j "d['status']"; }
grant() { # DEVICE SERVICE DURATION
  api -X POST "http://$CTRL/api/grants" -d "{\"user_email\":\"sam.engineer@example.com\",\"device\":\"$1\",\"service\":\"$2\",\"duration\":\"$3\",\"reason\":\"hard test\"}" | j "d['id']"; }
revoke() { api -X POST "http://$CTRL/api/grants/$1/revoke" -d '{"reason":"hard test revoke"}' >/dev/null; }
# try DEVICE ADDR TIMEOUT_MS -> CONNECTED|BLOCKED (real TCP + echo through WireGuard)
try() { curl -sS -X POST "http://$LAB/try" -d "{\"device\":\"$1\",\"addr\":\"$2\",\"timeout_ms\":$3}" | j "d['result']"; }
tryfull() { curl -sS -X POST "http://$LAB/try" -d "{\"device\":\"$1\",\"addr\":\"$2\",\"timeout_ms\":$3}"; }
open_conn() { curl -sS -X POST "http://$LAB/open" -d "{\"device\":\"$1\",\"addr\":\"$2\",\"timeout_ms\":$3}"; }
echo_conn() { curl -sS -X POST "http://$LAB/echo" -d "{\"conn\":\"$1\",\"timeout_ms\":${2:-2500}}" | j "d['result']"; }
partition() { curl -sS -X POST "http://$AGENT/partition" -d "{\"on\":$1}" >/dev/null; }
# kernel oracle: sorted "src dst port" lines of set inet pacp grants, parsed from `nft -j list ruleset`
nft_elems() {
  nft -j list ruleset | python3 -c '
import json,sys
d=json.load(sys.stdin); out=[]
for o in d["nftables"]:
    s=o.get("set")
    if s and s["name"]=="grants" and s["table"]=="pacp":
        for e in s.get("elem",[]):
            if isinstance(e,dict) and "elem" in e: e=e["elem"]["val"]
            elif isinstance(e,dict): e=e["val"] if "val" in e else e
            c=e["concat"]; out.append("%s %s %s"%tuple(c))
print("\n".join(sorted(out)))'
}
# WireGuard oracle (wireguard-tools `wg`, read over the UAPI socket, independent of pacp's wgctrl code):
# one "device allowed-ips" line per lab device, sorted; "absent" when the gateway has no peer for it, "none" when parked
wg_peers() {
  local d k a out=""
  for d in laptop phone tablet; do
    k=$(seedv "['device_pubkeys']['$d']")
    a=$(wg show pacpwg0 allowed-ips 2>/dev/null | awk -v k="$k" '$1==k {$1=""; print substr($0,2)}')
    [[ -z "$a" ]] && { wg show pacpwg0 peers 2>/dev/null | grep -qx "$k" && a=none || a=absent; }
    [[ "$a" == "(none)" ]] && a=none
    out+="$d $a"$'\n'
  done
  printf '%s' "$out" | sort
}
have_wg() { command -v wg >/dev/null && wg show pacpwg0 >/dev/null 2>&1; }
# check_wg NAME WANT WHAT : WireGuard peer table via `wg`, or an explicit SKIP when wg is missing
check_wg() { if have_wg; then check "$1" "$2" "$(wg_peers)" "$3" "wg show pacpwg0 allowed-ips (wireguard-tools)"; else emit SKIP "$1" "$3: wireguard-tools (wg) not installed" "n/a"; fi; }
nft_count() { nft_elems | grep -c . || true; }

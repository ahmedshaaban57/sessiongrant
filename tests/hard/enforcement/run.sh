#!/usr/bin/env bash
# Hard test area 4: enforcement matrix with REAL WireGuard traffic and the kernel nftables ruleset as 2nd oracle.
# Usage: sudo tests/hard/enforcement/run.sh   (root; builds bin/pacp-chaos; state in var/hard-enf)
AREA=enforcement; DIR=var/hard-enf; ORIG_SCRIPT=$(readlink -f "$0")
source "$(dirname "$ORIG_SCRIPT")/common.sh"
hard_init "$@"
hard_seed; start_ctrl; start_lab; start_agent; sleep 1.5
ENGTOK=$(seedv "['user_tokens']['sam.engineer@example.com']")
tip() { curl -sS -H "Authorization: Bearer $ENGTOK" -H "X-PACP-Actor: sam.engineer@example.com" "http://$CTRL/api/devices/$1/config" | j "d['tunnel_ip']"; }
declare -A TIP; for d in laptop phone tablet; do TIP[$d]=$(tip $d); done
echo "# tunnel addresses: laptop=${TIP[laptop]} phone=${TIP[phone]} tablet=${TIP[tablet]}"
DESTS="10.20.0.15:443 10.20.0.15:22 10.20.0.15:8443 10.20.0.30:8443 10.20.0.30:443 10.20.0.30:22"
DEVS="laptop phone tablet"
wait_status() { # GRANT PREFIX SECONDS
  for _ in $(seq $(( $3 * 4 ))); do s=$(status "$1"); [[ "$s" == "$2"* ]] && return 0; sleep 0.25; done; return 1; }

matrix() { # ROUND GRANTED_DEVICE GRANTED_DEST   -> real TCP for every (device,dest) cell
  local round=$1 gd=$2 gdest=$3 d a want got
  # granted cell first (a short grant must not run out while blocked cells time out)
  check "$round/cell/$gd->$gdest" CONNECTED "$(try $gd $gdest 20000)" "real TCP+echo through WireGuard from $gd to $gdest (the granted cell)" "WireGuard packets / echo reply"
  for d in $DEVS; do for a in $DESTS; do
    [[ $d == "$gd" && $a == "$gdest" ]] && continue
    want=BLOCKED; got=$(try $d $a 1500)
    check "$round/cell/$d->$a" "$want" "$got" "real TCP+echo through WireGuard from $d to $a (granted cell: $gd->$gdest)" "WireGuard packets / echo reply"
  done; done
}
matrix_blocked() { # ROUND -> every cell must be BLOCKED
  local d a
  for d in $DEVS; do for a in $DESTS; do
    check "$1/cell/$d->$a" BLOCKED "$(try $d $a 1500)" "real TCP from $d to $a" "WireGuard packets"
  done; done
}

# ---- Round A: laptop -> historian 443, revoke
G=$(grant laptop hist-443 10m); wait_status "$G" "ACTIVE (agent confirmed)" 10
check A/status "ACTIVE (agent confirmed)" "$(status $G)" "grant status after agent sync" "controller API"
matrix A laptop 10.20.0.15:443
check A/nft-exact "${TIP[laptop]} 10.20.0.15 443" "$(nft_elems)" "kernel set inet pacp grants holds exactly the granted (src,dst,port)" "nft -j list ruleset (python3-parsed)"
check_wg A/wg-peers "$(printf 'laptop %s/32 %s/128\nphone absent\ntablet absent' "${TIP[laptop]}" "$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(0xfd536772616e7400<<64 | int(ipaddress.ip_address(sys.argv[1]))))' "${TIP[laptop]}")")" "gateway WireGuard peers: only the granted device, with only its own two tunnel addresses"
OPEN=$(open_conn laptop 10.20.0.15:443 20000); CONN=$(echo "$OPEN" | j "d['conn']")
check A/open-conn CONNECTED "$(echo "$OPEN" | j "d['result']")" "long-lived connection opened" "echo reply"
check A/open-conn-echo CONNECTED "$(echo_conn $CONN)" "open connection passes data before revoke" "echo reply"
revoke "$G"; wait_status "$G" "REVOKED (agent confirmed" 10
check_has A/revoke-status "REVOKED (agent confirmed" "$(status $G)" "status after revoke" "controller API"
check A/open-conn-after-revoke BLOCKED "$(echo_conn $CONN 3000)" "already-open connection stops passing data after revoke" "echo on the same TCP connection"
check A/nft-empty-after-revoke "" "$(nft_elems)" "kernel set empty after revoke" "nft -j list ruleset"
check_wg A/wg-peers-after-revoke "$(printf 'laptop absent\nphone absent\ntablet absent')" "revoke removes the device's WireGuard peer"
matrix_blocked A-post

# ---- Round B: tablet -> scada 8443, then expiry
G=$(grant tablet scada-8443 45s); wait_status "$G" "ACTIVE (agent confirmed)" 10
matrix B tablet 10.20.0.30:8443
OPEN=$(open_conn tablet 10.20.0.30:8443 20000); CONN=$(echo "$OPEN" | j "d['conn']")
check B/nft-exact-or-expired-pending "${TIP[tablet]} 10.20.0.30 8443" "$(nft_elems)" "kernel set holds exactly the granted tuple (before deadline)" "nft -j list ruleset"
# wait until well past the 12 s deadline (matrix took longer already, usually)
while true; do s=$(status "$G"); [[ "$s" == EXPIRED* ]] && break; sleep 0.5; done
check_has B/expired-status "EXPIRED" "$(status $G)" "status after expiry" "controller API"
check B/open-conn-after-expiry BLOCKED "$(echo_conn $CONN 3000)" "already-open connection stops passing data after expiry" "echo on the same TCP connection"
check B/nft-empty-after-expiry "" "$(nft_elems)" "kernel set empty after expiry" "nft -j list ruleset"
check_wg B/wg-peers-after-expiry "$(printf 'laptop absent\nphone absent\ntablet none')" "expiry parks the peer: kept for a fast reconnect but with no allowed IPs"
matrix_blocked B-post

# ---- Round C: two grants at once (laptop->hist-22, phone->scada-443): exactly those two tuples, nothing else
G1=$(grant laptop hist-22 10m); G2=$(grant phone scada-443 10m); wait_status "$G1" "ACTIVE (agent confirmed)" 10; wait_status "$G2" "ACTIVE (agent confirmed)" 10
check C/nft-exact "$(printf '%s\n%s' "${TIP[laptop]} 10.20.0.15 22" "${TIP[phone]} 10.20.0.30 443" | sort)" "$(nft_elems)" "kernel set holds exactly the two granted tuples" "nft -j list ruleset"
for d in $DEVS; do for a in $DESTS; do
  w=BLOCKED; [[ "$d $a" == "laptop 10.20.0.15:22" || "$d $a" == "phone 10.20.0.30:443" ]] && w=CONNECTED
  check "C/cell/$d->$a" $w "$(try $d $a $([[ $w == CONNECTED ]] && echo 20000 || echo 1500))" "real TCP from $d to $a" "WireGuard packets / echo"
done; done
revoke "$G1"; wait_status "$G1" "REVOKED (agent confirmed" 10
check C/nft-after-one-revoke "${TIP[phone]} 10.20.0.30 443" "$(nft_elems)" "only the other grant's tuple remains after revoking one" "nft -j list ruleset"
check C/revoked-cell BLOCKED "$(try laptop 10.20.0.15:22 1500)" "revoked cell blocked" "real TCP"
check C/other-cell-still CONNECTED "$(try phone 10.20.0.30:443 20000)" "unrelated grant keeps working" "real TCP"
revoke "$G2"; wait_status "$G2" "REVOKED (agent confirmed" 10
check C/nft-empty "" "$(nft_elems)" "kernel set empty" "nft -j list ruleset"
check_wg C/wg-peers-after-revokes "$(printf 'laptop absent\nphone absent\ntablet none')" "both revoked peers removed; the expired tablet peer is still parked with no allowed IPs"

emit SKIP third-device-other-user "third device belonging to another user: wglab reads every device config with one engineer's token, so all three devices belong to sam.engineer" "n/a"
totals

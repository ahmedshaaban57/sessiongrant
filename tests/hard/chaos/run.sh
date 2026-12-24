#!/usr/bin/env bash
# Hard test area 3: chaos (SIGKILL controller/agent, partitions, revoke while down, strict-mode timing) with REAL
# WireGuard traffic as the verdict. Usage: sudo tests/hard/chaos/run.sh   (state in var/hard-chaos; ~10 min)
AREA=chaos; DIR=var/hard-chaos; ORIG_SCRIPT=$(readlink -f "$0")
source "$(dirname "$ORIG_SCRIPT")/../enforcement/common.sh"
hard_init "$@"
hard_seed; start_ctrl; start_lab; start_agent; sleep 1.5
H=10.20.0.15:443; SYNCMS=1000

# The control-path cut drops TCP from uid 0 (the agent) to the controller port; API calls run as another uid so the
# test itself can still talk to the controller while the agent cannot.
api() { setpriv --reuid=12345 --regid=12345 --clear-groups curl -sS -H "Authorization: Bearer $TOKEN" -H "X-PACP-Actor: $ADMIN" -H 'Content-Type: application/json' "$@"; }
cut_on()  { nft -f - <<NFT
table inet chaoscut {
  chain out {
    type filter hook output priority -10; policy accept;
    meta skuid 0 tcp dport $CTRL_PORT drop
  }
}
NFT
}
cut_off() { nft delete table inet chaoscut 2>/dev/null || true; }
wait_status() { for _ in $(seq $(( $3 * 4 ))); do s=$(status "$1"); [[ "$s" == "$2"* ]] && return 0; sleep 0.25; done; return 1; }
iso_ms() { python3 -c "import sys,datetime; print(int(datetime.datetime.fromisoformat(sys.argv[1].replace('Z','+00:00')).timestamp()*1000))" "$1"; }
# poll_blocked DEVICE ADDR MAXMS -> prints the epoch-ms at which the first BLOCKED (100 ms attempts) came back; "none" if not within MAXMS
poll_blocked() { local t0=$(now_ms) r; while (( $(now_ms) - t0 < $3 )); do r=$(try $1 $2 100); [[ $r == BLOCKED ]] && { now_ms; return; }; sleep 0.05; done; echo none; }
# stable_blocked: first-BLOCKED must be real (a 1.5 s patient attempt also BLOCKED)
confirm_blocked() { [[ $(try $1 $2 1500) == BLOCKED ]] && echo yes || echo no; }
stats() { printf '%s\n' "$@" | sort -n | python3 -c "import sys; v=[int(x) for x in sys.stdin.read().split()]; print('min=%d median=%d max=%d ms (n=%d)'%(v[0],sorted(v)[len(v)//2],v[-1],len(v)))"; }
revoked_ok() { [[ "$(status $1)" == "REVOKED (agent confirmed"* ]]; }
cleanup_grants() { cut_off; partition false 2>/dev/null; }
MEASURES=()

# poll status for SECS seconds every 250 ms; echo "ok" if every sample contains REVOCATION PENDING, else the offending status
pending_whole_time() { local end=$(( $(date +%s) + $2 )) s; while (( $(date +%s) < end )); do s=$(status "$1"); [[ "$s" == *"REVOCATION PENDING"* ]] || { echo "$s"; return; }; sleep 0.25; done; echo ok; }

###########################################################################
# CH1: SIGKILL controller mid-run; agent keeps enforcing until the deadline then blocks (3 runs, measured)
###########################################################################
CH1=()
for run in 1 2 3; do
  G=$(grant laptop hist-443 25s); wait_status $G "ACTIVE (agent confirmed)" 10
  EXP=$(iso_ms "$(api http://$CTRL/api/grants/$G | j "d['recorded']['expires_at']")")
  check ch1.$run/connect CONNECTED "$(try laptop $H 20000)" "laptop->historian before controller kill" "real TCP+echo"
  kill9_ctrl
  check ch1.$run/during-ctrl-down CONNECTED "$(try laptop $H 5000)" "controller SIGKILLed: agent keeps enforcing the signed grant until its deadline" "real TCP+echo"
  while (( $(now_ms) < EXP - 1500 )); do sleep 0.2; done
  B=$(poll_blocked laptop $H 6000)
  if [[ $B == none ]]; then emit FAIL ch1.$run/blocked-at-deadline "still CONNECTED >4.5 s after the signed deadline while the controller is dead" "real TCP every ~100 ms"
  else REL=$(( B - EXP )); CH1+=("$REL")
    if (( REL <= 2500 )); then emit PASS ch1.$run/blocked-at-deadline "controller dead: first BLOCKED at deadline+${REL} ms (limit 2500)" "real TCP every ~100 ms, wall clock"
    else emit FAIL ch1.$run/blocked-at-deadline "controller dead: first BLOCKED ${REL} ms after the signed deadline (limit 2500)" "real TCP every ~100 ms, wall clock"; fi; fi
  check ch1.$run/confirm-blocked yes "$(confirm_blocked laptop $H)" "still blocked after deadline (controller still dead)" "real TCP"
  check ch1.$run/nft-empty "" "$(nft_elems)" "kernel set empty after deadline, controller dead" "nft -j list ruleset"
  start_ctrl; sleep 3
  check_has ch1.$run/status-after-restart "EXPIRED" "$(status $G)" "controller restarted: grant EXPIRED" "controller API"
done
echo "# MEASURE ch1 (controller SIGKILLed; first BLOCKED relative to signed deadline): ${CH1[*]} => $(stats "${CH1[@]}")"

###########################################################################
# CH2: SIGKILL agent holding a grant; kernel nft timeout still ends access at the deadline (3 runs, measured)
###########################################################################
CH2=()
for run in 1 2 3; do
  G=$(grant laptop hist-443 25s); wait_status $G "ACTIVE (agent confirmed)" 10
  EXP=$(iso_ms "$(api http://$CTRL/api/grants/$G | j "d['recorded']['expires_at']")")
  check ch2.$run/connect CONNECTED "$(try laptop $H 20000)" "laptop->historian before agent kill" "real TCP+echo"
  kill9_agent
  check ch2.$run/agent-dead-before-deadline CONNECTED "$(try laptop $H 5000)" "agent SIGKILLed: kernel rule still carries the grant before the deadline" "real TCP+echo"
  while (( $(now_ms) < EXP - 1500 )); do sleep 0.2; done
  B=$(poll_blocked laptop $H 6000)
  if [[ $B == none ]]; then emit FAIL ch2.$run/kernel-timeout "access still open >4.5 s after the signed deadline with the agent dead" "real TCP; nft element timeout"
  else rel=$(( B - EXP )); CH2+=("$rel")
    if (( rel <= 2500 )); then emit PASS ch2.$run/kernel-timeout "agent dead: first BLOCKED ${rel} ms after the signed deadline (limit 2500)" "real TCP every ~100 ms, wall clock"
    else emit FAIL ch2.$run/kernel-timeout "agent dead: access ended ${rel} ms after the signed deadline (limit 2500)" "real TCP every ~100 ms, wall clock"; fi; fi
  check ch2.$run/confirm-blocked yes "$(confirm_blocked laptop $H)" "still blocked (agent dead)" "real TCP"
  check ch2.$run/nft-empty "" "$(nft_elems)" "kernel removed the element at its timeout (agent dead)" "nft -j list ruleset"
  start_agent; sleep 2.5
  check_has ch2.$run/status-after-agent-restart "EXPIRED" "$(status $G)" "agent restarted: grant EXPIRED" "controller API"
done
echo "# MEASURE ch2 (agent SIGKILLed; first BLOCKED relative to signed deadline): ${CH2[*]} => $(stats "${CH2[@]}")"

###########################################################################
# CH3: revoke during partition via agent /partition: PENDING the whole time until confirmed
###########################################################################
G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
OPEN=$(open_conn laptop $H 20000); CONN=$(echo "$OPEN" | j "d['conn']")
partition true; sleep 1.5; revoke $G
check_has ch3/pending-now "REVOCATION PENDING" "$(status $G)" "right after revoke, agent partitioned" "controller API"
check ch3/pending-whole-time ok "$(pending_whole_time $G 6)" "status contains REVOCATION PENDING in every 250 ms sample for 6 s" "controller API polled"
T_OPEN=$(echo_conn $CONN); T_NEW=$(try laptop $H 20000)
emit PASS ch3/traffic-measured "while pending (agent has not removed the rule): open connection=$T_OPEN new connection=$T_NEW (pending status is honest about this)" "real TCP"
check_has ch3/still-pending-after-traffic "REVOCATION PENDING" "$(status $G)" "still pending after the traffic probes" "controller API"
partition false; wait_status $G "REVOKED (agent confirmed" 10
check_has ch3/confirmed "REVOKED (agent confirmed" "$(status $G)" "after heal, confirmed revoked" "controller API"
check ch3/open-conn-blocked BLOCKED "$(echo_conn $CONN 3000)" "open connection cut after confirmation" "echo"
check ch3/new-blocked BLOCKED "$(try laptop $H 1500)" "new connection blocked after confirmation" "real TCP"
check ch3/nft-empty "" "$(nft_elems)" "kernel set empty" "nft -j list ruleset"

###########################################################################
# CH4: revoke while the control path is cut by nft (drop tcp to controller port from the agent)
###########################################################################
G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
check ch4/connect CONNECTED "$(try laptop $H 20000)" "before the cut" "real TCP"
cut_on; sleep 1.5; revoke $G
check ch4/cut-effective "yes" "$(nft list table inet chaoscut >/dev/null 2>&1 && echo yes || echo no)" "nft drop rule for agent->controller installed" "nft list table"
check_has ch4/pending-now "REVOCATION PENDING" "$(status $G)" "right after revoke, control path cut" "controller API"
check ch4/pending-whole-time ok "$(pending_whole_time $G 7)" "REVOCATION PENDING in every sample for 7 s of cut" "controller API polled"
T_NEW=$(try laptop $H 20000)
emit PASS ch4/traffic-measured "while pending and cut: new connection=$T_NEW" "real TCP"
check_has ch4/still-pending "REVOCATION PENDING" "$(status $G)" "still pending after probes (no confirmation was possible)" "controller API"
cut_off; wait_status $G "REVOKED (agent confirmed" 15
check_has ch4/confirmed "REVOKED (agent confirmed" "$(status $G)" "after restoring the path, confirmed revoked" "controller API"
check ch4/new-blocked BLOCKED "$(try laptop $H 1500)" "blocked after confirmation" "real TCP"
check ch4/nft-empty "" "$(nft_elems)" "kernel set empty" "nft -j list ruleset"

###########################################################################
# CH5: revoke while the agent is dead, then restart it
###########################################################################
G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
kill9_agent; revoke $G
check ch5/pending-whole-time ok "$(pending_whole_time $G 6)" "agent dead: REVOCATION PENDING in every sample for 6 s" "controller API polled"
emit PASS ch5/traffic-measured "agent dead, revoked: new connection=$(try laptop $H 20000) (nothing can remove the kernel rule before restart: documented limitation)" "real TCP"
start_agent; wait_status $G "REVOKED (agent confirmed" 15
check_has ch5/confirmed "REVOKED (agent confirmed" "$(status $G)" "after agent restart, confirmed revoked" "controller API"
check ch5/blocked BLOCKED "$(try laptop $H 1500)" "blocked after restart" "real TCP"
check ch5/nft-empty "" "$(nft_elems)" "kernel set empty" "nft -j list ruleset"

###########################################################################
# CH6: restart controller in the middle of a revoke
###########################################################################
G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
partition true; sleep 1.5; revoke $G; kill9_ctrl; start_ctrl
check_has ch6a/pending-after-restart "REVOCATION PENDING" "$(status $G)" "controller SIGKILLed and restarted while the revoke is unconfirmed: still pending (persisted)" "controller API after restart"
check ch6a/pending-whole-time ok "$(pending_whole_time $G 4)" "pending in every sample" "controller API polled"
partition false; wait_status $G "REVOKED (agent confirmed" 15
check_has ch6a/confirmed "REVOKED (agent confirmed" "$(status $G)" "confirmed after heal" "controller API"
check ch6a/blocked BLOCKED "$(try laptop $H 1500)" "blocked" "real TCP"
# b: SIGKILL the controller immediately after the revoke call returns (no partition)
G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
revoke $G; kill9_ctrl; start_ctrl; wait_status $G "REVOKED (agent confirmed" 15
check_has ch6b/confirmed "REVOKED (agent confirmed" "$(status $G)" "controller killed right after revoke, restarted: revoke still reaches the agent and is confirmed" "controller API"
check ch6b/blocked BLOCKED "$(try laptop $H 1500)" "blocked" "real TCP"
check ch6b/nft-empty "" "$(nft_elems)" "kernel set empty" "nft -j list ruleset"

###########################################################################
# CH7: strict mode max_offline=6s: cut control path, measure time until traffic stops (3 runs)
###########################################################################
api -X POST "http://$CTRL/api/services/$(seedv "['service_ids']['hist-443']")/mode" -d '{"max_offline":"6s"}' >/dev/null
CH7=(); BOUND=$(( 6000 + SYNCMS + 1000 ))
for run in 1 2 3; do
  G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
  check ch7.$run/connect CONNECTED "$(try laptop $H 20000)" "before the cut (strict service)" "real TCP"
  T0=$(now_ms); cut_on
  B=$(poll_blocked laptop $H 15000)
  if [[ $B == none ]]; then emit FAIL ch7.$run/strict-stop "traffic never stopped within 15 s of the cut (max_offline 6s)" "real TCP every ~100 ms"
  else B=$(( B - T0 )); CH7+=($B)
    if (( B <= BOUND )); then emit PASS ch7.$run/strict-stop "first BLOCKED ${B} ms after the cut (limit ${BOUND} = max_offline 6000 + sync ${SYNCMS} + 1000)" "real TCP every ~100 ms, wall clock"
    else emit FAIL ch7.$run/strict-stop "first BLOCKED ${B} ms after the cut (limit ${BOUND} = 6000+${SYNCMS}+1000)" "real TCP every ~100 ms, wall clock"; fi; fi
  check ch7.$run/confirm-blocked yes "$(confirm_blocked laptop $H)" "stays blocked while cut" "real TCP"
  cut_off; sleep 3
  check ch7.$run/restored CONNECTED "$(try laptop $H 20000)" "after control path restored, strict grant works again" "real TCP"
  revoke $G; wait_status $G "REVOKED (agent confirmed" 10
done
echo "# MEASURE ch7 (strict stop, ms after cut): ${CH7[*]}  => $(stats "${CH7[@]}")"

###########################################################################
# CH8: revoke-to-blocked with a healthy link (3 runs); strict mode off again
###########################################################################
api -X POST "http://$CTRL/api/services/$(seedv "['service_ids']['hist-443']")/mode" -d '{"max_offline":"0"}' >/dev/null
CH8=(); LIM=$(( SYNCMS + 1000 ))
for run in 1 2 3; do
  G=$(grant laptop hist-443 10m); wait_status $G "ACTIVE (agent confirmed)" 10
  check ch8.$run/connect CONNECTED "$(try laptop $H 20000)" "before revoke" "real TCP"
  T0=$(now_ms); revoke $G; B=$(poll_blocked laptop $H 10000)
  if [[ $B == none ]]; then emit FAIL ch8.$run/revoke-to-blocked "traffic not blocked within 10 s of revoke on a healthy link" "real TCP every ~100 ms"
  else TB=$(( B - T0 )); CH8+=($TB); (( TB <= LIM + 300 )) && emit PASS ch8.$run/revoke-to-blocked "revoke call to first BLOCKED = ${TB} ms (limit ${LIM}+300 probe slack)" "real TCP every ~100 ms" || emit FAIL ch8.$run/revoke-to-blocked "revoke call to first BLOCKED = ${TB} ms (limit ${LIM}+300)" "real TCP every ~100 ms"; fi
done
echo "# MEASURE ch8 (revoke API call to first BLOCKED, healthy link): ${CH8[*]}  => $(stats "${CH8[@]}")"
totals

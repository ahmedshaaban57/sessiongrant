#!/usr/bin/env bash
# Tries the real firewall on Linux, inside three small pretend machines
# (network namespaces): laptop - gateway - service. Needs root, Go, nft and ip.
# Your own network and firewall are not touched.
set -euo pipefail
cd "$(dirname "$0")"
[[ $(id -u) -eq 0 ]] || { echo "run it with sudo"; exit 2; }
T=$(mktemp -d)
go build -o "$T/mini" .
L=mini-laptop G=mini-gateway S=mini-service
clean() { kill $(jobs -p) 2>/dev/null || true; for n in $L $G $S; do ip netns del $n 2>/dev/null || true; done; rm -rf "$T"; }
trap clean EXIT
for n in $L $G $S; do ip netns add $n; ip -n $n link set lo up; done
ip link add name a netns $L type veth peer name a netns $G
ip link add name b netns $S type veth peer name b netns $G
ip -n $L addr add 10.1.0.2/24 dev a; ip -n $G addr add 10.1.0.1/24 dev a
ip -n $S addr add 10.2.0.2/24 dev b; ip -n $G addr add 10.2.0.1/24 dev b
for x in "$L a" "$G a" "$G b" "$S b"; do set -- $x; ip -n $1 link set dev $2 up; done
ip -n $L route add default via 10.1.0.1; ip -n $S route add default via 10.2.0.1
ip netns exec $G sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward'

ip netns exec $S python3 -m http.server 8000 >/dev/null 2>&1 &
ip netns exec $G "$T/mini" server >"$T/server.log" &
sleep 1
ip netns exec $G "$T/mini" gateway "$(awk '{print $NF; exit}' "$T/server.log")" firewall >/dev/null &
sleep 2
FAILED=0
ask() { ip netns exec $G curl -s "$@"; }
try() { # try WHAT open|closed
  if ip netns exec $L curl -s -m 2 -o /dev/null http://10.2.0.2:8000/; then got=open; else got=closed; fi
  if [[ $got == "$2" ]]; then echo "PASS  $1: $got"; else echo "FAIL  $1: want $2, got $got"; FAILED=1; fi
}
try "nobody gave access" closed
id=$(ask -d device=10.1.0.2 -d service=10.2.0.2:8000 -d for=1h 127.0.0.1:9000/give); sleep 2
try "access for an hour" open
ask -d id="$id" 127.0.0.1:9000/revoke; sleep 2
ask 127.0.0.1:9000/list
try "revoked" closed
ask -d device=10.1.0.2 -d service=10.2.0.2:8000 -d for=6s 127.0.0.1:9000/give >/dev/null; sleep 2
try "access for 6 seconds" open
kill %2; echo "the server is dead now"; sleep 6
try "the time ended without a server" closed
exit $FAILED

//go:build linux

package enforce_test

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/svcaddr"
	"github.com/ahmedshaaban57/sessiongrant/internal/wglab"
)

// Four services on one machine and one port number, so a rule that forgets the
// protocol or the IP version lets the wrong one through.
var kindServices = []string{"10.20.0.50:7000", "10.20.0.50:7000/udp", "[fd00:20::50]:7000", "[fd00:20::50]:7000/udp"}

func newKindRig(t *testing.T) (*rig, []string) {
	t.Helper()
	svcs := kindServices
	if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil {
		t.Log("this kernel has no IPv6: only the IPv4 kinds are tried with real traffic")
		svcs = svcs[:2]
	}
	lk, _ := wgtypes.GeneratePrivateKey()
	pk, _ := wgtypes.GeneratePrivateKey()
	routed := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("10.20.0.0/24"), netip.MustParsePrefix("fd00:20::/64"), svcaddr.Tunnel6Prefix}
	lab, err := wglab.Start(wglab.Config{Iface: "pacpwg0", ListenPort: 51820, GatewayAddr: netip.MustParsePrefix("100.64.0.1/24"), Services: svcs,
		Clients: []wglab.ClientSpec{{Name: "laptop", Private: lk, Addr: laptopIP}, {Name: "phone", Private: pk, Addr: phoneIP}}, Routed: routed})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lab.Close)
	wg, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Teardown() })
	return &rig{lab: lab, wg: wg, laptop: lk.PublicKey(), phone: pk.PublicKey()}, svcs
}

// retry tries for up to 20 s: UDP has no retransmission of its own, and a new
// peer may need a second WireGuard handshake.
func (r *rig) retry(t *testing.T, client, addr string) bool {
	t.Helper()
	for range 20 {
		if r.try(t, client, addr, time.Second).Connected {
			return true
		}
	}
	return false
}

// TestEveryKindOfServiceIsItsOwnDoor: for TCP and UDP over IPv4 and IPv6, with
// real traffic: nothing without a grant, a grant opens that one kind for that
// one device, removing it cuts a conversation that is going on.
func TestEveryKindOfServiceIsItsOwnDoor(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r, svcs := newKindRig(t)
	ctx := context.Background()
	rule := func(id, svc string, key wgtypes.Key, ip netip.Addr) enforce.Rule {
		return enforce.Rule{GrantID: id, DeviceKey: key, TunnelIP: ip, ServiceID: svc, ServiceAddr: svc, TTL: time.Hour}
	}
	// The phone is a working peer with access to something else, so that
	// what blocks it below is the rule and not a missing tunnel.
	if err := r.wg.Apply(ctx, rule("phone", svcs[0], r.phone, phoneIP)); err != nil {
		t.Fatal(err)
	}
	if !r.retry(t, "phone", svcs[0]) {
		t.Fatal("the phone's own access must work")
	}
	for i, open := range svcs {
		if r.try(t, "laptop", open, time.Second).Connected {
			t.Fatalf("%s is open without a grant", open)
		}
		g := rule("g", open, r.laptop, laptopIP)
		if err := r.wg.Apply(ctx, g); err != nil {
			t.Fatal(err)
		}
		if !r.retry(t, "laptop", open) {
			t.Fatalf("%s must be open with a grant", open)
		}
		if ok, err := r.wg.Permits(g); err != nil || !ok {
			t.Fatalf("Permits(%s) = %v, %v", open, ok, err)
		}
		if id, ok := r.wg.Allowed(r.laptop, open); !ok || id != "g" {
			t.Fatalf("Allowed(%s) = %q, %v", open, id, ok)
		}
		for j, other := range svcs {
			if j != i && r.try(t, "laptop", other, time.Second).Connected {
				t.Fatalf("a grant for %s also opened %s", open, other)
			}
		}
		if i > 0 && r.try(t, "phone", open, time.Second).Connected {
			t.Fatalf("the laptop's grant for %s let the phone in", open)
		}
		conn, res := r.lab.Open(ctx, "laptop", open, 3*time.Second)
		if !res.Connected || !r.lab.Echo(conn, 3*time.Second).Connected {
			t.Fatalf("%s: could not keep a conversation open: %+v", open, res)
		}
		if err := r.wg.Remove(ctx, "g"); err != nil {
			t.Fatal(err)
		}
		if r.lab.Echo(conn, 2*time.Second).Connected {
			t.Fatalf("%s: the open conversation went on after the grant was removed", open)
		}
		if ok, _ := r.wg.Permits(g); ok {
			t.Fatalf("Permits(%s) after the removal", open)
		}
	}
}

// TestKindsKernelTimeout: the kernel ends each kind on its own.
func TestKindsKernelTimeout(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r, svcs := newKindRig(t)
	for _, s := range kindServices { // the kernel can hold all four, also without IPv6
		if err := r.wg.Apply(context.Background(), enforce.Rule{GrantID: s, DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: s, ServiceAddr: s, TTL: 5 * time.Second}); err != nil {
			t.Fatal(err)
		}
	}
	in, err := r.wg.Installed()
	if err != nil || len(in) != 4 {
		t.Fatalf("installed %v, %v", in, err)
	}
	for _, i := range in {
		want := "100.64.0.2 . 10.20.0.50 . 7000"
		if strings.HasPrefix(i.GrantID, "[") {
			want = "fd53:6772:616e:7400::6440:2 . fd00:20::50 . 7000"
		}
		if !i.PeerOK || i.Element != want || i.Remaining <= 0 || i.Remaining > 5*time.Second {
			t.Errorf("%s: kernel holds %+v, want %s", i.GrantID, i, want)
		}
	}
	time.Sleep(5500 * time.Millisecond)
	for _, s := range svcs {
		if r.try(t, "laptop", s, time.Second).Connected {
			t.Errorf("%s still open after the kernel timeout", s)
		}
	}
}

// TestGuardCoversEveryKind: a machine on the gateway's ordinary network cannot
// reach a guarded service of any kind, still can reach one that is not on the
// list, and the guard comes back after a restart and a reboot.
func TestGuardCoversEveryKind(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r, svcs := newKindRig(t)
	lan(t)
	if len(svcs) == 4 {
		for _, c := range []string{"ip -6 addr add fd00:77::1/64 dev lan0 nodad", lanIn + "ip -6 addr add fd00:77::2/64 dev eth0 nodad", lanIn + "ip -6 route add default via fd00:77::1"} {
			if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", c, err, out)
			}
		}
		time.Sleep(time.Second)
	}
	reach := func(s string) bool {
		a, _ := svcaddr.Parse(s)
		kind := "SOCK_STREAM"
		if a.UDP {
			kind = "SOCK_DGRAM"
		}
		py := "import socket,sys\ns=socket.socket(socket." + map[bool]string{true: "AF_INET6", false: "AF_INET"}[a.Addr().Is6()] + ",socket." + kind + ")\ns.settimeout(1.5)\ns.connect((sys.argv[1],7000))\ns.send(b'x\\n')\ns.recv(99)"
		return exec.Command("sh", "-c", lanIn+"python3 -c \"$1\" "+a.Addr().String(), "sh", py).Run() == nil
	}
	for i, s := range svcs {
		if !reach(s) {
			t.Fatalf("before the guard the LAN machine must reach %s, or this test proves nothing", s)
		}
		if err := r.wg.GuardServices([]string{s}); err != nil {
			t.Fatal(err)
		}
		if reach(s) {
			t.Fatalf("the LAN machine reached %s past the guard", s)
		}
		if other := svcs[(i+1)%len(svcs)]; !reach(other) {
			t.Fatalf("%s is not guarded and must stay reachable", other)
		}
	}
	state := t.TempDir() + "/fronted.json"
	cfg := enforce.WireGuardConfig{Interface: "pacpwg0", StateFile: state}
	a, err := enforce.NewWireGuard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.GuardServices(kindServices); err != nil {
		t.Fatal(err)
	}
	guarded := func(when string) {
		t.Helper()
		for i, set := range []string{"fronted", "fronted_udp", "fronted6", "fronted6_udp"} {
			if out := nftCmd(t, "list", "set", "inet", "pacp", set); strings.Count(out, "50 . 7000") != 1 {
				t.Errorf("%s, %s must hold %s:\n%s", when, set, kindServices[i], out)
			}
		}
		for _, s := range svcs {
			if reach(s) {
				t.Errorf("%s, the LAN machine reached %s", when, s)
			}
		}
	}
	guarded("after the sync")
	if _, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"}); err != nil {
		t.Fatal(err)
	}
	guarded("after an agent restart")
	nftCmd(t, "flush", "ruleset")
	if n, done, err := enforce.InstallGuard(cfg); err != nil || !done || n != 4 {
		t.Fatalf("boot guard: %d %v %v", n, done, err)
	}
	guarded("after a reboot")
}

// TestUpgradeReadsTheOldTable: the first start of this version finds the table
// that version 0.5 left. The services stay guarded and the evidence of what was
// open is kept.
func TestUpgradeReadsTheOldTable(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	r.wg.Teardown()
	nftCmd(t, "add table inet pacp; add set inet pacp grants { type ipv4_addr . ipv4_addr . inet_service; flags timeout; }; "+
		"add set inet pacp fronted { type ipv4_addr . inet_service; }; add element inet pacp fronted { 10.20.0.15 . 443 }; "+
		"add element inet pacp grants { 100.64.0.2 . 10.20.0.15 . 443 timeout 1h }")
	wg, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Teardown() })
	if out := nftCmd(t, "list", "set", "inet", "pacp", "fronted"); !strings.Contains(out, "10.20.0.15 . 443") {
		t.Fatal("the guard was lost: " + out)
	}
	rule := enforce.Rule{TunnelIP: laptopIP, ServiceAddr: historian}
	if was, left, known := wg.AtStart(rule); !was || !known || left < 59*time.Minute {
		t.Fatalf("evidence lost: %v %v %v", was, left, known)
	}
	if open, err := wg.Permits(rule); err != nil || open {
		t.Fatalf("a new start must begin closed: %v %v", open, err)
	}
}

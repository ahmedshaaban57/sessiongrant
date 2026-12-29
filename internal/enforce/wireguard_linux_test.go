//go:build linux

package enforce_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/wglab"
)

// inThrowawayNetns re-runs the calling test inside fresh network and mount
// namespaces (unshare -n -m) with a private tmpfs on /run, so the fixture's
// TUN device, addresses, nftables table and UAPI socket never touch the host.
// It returns true in the child, where the test body should run.
func inThrowawayNetns(t *testing.T) bool {
	t.Helper()
	if os.Getenv("PACP_IN_NETNS") == "1" {
		if err := syscall.Mount("tmpfs", "/run", "tmpfs", 0, ""); err != nil {
			t.Fatalf("private /run: %v", err)
		}
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces, TUN and nftables")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("unshare(1) not found")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun")
	}
	// The product talks to the kernel itself; only these tests use nft, to
	// look at the rules with a tool that is not ours.
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft(8) not found: install the nftables package to run this test")
	}
	if err := exec.Command(unshare, "-n", "-m", "true").Run(); err != nil {
		t.Skipf("cannot create namespaces here: %v", err)
	}
	cmd := exec.Command(unshare, "-n", "-m", "--", os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), "PACP_IN_NETNS=1")
	out, err := cmd.CombinedOutput()
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		t.Log("netns| " + line)
	}
	if err != nil {
		t.Fatalf("test in network namespace failed: %v", err)
	}
	return false
}

const (
	historian = "10.20.0.15:443"
	scada     = "10.20.0.30:8443"
)

// Tunnel addresses as the controller would assign and sign them.
var (
	laptopIP = netip.MustParseAddr("100.64.0.2")
	phoneIP  = netip.MustParseAddr("100.64.0.3")
)

type rig struct {
	lab           *wglab.Lab
	wg            *enforce.WireGuard
	laptop, phone wgtypes.Key
}

func newRig(t *testing.T) *rig {
	t.Helper()
	lk, _ := wgtypes.GeneratePrivateKey()
	pk, _ := wgtypes.GeneratePrivateKey()
	lab, err := wglab.Start(wglab.Config{
		Iface: "pacpwg0", ListenPort: 51820, GatewayAddr: netip.MustParsePrefix("100.64.0.1/24"),
		Services: []string{historian, scada},
		Clients: []wglab.ClientSpec{
			{Name: "laptop", Private: lk, Addr: laptopIP},
			{Name: "phone", Private: pk, Addr: phoneIP},
		},
		Routed: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/24"), netip.MustParsePrefix("10.20.0.0/24")},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lab.Close)
	wg, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Teardown() })
	return &rig{lab: lab, wg: wg, laptop: lk.PublicKey(), phone: pk.PublicKey()}
}

// try dials through the tunnel. Allowed paths may need one WireGuard
// handshake retry (5 s in wireguard-go) right after a peer is added.
func (r *rig) try(t *testing.T, client, addr string, timeout time.Duration) wglab.Result {
	t.Helper()
	c, _ := r.lab.Client(client)
	res := c.Try(context.Background(), addr, timeout)
	t.Logf("%s -> %s: %s %s (%s)", client, addr, res.Verdict(), res.Reply+res.Error, res.Took.Round(time.Millisecond))
	return res
}

func TestWireGuardBackendFiltersRealTunnelTraffic(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()

	if r.try(t, "laptop", historian, 2*time.Second).Connected {
		t.Fatal("no grant: laptop must not reach the historian")
	}
	if _, ok := r.wg.Allowed(r.laptop, "hist"); ok {
		t.Fatal("no grant: Allowed must be false")
	}

	if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "g1", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if res := r.try(t, "laptop", historian, 8*time.Second); !res.Connected || !strings.Contains(res.Reply, historian) {
		t.Fatalf("granted laptop must reach the historian through the tunnel: %+v", res)
	}
	if gid, ok := r.wg.Allowed(r.laptop, "hist"); !ok || gid != "g1" {
		t.Fatalf("Allowed must read g1 back from the kernel, got %q %v", gid, ok)
	}
	inst, err := r.wg.Installed()
	if err != nil || len(inst) != 1 || inst[0].Element != "100.64.0.2 . 10.20.0.15 . 443" || !inst[0].PeerOK ||
		inst[0].Remaining <= 59*time.Minute || inst[0].Remaining > time.Hour {
		t.Fatalf("kernel state: %+v %v", inst, err)
	}
	t.Logf("kernel element: %+v", inst[0])
	if r.try(t, "laptop", scada, 2*time.Second).Connected {
		t.Fatal("grant is for one service: laptop must not reach scada")
	}
	if r.try(t, "phone", historian, 2*time.Second).Connected {
		t.Fatal("grant is for one device: phone must not reach the historian")
	}

	// An established connection is cut when the rule goes away.
	id, res := r.lab.Open(ctx, "laptop", historian, 8*time.Second)
	if !res.Connected {
		t.Fatalf("open: %+v", res)
	}
	if res := r.lab.Echo(id, 2*time.Second); !res.Connected {
		t.Fatalf("echo before removal: %+v", res)
	}
	if err := r.wg.Remove(ctx, "g1"); err != nil {
		t.Fatal(err)
	}
	if res := r.lab.Echo(id, 2*time.Second); res.Connected {
		t.Fatalf("established connection must stop working after removal: %+v", res)
	}
	if r.try(t, "laptop", historian, 2*time.Second).Connected {
		t.Fatal("after removal laptop must not reach the historian")
	}
	if _, ok := r.wg.Allowed(r.laptop, "hist"); ok {
		t.Fatal("after removal Allowed must be false")
	}
	if inst, _ := r.wg.Installed(); len(inst) != 0 {
		t.Fatalf("after removal nothing is managed: %+v", inst)
	}
}

// The kernel removes the element when the TTL runs out, with no help from
// the agent (as if the agent process had died).
func TestWireGuardKernelTimeoutEndsAccessWithoutAgent(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	if err := r.wg.Apply(context.Background(), enforce.Rule{GrantID: "g2", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: 9 * time.Second}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if !r.try(t, "laptop", historian, 8*time.Second).Connected {
		t.Fatal("must connect within TTL")
	}
	time.Sleep(time.Until(start.Add(9*time.Second + 500*time.Millisecond)))
	if r.try(t, "laptop", historian, 2*time.Second).Connected {
		t.Fatal("kernel timeout must end access with no agent action")
	}
	inst, err := r.wg.Installed()
	if err != nil || len(inst) != 1 || inst[0].Element != "" {
		t.Fatalf("element must be gone from the kernel set: %+v %v", inst, err)
	}
	if _, ok := r.wg.Allowed(r.laptop, "hist"); ok {
		t.Fatal("Allowed reads the kernel and must report the grant gone")
	}
}

func TestWireGuardSharedElementSurvivesOneOfTwoGrants(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()
	for _, id := range []string{"gA", "gB"} {
		if err := r.wg.Apply(ctx, enforce.Rule{GrantID: id, DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.wg.Remove(ctx, "gA"); err != nil {
		t.Fatal(err)
	}
	if gid, ok := r.wg.Allowed(r.laptop, "hist"); !ok || gid != "gB" {
		t.Fatalf("gB still grants access, got %q %v", gid, ok)
	}
	if !r.try(t, "laptop", historian, 8*time.Second).Connected {
		t.Fatal("gB still grants access")
	}
	if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "gX", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: "historian.local:443"}); err == nil {
		t.Fatal("non-IP service address must be refused")
	}
	unknown, _ := wgtypes.GeneratePrivateKey()
	if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "gY", DeviceKey: unknown.PublicKey(), ServiceID: "hist", ServiceAddr: historian}); err == nil {
		t.Fatal("device without a tunnel address must be refused")
	}
}

// TestWireGuardRefusesKeyAddressContradiction: one key, one address. If a
// second rule pairs the same key with another address, or the same address
// with another key, Apply refuses it instead of letting WireGuard move the
// /32 to a different peer. The installed grant keeps working.
func TestWireGuardRefusesKeyAddressContradiction(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()
	if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "g1", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "g2", DeviceKey: r.laptop, TunnelIP: phoneIP, ServiceID: "scada", ServiceAddr: scada, TTL: time.Hour}); err == nil {
		t.Fatal("same key with a different address must be refused")
	}
	if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "g3", DeviceKey: r.phone, TunnelIP: laptopIP, ServiceID: "scada", ServiceAddr: scada, TTL: time.Hour}); err == nil {
		t.Fatal("same address with a different key must be refused")
	}
	if gid, ok := r.wg.Allowed(r.laptop, "hist"); !ok || gid != "g1" {
		t.Fatalf("g1 must still be installed, got %q %v", gid, ok)
	}
	if _, ok := r.wg.Allowed(r.phone, "scada"); ok {
		t.Fatal("phone must not have been installed")
	}
	if !r.try(t, "laptop", historian, 8*time.Second).Connected {
		t.Fatal("laptop must still reach historian")
	}
	if r.try(t, "phone", scada, 2*time.Second).Connected {
		t.Fatal("phone must not reach scada")
	}
}

// TestWireGuardRestartRecordsWhatTheKernelHeld: a new backend (agent
// restart) reads the previous table before recreating it. A grant whose
// kernel timeout already fired shows as absent at start; one still in the
// kernel shows as present with its remaining timeout. Either way the new
// table no longer permits it.
func TestWireGuardRestartRecordsWhatTheKernelHeld(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()
	short := enforce.Rule{GrantID: "gShort", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: 2 * time.Second}
	long := enforce.Rule{GrantID: "gLong", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "scada", ServiceAddr: scada, TTL: time.Hour}
	for _, x := range []enforce.Rule{short, long} {
		if err := r.wg.Apply(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := r.wg.Permits(long); err != nil || !ok {
		t.Fatalf("installed rule must be permitted: %v %v", ok, err)
	}
	time.Sleep(3 * time.Second) // the short element's kernel timeout fires
	restarted, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	present, _, known := restarted.AtStart(short)
	if !known || present {
		t.Fatalf("short grant: kernel had already dropped it at restart; got present=%v known=%v", present, known)
	}
	present, left, known := restarted.AtStart(long)
	if !known || !present || left < 50*time.Minute {
		t.Fatalf("long grant: still in the kernel at restart with ~1h left; got present=%v left=%s known=%v", present, left, known)
	}
	for _, x := range []enforce.Rule{short, long} {
		if ok, err := restarted.Permits(x); err != nil || ok {
			t.Fatalf("%s: the restarted (fresh) table must not permit it: %v %v", x.GrantID, ok, err)
		}
	}
	if r.try(t, "laptop", scada, 2*time.Second).Connected {
		t.Fatal("after restart nothing is permitted until the next sync")
	}
}

func peerAllowedIPs(t *testing.T, key wgtypes.Key) (present bool, n int) {
	t.Helper()
	c, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dev, err := c.Device("pacpwg0")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range dev.Peers {
		if p.PublicKey == key {
			return true, len(p.AllowedIPs)
		}
	}
	return false, 0
}

// TestWireGuardParkKeepsSessionAndRemoveDoesNot: Park (local expiry, strict
// suspension) keeps the peer with no AllowedIPs, so WireGuard itself drops
// the device's packets, and access given back reconnects at once. Remove
// (revocation) deletes the peer. A parked peer is removed once its linger
// passes. Measured before this change: 15.0 s to reconnect after a removed
// peer is re-added (TestReconnectDelayExperiment).
func TestWireGuardParkKeepsSessionAndRemoveDoesNot(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	// Replace the rig's backend with one that has a short linger.
	r.wg.Teardown()
	wg, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0", PeerLinger: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wg.Teardown() })
	ctx := context.Background()
	g := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	if !r.try(t, "laptop", historian, 20*time.Second).Connected {
		t.Fatal("granted laptop must connect")
	}
	if err := wg.Park(ctx, "g"); err != nil {
		t.Fatal(err)
	}
	if present, n := peerAllowedIPs(t, r.laptop); !present || n != 0 {
		t.Fatalf("parked: peer must stay with no AllowedIPs, got present=%v allowed=%d", present, n)
	}
	if len(wg.Parked()) != 1 {
		t.Fatalf("parked list: %v", wg.Parked())
	}
	if r.try(t, "laptop", historian, 2*time.Second).Connected {
		t.Fatal("parked device must be blocked")
	}
	if err := wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	res := r.try(t, "laptop", historian, 20*time.Second)
	if !res.Connected || res.Took > 3*time.Second {
		t.Fatalf("access given back after a park must reconnect at once (session kept); took %s connected=%v", res.Took, res.Connected)
	}
	// Remove (revocation): the peer goes at once.
	if err := wg.Remove(ctx, "g"); err != nil {
		t.Fatal(err)
	}
	if present, _ := peerAllowedIPs(t, r.laptop); present {
		t.Fatal("revocation must remove the peer at once")
	}
	// A parked peer is swept after its linger.
	if err := wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := wg.Park(ctx, "g"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Second)
	if err := wg.Sweep(); err != nil {
		t.Fatal(err)
	}
	if present, _ := peerAllowedIPs(t, r.laptop); present || len(wg.Parked()) != 0 {
		t.Fatal("parked peer must be removed after its linger")
	}
}

// TestWireGuardRestartAdoptsLeftoverPeers: peers left by a previous agent
// process are parked by the new one (they used to keep their AllowedIPs
// forever), and a grant re-applied after the restart reuses the session.
func TestWireGuardRestartAdoptsLeftoverPeers(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()
	g := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := r.wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	if !r.try(t, "laptop", historian, 20*time.Second).Connected {
		t.Fatal("granted laptop must connect")
	}
	restarted, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	if present, n := peerAllowedIPs(t, r.laptop); !present || n != 0 {
		t.Fatalf("leftover peer must be adopted and parked: present=%v allowed=%d", present, n)
	}
	if r.try(t, "laptop", historian, 2*time.Second).Connected {
		t.Fatal("after restart nothing is permitted until the next sync")
	}
	g.TTL = 30 * time.Minute
	if err := restarted.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	res := r.try(t, "laptop", historian, 20*time.Second)
	if !res.Connected || res.Took > 3*time.Second {
		t.Fatalf("re-applied after restart must reuse the session: took %s connected=%v", res.Took, res.Connected)
	}
	if err := restarted.Teardown(); err != nil {
		t.Logf("teardown: %v", err)
	}
}

// TestWireGuardForgetDeviceDropsAdoptedPeer: a grant revoked while the agent
// was down. The restarted backend adopted and parked the device's peer;
// ForgetDevice (called by the agent when it verifies such a revocation)
// removes it at once, but never while a live rule still uses the device.
func TestWireGuardForgetDeviceDropsAdoptedPeer(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()
	g := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := r.wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	if !r.try(t, "laptop", historian, 20*time.Second).Connected {
		t.Fatal("granted laptop must connect")
	}
	restarted, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	if present, _ := peerAllowedIPs(t, r.laptop); !present {
		t.Fatal("leftover peer must be adopted")
	}
	// A live rule for the same device (another service) keeps the peer.
	other := enforce.Rule{GrantID: "g2", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "scada", ServiceAddr: scada, TTL: time.Hour}
	if err := restarted.Apply(ctx, other); err != nil {
		t.Fatal(err)
	}
	if removed, err := restarted.ForgetDevice(r.laptop); err != nil || removed {
		t.Fatalf("must not drop a peer a live rule uses: removed=%v err=%v", removed, err)
	}
	if err := restarted.Remove(ctx, "g2"); err != nil {
		t.Fatal(err)
	}
	// Remove of the last rule already removed the peer; adopt again to test
	// the path the agent takes (no rule, peer only adopted).
	if err := r.wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	again, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	if removed, err := again.ForgetDevice(r.laptop); err != nil || !removed {
		t.Fatalf("adopted peer with no rule must be removed: removed=%v err=%v", removed, err)
	}
	if present, _ := peerAllowedIPs(t, r.laptop); present {
		t.Fatal("peer still on the interface after ForgetDevice")
	}
	if removed, err := again.ForgetDevice(r.laptop); err != nil || removed {
		t.Fatalf("second ForgetDevice is a no-op: removed=%v err=%v", removed, err)
	}
	if err := again.Teardown(); err != nil {
		t.Logf("teardown: %v", err)
	}
}

// TestServiceGuardKeepsServicesTunnelOnly checks the data-plane guard that
// makes a fronted service reachable only through the tunnel: GuardServices
// must put the service (ip . port) in the kernel `fronted` set, be
// idempotent, and drop entries no longer fronted. The forward chain carries
// the matching `iifname != wg . ip daddr . tcp dport @fronted drop` rule. The
// end-to-end packet drop from another host is exercised by the multi-VM lab
// kept in the private development repository;
// here we assert the kernel state the rule reads.
func TestServiceGuardKeepsServicesTunnelOnly(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)

	ruleset := func() string {
		out, err := exec.Command("nft", "list", "table", "inet", "pacp").CombinedOutput()
		if err != nil {
			t.Fatalf("nft list: %v\n%s", err, out)
		}
		return string(out)
	}
	if rs := ruleset(); !strings.Contains(rs, "@fronted drop") && !strings.Contains(rs, "@fronted") {
		t.Fatalf("forward chain must carry the fronted-services guard rule:\n%s", rs)
	}

	if err := r.wg.GuardServices([]string{historian, scada}); err != nil {
		t.Fatal(err)
	}
	rs := ruleset()
	for _, want := range []string{"10.20.0.15 . 443", "10.20.0.30 . 8443"} {
		if !strings.Contains(rs, want) {
			t.Fatalf("fronted set must hold %q:\n%s", want, rs)
		}
	}
	// Idempotent: the same list again changes nothing and does not error.
	if err := r.wg.GuardServices([]string{historian, scada}); err != nil {
		t.Fatal(err)
	}
	// Narrowing the list drops the element no longer fronted.
	if err := r.wg.GuardServices([]string{historian}); err != nil {
		t.Fatal(err)
	}
	rs = ruleset()
	if !strings.Contains(rs, "10.20.0.15 . 443") || strings.Contains(rs, "10.20.0.30 . 8443") {
		t.Fatalf("fronted set must hold only the historian now:\n%s", rs)
	}
	// Clearing removes every element.
	if err := r.wg.GuardServices(nil); err != nil {
		t.Fatal(err)
	}
	if rs := ruleset(); strings.Contains(rs, "10.20.0.15 . 443") {
		t.Fatalf("fronted set must be empty after clearing:\n%s", rs)
	}
}

// TestServiceGuardSurvivesAgentRestart checks that a restarted agent keeps
// the guard of the previous one from its first moment. It learns the fronted
// services from the controller, which may be unreachable when it starts, and
// until then an empty set would leave them open to plain routing.
func TestServiceGuardSurvivesAgentRestart(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	if err := r.wg.GuardServices([]string{historian, scada}); err != nil {
		t.Fatal(err)
	}
	fronted := func() string {
		out, err := exec.Command("nft", "list", "set", "inet", "pacp", "fronted").CombinedOutput()
		if err != nil {
			t.Fatalf("nft list: %v\n%s", err, out)
		}
		return string(out)
	}

	restarted, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { restarted.Teardown() })
	set := fronted()
	for _, want := range []string{"10.20.0.15 . 443", "10.20.0.30 . 8443"} {
		if !strings.Contains(set, want) {
			t.Fatalf("after a restart, before any sync, the fronted set must still hold %q:\n%s", want, set)
		}
	}

	// The first snapshot is still the authority: a service this agent no
	// longer fronts leaves the set.
	if err := restarted.GuardServices([]string{historian}); err != nil {
		t.Fatal(err)
	}
	if set := fronted(); !strings.Contains(set, "10.20.0.15 . 443") || strings.Contains(set, "10.20.0.30 . 8443") {
		t.Fatalf("after the first sync the fronted set must hold only the historian:\n%s", set)
	}
}

// TestServiceGuardSurvivesReboot checks the on-disk persistence: after a full
// reboot the kernel nftables table is gone, so the in-table carry-over cannot
// help. A backend started with a StateFile re-applies the last persisted
// fronted list before any controller contact, closing the window where a host
// behind the gateway could reach another fronted service by plain routing.
func TestServiceGuardSurvivesReboot(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	state := t.TempDir() + "/fronted.json"

	// This backend persists; teardown the first one and wipe the whole
	// ruleset to stand in for a reboot (nothing carries over in the kernel).
	first, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0", StateFile: state})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.GuardServices([]string{historian, scada}); err != nil {
		t.Fatal(err)
	}
	first.Teardown()
	if out, err := exec.Command("nft", "flush", "ruleset").CombinedOutput(); err != nil {
		t.Fatalf("flush ruleset: %v\n%s", err, out)
	}

	// Reboot: a fresh backend with the same StateFile must restore the guard
	// from disk, before any GuardServices (sync) call.
	rebooted, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0", StateFile: state})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rebooted.Teardown() })
	out, err := exec.Command("nft", "list", "set", "inet", "pacp", "fronted").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list: %v\n%s", err, out)
	}
	for _, want := range []string{"10.20.0.15 . 443", "10.20.0.30 . 8443"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("after a reboot the persisted guard must hold %q before any sync:\n%s", want, out)
		}
	}
	_ = r
}

// TestServiceGuardSavesUnchangedList: the list is saved even when the kernel
// already holds it (carried over from an agent that did not save it), and a
// failed save is reported once and retried until it works.
func TestServiceGuardSavesUnchangedList(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	newRig(t)
	services := []string{scada, historian}
	old, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0"})
	if err != nil {
		t.Fatal(err)
	}
	if err := old.GuardServices(services); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir() + "/missing"
	state := dir + "/fronted.json"
	next, err := enforce.NewWireGuard(enforce.WireGuardConfig{Interface: "pacpwg0", StateFile: state})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Teardown() })
	if err := next.GuardServices(services); err == nil {
		t.Fatal("a save that fails must be reported")
	}
	if err := next.GuardServices(services); err != nil {
		t.Fatalf("the same failure must be reported once, got %v", err)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := next.GuardServices(services); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(state)
	if err != nil {
		t.Fatalf("the unchanged list was never saved: %v", err)
	}
	for _, want := range services {
		if !strings.Contains(string(b), want) {
			t.Fatalf("saved list lacks %q: %s", want, b)
		}
	}
	if services[0] != scada {
		t.Fatal("saving must not reorder the caller's list")
	}
}

func nftCmd(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// TestVerifyPutsBackRulesRemovedByOtherSoftware: restarting nftables.service
// on many systems runs "flush ruleset", which deletes this backend's table and
// with it every limit on tunnel traffic.
func TestVerifyPutsBackRulesRemovedByOtherSoftware(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	ctx := context.Background()
	g := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := r.wg.Apply(ctx, g); err != nil {
		t.Fatal(err)
	}
	if err := r.wg.GuardServices([]string{historian, scada}); err != nil {
		t.Fatal(err)
	}
	if !r.try(t, "laptop", historian, 20*time.Second).Connected {
		t.Fatal("granted laptop must connect")
	}
	if rep, err := r.wg.Verify(); rep != "" || err != nil {
		t.Fatalf("nothing changed, yet Verify said %q, %v", rep, err)
	}
	for _, c := range []struct {
		name string
		do   []string
		want string
	}{
		{"flush ruleset", []string{"flush", "ruleset"}, "was removed"},
		{"flush one chain", []string{"flush", "chain", "inet", "pacp", "forward"}, "were changed"},
		{"accept rule in front", []string{"insert", "rule", "inet", "pacp", "input", "accept"}, "were changed"},
	} {
		nftCmd(t, c.do...)
		if !r.try(t, "laptop", scada, 5*time.Second).Connected && c.name == "flush ruleset" {
			t.Fatal("the fixture does not show the hole this test is about")
		}
		rep, err := r.wg.Verify()
		if err != nil || !strings.Contains(rep, c.want) {
			t.Fatalf("%s: Verify said %q, %v", c.name, rep, err)
		}
		if r.try(t, "laptop", scada, 2*time.Second).Connected {
			t.Fatalf("%s: scada reachable without a grant after the repair", c.name)
		}
		if !r.try(t, "laptop", historian, 10*time.Second).Connected {
			t.Fatalf("%s: the granted service must work after the repair", c.name)
		}
		if set := nftCmd(t, "list", "set", "inet", "pacp", "fronted"); !strings.Contains(set, "10.20.0.30 . 8443") {
			t.Fatalf("%s: guard list lost: %s", c.name, set)
		}
		if set := nftCmd(t, "list", "set", "inet", "pacp", "grants"); !strings.Contains(set, "expires 59m") {
			t.Fatalf("%s: the grant must keep its deadline: %s", c.name, set)
		}
		if rep, err := r.wg.Verify(); rep != "" || err != nil {
			t.Fatalf("%s: second Verify said %q, %v", c.name, rep, err)
		}
	}
	// A revocation while the table is missing is not confirmed.
	nftCmd(t, "flush", "ruleset")
	if err := r.wg.Remove(ctx, "g"); err == nil {
		t.Fatal("a removal while the table is gone must not be confirmed: nothing filters the tunnel")
	}
	if _, err := r.wg.Verify(); err != nil {
		t.Fatal(err)
	}
	if set := nftCmd(t, "list", "set", "inet", "pacp", "grants"); strings.Contains(set, "elements") {
		t.Fatalf("the repair gave back a grant that was being removed: %s", set)
	}
	if err := r.wg.Remove(ctx, "g"); err != nil {
		t.Fatal(err)
	}
	if present, _ := peerAllowedIPs(t, r.laptop); present {
		t.Fatal("the retried removal must also remove the peer")
	}
}

// TestVerifyPutsBackMissingPeer: a WireGuard interface that is taken down and
// up again loses its peers.
func TestVerifyPutsBackMissingPeer(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	g := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := r.wg.Apply(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	c, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.ConfigureDevice("pacpwg0", wgtypes.Config{ReplacePeers: true}); err != nil {
		t.Fatal(err)
	}
	if rep, err := r.wg.Verify(); err != nil || !strings.Contains(rep, "1 device(s)") {
		t.Fatalf("Verify said %q, %v", rep, err)
	}
	if present, n := peerAllowedIPs(t, r.laptop); !present || n != 2 { // its IPv4 and its IPv6 tunnel address
		t.Fatalf("peer not restored: present=%v allowed-ips=%d", present, n)
	}
}

// lanIn runs a command on the machine that lan made.
var lanIn string

// lan adds a second network namespace joined to this one by a veth pair, as an
// ordinary machine on the gateway's local network, and returns a function that
// tries a TCP connection from there.
func lan(t *testing.T) func(addr string) bool {
	t.Helper()
	reach, _ := lanPID(t)
	return reach
}

// lanPID is lan, and also returns a process in that machine's namespace.
func lanPID(t *testing.T) (func(addr string) bool, int) {
	t.Helper()
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip(8) not found")
	}
	sh := func(c string) {
		if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", c, err, out)
		}
	}
	peer := exec.Command("unshare", "-n", "sleep", "300")
	if err := peer.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Process.Kill(); peer.Wait() })
	pid := strconv.Itoa(peer.Process.Pid)
	time.Sleep(300 * time.Millisecond) // let unshare(1) enter its namespace
	sh("ip link add lan0 type veth peer name eth0 netns " + pid)
	sh("ip addr add 192.168.77.1/24 dev lan0 && ip link set lan0 up && ip link set lo up")
	in := "nsenter -t " + pid + " -n "
	lanIn = in
	sh(in + "ip addr add 192.168.77.2/24 dev eth0 && " + in + "ip link set eth0 up && " + in + "ip route add default via 192.168.77.1")
	return func(addr string) bool {
		host, port, _ := strings.Cut(addr, ":")
		return exec.Command("sh", "-c", in+"timeout 2 bash -c 'exec 3<>/dev/tcp/"+host+"/"+port+"'").Run() == nil
	}, peer.Process.Pid
}

func lastLine(b []byte) string {
	l := strings.Split(strings.TrimSpace(string(b)), "\n")
	return l[len(l)-1]
}

// TestServiceOnTheGatewayItselfIsTunnelOnly: a fronted service that runs on
// the gateway machine must not be reachable from its ordinary network.
func TestServiceOnTheGatewayItselfIsTunnelOnly(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	reach := lan(t)
	if !reach(historian) {
		t.Fatal("before the guard the LAN machine must reach the service, or this test proves nothing")
	}
	if err := r.wg.GuardServices([]string{historian}); err != nil {
		t.Fatal(err)
	}
	if reach(historian) {
		t.Fatal("LAN machine reached a guarded service on the gateway without the tunnel")
	}
	if !reach(scada) {
		t.Fatal("a service that is not on the list must stay reachable")
	}
	conn, err := net.DialTimeout("tcp", historian, 2*time.Second)
	if err != nil {
		t.Fatalf("the gateway machine must still reach its own service: %v", err)
	}
	conn.Close()
	g := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := r.wg.Apply(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	if !r.try(t, "laptop", historian, 20*time.Second).Connected {
		t.Fatal("the granted device must reach it through the tunnel")
	}
}

// TestInstallGuard: the boot-time guard works without the WireGuard interface,
// from the saved list or the gateway file's list, and never touches a table
// that is already there.
func TestInstallGuard(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	state := t.TempDir() + "/fronted.json"
	cfg := enforce.WireGuardConfig{Interface: "notyet0", StateFile: state, Services: []string{historian}}
	if n, done, err := enforce.InstallGuard(cfg); err != nil || !done || n != 1 {
		t.Fatalf("from the gateway file: %d %v %v", n, done, err)
	}
	if set := nftCmd(t, "list", "set", "inet", "pacp", "fronted"); !strings.Contains(set, "10.20.0.15 . 443") {
		t.Fatal(set)
	}
	if _, done, err := enforce.InstallGuard(cfg); err != nil || done {
		t.Fatalf("a table that is there must be left alone: %v %v", done, err)
	}
	nftCmd(t, "flush", "ruleset")
	os.WriteFile(state, []byte(`["10.20.0.30:8443"]`), 0o600)
	if n, done, err := enforce.InstallGuard(cfg); err != nil || !done || n != 1 {
		t.Fatalf("from the saved list: %d %v %v", n, done, err)
	}
	if set := nftCmd(t, "list", "set", "inet", "pacp", "fronted"); !strings.Contains(set, "10.20.0.30 . 8443") || strings.Contains(set, "10.20.0.15") {
		t.Fatal("the saved list is newer than the gateway file's: " + set)
	}
	nftCmd(t, "flush", "ruleset")
	os.WriteFile(state, []byte(`["10.20`), 0o600)
	if _, _, err := enforce.InstallGuard(cfg); err == nil {
		t.Fatal("a damaged list must be an error, not an empty guard")
	}
}

// TestGuardHoldsManyServices: more elements than fit one netlink message.
func TestGuardHoldsManyServices(t *testing.T) {
	if !inThrowawayNetns(t) {
		return
	}
	r := newRig(t)
	var l []string
	for i := range 5000 {
		l = append(l, "10.21."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250+1)+":443")
	}
	if err := r.wg.GuardServices(l); err != nil {
		t.Fatal(err)
	}
	nftCmd(t, "flush", "ruleset")
	if _, err := r.wg.Verify(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(nftCmd(t, "list", "set", "inet", "pacp", "fronted"), " . 443"); n != len(l) {
		t.Fatalf("%d of %d services guarded", n, len(l))
	}
	if err := r.wg.GuardServices(nil); err != nil {
		t.Fatal(err)
	}
}

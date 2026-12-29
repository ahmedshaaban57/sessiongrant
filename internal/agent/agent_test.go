package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

var t0 = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)

// fakeCP is a scripted control plane. It signs grants with its own key,
// can be taken offline, and can model network latency by advancing the
// agent's clock while a sync is "in flight".
type fakeCP struct {
	priv     ed25519.PrivateKey
	ctrlClk  *clock.Fake
	agentClk *clock.Fake
	grants   []policy.SignedGrant
	revoked  []string
	revokedG []policy.SignedGrant
	ended    []policy.SignedGrant
	offline  bool
	latency  time.Duration
	received []policy.Report
	// ctrlTime, when set, replaces controller_time in snapshots (a replayed
	// or rolled-back controller clock).
	ctrlTime *time.Time
}

func (f *fakeCP) Sync(_ context.Context, agentID, nonce string, reps []policy.Report) (policy.Snapshot, error) {
	if f.offline {
		return policy.Snapshot{}, agent.ErrUnreachable
	}
	f.received = append(f.received, reps...)
	snap := policy.Snapshot{ControllerTime: f.ctrlClk.Now(), Grants: f.grants, Revoked: f.revoked, RevokedGrants: f.revokedG, Ended: f.ended}
	// The response takes `latency` to arrive at the agent.
	if f.ctrlTime != nil {
		snap.ControllerTime = *f.ctrlTime
	}
	snap.AgentID, snap.Nonce = agentID, nonce
	if err := policy.SignSnapshot(f.priv, &snap); err != nil {
		return snap, err
	}
	f.ctrlClk.Advance(f.latency)
	f.agentClk.Advance(f.latency)
	return snap, nil
}

func (f *fakeCP) kinds() map[policy.ReportKind]int {
	m := map[policy.ReportKind]int{}
	for _, r := range f.received {
		m[r.Kind]++
	}
	return m
}

type rig struct {
	cp       *fakeCP
	ag       *agent.Agent
	ctrlClk  *clock.Fake
	agentClk *clock.Fake
	device   wgtypes.Key
	other    wgtypes.Key
	backend  *enforce.Simulated
}

func newRig(t *testing.T) *rig {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{ctrlClk: clock.NewFake(t0), agentClk: clock.NewFake(t0), backend: enforce.NewSimulated()}
	r.cp = &fakeCP{priv: priv, ctrlClk: r.ctrlClk, agentClk: r.agentClk}
	r.ag = agent.New(agent.Config{ID: "agt_test", ControllerKey: priv.Public().(ed25519.PublicKey), SkewTolerance: time.Minute}, r.agentClk, r.backend, r.cp)
	k1, _ := wgtypes.GeneratePrivateKey()
	k2, _ := wgtypes.GeneratePrivateKey()
	r.device, r.other = k1.PublicKey(), k2.PublicKey()
	return r
}

func (r *rig) advance(d time.Duration) { r.ctrlClk.Advance(d); r.agentClk.Advance(d) }

func (r *rig) addGrant(t *testing.T, id string, ttl time.Duration) policy.SignedGrant {
	t.Helper()
	now := r.ctrlClk.Now()
	sg, err := policy.Sign(r.cp.priv, policy.GrantSpec{GrantID: id, DeviceID: "dev1", DevicePubKey: r.device.String(), ServiceID: "svc1",
		ServiceAddr: "10.0.0.1:443", IssuedAt: now, ExpiresAt: now.Add(ttl)})
	if err != nil {
		t.Fatal(err)
	}
	r.cp.grants = append(r.cp.grants, sg)
	return sg
}

func (r *rig) allowed(t *testing.T) bool {
	t.Helper()
	return r.ag.Check(context.Background(), r.device, "svc1").Allowed
}

func TestGrantAllowsOnlyIntendedDeviceAndService(t *testing.T) {
	r := newRig(t)
	r.addGrant(t, "g1", 2*time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !r.allowed(t) {
		t.Fatal("intended device/service should be allowed")
	}
	if r.ag.Check(context.Background(), r.other, "svc1").Allowed {
		t.Fatal("other device must be denied")
	}
	if r.ag.Check(context.Background(), r.device, "svc2").Allowed {
		t.Fatal("other service must be denied")
	}
	if d := r.ag.Check(context.Background(), r.device, "svc1"); !d.Simulated {
		t.Fatal("simulated backend decisions must be labelled simulated")
	}
}

func TestExpiryWhileOfflineUsesMonotonicDeadline(t *testing.T) {
	r := newRig(t)
	r.agentClk.SetOffset(-7 * time.Minute) // agent wall clock slow
	r.addGrant(t, "g1", 2*time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(2*time.Hour - time.Second)
	if !r.allowed(t) {
		t.Fatal("should still be allowed 1s before expiry")
	}
	r.advance(time.Second)
	if r.allowed(t) {
		t.Fatal("must be denied at expiry even though agent wall clock is 7m slow and controller is offline")
	}
	if err := r.ag.Sync(context.Background()); err == nil {
		t.Fatal("expected unreachable")
	}
	if st := r.ag.Status(); st.Queued == 0 {
		t.Fatal("reports should be queued while offline")
	}
	r.cp.offline = false
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.cp.kinds()[policy.ReportExpiredLocally] != 1 {
		t.Fatalf("expected one expired_locally report, got %v", r.cp.kinds())
	}
}

// Decision from the Tailscale finding (see docs/REA_FINDINGS.md, F2):
// tailscaled corrects for clock skew by storing controlTime - localWallNow
// and later evaluating expiry against localWallNow + delta. If the host's
// wall clock is stepped backwards after the last control contact, that
// estimate runs late. Our agent's deadline is on the monotonic clock, so a
// wall-clock step cannot extend access.
func TestWallClockStepBackwardsWhileOfflineDoesNotExtendAccess(t *testing.T) {
	r := newRig(t)
	r.addGrant(t, "g1", 2*time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(30 * time.Minute)
	r.agentClk.SetOffset(-3 * time.Hour) // NTP/manual step back while offline
	r.advance(90 * time.Minute)
	if r.allowed(t) {
		t.Fatal("wall-clock step must not extend a grant past its monotonic deadline")
	}
}

// Independent model of the upstream rule, taken from the disassembly of
// (*expiryManager).onControlTime / flagExpiredPeers in tailscaled v1.106.5:
// delta = controlTime - localNow (zeroed if |delta| <= 1m); expired iff
// !(KeyExpiry after localNow+delta). This test documents the divergence the
// finding predicts: with the same timeline the wall-clock-delta rule still
// reports "not expired".
func TestUpstreamWallDeltaRuleDivergesUnderClockStep(t *testing.T) {
	expiry := t0.Add(2 * time.Hour)
	controlTime := t0
	localAtSync := t0 // agent wall clock correct at sync
	delta := controlTime.Sub(localAtSync)
	if delta.Abs() <= time.Minute {
		delta = 0
	}
	// 2h of true time later, after a -3h wall step:
	localNow := t0.Add(2 * time.Hour).Add(-3 * time.Hour)
	upstreamExpired := !expiry.After(localNow.Add(delta))
	if upstreamExpired {
		t.Fatal("model check: the wall-delta rule should NOT flag expiry after a backwards step")
	}
}

func TestNetworkLatencyOnlyShortensLocalDeadline(t *testing.T) {
	r := newRig(t)
	// Slow agent wall clock so only the monotonic deadline can deny.
	r.agentClk.SetOffset(-30 * time.Minute)
	r.cp.latency = 5 * time.Minute // each snapshot arrives 5 minutes after it was built
	g := r.addGrant(t, "g1", 2*time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	// Move true time to exactly expires_at.
	r.advance(g.Spec.ExpiresAt.Sub(r.ctrlClk.Now()))
	if r.allowed(t) {
		t.Fatal("must be denied by expires_at in true time despite 5m response latency")
	}
}

func TestTamperedGrantRejected(t *testing.T) {
	r := newRig(t)
	sg := r.addGrant(t, "g1", 2*time.Hour)
	sg.Spec.ExpiresAt = sg.Spec.ExpiresAt.Add(24 * time.Hour) // extend without re-signing
	r.cp.grants[0] = sg
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.allowed(t) {
		t.Fatal("tampered grant must not be applied")
	}
	if r.cp.kinds()[policy.ReportRejected] != 1 {
		t.Fatalf("expected a rejected report, got %v", r.cp.kinds())
	}
}

func TestRevocationAppliedOnReconnectAndAcked(t *testing.T) {
	r := newRig(t)
	r.addGrant(t, "g1", 2*time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.cp.grants = nil
	r.cp.revoked = []string{"g1"}
	r.advance(10 * time.Minute)
	if !r.allowed(t) {
		t.Fatal("documented gap: a disconnected agent cannot know about the revocation yet")
	}
	r.cp.offline = false
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.allowed(t) {
		t.Fatal("revoked grant must be denied after reconnect")
	}
	if r.cp.kinds()[policy.ReportRemoved] != 1 {
		t.Fatalf("expected one removed ack, got %v", r.cp.kinds())
	}
	// Repeated syncs must not repeat the ack.
	_ = r.ag.Sync(context.Background())
	if r.cp.kinds()[policy.ReportRemoved] != 1 {
		t.Fatalf("ack repeated: %v", r.cp.kinds())
	}
}

func TestExpiredGrantNeverResurrected(t *testing.T) {
	r := newRig(t)
	r.agentClk.SetOffset(10 * time.Minute) // fast wall clock: expires early by wall check
	g := r.addGrant(t, "g1", 2*time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.advance(2*time.Hour - 10*time.Minute)
	if r.allowed(t) {
		t.Fatal("fast wall clock passing expires_at must deny (fail closed)")
	}
	// Controller still considers it active (10 minutes left) and resends it.
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.allowed(t) {
		t.Fatalf("grant %s re-sent after local expiry must not be re-installed", g.Spec.GrantID)
	}
}

// Strict mode (idea from Teleport's documented locking_mode: strict, applied
// here per service and bounded by time): a partitioned agent stops honouring
// a strict grant after MaxOffline without controller contact, and resumes if
// a later sync shows the grant is still valid.
func TestStrictModeSuspendsAfterMaxOfflineAndResumes(t *testing.T) {
	r := newRig(t)
	now := r.ctrlClk.Now()
	sg, err := policy.Sign(r.cp.priv, policy.GrantSpec{GrantID: "g1", DeviceID: "dev1", DevicePubKey: r.device.String(), ServiceID: "svc1",
		ServiceAddr: "10.0.0.1:443", IssuedAt: now, ExpiresAt: now.Add(2 * time.Hour), MaxOffline: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r.cp.grants = []policy.SignedGrant{sg}
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(10*time.Minute - time.Second)
	if !r.allowed(t) {
		t.Fatal("still within max offline")
	}
	r.advance(time.Second)
	if r.allowed(t) {
		t.Fatal("strict grant must be suspended after max offline without contact")
	}
	if n := len(r.backend.Rules()); n != 0 {
		t.Fatalf("suspended strict grant must be removed from the data plane, backend still has %d rule(s)", n)
	}
	r.cp.offline = false
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !r.allowed(t) {
		t.Fatal("grant must resume after a successful sync while still valid")
	}
	if rs := r.backend.Rules(); len(rs) != 1 || rs[0].TTL <= 0 || rs[0].TTL > 2*time.Hour {
		t.Fatalf("resumed grant must be re-applied with a positive TTL no longer than the grant, got %+v", rs)
	}
}

func TestStrictModeBoundCannotBeStripped(t *testing.T) {
	r := newRig(t)
	now := r.ctrlClk.Now()
	sg, _ := policy.Sign(r.cp.priv, policy.GrantSpec{GrantID: "g1", DevicePubKey: r.device.String(), ServiceID: "svc1",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), MaxOffline: time.Minute})
	sg.Spec.MaxOffline = 0 // attacker strips strict mode in transit
	r.cp.grants = []policy.SignedGrant{sg}
	_ = r.ag.Sync(context.Background())
	if r.allowed(t) {
		t.Fatal("grant with stripped MaxOffline must fail signature verification")
	}
}

func TestBestEffortGrantKeepsWorkingWhileOffline(t *testing.T) {
	r := newRig(t)
	r.addGrant(t, "g1", 2*time.Hour) // MaxOffline 0 = best effort
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(90 * time.Minute)
	if !r.allowed(t) {
		t.Fatal("best-effort grant keeps working offline until it expires (same as observed upstream)")
	}
}

// parkingBackend records which call took each rule away.
type parkingBackend struct {
	enforce.Backend
	calls []string
	swept int
}

func (p *parkingBackend) Remove(ctx context.Context, id string) error {
	p.calls = append(p.calls, "remove:"+id)
	return p.Backend.Remove(ctx, id)
}

func (p *parkingBackend) Park(ctx context.Context, id string) error {
	p.calls = append(p.calls, "park:"+id)
	return p.Backend.Remove(ctx, id)
}

func (p *parkingBackend) Sweep() error { p.swept++; return nil }

// Local expiry and strict suspension may be undone soon (re-grant, resume),
// so the agent parks the device's session; a revocation removes it at once.
// With WireGuard this is the difference between reconnecting in 1 ms and in
// 15 s (TestReconnectDelayExperiment).
func TestExpiryAndSuspendParkButRevocationRemoves(t *testing.T) {
	r := newRig(t)
	pb := &parkingBackend{Backend: enforce.NewSimulated()}
	r.ag = agent.New(agent.Config{ID: "agt_test", ControllerKey: r.cp.priv.Public().(ed25519.PublicKey)}, r.agentClk, pb, r.cp)
	ctx := context.Background()
	r.addGrant(t, "gExp", 10*time.Minute)
	r.addGrant(t, "gRev", time.Hour)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.advance(11 * time.Minute)
	r.ag.Tick(ctx)
	r.cp.grants = nil
	r.cp.revoked = []string{"gRev"}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Strict-mode grant: suspended while out of contact.
	now := r.ctrlClk.Now()
	sg, _ := policy.Sign(r.cp.priv, policy.GrantSpec{GrantID: "gStrict", DeviceID: "dev1", DevicePubKey: r.device.String(), ServiceID: "svc1",
		ServiceAddr: "10.0.0.1:443", IssuedAt: now, ExpiresAt: now.Add(time.Hour), MaxOffline: time.Minute})
	r.cp.grants = []policy.SignedGrant{sg}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(2 * time.Minute)
	r.ag.Tick(ctx)
	want := []string{"park:gExp", "remove:gRev", "park:gStrict"}
	if fmt.Sprint(pb.calls) != fmt.Sprint(want) {
		t.Fatalf("calls %v, want %v", pb.calls, want)
	}
	if pb.swept < 2 {
		t.Fatalf("Tick must let the backend sweep parked peers; swept %d", pb.swept)
	}
}

// simBackend is an alias so the embedded field is not named Simulated,
// which would hide the Simulated() method.
type simBackend = enforce.Simulated

// failingRemove is a backend whose Remove can be made to fail.
type failingRemove struct {
	*simBackend
	fail bool
}

func (f *failingRemove) Remove(ctx context.Context, id string) error {
	if f.fail {
		return errors.New("netlink: device busy")
	}
	return f.simBackend.Remove(ctx, id)
}

// A revocation the data plane refused to apply must not be reported as
// removed: the agent says so once, retries on every sync, and acknowledges
// only after the rule is gone.
func TestFailedRemovalIsNotAcknowledged(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	fb := &failingRemove{simBackend: enforce.NewSimulated(), fail: true}
	r.ag = agent.New(agent.Config{ID: "agt_test", ControllerKey: r.cp.priv.Public().(ed25519.PublicKey)}, r.agentClk, fb, r.cp)
	r.addGrant(t, "g1", time.Hour)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.cp.grants = nil
	r.cp.revoked = []string{"g1"}
	for i := 0; i < 3; i++ {
		if err := r.ag.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if k := r.cp.kinds(); k[policy.ReportRemoved] != 0 || k[policy.ReportNotPresent] != 0 || k[policy.ReportProblem] != 1 {
		t.Fatalf("failed removal must be reported once and never acknowledged, got %v", k)
	}
	fb.fail = false
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if r.cp.kinds()[policy.ReportRemoved] != 1 || r.allowed(t) {
		t.Fatalf("after the backend recovers the revocation must be applied and acknowledged, got %v", r.cp.kinds())
	}
}

// forgetBackend records ForgetDevice calls and can make them fail.
type forgetBackend struct {
	*simBackend
	forgot []wgtypes.Key
	fail   bool
}

func (f *forgetBackend) ForgetDevice(k wgtypes.Key) (bool, error) {
	if f.fail {
		return false, errors.New("netlink: device busy")
	}
	f.forgot = append(f.forgot, k)
	return true, nil
}

// A grant revoked while the agent was down: the restarted agent checks the
// data plane and drops the device's leftover (adopted, parked) peer at once.
// If dropping it fails, the revocation stays unacknowledged and is retried.
func TestRevokedWhileDownDropsLeftoverPeer(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	fb := &forgetBackend{simBackend: enforce.NewSimulated(), fail: true}
	r.ag = agent.New(agent.Config{ID: "agt_test", ControllerKey: r.cp.priv.Public().(ed25519.PublicKey)}, r.agentClk, fb, r.cp)
	sg := r.addGrant(t, "g1", time.Hour)
	r.cp.grants = nil // this process never held it
	r.cp.revoked = []string{"g1"}
	r.cp.revokedG = []policy.SignedGrant{sg}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if k := r.cp.kinds(); k[policy.ReportEndVerified] != 0 || k[policy.ReportNotPresent] != 0 {
		t.Fatalf("peer removal failed: must not acknowledge, got %v", k)
	}
	fb.fail = false
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if k := r.cp.kinds(); k[policy.ReportEndVerified] != 1 {
		t.Fatalf("want one verified revocation, got %v", k)
	}
	if len(fb.forgot) != 1 || fb.forgot[0] != r.device {
		t.Fatalf("device peer must be dropped once, got %v", fb.forgot)
	}
	last := r.cp.received[len(r.cp.received)-1]
	if !strings.Contains(last.Detail, "leftover WireGuard peer was removed") {
		t.Fatalf("detail must say the peer was removed: %q", last.Detail)
	}
}

// A revocation for a grant this process does not hold is never confirmed on
// trust. Without the signed spec the agent cannot check its data plane, so
// it reports why once and leaves the revocation pending; it used to answer
// "never installed" and the controller showed the grant as removed.
func TestRevocationWithoutSpecIsNotConfirmedBlind(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.cp.revoked = []string{"grt_unknown"}
	for i := 0; i < 3; i++ {
		if err := r.ag.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.ag.Sync(ctx); err != nil { // deliver the queued reports
		t.Fatal(err)
	}
	k := r.cp.kinds()
	if k[policy.ReportNotPresent] != 0 || k[policy.ReportRemoved] != 0 || k[policy.ReportEndVerified] != 0 {
		t.Fatalf("revocation confirmed without a data-plane check: %v", k)
	}
	if k[policy.ReportProblem] != 1 {
		t.Fatalf("want exactly one 'cannot check' report, got %v", k)
	}
}

// addGrantAt signs a grant with explicit issue and expiry times.
func (r *rig) addGrantAt(t *testing.T, id string, issued, expires time.Time) {
	t.Helper()
	sg, err := policy.Sign(r.cp.priv, policy.GrantSpec{GrantID: id, DeviceID: "dev1", DevicePubKey: r.device.String(), ServiceID: "svc1",
		ServiceAddr: "10.0.0.1:443", IssuedAt: issued, ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	r.cp.grants = append(r.cp.grants, sg)
}

// controller_time is not signed. A snapshot with a lowered one must not
// stretch a grant past the lifetime the controller signed (expires - issued).
func TestLoweredControllerTimeCannotExceedSignedLifetime(t *testing.T) {
	r := newRig(t)
	// Slow agent wall clock so only the monotonic deadline can deny.
	r.agentClk.SetOffset(-30 * time.Minute)
	r.addGrantAt(t, "g1", t0, t0.Add(2*time.Hour))
	low := t0.Add(-50 * time.Second) // within SkewTolerance, so not rejected as future-issued
	r.cp.ctrlTime = &low
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(119 * time.Minute)
	if !r.allowed(t) {
		t.Fatal("grant should still be valid inside its signed lifetime")
	}
	r.advance(90 * time.Second)
	if r.allowed(t) {
		t.Fatal("a lowered controller_time must not extend access beyond the signed lifetime")
	}
}

// A snapshot whose controller_time is earlier than one already accepted
// must not make a newly seen grant look younger.
func TestControllerTimeNeverMovesBackwards(t *testing.T) {
	r := newRig(t)
	r.agentClk.SetOffset(-30 * time.Minute) // only the monotonic deadline can deny
	r.advance(time.Hour)
	if err := r.ag.Sync(context.Background()); err != nil { // accepts controller_time = t0+1h
		t.Fatal(err)
	}
	r.addGrantAt(t, "g1", t0, t0.Add(10*time.Hour)) // 9h left in truth
	low := t0
	r.cp.ctrlTime = &low
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cp.offline = true
	r.advance(9*time.Hour - time.Minute)
	if !r.allowed(t) {
		t.Fatal("grant should still be valid just before its real expiry")
	}
	r.advance(2 * time.Minute)
	if r.allowed(t) {
		t.Fatal("rolled-back controller_time must not extend a grant past its real expiry")
	}
}

func TestGrantIssuedInTheFutureRejected(t *testing.T) {
	r := newRig(t)
	r.addGrantAt(t, "g1", t0.Add(30*time.Minute), t0.Add(2*time.Hour))
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r.allowed(t) {
		t.Fatal("a grant issued in the future must not be installed")
	}
	if r.cp.kinds()[policy.ReportRejected] != 1 {
		t.Fatalf("expected a rejected report, got %v", r.cp.kinds())
	}
	found := false
	for _, rep := range r.cp.received {
		if rep.Kind == policy.ReportRejected && strings.Contains(rep.Detail, "issued in the future") {
			found = true
		}
	}
	if !found {
		t.Fatal("rejection reason must say 'issued in the future'")
	}
}

// Within the skew tolerance a slightly-ahead issued_at is normal.
func TestGrantIssuedWithinSkewToleranceAccepted(t *testing.T) {
	r := newRig(t)
	r.addGrantAt(t, "g1", t0.Add(30*time.Second), t0.Add(2*time.Hour))
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !r.allowed(t) {
		t.Fatal("grant issued within SkewTolerance must be installed")
	}
}

// replayCP answers every sync with one fixed snapshot, as an attacker
// replaying a captured controller answer would.
type replayCP struct{ snap policy.Snapshot }

func (c *replayCP) Sync(context.Context, string, string, []policy.Report) (policy.Snapshot, error) {
	return c.snap, nil
}

// A snapshot is only believed when it is signed by the controller and
// answers this very request (fix F6 for hard-test bugs B6/B7): a captured,
// correctly signed snapshot replayed later, an edited one and an unsigned one
// are all refused, nothing in them is applied, and none counts as contact.
func TestReplayedOrEditedSnapshotRefused(t *testing.T) {
	r := newRig(t)
	r.addGrant(t, "g1", 2*time.Hour)
	// Capture a genuine signed answer.
	captured, err := r.cp.Sync(context.Background(), "agt_test", "old-nonce", nil)
	if err != nil {
		t.Fatal(err)
	}
	edited := captured
	edited.ControllerTime = edited.ControllerTime.Add(-time.Hour)
	unsigned := captured
	unsigned.Signature = ""
	for name, snap := range map[string]policy.Snapshot{"replayed": captured, "edited": edited, "unsigned": unsigned} {
		be := enforce.NewSimulated()
		ag := agent.New(agent.Config{ID: "agt_test", ControllerKey: r.cp.priv.Public().(ed25519.PublicKey), SkewTolerance: time.Minute},
			r.agentClk, be, &replayCP{snap: snap})
		if err := ag.Sync(context.Background()); !errors.Is(err, agent.ErrBadSnapshot) {
			t.Errorf("%s snapshot: Sync = %v, want ErrBadSnapshot", name, err)
		}
		if len(be.Rules()) != 0 {
			t.Errorf("%s snapshot installed %d rules", name, len(be.Rules()))
		}
		if ag.Check(context.Background(), r.device, "svc1").Allowed {
			t.Errorf("%s snapshot: access allowed", name)
		}
	}
}

// brokenBackend is a simulator whose clean-up always fails.
type sim = enforce.Simulated

type brokenBackend struct {
	*sim
	repaired string
	verifies int
}

func (b *brokenBackend) Sweep() error { return errors.New("no permission") }
func (b *brokenBackend) Verify() (string, error) {
	b.verifies++
	r := b.repaired
	b.repaired = ""
	return r, nil
}

func TestRepeatedFailureIsReportedOnce(t *testing.T) {
	r := newRig(t)
	b := &brokenBackend{sim: enforce.NewSimulated()}
	agent.SetBackend(r.ag, b)
	sg := r.addGrant(t, "g1", 2*time.Hour)
	sg.Spec.ServiceID = "changed after signing"
	r.cp.grants[0] = sg
	ctx := context.Background()
	problems := func() int { return r.cp.kinds()[policy.ReportRejected] + r.cp.kinds()[policy.ReportProblem] }
	for range 50 {
		r.advance(200 * time.Millisecond)
		r.ag.Tick(ctx)
		if err := r.ag.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := problems(); n != 2 {
		t.Fatalf("one failing clean-up and one refused grant are 2 reports, got %d", n)
	}
	if b.verifies < 9 || b.verifies > 11 {
		t.Fatalf("10 seconds of ticks must check the rules about 10 times, got %d", b.verifies)
	}
	b.repaired = "table was removed"
	r.advance(time.Second)
	r.ag.Tick(ctx)
	if n := problems(); n != 2 {
		t.Fatal("not synced yet")
	}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := problems(); n != 3 {
		t.Fatalf("a repair must be reported, got %d", n)
	}
}

func TestEndedGrantsAreForgotten(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	for i := range 30 {
		r.addGrant(t, fmt.Sprintf("g%d", i), time.Hour)
	}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.advance(2 * time.Hour)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := agent.Remembered(r.ag); n != 60 {
		t.Fatalf("recently ended grants explain denials and must be kept (30 specs + 30 ends), have %d", n)
	}
	r.advance(25 * time.Hour)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if n := agent.Remembered(r.ag); n != 0 {
		t.Fatalf("still remembers %d entries", n)
	}
	if r.allowed(t) {
		t.Fatal("a forgotten grant that the controller still sends must stay denied")
	}
}

// stuckBackend cannot remove rules until told to.
type stuckBackend struct {
	*sim
	stuck bool
}

func (b *stuckBackend) Remove(ctx context.Context, id string) error {
	if b.stuck {
		return errors.New("no permission")
	}
	return b.sim.Remove(ctx, id)
}

func TestExpiryIsConfirmedOnlyOnceTheRuleIsGone(t *testing.T) {
	r := newRig(t)
	b := &stuckBackend{sim: enforce.NewSimulated(), stuck: true}
	agent.SetBackend(r.ag, b)
	ctx := context.Background()
	sg := r.addGrant(t, "g1", time.Hour)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.advance(2 * time.Hour)
	r.cp.grants, r.cp.ended = nil, []policy.SignedGrant{sg}
	for range 3 {
		if err := r.ag.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	k := r.cp.kinds()
	if k[policy.ReportExpiredLocally]+k[policy.ReportEndVerified] != 0 || k[policy.ReportProblem] != 1 {
		t.Fatalf("the rule is still there, so its end must not be confirmed: %v", k)
	}
	if r.allowed(t) {
		t.Fatal("the agent itself must deny")
	}
	b.stuck = false
	b.Remove(ctx, "g1")
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if k := r.cp.kinds(); k[policy.ReportEndVerified] != 1 {
		t.Fatalf("now the end must be confirmed: %v", k)
	}
}

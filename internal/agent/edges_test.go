package agent_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

func (r *rig) sync(t *testing.T) {
	t.Helper()
	if err := r.ag.Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) sign(t *testing.T, s policy.GrantSpec) policy.SignedGrant {
	t.Helper()
	if s.DevicePubKey == "" {
		s.DevicePubKey = r.device.String()
	}
	if s.ServiceAddr == "" {
		s.ServiceID, s.ServiceAddr = "svc1", "10.0.0.1:443"
	}
	if s.IssuedAt.IsZero() {
		s.IssuedAt = r.ctrlClk.Now()
	}
	if s.ExpiresAt.IsZero() {
		s.ExpiresAt = s.IssuedAt.Add(time.Hour)
	}
	sg, err := policy.Sign(r.cp.priv, s)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

func (r *rig) of(kind policy.ReportKind) (out []policy.Report) {
	for _, x := range r.cp.received {
		if x.Kind == kind {
			out = append(out, x)
		}
	}
	return out
}

func TestClockSkewIsReportedOncePerChange(t *testing.T) {
	r := newRig(t) // tolerance: one minute
	n := func() int { t.Helper(); r.sync(t); return len(r.of(policy.ReportClockSkew)) }
	step := func(off time.Duration, want int, what string) {
		t.Helper()
		r.agentClk.SetOffset(off)
		if got := n(); got != want {
			t.Fatalf("%s: %d warnings, want %d", what, got, want)
		}
	}
	step(0, 0, "in step")
	step(time.Minute, 0, "exactly the tolerance ahead")
	step(-time.Minute, 0, "exactly the tolerance behind")
	step(61*time.Second, 1, "ahead")
	step(61*time.Second, 1, "the same again")
	step(100*time.Second, 1, "a little more")
	step(5*time.Minute, 2, "much more")
	step(0, 2, "back in step")
	step(-61*time.Second, 3, "behind")
	step(0, 3, "back again")
	step(-59*time.Second, 3, "nearly too much behind")
	step(-61*time.Second, 4, "behind again")
}

func TestQueueLimits(t *testing.T) {
	r := newRig(t)
	sg := r.addGrant(t, "g1", time.Hour)
	r.sync(t)
	r.cp.offline = true
	for range 10050 {
		r.allowed(t)
	}
	if n := r.ag.Status().Queued; n != 10000 {
		t.Fatalf("%d reports kept, want 10000", n)
	}
	r.advance(2 * time.Hour)
	r.ag.Tick(context.Background())
	if n := r.ag.Status().Queued; n != 10001 {
		t.Fatalf("a full queue must still take a confirmation: %d", n)
	}
	r.cp.offline = false
	r.cp.grants = nil
	for range 5 {
		r.sync(t)
	}
	if n := r.cp.kinds()[policy.ReportExpiredLocally]; n != 1 || r.ag.Status().Queued != 0 {
		t.Fatalf("expiry of %s delivered %d times, %d left", sg.Spec.GrantID, n, r.ag.Status().Queued)
	}
}

func TestStatusTellsContact(t *testing.T) {
	r := newRig(t)
	reach := func(want bool, when string) {
		t.Helper()
		if s := r.ag.Status(); s.Reachable != want {
			t.Fatalf("%s: reachable %v", when, s.Reachable)
		}
		if d := r.ag.Check(context.Background(), r.device, "svc1"); d.LastSyncOK != want {
			t.Fatalf("%s: decision says %v", when, d.LastSyncOK)
		}
	}
	reach(false, "before any contact")
	r.sync(t)
	reach(true, "after a sync")
	r.cp.offline = true
	r.ag.Sync(context.Background())
	reach(false, "cut off")
	r.cp.offline = false
	r.sync(t)
	reach(true, "back")
	r2 := newRig(t)
	r2.cp.offline = true
	r2.ag.Sync(context.Background())
	if r2.ag.Status().Reachable {
		t.Fatal("reachable after a failed first contact")
	}
}

// The first sync asks twice (numbering, then the snapshot). Later ones ask
// once when there is nothing to report.
func TestIdleSyncIsOneRequest(t *testing.T) {
	r := newRig(t)
	calls := &countCP{fakeCP: r.cp}
	ag := agent.New(agent.Config{ID: "agt_test", ControllerKey: r.pub()}, r.agentClk, r.backend, calls)
	for i, want := range []int{2, 3, 4} {
		if err := ag.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		if calls.n != want {
			t.Fatalf("sync %d: %d requests in total, want %d", i+1, calls.n, want)
		}
	}
}

func TestStrictPair(t *testing.T) {
	r := newRig(t)
	r.cp.grants = []policy.SignedGrant{
		r.sign(t, policy.GrantSpec{GrantID: "strict", MaxOffline: time.Minute}),
		r.sign(t, policy.GrantSpec{GrantID: "other", ServiceID: "svc2", ServiceAddr: "10.0.0.2:443", MaxOffline: time.Minute}),
	}
	r.sync(t)
	r.cp.offline = true
	r.advance(2 * time.Minute)
	d := r.ag.Check(context.Background(), r.device, "svc1")
	if d.Allowed || d.GrantID != "strict" || !strings.Contains(d.Reason, "suspended") {
		t.Fatalf("suspended pair: %+v", d)
	}
	for _, d := range []agent.Decision{r.ag.Check(context.Background(), r.other, "svc1"), r.ag.Check(context.Background(), r.device, "svc3")} {
		if d.Allowed || d.GrantID != "" || strings.Contains(d.Reason, "suspended") {
			t.Errorf("another pair is explained with a grant that is not its own: %+v", d)
		}
	}
	// Contact again: both go back, once.
	r.cp.offline = false
	be := &countBackend{sim: r.backend}
	agent.SetBackend(r.ag, be)
	r.sync(t)
	r.sync(t)
	r.sync(t)
	if !r.allowed(t) || be.applies != 2 {
		t.Fatalf("resumed with %d installs, want 2", be.applies)
	}
}

func TestDenialNamesTheRightEndedGrant(t *testing.T) {
	r := newRig(t)
	r.cp.grants = []policy.SignedGrant{r.sign(t, policy.GrantSpec{GrantID: "old", ExpiresAt: r.ctrlClk.Now().Add(time.Minute)})}
	r.sync(t)
	r.advance(2 * time.Minute)
	r.allowed(t)
	r.cp.grants = []policy.SignedGrant{
		r.sign(t, policy.GrantSpec{GrantID: "new", ExpiresAt: r.ctrlClk.Now().Add(time.Minute)}),
		r.sign(t, policy.GrantSpec{GrantID: "elsewhere", ServiceID: "svc2", ServiceAddr: "10.0.0.2:443", ExpiresAt: r.ctrlClk.Now().Add(90 * time.Second)}),
	}
	r.sync(t)
	r.advance(time.Minute)
	r.ag.Tick(context.Background())
	r.advance(time.Minute)
	for range 20 { // map order
		if d := r.ag.Check(context.Background(), r.device, "svc1"); d.GrantID != "new" || !strings.Contains(d.Reason, "no longer in force") {
			t.Fatalf("%+v", d)
		}
		if d := r.ag.Check(context.Background(), r.other, "svc1"); d.GrantID != "" {
			t.Fatalf("another device is told about somebody's grant: %+v", d)
		}
	}
}

// By its own clock, or by the controller's: one of them is enough to refuse.
func TestGrantAlreadyOver(t *testing.T) {
	r := newRig(t)
	r.cp.grants = []policy.SignedGrant{r.sign(t, policy.GrantSpec{GrantID: "g", ExpiresAt: t0.Add(time.Minute)})}
	r.agentClk.SetOffset(time.Hour) // only the agent's wall clock is past the end
	r.sync(t)
	if len(r.backend.Rules()) != 0 {
		t.Fatal("installed although the agent's clock is past the end")
	}
	r.agentClk.SetOffset(-time.Hour)
	r.ctrlClk.Advance(time.Minute) // only the controller's is, by no time at all
	r.sync(t)
	if len(r.backend.Rules()) != 0 || r.cp.kinds()[policy.ReportInstalled] != 0 {
		t.Fatal("installed at the exact end")
	}
}

func TestRevocationAfterExpiryIsAnsweredOnce(t *testing.T) {
	r := newRig(t)
	sg := r.addGrant(t, "g1", time.Minute)
	r.sync(t)
	r.advance(2 * time.Minute)
	r.ag.Tick(context.Background())
	r.cp.grants, r.cp.revoked, r.cp.revokedG = nil, []string{"g1"}, []policy.SignedGrant{sg}
	for range 3 {
		r.sync(t)
	}
	if got := r.of(policy.ReportNotPresent); len(got) != 1 || !strings.Contains(got[0].Detail, "already removed") {
		t.Fatalf("%+v", got)
	}
}

func TestAnsweredRevocationIsNotRepeated(t *testing.T) {
	r := newRig(t)
	held := r.addGrant(t, "held", time.Hour)
	r.sync(t)
	gone := r.sign(t, policy.GrantSpec{GrantID: "never-held"})
	r.cp.grants, r.cp.revoked, r.cp.revokedG = nil, []string{"held", "never-held"}, []policy.SignedGrant{held, gone}
	r.cp.ended = []policy.SignedGrant{r.sign(t, policy.GrantSpec{GrantID: "ended"})}
	for range 4 {
		r.sync(t)
	}
	k := r.cp.kinds()
	if k[policy.ReportRemoved] != 1 || k[policy.ReportEndVerified] != 2 || k[policy.ReportNotPresent] != 0 {
		t.Fatalf("each answer goes once: %v", k)
	}
}

// probe is a data plane whose answers the test sets.
type probe struct {
	*sim
	permits   bool
	err       error
	forgot    []wgtypes.Key
	forgetErr error
}

func (p *probe) Permits(enforce.Rule) (bool, error) { return p.permits, p.err }
func (p *probe) ForgetDevice(k wgtypes.Key) (bool, error) {
	p.forgot = append(p.forgot, k)
	return true, p.forgetErr
}

// "Verified absent" is said only when the data plane was checked and the
// traffic is blocked, or a live grant for exactly the same path explains it.
func TestEndIsConfirmedOnlyAfterLooking(t *testing.T) {
	boom := errors.New("boom")
	badKey := func(r *rig, g policy.SignedGrant) policy.SignedGrant {
		g.Spec.DevicePubKey = "x"
		g, _ = policy.Sign(r.cp.priv, g.Spec)
		return g
	}
	badTunnel := func(r *rig, g policy.SignedGrant) policy.SignedGrant {
		g.Spec.DeviceTunnelIP = "x"
		g, _ = policy.Sign(r.cp.priv, g.Spec)
		return g
	}
	forged := func(_ *rig, g policy.SignedGrant) policy.SignedGrant { g.Spec.ServiceAddr = "10.9.9.9:1"; return g }
	for _, c := range []struct {
		name    string
		permits bool
		err     error
		forget  error
		edit    func(*rig, policy.SignedGrant) policy.SignedGrant
		live    *policy.GrantSpec // another live grant
		want    bool
		forgets int
	}{
		{name: "blocked", want: true, forgets: 1},
		{name: "not readable", err: boom},
		{name: "still open", permits: true},
		{name: "forged spec", edit: forged},
		{name: "bad key", edit: badKey},
		{name: "bad tunnel address", edit: badTunnel},
		{name: "peer cannot be dropped", forget: boom, forgets: 1},
		{name: "open for the same path", permits: true, live: &policy.GrantSpec{GrantID: "live"}, want: true},
		{name: "open, and only another service is live", permits: true, live: &policy.GrantSpec{GrantID: "live", ServiceID: "svc2", ServiceAddr: "10.0.0.1:443"}},
		{name: "open, and only another port is live", permits: true, live: &policy.GrantSpec{GrantID: "live", ServiceID: "svc1", ServiceAddr: "10.0.0.1:22"}},
		{name: "open, and only another address is live", permits: true, live: &policy.GrantSpec{GrantID: "live", DeviceTunnelIP: "100.64.0.9"}},
		{name: "open, and only another device is live", permits: true, live: &policy.GrantSpec{GrantID: "live", DevicePubKey: "other"}},
		{name: "blocked, another device is live", live: &policy.GrantSpec{GrantID: "live", DevicePubKey: "other"}, want: true, forgets: 1},
		{name: "blocked, the device has other access", live: &policy.GrantSpec{GrantID: "live", ServiceID: "svc2", ServiceAddr: "10.0.0.2:443"}, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			p := &probe{sim: r.backend, permits: c.permits, err: c.err, forgetErr: c.forget}
			agent.SetBackend(r.ag, p)
			if c.live != nil {
				if c.live.DevicePubKey == "other" {
					c.live.DevicePubKey = r.other.String()
				}
				r.cp.grants = []policy.SignedGrant{r.sign(t, *c.live)}
			}
			g := r.sign(t, policy.GrantSpec{GrantID: "gone"})
			if c.edit != nil {
				g = c.edit(r, g)
			}
			r.cp.revoked, r.cp.revokedG = []string{"gone"}, []policy.SignedGrant{g}
			r.sync(t)
			if got := len(r.of(policy.ReportEndVerified)) == 1; got != c.want {
				t.Fatalf("confirmed: %v, want %v (%v)", got, c.want, r.cp.received)
			}
			if len(p.forgot) != c.forgets {
				t.Errorf("dropped the device's peer %d times, want %d", len(p.forgot), c.forgets)
			}
			// What could not be confirmed is looked at again.
			*p = probe{sim: r.backend}
			r.cp.revokedG = []policy.SignedGrant{r.sign(t, policy.GrantSpec{GrantID: "gone"})}
			r.sync(t)
			if len(r.of(policy.ReportEndVerified)) != 1 {
				t.Fatalf("not confirmed once the data plane was clean: %v", r.cp.received)
			}
		})
	}
}

// noProbe is a data plane that cannot be asked what it lets through.
type noProbe struct{ enforce.Backend }

func TestEndIsNotConfirmedWithoutAWayToLook(t *testing.T) {
	r := newRig(t)
	agent.SetBackend(r.ag, noProbe{r.backend})
	r.cp.revoked, r.cp.revokedG = []string{"gone"}, []policy.SignedGrant{r.sign(t, policy.GrantSpec{GrantID: "gone"})}
	r.sync(t)
	agent.SetBackend(r.ag, r.backend)
	r.sync(t)
	got := r.of(policy.ReportEndVerified)
	if len(got) != 1 || !strings.Contains(got[0].Detail, "revoked, or was never sent it") {
		t.Fatalf("%+v", got)
	}
}

type countBackend struct {
	*sim
	applies int
}

func (b *countBackend) Apply(ctx context.Context, r enforce.Rule) error {
	b.applies++
	return b.sim.Apply(ctx, r)
}

type countCP struct {
	*fakeCP
	n int
}

func (c *countCP) Sync(ctx context.Context, id, nonce string, reps []policy.Report) (policy.Snapshot, error) {
	c.n++
	return c.fakeCP.Sync(ctx, id, nonce, reps)
}

func (r *rig) pub() ed25519.PublicKey { return r.cp.priv.Public().(ed25519.PublicKey) }

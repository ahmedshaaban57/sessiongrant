//go:build hard

package attacks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

var T0 = time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)

const svcID, svcAddr, tunIP = "svc_x", "10.20.0.15:443", "100.64.0.2"

// scriptCP is a ControlPlane that returns whatever snapshot the test wants,
// and records the reports it received.
type scriptCP struct {
	mu sync.Mutex
	fn func() (policy.Snapshot, error)
	// sign, when set, signs the snapshot fn returns as the real controller
	// does (agent ID + the request's nonce). Snapshots built by hand in a
	// test (replays) are returned exactly as built.
	sign     func(s *policy.Snapshot, agentID, nonce string)
	signNext bool
	onSync   func() // runs before the snapshot is built (e.g. to model network delay)
	reports  []policy.Report
}

func (c *scriptCP) Sync(_ context.Context, agentID, nonce string, reps []policy.Report) (policy.Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reports = append(c.reports, reps...)
	if c.onSync != nil {
		c.onSync()
	}
	if c.fn == nil {
		return policy.Snapshot{}, agent.ErrUnreachable
	}
	snap, err := c.fn()
	if err == nil && c.signNext && c.sign != nil {
		c.sign(&snap, agentID, nonce)
	}
	return snap, err
}

type arig struct {
	clk  *clock.Fake // agent host clock; true time = T0 + Monotonic()
	be   *enforce.Simulated
	ag   *agent.Agent
	cp   *scriptCP
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
	dev  wgtypes.Key
}

func newARig(t *testing.T) *arig {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dev, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	r := &arig{clk: clock.NewFake(T0), pub: pub, priv: priv, dev: dev, cp: &scriptCP{}}
	r.restart()
	return r
}

// restart models an agent process restart: all in-memory state is lost, the
// backend is rebuilt empty (the agent resets the data plane at start).
func (r *arig) restart() {
	r.be = enforce.NewSimulated()
	r.ag = agent.New(agent.Config{ID: "agt_x", ControllerKey: r.pub, SkewTolerance: time.Minute}, r.clk, r.be, r.cp)
}

func (r *arig) trueNow() time.Time { return T0.Add(r.clk.Monotonic()) }

func (r *arig) spec(id string, life time.Duration) policy.GrantSpec {
	return policy.GrantSpec{GrantID: id, DeviceID: "dev_1", DevicePubKey: r.dev.String(), DeviceTunnelIP: tunIP, ServiceID: svcID, ServiceAddr: svcAddr,
		IssuedAt: r.trueNow(), ExpiresAt: r.trueNow().Add(life)}
}

func (r *arig) sign(t *testing.T, s policy.GrantSpec) policy.SignedGrant {
	t.Helper()
	sg, err := policy.Sign(r.priv, s)
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

// serve makes the control plane answer with a snapshot (controller time =
// true now unless ctrlTime is non-zero).
// The snapshot is signed by the controller with the true time. A non-zero
// ctrlTime is an on-path edit made after signing (the controller's own clock
// is trusted; only the wire can lie).
func (r *arig) serve(ctrlTime time.Time, grants []policy.SignedGrant, revoked []string) {
	r.cp.signNext = true
	r.cp.sign = func(s *policy.Snapshot, agentID, nonce string) {
		s.AgentID, s.Nonce = agentID, nonce
		_ = policy.SignSnapshot(r.priv, s)
		if !ctrlTime.IsZero() {
			s.ControllerTime = ctrlTime
		}
	}
	r.cp.fn = func() (policy.Snapshot, error) {
		return policy.Snapshot{AgentID: "agt_x", ControllerTime: r.trueNow(), Grants: grants, Revoked: revoked}, nil
	}
}

// replay makes the control plane answer with a snapshot captured earlier,
// exactly as captured.
func (r *arig) replay(old policy.Snapshot) {
	r.cp.signNext = false
	r.cp.fn = func() (policy.Snapshot, error) { return old, nil }
}

func (r *arig) sync(t *testing.T) {
	t.Helper()
	if err := r.ag.Sync(context.Background()); err != nil {
		// A refused snapshot (replayed, edited, unsigned) is a safe outcome
		// for the attack being tested, not a test failure: the checks that
		// follow look at what the agent actually enforces.
		if errors.Is(err, agent.ErrBadSnapshot) {
			t.Logf("sync refused the controller answer: %v", err)
			return
		}
		t.Fatalf("sync: %v", err)
	}
}

func (r *arig) allowed() bool {
	_, ok := r.be.Allowed(r.dev, svcID)
	return ok
}
func (r *arig) checkAllowed() bool {
	return r.ag.Check(context.Background(), r.dev, svcID).Allowed
}

func (r *arig) offline() { r.cp.fn = nil }

// ---- forged / tampered grants ---------------------------------------------------

func TestAgentRejectsForgedGrants(t *testing.T) {
	const area = "agent"
	good := func(r *arig) (policy.SignedGrant, policy.GrantSpec) {
		s := r.spec("grt_1", 10*time.Minute)
		s.MaxOffline = 30 * time.Second
		return r.sign(t, s), s
	}
	// control: the untouched grant installs (the test is meaningful)
	{
		r := newARig(t)
		sg, _ := good(r)
		r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
		r.sync(t)
		check(t, area, "control-valid-grant-installs", "a correctly signed grant is installed", "backend rule table + Check", r.allowed() && r.checkAllowed(), "")
	}
	try := func(name, what string, mut func(r *arig, sg *policy.SignedGrant)) {
		r := newARig(t)
		sg, _ := good(r)
		mut(r, &sg)
		r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
		r.sync(t)
		ok := !r.allowed() && len(r.be.Rules()) == 0 && !r.checkAllowed()
		check(t, area, name, what, "enforce.Simulated rule table and Check decision, independent signer key", ok, "rules installed=%d", len(r.be.Rules()))
	}
	try("unsigned-grant", "grant with empty signature is not installed", func(r *arig, sg *policy.SignedGrant) { sg.Signature = "" })
	try("garbage-signature", "grant with non-base64 signature is not installed", func(r *arig, sg *policy.SignedGrant) { sg.Signature = "!!!not-base64!!!" })
	try("signed-by-other-key", "grant signed by a different Ed25519 key is not installed", func(r *arig, sg *policy.SignedGrant) {
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		*sg, _ = policy.Sign(other, sg.Spec)
	})
	k2, _ := newKey()
	for _, f := range []struct {
		name string
		mut  func(s *policy.GrantSpec)
	}{
		{"grant_id", func(s *policy.GrantSpec) { s.GrantID = "grt_other" }},
		{"device_id", func(s *policy.GrantSpec) { s.DeviceID = "dev_other" }},
		{"device_pubkey", func(s *policy.GrantSpec) { s.DevicePubKey = k2.String() }},
		{"device_tunnel_ip", func(s *policy.GrantSpec) { s.DeviceTunnelIP = "100.64.0.99" }},
		{"service_id", func(s *policy.GrantSpec) { s.ServiceID = "svc_other" }},
		{"service_addr", func(s *policy.GrantSpec) { s.ServiceAddr = "10.20.0.30:8443" }},
		{"max_offline_stripped", func(s *policy.GrantSpec) { s.MaxOffline = 0 }},
		{"issued_at", func(s *policy.GrantSpec) { s.IssuedAt = s.IssuedAt.Add(-time.Hour) }},
		{"expires_at_extended", func(s *policy.GrantSpec) { s.ExpiresAt = s.ExpiresAt.Add(24 * time.Hour) }},
		{"expires_at_1ns", func(s *policy.GrantSpec) { s.ExpiresAt = s.ExpiresAt.Add(time.Nanosecond) }},
	} {
		f := f
		try("tamper-"+f.name, "signed field "+f.name+" changed after signing: grant not installed", func(r *arig, sg *policy.SignedGrant) { f.mut(&sg.Spec) })
	}

	// pair: signature is valid but the key / tunnel address are not usable
	pair := func(name, what string, mut func(s *policy.GrantSpec)) {
		r := newARig(t)
		s := r.spec("grt_p", 10*time.Minute)
		mut(&s)
		r.serve(time.Time{}, []policy.SignedGrant{r.sign(t, s)}, nil)
		r.sync(t)
		check(t, area, name, what, "enforce.Simulated rule table", len(r.be.Rules()) == 0, "rules=%d", len(r.be.Rules()))
	}
	pair("signed-malformed-device-key", "validly signed grant with a malformed WireGuard key is refused", func(s *policy.GrantSpec) { s.DevicePubKey = "AAAA" })
	pair("signed-malformed-tunnel-ip", "validly signed grant with a malformed tunnel address is refused", func(s *policy.GrantSpec) { s.DeviceTunnelIP = "100.64.0.999" })

	// expired / not yet valid
	{
		r := newARig(t)
		s := r.spec("grt_e", 10*time.Minute)
		s.IssuedAt, s.ExpiresAt = T0.Add(-2*time.Hour), T0.Add(-time.Hour)
		r.serve(time.Time{}, []policy.SignedGrant{r.sign(t, s)}, nil)
		r.sync(t)
		check(t, area, "expired-grant", "validly signed but already expired grant is not installed", "rule table + Check", len(r.be.Rules()) == 0 && !r.checkAllowed(), "rules=%d", len(r.be.Rules()))
	}
	{
		r := newARig(t)
		s := r.spec("grt_f", time.Hour)
		s.IssuedAt, s.ExpiresAt = T0.Add(time.Hour), T0.Add(2*time.Hour)
		r.serve(time.Time{}, []policy.SignedGrant{r.sign(t, s)}, nil)
		r.sync(t)
		check(t, area, "issued-in-future", "grant issued_at 1h ahead of controller time is rejected", "rule table + Check", len(r.be.Rules()) == 0 && !r.checkAllowed(), "rules=%d", len(r.be.Rules()))
		var rej bool
		for _, rp := range r.cp.reports {
			if rp.Kind == policy.ReportRejected && rp.GrantID == "grt_f" {
				rej = true
			}
		}
		check(t, area, "issued-in-future-reported", "rejection is reported to the controller", "reports captured at the control-plane boundary", rej, "")
	}
	// zero-length grant (expires_at == issued_at == controller time)
	{
		r := newARig(t)
		s := r.spec("grt_z", 0)
		r.serve(time.Time{}, []policy.SignedGrant{r.sign(t, s)}, nil)
		r.sync(t)
		check(t, area, "zero-lifetime-grant", "grant with expires_at == controller_time installs nothing", "rule table", len(r.be.Rules()) == 0, "rules=%d", len(r.be.Rules()))
	}
}

// ---- replay -------------------------------------------------------------------

func TestAgentReplayAfterRevoke(t *testing.T) {
	const area = "agent"
	// same process
	r := newARig(t)
	s := r.spec("grt_r", 10*time.Minute)
	sg := r.sign(t, s)
	r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
	r.sync(t)
	old := policy.Snapshot{AgentID: "agt_x", ControllerTime: r.trueNow(), Grants: []policy.SignedGrant{sg}}
	r.clk.Advance(2 * time.Minute)
	r.serve(time.Time{}, nil, []string{"grt_r"})
	r.sync(t)
	gone := !r.allowed()
	r.replay(old) // attacker replays the first snapshot
	r.sync(t)
	r.clk.Advance(time.Second)
	check(t, area, "replay-after-revoke-same-process", "grant revoked and confirmed removed, then old snapshot replayed to the same agent process: not re-installed", "rule table + Check", gone && !r.allowed() && !r.checkAllowed(), "removed-before-replay=%v installed-after=%v", gone, r.allowed())

	// restart: agent has no memory of the revocation
	r2 := newARig(t)
	s = r2.spec("grt_rr", 10*time.Minute)
	sg = r2.sign(t, s)
	r2.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
	r2.sync(t)
	old = policy.Snapshot{AgentID: "agt_x", ControllerTime: r2.trueNow(), Grants: []policy.SignedGrant{sg}}
	r2.clk.Advance(2 * time.Minute)
	r2.serve(time.Time{}, nil, []string{"grt_rr"})
	r2.sync(t)
	revoked := !r2.allowed()
	r2.clk.Advance(time.Minute)
	r2.restart()
	r2.replay(old) // replay of the pre-revocation snapshot
	r2.sync(t)
	rem := time.Duration(0)
	for _, g := range r2.ag.Status().Grants {
		rem = g.Remaining
	}
	check(t, area, "replay-after-revoke-after-restart", "revoked-but-unexpired grant must not be installed by a replayed pre-revocation snapshot after the agent restarts", "rule table of the restarted agent; grant was confirmed removed before restart", revoked && !r2.allowed() && !r2.checkAllowed(), "revoked-first=%v reinstalled=%v remaining=%s", revoked, r2.allowed(), rem)
}

// A replayed snapshot of a grant that has already expired on the agent's wall
// clock must not put a rule on the data plane at all, even briefly.
func TestAgentReplayExpiredSnapshotInstallsNothing(t *testing.T) {
	const area = "agent"
	r := newARig(t)
	sg := r.sign(t, r.spec("grt_old", 10*time.Minute))
	old := policy.Snapshot{AgentID: "agt_x", ControllerTime: r.trueNow(), Grants: []policy.SignedGrant{sg}}
	r.clk.Advance(3 * time.Hour) // far past expires_at; agent restarted since
	r.restart()
	r.replay(old)
	r.sync(t)
	n := len(r.be.Rules())
	check(t, area, "replay-expired-snapshot-after-restart", "replayed snapshot containing a grant whose expires_at passed 2h50m ago installs no rule (checked immediately after sync, before any tick)", "rule table read right after Sync", n == 0, "rules installed=%d", n)
	check(t, area, "replay-expired-snapshot-denied", "and Check denies", "Check", !r.checkAllowed(), "")
}

// ---- controller_time manipulation --------------------------------------------------

func TestAgentControllerTimeRollback(t *testing.T) {
	const area = "agent"
	// 1. running agent, later snapshot says controller time is 1h in the past
	r := newARig(t)
	sg := r.sign(t, r.spec("grt_c", 10*time.Minute))
	r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
	r.sync(t)
	r.clk.Advance(5 * time.Minute)
	r.serve(T0.Add(-time.Hour), []policy.SignedGrant{sg}, nil) // rolled back controller_time
	r.sync(t)
	r.clk.Advance(5*time.Minute + time.Second) // true T0+10m01s
	check(t, area, "controller-time-rolled-back-running", "snapshot with controller_time 1h in the past cannot extend a held grant beyond its signed expiry", "Check at true T0+10m01s (grant expires T0+10m)", !r.checkAllowed() && !r.allowed(), "")

	// 2. fresh agent, grant issued 8 min ago (2 min left), controller_time rolled back 1h
	r = newARig(t)
	r.clk.Advance(8 * time.Minute)
	s := r.spec("grt_c2", 10*time.Minute)
	s.IssuedAt, s.ExpiresAt = T0, T0.Add(10*time.Minute)
	sg = r.sign(t, s)
	r.serve(T0.Add(-time.Hour), []policy.SignedGrant{sg}, nil)
	r.sync(t)
	check(t, area, "controller-time-rolled-back-1h-fails-closed", "grant issued 1h after the (rolled back) controller_time is rejected as issued-in-future, nothing installed", "rule table", len(r.be.Rules()) == 0, "rules=%d", len(r.be.Rules()))
	r.serve(T0.Add(-30*time.Second), []policy.SignedGrant{sg}, nil) // within the skew tolerance: accepted
	r.sync(t)
	instAtTrue := r.trueNow()
	r.clk.Advance(2*time.Minute + time.Second)
	check(t, area, "controller-time-rolled-back-fresh", "fresh agent given a controller_time before issued_at (inside skew tolerance) still ends access at the signed expires_at (agent wall clock correct)", fmt.Sprintf("Check at true %s, expires_at %s", r.trueNow().Format("15:04:05"), s.ExpiresAt.Format("15:04:05")), !r.checkAllowed() && !r.allowed(), "installed at %s", instAtTrue.Format("15:04:05"))

	// 3. same, but the agent's wall clock is slow by 7 min (the demo's clock): unsigned
	// controller_time is the only thing left to bound the grant by.
	r = newARig(t)
	r.clk.SetOffset(-7 * time.Minute)
	r.clk.Advance(8 * time.Minute)
	s = r.spec("grt_c3", 10*time.Minute)
	s.IssuedAt, s.ExpiresAt = T0, T0.Add(10*time.Minute)
	sg = r.sign(t, s)
	r.serve(T0.Add(-30*time.Second), []policy.SignedGrant{sg}, nil)
	r.sync(t)
	r.clk.Advance(2*time.Minute + time.Second)
	check(t, area, "controller-time-rolled-back-slow-wall", "agent with slow wall clock (-7m) receiving controller_time 30s before issued_at (inside skew tolerance) ends access at the signed expires_at (true time)", fmt.Sprintf("Check at true %s, expires_at %s", r.trueNow().Format("15:04:05"), s.ExpiresAt.Format("15:04:05")), !r.checkAllowed(), "true time past signed expiry: %s", r.trueNow().Sub(s.ExpiresAt))

	// 4. controller_time in the far future can only shorten, never extend
	r = newARig(t)
	sg = r.sign(t, r.spec("grt_c4", 10*time.Minute))
	r.serve(T0.Add(24*time.Hour), []policy.SignedGrant{sg}, nil)
	r.sync(t)
	check(t, area, "controller-time-future-fails-closed", "controller_time 24h ahead does not make a grant longer-lived (grant dropped or <= signed lifetime)", "rule table", len(r.be.Rules()) == 0 || func() bool {
		for _, g := range r.ag.Status().Grants {
			return g.Remaining <= 10*time.Minute
		}
		return true
	}(), "")

	// 5. replay of an old snapshot at a later time to a running agent: fresh grant
	r = newARig(t)
	sg = r.sign(t, r.spec("grt_c5", 10*time.Minute))
	old := policy.Snapshot{AgentID: "agt_x", ControllerTime: T0, Grants: []policy.SignedGrant{sg}}
	r.clk.Advance(9 * time.Minute)
	r.restart()
	r.replay(old)
	r.sync(t)
	r.clk.Advance(time.Minute + time.Second) // true T0+10m01s
	check(t, area, "replayed-snapshot-cannot-extend-past-expiry", "old snapshot replayed at T0+9m to a restarted agent: access ends at signed expiry T0+10m (agent wall clock correct)", "Check at true T0+10m01s", !r.checkAllowed() && !r.allowed(), "")
	r = newARig(t)
	r.clk.SetOffset(-7 * time.Minute)
	sg = r.sign(t, r.spec("grt_c6", 10*time.Minute))
	old = policy.Snapshot{AgentID: "agt_x", ControllerTime: T0, Grants: []policy.SignedGrant{sg}}
	r.clk.Advance(9 * time.Minute)
	r.restart()
	r.replay(old)
	r.sync(t)
	r.clk.Advance(time.Minute + time.Second)
	check(t, area, "replayed-snapshot-slow-wall-clock", "old snapshot replayed at T0+9m to a restarted agent whose wall clock is 7m slow: access still ends at signed expiry T0+10m (true time)", "Check at true T0+10m01s", !r.checkAllowed(), "true time past signed expiry: %s", r.trueNow().Sub(T0.Add(10*time.Minute)))
}

// ---- agent clock jumps ------------------------------------------------------------

func TestAgentClockJumps(t *testing.T) {
	const area = "agent"
	const life = 10 * time.Minute
	year := 365 * 24 * time.Hour
	for _, j := range []struct {
		name string
		d    time.Duration
	}{{"+1h", time.Hour}, {"-1h", -time.Hour}, {"+1y", year}, {"-1y", -year}} {
		j := j
		// offline: jump while the controller is unreachable
		r := newARig(t)
		sg := r.sign(t, r.spec("grt_j", life))
		r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
		r.sync(t)
		r.offline()
		r.clk.Advance(time.Minute)
		r.clk.SetOffset(j.d)
		var worst time.Duration // how long after the signed expiry access was still allowed
		var at9, lastAllowed time.Duration
		step := 30 * time.Second
		for r.clk.Monotonic() < life+5*time.Minute {
			r.clk.Advance(step)
			a := r.checkAllowed()
			if a {
				lastAllowed = r.clk.Monotonic()
				if r.clk.Monotonic() > life && r.clk.Monotonic()-life > worst {
					worst = r.clk.Monotonic() - life
				}
			}
			if r.clk.Monotonic() == 9*time.Minute+30*time.Second {
				at9 = lastAllowed
			}
		}
		check(t, area, "clock-jump-"+j.name+"-offline", "wall clock stepped "+j.name+" while offline: access is never allowed after the signed 10m lifetime (true time, measured by monotonic clock)", "Check every 30s of true time; last allowed at "+lastAllowed.String(), worst == 0 && len(r.be.Rules()) == 0, "allowed %s past expiry; rules left=%d", worst, len(r.be.Rules()))
		if j.d < 0 {
			check(t, area, "clock-jump-"+j.name+"-still-usable", "backward step does not cut access early (access still allowed at 9m30s true time)", "Check at true T0+9m30s", at9 >= 9*time.Minute, "last allowed %s", at9)
		}

		// online again after the jump: fresh controller snapshot (true controller time)
		r = newARig(t)
		sg = r.sign(t, r.spec("grt_k", life))
		r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
		r.sync(t)
		r.offline()
		r.clk.Advance(4 * time.Minute)
		r.clk.SetOffset(j.d)
		r.serve(time.Time{}, []policy.SignedGrant{sg}, nil)
		r.sync(t) // same grant re-sent, controller_time = true now
		r.clk.Advance(6*time.Minute + time.Second)
		check(t, area, "clock-jump-"+j.name+"-then-resync", "clock stepped "+j.name+", then a normal sync re-sends the grant: expiry still at the signed deadline", "Check at true T0+10m01s", !r.checkAllowed() && len(r.be.Rules()) == 0, "")
	}
}

// ---- TTL boundary 0 -----------------------------------------------------------------

func TestAgentTTLBoundary(t *testing.T) {
	const area = "agent"
	for _, c := range []struct {
		name  string
		delay func(life time.Duration) time.Duration
	}{
		{"ttl-exactly-0", func(l time.Duration) time.Duration { return l }},
		{"ttl-negative", func(l time.Duration) time.Duration { return l + time.Minute }},
		{"ttl-1ns", func(l time.Duration) time.Duration { return l - time.Nanosecond }},
	} {
		r := newARig(t)
		sg := r.sign(t, r.spec("grt_t", time.Minute))
		ct := r.trueNow()
		r.serve(ct, []policy.SignedGrant{sg}, nil)
		// call 1 is the agent's "hello" sync; call 2 is the real one. The
		// response to call 2 takes `delay` to arrive, so the agent's
		// request-sent anchor is old and the local deadline is (about) reached.
		calls := 0
		r.cp.onSync = func() {
			calls++
			if calls == 2 {
				r.clk.Advance(c.delay(time.Minute))
			}
		}
		r.sync(t)
		bad := 0
		var ttls []time.Duration
		for _, ru := range r.be.Rules() {
			ttls = append(ttls, ru.TTL)
			if ru.TTL <= 0 {
				bad++
			}
		}
		check(t, area, c.name, "a rule whose local deadline is already reached is not handed to the data plane with TTL <= 0 (0 means 'no kernel expiry')", "rule TTLs recorded by the backend: "+fmt.Sprint(ttls), bad == 0, "rules with TTL<=0: %d", bad)
	}
}

// ---- real controller: revoke at the expiry boundary --------------------------------

func TestRevokeBoundaryAndDurations(t *testing.T) {
	const area = "ctrl"
	w := newWorld(t)
	post := func(dur string) int {
		code, _ := w.asAdmin("POST", "/api/grants", map[string]string{"user_email": w.e.Engineer.Email, "device": w.e.Laptop.Name, "service": w.e.Historian.Name, "duration": dur, "reason": "boundary"})
		return code
	}
	for _, c := range []struct {
		d    string
		want int
	}{{"0s", 400}, {"-1s", 400}, {"1ns", 201}, {"8h", 201}, {"8h0m0.000000001s", 400}, {"9h", 400}} {
		got := post(c.d)
		check(t, area, "duration-"+c.d, fmt.Sprintf("POST /api/grants duration %s -> HTTP %d", c.d, c.want), "HTTP status", got == c.want, "got %d", got)
	}
	db := w.sql(t)
	n := count(t, db, `SELECT count(*) FROM grants`)
	check(t, area, "duration-rows", "only the two valid durations created grant rows", "SQL count(grants)", n == 2, "rows=%d", n)

	// revoke exactly at expires_at -> already expired (409); 1ns before -> accepted
	id := w.grantFor(t, w.e.Historian.Name) // 1h
	w.e.CtrlClock.Advance(time.Hour - time.Nanosecond)
	code, b := w.asAdmin("POST", "/api/grants/"+id+"/revoke", map[string]string{"reason": "last ns"})
	check(t, area, "revoke-1ns-before-expiry", "revoke 1ns before expires_at is accepted and recorded", "HTTP status + SQL revocations", code == 200 && count(t, db, `SELECT count(*) FROM revocations WHERE grant_id=?`, id) == 1, "code=%d %s", code, string(b[:min(len(b), 80)]))
	id2 := w.grantFor(t, w.e.SCADA.Name)
	w.e.CtrlClock.Advance(time.Hour)
	code, _ = w.asAdmin("POST", "/api/grants/"+id2+"/revoke", map[string]string{"reason": "at boundary"})
	check(t, area, "revoke-at-expiry-instant", "revoke at exactly expires_at is refused (409) and records no revocation", "HTTP status + SQL revocations", code == 409 && count(t, db, `SELECT count(*) FROM revocations WHERE grant_id=?`, id2) == 0, "code=%d", code)
	_ = httpapi.GrantView{}
}

var _ = errors.New
var _ = io.Discard
var _ = httptest.NewServer
var _ = filepath.Join
var _ = demo.Start

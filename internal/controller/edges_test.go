package controller_test

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Closing all access ends what is open, and only that: a grant that ended by
// itself or was revoked before keeps its own end in the record.
func TestClosingAllAccessLeavesEndedGrantsAlone(t *testing.T) {
	for name, closeAll := range map[string]func(context.Context, *demo.Env) (int, error){
		"retire the device": func(ctx context.Context, e *demo.Env) (int, error) {
			ids, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Laptop.ID, "lost")
			return len(ids), err
		},
		"restore a backup": func(ctx context.Context, e *demo.Env) (int, error) {
			r, err := e.Ctrl.AfterRestore(ctx, e.Admin.Email, e.CtrlClock.Now())
			return r.Revoked, err
		},
		"replace the key": func(ctx context.Context, e *demo.Env) (int, error) {
			c, n, err := controller.ReplaceSigningKey(ctx, e.Ctrl.Store(), e.CtrlClock, controller.DefaultConfig(), e.Admin.Email)
			if err != nil {
				return 0, err
			}
			e.Ctrl = c
			// The gateway must be able to check what it is told to end.
			snap, err := c.Sync(ctx, e.AgentRecord.ID, "n", nil)
			if err != nil {
				return 0, err
			}
			if len(snap.RevokedGrants) != 2 {
				t.Errorf("%d revoked grants sent, want 2", len(snap.RevokedGrants))
			}
			for _, g := range append(snap.RevokedGrants, snap.Ended...) {
				if err := policy.Verify(c.PublicKey(), g); err != nil {
					t.Errorf("the gateway would refuse %s: %v", g.Spec.GrantID, err)
				}
			}
			return n, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, ctx := setup(t)
			issue := func(d time.Duration) store.Grant {
				r := req(e)
				r.Duration = d
				g, err := e.Ctrl.IssueGrant(ctx, r)
				if err != nil {
					t.Fatal(err)
				}
				return g
			}
			expired, revoked := issue(time.Hour), issue(2*time.Hour)
			if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, revoked.ID, "first reason"); err != nil {
				t.Fatal(err)
			}
			e.Advance(time.Hour) // to the exact end of the first
			open := issue(time.Hour)
			if n, err := closeAll(ctx, e); err != nil || n != 1 {
				t.Fatalf("ended %d, %v", n, err)
			}
			get := func(id string) *store.Revocation {
				g, err := e.Ctrl.Store().GetGrant(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				return g.Revocation
			}
			if get(expired.ID) != nil || get(open.ID) == nil || get(revoked.ID).Reason != "first reason" {
				t.Fatal("the wrong grants were ended")
			}
		})
	}
}

// A gateway may only speak about the services it guards.
func TestGatewayCannotReportForAnother(t *testing.T) {
	e, ctx := setup(t)
	other, err := e.Ctrl.AddGateway(ctx, e.Admin.ID, "gw-other", "https://c", "")
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "r"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.Sync(ctx, other.AgentID, "n", []policy.Report{{Seq: 1, Kind: policy.ReportRemoved, GrantID: g.ID, AgentTime: e.AgentClock.Now()}}); err != nil {
		t.Fatal(err)
	}
	if s := status(t, e, g.ID); s != controller.StatusRevocationPending {
		t.Fatalf("another gateway confirmed it: %s", s)
	}
	if evs, _ := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{Text: "does not front"}); len(evs) != 1 || evs[0].Kind != controller.ReportRefused {
		t.Fatalf("the false report is not in the log as refused: %+v", evs)
	}
}

// What each kind of gateway report becomes in the activity log.
func TestReportsInTheLog(t *testing.T) {
	e, ctx := setup(t)
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	cases := []struct {
		r    policy.Report
		want string
	}{
		{policy.Report{Kind: policy.ReportInstalled, GrantID: g.ID, DeviceKey: e.Laptop.WGPublicKey, ServiceID: e.Historian.ID},
			`installed grant: device "` + e.Laptop.Name + `" may reach "` + e.Historian.Name + `"`},
		{policy.Report{Kind: policy.ReportRemoved, GrantID: g.ID}, "removed revoked grant from data plane"},
		{policy.Report{Kind: policy.ReportNotPresent, GrantID: g.ID}, "acknowledged revocation; grant was not installed (nothing to remove)"},
		{policy.Report{Kind: policy.ReportExpiredLocally, GrantID: g.ID}, "grant reached its local deadline and was removed by the agent without controller contact"},
		{policy.Report{Kind: policy.ReportEndVerified, GrantID: g.ID, Detail: "looked"}, "confirmed after restart that the ended grant is not in the data plane (looked)"},
		{policy.Report{Kind: policy.ReportRejected, GrantID: g.ID, Detail: "why"}, "rejected grant (why)"},
		{policy.Report{Kind: policy.ReportProblem, Detail: "x"}, "gateway problem (x)"},
		{policy.Report{Kind: policy.ReportClockSkew}, "clock skew warning"},
		{policy.Report{Kind: policy.ReportDecision, Allowed: &yes, DeviceKey: "AAAABBBBCCCC", ServiceID: "svc_gone"}, "access check ALLOW: unregistered key AAAABBBB… -> svc_gone"},
		{policy.Report{Kind: policy.ReportDecision, Simulated: true}, "[SIMULATED] access check DENY: unknown device -> "},
		{policy.Report{Kind: "opened_everything"}, `refused agent report: unknown report kind "opened_everything"`},
	}
	var reps []policy.Report
	for i, c := range cases {
		c.r.Seq, c.r.AgentTime = int64(i+1), e.AgentClock.Now()
		reps = append(reps, c.r)
	}
	if _, err := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", reps); err != nil {
		t.Fatal(err)
	}
	evs, err := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]store.AuditEvent{}
	for _, ev := range evs {
		if ev.AgentSeq != nil {
			got[*ev.AgentSeq] = ev
		}
	}
	for i, c := range cases {
		if ev := got[int64(i+1)]; ev.Message != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.r.Kind, ev.Message, c.want)
		}
	}
}

func TestSettingsAtTheirLimits(t *testing.T) {
	ctx := context.Background()
	open := func(prefix string, ttl time.Duration) (*controller.Controller, *clock.Fake, error) {
		st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		cfg := controller.DefaultConfig()
		cfg.RequestTTL = ttl
		if prefix != "" {
			cfg.TunnelPrefix = netip.MustParsePrefix(prefix)
		}
		clk := clock.NewFake(time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC))
		c, err := controller.New(ctx, st, clk, cfg)
		return c, clk, err
	}
	for prefix, ok := range map[string]bool{"10.9.0.0/30": true, "10.9.0.0/31": false, "10.9.0.0/32": false, "fd00::/24": false, "fd00::/64": false} {
		if _, _, err := open(prefix, 0); (err == nil) != ok {
			t.Errorf("%s: %v", prefix, err)
		}
	}
	// A new log has nothing older to vouch for, and says nothing about it.
	fresh, _, _ := open("", 0)
	if evs, err := fresh.Store().ListAudit(ctx, store.AuditFilter{}); err != nil || len(evs) != 0 {
		t.Errorf("a new log starts with %v, %v", evs, err)
	}
	// A limit of 0 means that a request waits for ever.
	c, clk, err := open("", 0)
	if err != nil {
		t.Fatal(err)
	}
	r := store.AccessRequest{Status: "pending", CreatedAt: clk.Now()}
	clk.Advance(10000 * time.Hour)
	if s := c.RequestStatus(r); s != "pending" {
		t.Errorf("without a limit: %s", s)
	}
}

func TestLimitsAreInclusive(t *testing.T) {
	e, ctx := setup(t)
	ask := func(d time.Duration, reason string) (store.AccessRequest, error) {
		return e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, d, reason)
	}
	long := strings.Repeat("x", controller.MaxReasonLen)
	for _, d := range []time.Duration{0, -time.Second, 8*time.Hour + 1} {
		if _, err := ask(d, "r"); !errors.Is(err, controller.ErrBadDuration) {
			t.Errorf("%s: %v", d, err)
		}
	}
	a, err := ask(8*time.Hour, long)
	if err != nil {
		t.Fatalf("the longest time and reason: %v", err)
	}
	if _, err := ask(time.Hour, long+"x"); err == nil {
		t.Error("a reason one letter too long was accepted")
	}
	if err := e.Ctrl.DenyRequest(ctx, e.Admin.ID, a.ID, long+"x"); err == nil {
		t.Error("a note one letter too long was accepted")
	}
	if err := e.Ctrl.DenyRequest(ctx, e.Admin.ID, a.ID, long); err != nil {
		t.Errorf("the longest note: %v", err)
	}
	b, err := ask(time.Hour, "r")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.ApproveRequest(ctx, e.Admin.ID, b.ID, long+"x"); err == nil {
		t.Error("a note one letter too long was accepted")
	}
	if _, err := e.Ctrl.ApproveRequest(ctx, e.Admin.ID, b.ID, long); err != nil {
		t.Errorf("the longest note: %v", err)
	}
	seen := e.CtrlClock.Now()
	ag := store.Agent{LastSeenAt: &seen}
	e.Advance(controller.DefaultConfig().AgentStaleAfter)
	if h := e.Ctrl.AgentHealth(ag); h != "in-contact" {
		t.Errorf("at the limit: %s", h)
	}
	e.Advance(time.Second)
	if h := e.Ctrl.AgentHealth(ag); h != "stale" {
		t.Errorf("past the limit: %s", h)
	}
}

// A mode is written to the log in words that match it.
func TestServiceModeInTheLog(t *testing.T) {
	e, ctx := setup(t)
	for d, want := range map[time.Duration]string{0: "best effort", time.Minute: "strict: agents deny after 1m0s", 8 * time.Hour: "strict: agents deny after 8h0m0s"} {
		if err := e.Ctrl.SetServiceMaxOffline(ctx, e.Admin.ID, e.Historian.ID, d); err != nil {
			t.Fatal(err)
		}
		evs, _ := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{})
		found := false
		for _, ev := range evs {
			found = found || strings.Contains(ev.Message, want)
		}
		if !found {
			t.Errorf("%s: no %q in the log", d, want)
		}
	}
}

package controller_test

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func setup(t *testing.T) (*demo.Env, context.Context) {
	t.Helper()
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "test.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e, ctx
}

func req(e *demo.Env) controller.IssueRequest {
	return controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: e.Laptop.ID, ServiceID: e.Historian.ID,
		Duration: 2 * time.Hour, Reason: "test"}
}

func TestIssueGrantValidation(t *testing.T) {
	e, ctx := setup(t)
	other, err := e.Ctrl.CreateUser(ctx, "kim.other@example.com", "Kim Other", "engineer")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mut  func(*controller.IssueRequest)
		want error
	}{
		{"engineer cannot grant", func(r *controller.IssueRequest) { r.ActorID = e.Engineer.ID }, controller.ErrNotAdmin},
		{"device of another user", func(r *controller.IssueRequest) { r.UserID = other.ID }, controller.ErrDeviceNotOwned},
		{"admin grants themselves", func(r *controller.IssueRequest) { r.UserID = e.Admin.ID }, controller.ErrSelfGrant},
		{"zero duration", func(r *controller.IssueRequest) { r.Duration = 0 }, controller.ErrBadDuration},
		{"too long", func(r *controller.IssueRequest) { r.Duration = 9 * time.Hour }, controller.ErrBadDuration},
		{"no reason", func(r *controller.IssueRequest) { r.Reason = "" }, controller.ErrNoReason},
	}
	for _, c := range cases {
		r := req(e)
		c.mut(&r)
		if _, err := e.Ctrl.IssueGrant(ctx, r); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	if got := g.ExpiresAt.Sub(g.IssuedAt); got != 2*time.Hour {
		t.Fatalf("expiry %s", got)
	}
	if err := policyVerify(e, g, e.Laptop.TunnelIP); err != nil {
		t.Fatalf("stored signature must verify: %v", err)
	}
	// The tunnel address is part of what is signed: a grant re-pointed at
	// another address (here the phone's) does not verify.
	if err := policyVerify(e, g, e.Phone.TunnelIP); err == nil {
		t.Fatal("signature must cover the device tunnel address")
	}
}

func policyVerify(e *demo.Env, g store.Grant, tunnelIP string) error {
	return policy.Verify(e.Ctrl.PublicKey(), policy.SignedGrant{Spec: policy.GrantSpec{GrantID: g.ID, DeviceID: e.Laptop.ID,
		DevicePubKey: e.Laptop.WGPublicKey, DeviceTunnelIP: tunnelIP, ServiceID: e.Historian.ID, ServiceAddr: e.Historian.Address, IssuedAt: g.IssuedAt, ExpiresAt: g.ExpiresAt},
		Signature: g.Signature})
}

func status(t *testing.T, e *demo.Env, id string) controller.AdminStatus {
	t.Helper()
	s, err := e.Ctrl.GrantStatus(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return s.Status
}

// D1 (docs/REA_FINDINGS.md F1): unlike the observed Headscale behaviour,
// an admin action against a disconnected enforcement point is shown as
// pending, never as done.
func TestRevocationPendingUntilAgentAck(t *testing.T) {
	e, ctx := setup(t)
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	if got := status(t, e, g.ID); got != controller.StatusPendingAck {
		t.Fatalf("got %s", got)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := status(t, e, g.ID); got != controller.StatusActiveConfirmed {
		t.Fatalf("got %s", got)
	}
	e.Link.SetDown(true)
	e.Advance(10 * time.Minute)
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "test"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{0, time.Hour, 50*time.Minute + time.Minute} { // up to expires_at+1m (< grace)
		e.Advance(d)
		if got := status(t, e, g.ID); got != controller.StatusRevocationPending {
			t.Fatalf("after +%s: got %s", d, got)
		}
	}
	e.Advance(2 * time.Minute)
	if got := status(t, e, g.ID); got != controller.StatusRevokedExpiredInfer {
		t.Fatalf("past grace: got %s", got)
	}
	e.Link.SetDown(false)
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := status(t, e, g.ID); got != controller.StatusRevokedExpiredConfirm {
		t.Fatalf("after reconnect: got %s", got)
	}
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "again"); !errors.Is(err, controller.ErrAlreadyRevoked) {
		t.Fatalf("double revoke: %v", err)
	}
}

func TestRevokeExpiredGrantRefused(t *testing.T) {
	e, ctx := setup(t)
	g, _ := e.Ctrl.IssueGrant(ctx, req(e))
	e.Advance(3 * time.Hour)
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "late"); !errors.Is(err, controller.ErrAlreadyExpired) {
		t.Fatalf("got %v", err)
	}
}

func TestAuditRecordsActorAndSource(t *testing.T) {
	e, ctx := setup(t)
	g, _ := e.Ctrl.IssueGrant(ctx, req(e))
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "done early"); err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	evs, err := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{GrantIDs: []string{g.ID}})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]store.AuditEvent{}
	for _, ev := range evs {
		seen[ev.Source+"/"+ev.Kind] = ev
		if ev.Actor == "" {
			t.Errorf("event %d has no actor", ev.ID)
		}
		if ev.Source == "agent" && (ev.AgentTime == nil || ev.AgentSeq == nil || !ev.Simulated) {
			t.Errorf("agent event %d missing agent time/seq or simulated label", ev.ID)
		}
		if ev.Source == "controller" && ev.AgentTime != nil {
			t.Errorf("controller event %d must not carry an agent timestamp", ev.ID)
		}
	}
	for _, k := range []string{"controller/grant_issued", "controller/grant_sent", "controller/grant_revoked", "controller/revocation_sent", "agent/installed", "agent/removed"} {
		if _, ok := seen[k]; !ok {
			t.Errorf("missing audit event %s", k)
		}
	}
	if seen["controller/grant_issued"].Actor != e.Admin.Email || seen["controller/grant_revoked"].Actor != e.Admin.Email {
		t.Error("grant/revoke actor must be the administrator")
	}
}

func TestReportRedeliveryIsIdempotent(t *testing.T) {
	e, ctx := setup(t)
	g, _ := e.Ctrl.IssueGrant(ctx, req(e))
	rep := policy.Report{Seq: 1, Kind: policy.ReportInstalled, GrantID: g.ID, AgentTime: e.AgentClock.Now(), Simulated: true}
	for i := 0; i < 3; i++ {
		if _, err := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", []policy.Report{rep}); err != nil {
			t.Fatal(err)
		}
	}
	reps, _ := e.Ctrl.Store().ReportsForGrant(ctx, g.ID)
	if len(reps) != 1 {
		t.Fatalf("want 1 stored report, got %d", len(reps))
	}
}

func TestStatePersistsAcrossControllerRestart(t *testing.T) {
	e, ctx := setup(t)
	g, _ := e.Ctrl.IssueGrant(ctx, req(e))
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	key := e.Ctrl.PublicKey()
	if err := e.StopController(); err != nil {
		t.Fatal(err)
	}
	if err := e.StartController(ctx); err != nil {
		t.Fatal(err)
	}
	if !key.Equal(e.Ctrl.PublicKey()) {
		t.Fatal("signing key must survive restart")
	}
	if got := status(t, e, g.ID); got != controller.StatusActiveConfirmed {
		t.Fatalf("got %s", got)
	}
}

func TestAccessRequestSeparationOfDuties(t *testing.T) {
	e, ctx := setup(t)
	// Give the admin a device so they can request access for themselves.
	k, _ := wgtypesKey()
	dev, err := e.Ctrl.RegisterDevice(ctx, e.Admin.ID, "dana-laptop", k)
	if err != nil {
		t.Fatal(err)
	}
	ar, err := e.Ctrl.RequestAccess(ctx, e.Admin.ID, dev.ID, e.Historian.ID, time.Hour, "self")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.ApproveRequest(ctx, e.Admin.ID, ar.ID, ""); !errors.Is(err, controller.ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	if _, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, dev.ID, e.Historian.ID, time.Hour, "not mine"); !errors.Is(err, controller.ErrDeviceNotOwned) {
		t.Fatalf("request for someone else's device: %v", err)
	}
	sam, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, 2*time.Hour, "WO-9")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.DenyRequest(ctx, e.Admin.ID, sam.ID, ""); !errors.Is(err, controller.ErrNoReason) {
		t.Fatalf("deny without reason: %v", err)
	}
	if err := e.Ctrl.DenyRequest(ctx, e.Admin.ID, sam.ID, "no work order on file"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.ApproveRequest(ctx, e.Admin.ID, sam.ID, ""); !errors.Is(err, controller.ErrRequestDecided) {
		t.Fatalf("approve after deny: %v", err)
	}
	gs, _ := e.Ctrl.ListGrantStatus(ctx)
	if len(gs) != 0 {
		t.Fatalf("no grant may exist after denial, got %d", len(gs))
	}
}

func wgtypesKey() (wgtypes.Key, error) {
	k, err := wgtypes.GeneratePrivateKey()
	return k.PublicKey(), err
}

// Improvement over the observed Headscale behaviour (F1/F3): while a
// revocation is unacknowledged the controller states a worst-case
// enforcement time, and for strict services that bound is short. The agent
// must actually deny no later than the bound the controller states.
func TestStrictModeBoundsRevocationPending(t *testing.T) {
	e, ctx := setup(t)
	if err := e.Ctrl.SetServiceMaxOffline(ctx, e.Admin.ID, e.Historian.ID, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.SetServiceMaxOffline(ctx, e.Engineer.ID, e.Historian.ID, time.Minute); !errors.Is(err, controller.ErrNotAdmin) {
		t.Fatalf("engineer changing mode: %v", err)
	}
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	if g.MaxOffline != 10*time.Minute {
		t.Fatalf("grant must carry service bound, got %s", g.MaxOffline)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	lastSeen := e.Ctrl.Now()
	e.Link.SetDown(true)
	e.Advance(3 * time.Minute)
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "test"); err != nil {
		t.Fatal(err)
	}
	s, _ := e.Ctrl.GrantStatus(ctx, g.ID)
	if s.Status != controller.StatusRevocationPending || s.EnforcedBy == nil {
		t.Fatalf("got %s %v", s.Status, s.EnforcedBy)
	}
	wantBound := lastSeen.Add(10*time.Minute + e.Ctrl.Config().ExpiryGrace)
	if !s.EnforcedBy.Equal(wantBound) {
		t.Fatalf("bound %s, want %s", s.EnforcedBy, wantBound)
	}
	// The agent really denies by lastSeen + max offline (before the stated bound).
	e.Advance(lastSeen.Add(10 * time.Minute).Sub(e.Ctrl.Now()))
	if e.Agent.Check(ctx, e.LaptopKey, e.Historian.ID).Allowed {
		t.Fatal("agent must deny at last contact + max offline")
	}
	e.Advance(e.Ctrl.Config().ExpiryGrace)
	if s, _ = e.Ctrl.GrantStatus(ctx, g.ID); s.Status != controller.StatusRevokedStaleInfer {
		t.Fatalf("after bound: %s", s.Status)
	}
	e.Link.SetDown(false)
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s, _ = e.Ctrl.GrantStatus(ctx, g.ID); s.Status != controller.StatusRevokedConfirmed {
		t.Fatalf("after reconnect: %s", s.Status)
	}
}

func TestBestEffortPendingBoundIsExpiry(t *testing.T) {
	e, ctx := setup(t)
	g, _ := e.Ctrl.IssueGrant(ctx, req(e))
	_ = e.Agent.Sync(ctx)
	e.Link.SetDown(true)
	_ = e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "x")
	s, _ := e.Ctrl.GrantStatus(ctx, g.ID)
	if s.EnforcedBy == nil || !s.EnforcedBy.Equal(g.ExpiresAt.Add(e.Ctrl.Config().ExpiryGrace)) {
		t.Fatalf("best-effort bound must be expires_at + grace, got %v", s.EnforcedBy)
	}
}

// Approving writes the decision and the grant in one transaction, so racing
// approvals of one request cannot leave a second grant behind (not even a
// revoked "loser").
func TestConcurrentApproveCreatesExactlyOneGrant(t *testing.T) {
	e, ctx := setup(t)
	ar, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "WO-77")
	if err != nil {
		t.Fatal(err)
	}
	const n = 50
	var wg sync.WaitGroup
	errs := make([]error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = e.Ctrl.ApproveRequest(ctx, e.Admin.ID, ar.ID, "ok")
		}(i)
	}
	close(start)
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, controller.ErrRequestDecided):
			t.Fatalf("loser must fail with ErrRequestDecided, got %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("exactly one approval must succeed, got %d", won)
	}
	gs, err := e.Ctrl.ListGrantStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 1 {
		t.Fatalf("exactly one grant must exist (none revoked, none withdrawn), got %d", len(gs))
	}
	if gs[0].Recorded != "active" || gs[0].Grant.Reason == "" {
		t.Fatalf("the single grant must be active: %+v", gs[0].Recorded)
	}
}

// An administrator cannot grant themselves access directly (M3): the refusal
// is audited and no grant row is written.
func TestAdminCannotGrantThemselves(t *testing.T) {
	e, ctx := setup(t)
	_, err := e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Admin.ID, DeviceID: e.Laptop.ID,
		ServiceID: e.Historian.ID, Duration: time.Hour, Reason: "self"})
	if !errors.Is(err, controller.ErrSelfGrant) {
		t.Fatalf("got %v, want ErrSelfGrant", err)
	}
	gs, err := e.Ctrl.ListGrantStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(gs) != 0 {
		t.Fatalf("self-grant wrote %d grant rows", len(gs))
	}
	evs, err := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		if ev.Kind == "grant_refused" {
			found = true
		}
	}
	if !found {
		t.Fatal("refused self-grant not in the audit log")
	}
}

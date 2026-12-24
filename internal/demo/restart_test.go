package demo_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
)

// Found by the live WireGuard run: a restarted agent numbered its reports
// from 1 again and the controller dropped them as re-deliveries, so a later
// revocation stayed "REVOCATION PENDING" forever. The agent now aligns its
// numbering with the controller on first contact.
func TestRestartedAgentReportsAreNotDroppedAsDuplicates(t *testing.T) {
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "restart.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	issue := func() string {
		g, err := e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: e.Laptop.ID,
			ServiceID: e.Historian.ID, Duration: time.Hour, Reason: "restart test"})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	g1 := issue()
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// The first process delivers a few more reports (access decisions), so
	// its sequence numbers run ahead of what a fresh process would use.
	for i := 0; i < 5; i++ {
		e.Agent.Check(ctx, e.LaptopKey, e.Historian.ID)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// Restart: a new agent process with the same identity and empty memory.
	e.Agent = agent.New(agent.Config{ID: e.AgentRecord.ID, Name: e.AgentRecord.Name, ControllerKey: e.Ctrl.PublicKey(), SkewTolerance: time.Minute},
		e.AgentClock, enforce.NewSimulated(), e.Link)
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	g2 := issue()
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g2, "done"); err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]controller.AdminStatus{g1: controller.StatusActiveConfirmed, g2: controller.StatusRevokedConfirmed} {
		s, err := e.Ctrl.GrantStatus(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if s.Status != want {
			t.Errorf("grant %s after agent restart: want %q got %q", id, want, s.Status)
		}
	}
}

// Gap closed after the live WireGuard run (W3): a grant that expired while
// the agent process was dead was ended by the kernel timeout, but nobody
// reported it, because the restarted agent never held it. The controller
// now lists such grants in Snapshot.Ended; the agent checks its data plane
// and confirms with end_verified. It refuses to confirm while the data plane
// still lets the traffic through with no live grant to explain it.
func TestRestartedAgentVerifiesGrantThatExpiredWhileItWasDown(t *testing.T) {
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "ended.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	g, err := e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: e.Laptop.ID,
		ServiceID: e.Historian.ID, Duration: 10 * time.Minute, Reason: "agent death test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	status := func() controller.GrantStatus {
		t.Helper()
		s, err := e.Ctrl.GrantStatus(ctx, g.ID)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := status(); s.Status != controller.StatusActiveConfirmed {
		t.Fatalf("installed: %q", s.Status)
	}
	// The agent process dies (no ticks, no reports) and the grant expires.
	e.Advance(11 * time.Minute)
	if s := status(); s.Status != controller.StatusExpiredUnconfirmed {
		t.Fatalf("agent dead: %q", s.Status)
	}
	// A new process starts. Its data plane still has an unexplained rule
	// for the same device and service: the agent must not confirm.
	backend := enforce.NewSimulated()
	backend.Apply(ctx, enforce.Rule{GrantID: "leftover", DeviceKey: e.LaptopKey, ServiceID: e.Historian.ID, ServiceAddr: e.Historian.Address})
	e.Agent = agent.New(agent.Config{ID: e.AgentRecord.ID, Name: e.AgentRecord.Name, ControllerKey: e.Ctrl.PublicKey(), SkewTolerance: time.Minute},
		e.AgentClock, backend, e.Link)
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s := status(); s.Status != controller.StatusExpiredUnconfirmed {
		t.Fatalf("data plane still permits the traffic: must stay unconfirmed, got %q", s.Status)
	}
	// Once the data plane no longer permits it, the agent confirms.
	backend.Remove(ctx, "leftover")
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	s := status()
	if s.Status != controller.StatusExpiredVerified {
		t.Fatalf("after restart and data-plane check: want %q got %q", controller.StatusExpiredVerified, s.Status)
	}
	if s.VerifiedEnd == nil || s.VerifiedEnd.Detail == "" {
		t.Fatal("confirmation must carry what the agent checked")
	}
	t.Logf("status: %s; %s", s.Status, s.Explanation)
	// Confirmed once: the controller stops listing it.
	snap, err := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Ended) != 0 {
		t.Fatalf("confirmed grant still listed as ended: %v", snap.Ended)
	}
}

// A grant revoked while the agent process was dead used to be acknowledged
// by the restarted agent as "never installed", without looking at the data
// plane. It now checks, and stays REVOCATION PENDING while the traffic would
// still pass.
func TestRestartedAgentVerifiesGrantRevokedWhileItWasDown(t *testing.T) {
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "revoked.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	issue := func() string {
		t.Helper()
		g, err := e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: e.Laptop.ID,
			ServiceID: e.Historian.ID, Duration: time.Hour, Reason: "revoked while agent down"})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	status := func(id string) controller.GrantStatus {
		t.Helper()
		s, err := e.Ctrl.GrantStatus(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	sent := issue()
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// The agent process dies. Both grants are revoked; the second was never
	// sent to any agent.
	neverSent := issue()
	for _, id := range []string{sent, neverSent} {
		if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, id, "agent down"); err != nil {
			t.Fatal(err)
		}
	}
	backend := enforce.NewSimulated()
	backend.Apply(ctx, enforce.Rule{GrantID: "leftover", DeviceKey: e.LaptopKey, ServiceID: e.Historian.ID, ServiceAddr: e.Historian.Address})
	e.Agent = agent.New(agent.Config{ID: e.AgentRecord.ID, Name: e.AgentRecord.Name, ControllerKey: e.Ctrl.PublicKey(), SkewTolerance: time.Minute},
		e.AgentClock, backend, e.Link)
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s := status(sent); s.Status != controller.StatusRevocationPending {
		t.Fatalf("data plane still permits the traffic: must stay pending, got %q", s.Status)
	}
	// The delivery log says the second grant was never sent, but the agent
	// does not take that on trust: the data plane still lets this device
	// reach the service, so it stays pending too (it used to be confirmed
	// at once as "never installed", with no check).
	if s := status(neverSent); s.Status != controller.StatusRevocationPending {
		t.Fatalf("never-sent grant: data plane still permits the traffic, must stay pending, got %q", s.Status)
	}
	backend.Remove(ctx, "leftover")
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	s := status(sent)
	if s.Status != controller.StatusRevokedVerified {
		t.Fatalf("after data-plane check: want %q got %q", controller.StatusRevokedVerified, s.Status)
	}
	if s.VerifiedEnd == nil || s.VerifiedEnd.Detail == "" {
		t.Fatal("confirmation must carry what the agent checked")
	}
	n := status(neverSent)
	if n.Status != controller.StatusRevokedNeverSent {
		t.Fatalf("never-sent grant after data-plane check: want %q got %q", controller.StatusRevokedNeverSent, n.Status)
	}
	if n.VerifiedEnd == nil || n.RemovedAck != nil {
		t.Fatalf("never-sent grant must be confirmed by a data-plane check, not a bare ack: verified=%v removed=%v", n.VerifiedEnd, n.RemovedAck)
	}
	snap, err := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Revoked) != 0 || len(snap.RevokedGrants) != 0 {
		t.Fatalf("confirmed revocation still listed: %v %v", snap.Revoked, snap.RevokedGrants)
	}
}

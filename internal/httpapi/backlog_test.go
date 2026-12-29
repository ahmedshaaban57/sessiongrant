package httpapi_test

import (
	"context"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
)

// A gateway that was offline for long can have more reports than one request may
// hold (1 MiB). It used to send them all in one request, which the controller
// refused every time: the gateway never came back and never heard of a
// revocation.
func TestGatewayWithAHugeBacklogStillLearnsOfARevocation(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	g, err := r.e.Ctrl.IssueGrant(ctx, issueReq(r))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	r.client.Partitioned.Store(true)
	for range 6000 {
		if !r.ag.Check(ctx, r.e.LaptopKey, r.e.Historian.ID).Allowed {
			t.Fatal("the grant must hold while offline")
		}
	}
	if err := r.e.Ctrl.RevokeGrant(ctx, r.e.Admin.ID, g.ID, "test"); err != nil {
		t.Fatal(err)
	}
	r.client.Partitioned.Store(false)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatalf("first sync after the outage: %v", err)
	}
	if r.ag.Check(ctx, r.e.LaptopKey, r.e.Historian.ID).Allowed {
		t.Fatal("the revocation did not arrive")
	}
	for i := 0; r.ag.Status().Queued > 0; i++ {
		if i > 5 {
			t.Fatalf("%d reports are still waiting", r.ag.Status().Queued)
		}
		if err := r.ag.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	s, err := r.e.Ctrl.GrantStatus(ctx, g.ID)
	if err != nil || s.Status != controller.StatusRevokedConfirmed {
		t.Fatalf("status %q, %v", s.Status, err)
	}
}

func issueReq(r *rig) controller.IssueRequest {
	return controller.IssueRequest{ActorID: r.e.Admin.ID, UserID: r.e.Engineer.ID, DeviceID: r.e.Laptop.ID, ServiceID: r.e.Historian.ID, Duration: 7200e9, Reason: "test"}
}

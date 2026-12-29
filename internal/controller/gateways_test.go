package controller_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
)

func TestAddGatewayAndReplaceItsFile(t *testing.T) {
	e, ctx := setup(t)
	if _, err := e.Ctrl.AddGateway(ctx, e.Engineer.ID, "gw-2", "https://c", ""); !errors.Is(err, controller.ErrNotAdmin) {
		t.Fatalf("an engineer added a gateway: %v", err)
	}
	for _, bad := range []string{"", " ", "a b", "../etc", "x/y", `x\y`, "a\nb", strings.Repeat("a", 64), "<b>"} {
		if _, err := e.Ctrl.AddGateway(ctx, e.Admin.ID, bad, "https://c", ""); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	if _, err := e.Ctrl.AddGateway(ctx, e.Admin.ID, "GW-PLANT-1", "https://c", ""); !errors.Is(err, controller.ErrExists) {
		t.Fatalf("a taken name in other letters: %v", err)
	}
	f, err := e.Ctrl.AddGateway(ctx, e.Admin.ID, "gw-2", "https://c", "CERT")
	if err != nil {
		t.Fatal(err)
	}
	if f.ControllerURL != "https://c" || f.ControllerCertPEM != "CERT" || f.AgentName != "gw-2" || f.Services == nil {
		t.Fatalf("file %+v", f)
	}
	if err := e.Ctrl.CheckAgentToken(ctx, f.AgentID, f.AgentToken); err != nil {
		t.Fatalf("the new gateway cannot sign in: %v", err)
	}
	if err := e.Ctrl.CheckAgentToken(ctx, e.AgentRecord.ID, f.AgentToken); err == nil {
		t.Fatal("the new gateway's token works for another gateway")
	}

	f2, err := e.Ctrl.ReplaceGatewayFile(ctx, e.Admin.ID, e.AgentRecord.ID, "https://c", "")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(f2.Services)
	if strings.Join(f2.Services, " ") != "10.20.0.15:443 10.20.0.30:8443" {
		t.Errorf("services to guard: %v", f2.Services)
	}
	b, _ := json.Marshal(f2)
	for _, private := range []string{"@example.com", "sam-", e.LaptopKey.String()} {
		if strings.Contains(string(b), private) {
			t.Errorf("the gateway file holds %q", private)
		}
	}
	f3, err := e.Ctrl.ReplaceGatewayFile(ctx, e.Admin.ID, e.AgentRecord.ID, "https://c", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.CheckAgentToken(ctx, e.AgentRecord.ID, f2.AgentToken); err == nil {
		t.Error("the old file still works")
	}
	if err := e.Ctrl.CheckAgentToken(ctx, e.AgentRecord.ID, f3.AgentToken); err != nil {
		t.Errorf("the new file does not work: %v", err)
	}
	if _, err := e.Ctrl.ReplaceGatewayFile(ctx, e.Engineer.ID, e.AgentRecord.ID, "https://c", ""); !errors.Is(err, controller.ErrNotAdmin) {
		t.Errorf("an engineer replaced a file: %v", err)
	}
}

func TestRequestExpires(t *testing.T) {
	e, ctx := setup(t)
	ar, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "WO-9")
	if err != nil {
		t.Fatal(err)
	}
	status := func() string {
		r, err := e.Ctrl.Store().GetRequest(ctx, ar.ID)
		if err != nil {
			t.Fatal(err)
		}
		return e.Ctrl.RequestStatus(r)
	}
	e.Advance(24*time.Hour - time.Second)
	if s := status(); s != "pending" {
		t.Fatalf("one second early: %s", s)
	}
	e.Advance(time.Second)
	if s := status(); s != "expired" {
		t.Fatalf("after 24 hours: %s", s)
	}
	if _, err := e.Ctrl.ApproveRequest(ctx, e.Admin.ID, ar.ID, ""); !errors.Is(err, controller.ErrRequestExpired) {
		t.Fatalf("approve: %v", err)
	}
	if err := e.Ctrl.DenyRequest(ctx, e.Admin.ID, ar.ID, "late"); !errors.Is(err, controller.ErrRequestExpired) {
		t.Fatalf("deny: %v", err)
	}
	if gs, _ := e.Ctrl.ListGrantStatus(ctx); len(gs) != 0 {
		t.Fatal("an expired request opened access")
	}
}

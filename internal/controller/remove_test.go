package controller_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func TestRemoveServiceClosesEverythingOnIt(t *testing.T) {
	e, ctx := setup(t)
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "more time")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.RemoveService(ctx, e.Engineer.ID, e.Historian.ID, "x"); !errors.Is(err, controller.ErrNotAdmin) {
		t.Fatalf("an engineer removed a service: %v", err)
	}
	if _, err := e.Ctrl.RemoveService(ctx, e.Admin.ID, e.Historian.ID, ""); !errors.Is(err, controller.ErrNoReason) {
		t.Fatalf("reason required: %v", err)
	}
	revoked, err := e.Ctrl.RemoveService(ctx, e.Admin.ID, e.Historian.ID, "wrong address")
	if err != nil || len(revoked) != 1 || revoked[0] != g.ID {
		t.Fatalf("revoked %v, %v; want [%s]", revoked, err, g.ID)
	}
	// Recorded, and pending until the gateway answers, like any revocation.
	if s, _ := e.Ctrl.GrantStatus(ctx, g.ID); s.Status != controller.StatusRevocationPending {
		t.Fatalf("before the gateway syncs: %q", s.Status)
	}
	if r, err := e.Ctrl.Store().GetRequest(ctx, waiting.ID); err != nil || r.Status != "denied" {
		t.Fatalf("the waiting request: %+v, %v", r, err)
	}
	for name, err := range map[string]error{
		"grant":   second(e.Ctrl.IssueGrant(ctx, req(e))),
		"request": second(e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "x")),
		"remove":  second(e.Ctrl.RemoveService(ctx, e.Admin.ID, e.Historian.ID, "again")),
	} {
		if !errors.Is(err, controller.ErrServiceRemoved) {
			t.Errorf("%s on a removed service: %v", name, err)
		}
	}
	snap, err := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", nil)
	if err != nil || len(snap.Revoked) != 1 || strings.Join(snap.FrontedServices, " ") != e.SCADA.Address {
		t.Fatalf("the gateway must hear of the revocation and stop guarding: %v %v %v", snap.Revoked, snap.FrontedServices, err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.Ctrl.GrantStatus(ctx, g.ID); s.Status != controller.StatusRevokedConfirmed || !strings.HasPrefix(s.Service.Name, e.Historian.Name+" (removed ") {
		t.Fatalf("after the sync: %q, service %q", s.Status, s.Service.Name)
	}
	// The name and the address are free again, here behind another gateway.
	f, err := e.Ctrl.AddGateway(ctx, e.Admin.ID, "gw-2", "https://c", "")
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.Ctrl.AddService(ctx, e.Admin.ID, e.Historian.Name, e.Historian.Address, f.AgentID, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := req(e)
	r.ServiceID = again.ID
	g2, err := e.Ctrl.IssueGrant(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if snap, _ := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", nil); len(snap.Grants) != 0 {
		t.Fatal("the old gateway got the new grant")
	}
	if snap, _ := e.Ctrl.Sync(ctx, f.AgentID, "n", nil); len(snap.Grants) != 1 || snap.Grants[0].Spec.GrantID != g2.ID {
		t.Fatal("the new gateway did not get the new grant")
	}
	_, _, svcs, _, _ := e.Ctrl.Store().Directory(ctx)
	if len(svcs) != 2 {
		t.Fatalf("the directory lists %d services, want 2", len(svcs))
	}
}

func second[T any](_ T, err error) error { return err }

// The database itself refuses a grant on something taken out of use, for the
// moment between the controller's check and its write.
func TestNoGrantSlipsPastARemoval(t *testing.T) {
	e, ctx := setup(t)
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	insert := func(id, device, service string) error {
		return e.Ctrl.Store().InTx(ctx, func(tx *store.Tx) error {
			g := g
			g.ID, g.DeviceID, g.ServiceID = id, device, service
			return tx.InsertGrant(ctx, g)
		})
	}
	if err := insert("grt_a", e.Laptop.ID, e.Historian.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.RemoveService(ctx, e.Admin.ID, e.Historian.ID, "x"); err != nil {
		t.Fatal(err)
	}
	if err := insert("grt_b", e.Laptop.ID, e.Historian.ID); err == nil {
		t.Error("a grant was written for a removed service")
	}
	if _, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Laptop.ID, "x"); err != nil {
		t.Fatal(err)
	}
	if err := insert("grt_c", e.Laptop.ID, e.SCADA.ID); err == nil {
		t.Error("a grant was written for a retired device")
	}
}

func TestRemoveGateway(t *testing.T) {
	e, ctx := setup(t)
	id := e.AgentRecord.ID
	tok, err := e.Ctrl.IssueAgentToken(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Ctrl.IssueGrant(ctx, req(e)); err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	remove := func() error { return e.Ctrl.RemoveGateway(ctx, e.Admin.ID, id, "broken") }
	if err := e.Ctrl.RemoveGateway(ctx, e.Engineer.ID, id, "x"); !errors.Is(err, controller.ErrNotAdmin) {
		t.Fatalf("an engineer removed a gateway: %v", err)
	}
	if err := remove(); !errors.Is(err, controller.ErrGatewayInUse) {
		t.Fatalf("with services: %v", err)
	}
	for _, s := range []string{e.Historian.ID, e.SCADA.ID} {
		if _, err := e.Ctrl.RemoveService(ctx, e.Admin.ID, s, "gateway broken"); err != nil {
			t.Fatal(err)
		}
	}
	if err := remove(); !errors.Is(err, controller.ErrGatewayNotSilent) {
		t.Fatalf("while a revocation is not confirmed: %v", err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if err := remove(); err != nil {
		t.Fatal(err)
	}
	if err := e.Ctrl.CheckAgentToken(ctx, id, tok); err == nil {
		t.Error("the removed gateway's token still works")
	}
	if _, err := e.Ctrl.AgentByToken(ctx, tok); err == nil {
		t.Error("the removed gateway can still sign in")
	}
	for name, err := range map[string]error{
		"new file": second(e.Ctrl.ReplaceGatewayFile(ctx, e.Admin.ID, id, "https://c", "")),
		"address":  second(e.Ctrl.SetGatewayWireGuard(ctx, e.Admin.ID, id, newKey(t).String(), "gw:1")),
		"service":  second(e.Ctrl.AddService(ctx, e.Admin.ID, "x", "10.1.1.1:1", id, 0)),
		"again":    remove(),
	} {
		if err == nil {
			t.Errorf("%s worked on a removed gateway", name)
		}
	}
	if _, err := e.Ctrl.AddGateway(ctx, e.Admin.ID, e.AgentRecord.Name, "https://c", ""); err != nil {
		t.Errorf("the name must be free again: %v", err)
	}
}

// A dead gateway can never confirm. Once the access has run out by itself it
// can be removed.
func TestRemoveDeadGatewayAfterItsAccessRanOut(t *testing.T) {
	e, ctx := setup(t)
	if _, err := e.Ctrl.IssueGrant(ctx, req(e)); err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{e.Historian.ID, e.SCADA.ID} {
		if _, err := e.Ctrl.RemoveService(ctx, e.Admin.ID, s, "gateway broken"); err != nil {
			t.Fatal(err)
		}
	}
	e.Advance(24 * time.Hour)
	if err := e.Ctrl.RemoveGateway(ctx, e.Admin.ID, e.AgentRecord.ID, "broken"); err != nil {
		t.Fatal(err)
	}
}

func TestServiceAddresses(t *testing.T) {
	e, ctx := setup(t)
	add := func(name, addr string) error {
		return second(e.Ctrl.AddService(ctx, e.Admin.ID, name, addr, e.AgentRecord.ID, 0))
	}
	for name, addr := range map[string]string{"dns": "10.20.0.15:443/udp", "six": "[fd00:20::15]:443", "six-udp": " [fd00:20::15]:443/udp "} {
		if err := add(name, addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, addr := range []string{"100.64.0.2:80", "[fd53:6772:616e:7400::6440:2]:80", "[fe80::1]:80", "0.0.0.0:80", "[ff02::1]:53/udp", "10.1.1.1:80/icmp", "[::ffff:10.1.1.1]:80"} {
		if err := add("bad", addr); !errors.Is(err, controller.ErrBadInput) {
			t.Errorf("%s: %v, want a refusal", addr, err)
		}
	}
	// One address, one name, however it is written.
	for _, addr := range []string{"10.20.0.15:443/tcp", "[FD00:20:0:0::15]:443", "[fd00:20::15]:443/udp"} {
		if err := add("twice", addr); !errors.Is(err, controller.ErrExists) {
			t.Errorf("%s: %v, want ErrExists", addr, err)
		}
	}
	if _, err := e.Ctrl.SetGatewayWireGuard(ctx, e.Admin.ID, e.AgentRecord.ID, newKey(t).String(), "gw.example.com:51820"); err != nil {
		t.Fatal(err)
	}
	conf, err := e.Ctrl.DeviceWireGuard(ctx, e.Laptop)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Address = 100.64.0.2/32, fd53:6772:616e:7400::6440:2/128\n", "AllowedIPs = 10.20.0.15/32, 10.20.0.30/32, fd00:20::15/128\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("the device's file lacks %q:\n%s", want, conf)
		}
	}
}

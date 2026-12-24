package controller_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	_ "modernc.org/sqlite"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func newKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

// Finding A: Headscale v0.29.8 gave a deleted node's 100.64.0.1 to a
// different node after a restart. Here an address is handed out once: a
// retired device keeps it, the next device gets a fresh one, and that still
// holds after the controller restarts. The schema refuses deleting a device
// row or changing its address.
func TestTunnelAddressesAssignedOnceAndNeverReused(t *testing.T) {
	e, ctx := setup(t)
	if e.Laptop.TunnelIP != "100.64.0.2" || e.Phone.TunnelIP != "100.64.0.3" {
		t.Fatalf("first devices get the first host addresses after the gateway: laptop %q phone %q", e.Laptop.TunnelIP, e.Phone.TunnelIP)
	}
	if gw := e.Ctrl.GatewayTunnelIP().String(); gw != "100.64.0.1" {
		t.Fatalf("gateway reserved address: %s", gw)
	}
	if _, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Phone.ID, "phone lost"); err != nil {
		t.Fatal(err)
	}
	d, err := e.Ctrl.RegisterDevice(ctx, e.Engineer.ID, "sam-new-phone", newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if d.TunnelIP != "100.64.0.4" {
		t.Fatalf("new device after a retirement must get a fresh address, got %s", d.TunnelIP)
	}
	// Restart the controller from SQLite: allocation continues after the
	// highest address ever assigned, it does not start filling holes.
	if err := e.StopController(); err != nil {
		t.Fatal(err)
	}
	if err := e.StartController(ctx); err != nil {
		t.Fatal(err)
	}
	d2, err := e.Ctrl.RegisterDevice(ctx, e.Engineer.ID, "sam-tablet", newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if d2.TunnelIP != "100.64.0.5" {
		t.Fatalf("after restart: want 100.64.0.5, got %s", d2.TunnelIP)
	}
	phone, err := e.Ctrl.Store().GetDevice(ctx, e.Phone.ID)
	if err != nil {
		t.Fatal(err)
	}
	if phone.RetiredAt == nil || phone.TunnelIP != "100.64.0.3" {
		t.Fatalf("retired device keeps its row and address: %+v", phone)
	}
	if err := e.Ctrl.Store().DeleteDeviceRow(ctx, e.Phone.ID); err == nil {
		t.Fatal("schema must refuse deleting a device row")
	}
	err = e.Ctrl.Store().InTx(ctx, func(tx *store.Tx) error { return tx.SetTunnelIP(ctx, e.Laptop.ID, "100.64.0.99") })
	if err == nil {
		t.Fatal("schema must refuse changing an assigned address")
	}
	err = e.Ctrl.Store().InTx(ctx, func(tx *store.Tx) error { return tx.SetTunnelIP(ctx, d2.ID, "100.64.0.99") })
	if err == nil {
		t.Fatal("schema must refuse changing an assigned address")
	}
}

func TestTunnelPoolExhaustionDoesNotRecycle(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "pool.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := controller.DefaultConfig()
	cfg.TunnelPrefix = netip.MustParsePrefix("10.99.0.0/29") // .1 gateway, .2-.6 devices
	c, err := controller.New(ctx, st, clock.NewFake(time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	admin, _ := c.CreateUser(ctx, "a@example.com", "A", "admin")
	u, _ := c.CreateUser(ctx, "u@example.com", "U", "engineer")
	var first store.Device
	for i := 0; i < 5; i++ {
		d, err := c.RegisterDevice(ctx, u.ID, "d"+string(rune('0'+i)), newKey(t))
		if err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
		if i == 0 {
			first = d
		}
		if want := netip.AddrFrom4([4]byte{10, 99, 0, byte(2 + i)}).String(); d.TunnelIP != want {
			t.Fatalf("device %d: want %s got %s", i, want, d.TunnelIP)
		}
	}
	if _, err := c.RetireDevice(ctx, admin.ID, first.ID, "gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RegisterDevice(ctx, u.ID, "d6", newKey(t)); !errors.Is(err, controller.ErrTunnelPoolExhausted) {
		t.Fatalf("a full pool must not recycle the retired address; got %v", err)
	}
}

// A database created before tunnel addresses existed is migrated in place
// and its devices get addresses when the controller starts.
func TestOldDatabaseMigratedAndBackfilled(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin','engineer')), created_at TEXT NOT NULL)`,
		`CREATE TABLE devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), name TEXT NOT NULL, wg_public_key TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL)`,
		`INSERT INTO users VALUES ('usr_1','s@example.com','S','engineer','2026-12-12T01:00:00Z')`,
		`INSERT INTO devices VALUES ('dev_a','usr_1','old-laptop','` + newKey(t).String() + `','2026-12-12T01:00:00Z')`,
		`INSERT INTO devices VALUES ('dev_b','usr_1','old-phone','` + newKey(t).String() + `','2026-12-12T01:00:01Z')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := controller.New(ctx, st, clock.NewFake(time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)), controller.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"dev_a": "100.64.0.2", "dev_b": "100.64.0.3"} {
		d, err := st.GetDevice(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if d.TunnelIP != want {
			t.Errorf("%s: want %s got %q", id, want, d.TunnelIP)
		}
	}
}

// Retiring a lost device revokes its live grants through the normal
// revocation path (pending until the agent confirms) and refuses new
// grants and requests for it.
func TestRetireDeviceRevokesGrantsAndBlocksNewOnes(t *testing.T) {
	e, ctx := setup(t)
	g, err := e.Ctrl.IssueGrant(ctx, req(e))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if d := e.Agent.Check(ctx, e.LaptopKey, e.Historian.ID); !d.Allowed {
		t.Fatalf("before retirement: %s", d.Reason)
	}
	if _, err := e.Ctrl.RetireDevice(ctx, e.Engineer.ID, e.Laptop.ID, "lost"); !errors.Is(err, controller.ErrNotAdmin) {
		t.Fatalf("engineer cannot retire: %v", err)
	}
	if _, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Laptop.ID, ""); !errors.Is(err, controller.ErrNoReason) {
		t.Fatalf("reason required: %v", err)
	}
	revoked, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Laptop.ID, "laptop stolen from van")
	if err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 1 || revoked[0] != g.ID {
		t.Fatalf("revoked %v, want [%s]", revoked, g.ID)
	}
	s, _ := e.Ctrl.GrantStatus(ctx, g.ID)
	if s.Status != controller.StatusRevocationPending {
		t.Fatalf("before the agent syncs: %q", s.Status)
	}
	if _, err := e.Ctrl.IssueGrant(ctx, req(e)); !errors.Is(err, controller.ErrDeviceRetired) {
		t.Fatalf("new grant on retired device: %v", err)
	}
	if _, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "x"); !errors.Is(err, controller.ErrDeviceRetired) {
		t.Fatalf("request for retired device: %v", err)
	}
	if _, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Laptop.ID, "again"); !errors.Is(err, controller.ErrDeviceRetired) {
		t.Fatalf("retiring twice: %v", err)
	}
	if err := e.Agent.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	s, _ = e.Ctrl.GrantStatus(ctx, g.ID)
	if s.Status != controller.StatusRevokedConfirmed {
		t.Fatalf("after agent sync: %q", s.Status)
	}
	if d := e.Agent.Check(ctx, e.LaptopKey, e.Historian.ID); d.Allowed {
		t.Fatal("retired device must be denied")
	}
}

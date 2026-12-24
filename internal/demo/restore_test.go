package demo_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// A restored backup must not bring access back: not a grant revoked since, not
// one that expired since, and not one issued since that the gateway still holds
// but the restored database has never heard of. The gateway keeps running the
// whole time, which is the hard case.
func TestRestoreDoesNotBringAccessBack(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	e, err := demo.Setup(ctx, filepath.Join(dir, "live.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	issue := func(dev store.Device, svc store.Service, d time.Duration) string {
		t.Helper()
		g, err := e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: dev.ID, ServiceID: svc.ID, Duration: d, Reason: "restore test"})
		must(err)
		return g.ID
	}
	allowed := func(key int, svc store.Service) bool {
		t.Helper()
		k := e.LaptopKey
		if key == 1 {
			k = e.PhoneKey
		}
		return e.Agent.Check(ctx, k, svc.ID).Allowed
	}
	revokedLater := issue(e.Laptop, e.Historian, 8*time.Hour)
	expiresLater := issue(e.Laptop, e.SCADA, 10*time.Minute)
	stillOpen := issue(e.Phone, e.Historian, 8*time.Hour)
	oldTok, err := e.Ctrl.IssueUserToken(ctx, e.Engineer.ID)
	must(err)
	must(e.Agent.Sync(ctx))
	takenAt := e.Ctrl.Now()
	bak := filepath.Join(dir, "backup.db")
	must(e.Ctrl.Store().BackupTo(ctx, bak))
	key, err := os.ReadFile(controller.SigningKeyFile(e.DBPath))
	must(err)
	must(os.WriteFile(controller.SigningKeyFile(bak), key, 0o600))
	if e.Ctrl.Store().BackupTo(ctx, bak) == nil {
		t.Error("a backup overwrote an existing file")
	}

	// Life goes on after the backup.
	must(e.Ctrl.RevokeGrant(ctx, e.Admin.ID, revokedLater, "contract ended"))
	issue(e.Phone, e.SCADA, 8*time.Hour) // unknown to the backup
	must(e.Agent.Sync(ctx))
	e.Advance(time.Hour)
	must(e.Agent.Sync(ctx))
	if allowed(0, e.Historian) || allowed(0, e.SCADA) || !allowed(1, e.Historian) || !allowed(1, e.SCADA) {
		t.Fatal("setup: before the restore only the phone's two grants are open")
	}

	// The server is lost and comes back from the backup.
	must(e.StopController())
	e.DBPath = bak
	must(e.StartController(ctx))
	must(e.Ctrl.Store().Check(ctx))
	if _, err := e.Ctrl.AfterRestore(ctx, e.Engineer.Email, takenAt); !errors.Is(err, controller.ErrNotAdmin) {
		t.Errorf("an engineer finished a restore: %v", err)
	}
	res, err := e.Ctrl.AfterRestore(ctx, e.Admin.Email, takenAt)
	must(err)
	if res.Revoked != 2 {
		t.Errorf("revoked %d grants, want the 2 that had not expired", res.Revoked)
	}
	must(e.Agent.Sync(ctx))
	for i, dev := range []string{"laptop", "phone"} {
		for _, svc := range []store.Service{e.Historian, e.SCADA} {
			if allowed(i, svc) {
				t.Errorf("after the restore the gateway still lets the %s reach %s", dev, svc.Name)
			}
		}
	}
	must(e.Agent.Sync(ctx))
	for id, want := range map[string]controller.AdminStatus{revokedLater: controller.StatusRevokedVerified, stillOpen: controller.StatusRevokedVerified, expiresLater: controller.StatusExpiredVerified} {
		if s, err := e.Ctrl.GrantStatus(ctx, id); err != nil || s.Status != want {
			t.Errorf("grant %s after the restore: %q %v, want %q", id, s.Status, err, want)
		}
	}
	// Old tokens are dead, the administrator's new one works, and so does new access.
	if _, err := e.Ctrl.Authenticate(ctx, e.Engineer.Email, oldTok); !errors.Is(err, controller.ErrBadToken) {
		t.Errorf("a token from before the restore still works: %v", err)
	}
	if _, err := e.Ctrl.Authenticate(ctx, e.Admin.Email, res.Token); err != nil {
		t.Errorf("the new administrator token: %v", err)
	}
	issue(e.Laptop, e.Historian, time.Hour)
	must(e.Agent.Sync(ctx))
	if !allowed(0, e.Historian) {
		t.Error("access given after the restore does not open")
	}
	if fi, err := os.Stat(bak); err != nil || fi.Size() == 0 {
		t.Error("no backup file")
	}
}

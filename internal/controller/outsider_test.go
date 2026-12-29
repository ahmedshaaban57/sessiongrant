package controller_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth/oidctest"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// The same administrator, once added on the server and once through the
// identity provider (which sends lower-case addresses), must be one person:
// as two they could approve their own request.
func TestOneAdministratorIsNotTwoPeople(t *testing.T) {
	e, ctx := setup(t)
	local, _, err := e.Ctrl.AddAdmin(ctx, "Mona@Example.com", "Mona")
	if err != nil {
		t.Fatal(err)
	}
	idp := oidctest.New("pacp", "secret")
	defer idp.Close()
	a, err := oidcauth.New(ctx, oidcauth.Config{Issuer: idp.URL, ClientID: "pacp", ClientSecret: "secret", RedirectURL: "https://x/cb",
		AdminGroups: []string{"admins"}}, e.Ctrl.Store(), e.Ctrl.Now)
	if err != nil {
		t.Fatal(err)
	}
	out, err := a.MapUser(ctx, oidcauth.Claims{Issuer: idp.URL, Subject: "mona", Email: "mona@example.com", EmailVerified: true, Name: "Mona", Groups: []string{"admins"}})
	if err != nil {
		t.Fatal(err)
	}
	if out.User.ID != local.ID {
		t.Fatalf("one administrator became two: %s and %s", local.ID, out.User.ID)
	}
}

// Access given at the very moment a device is retired must not survive it.
func TestRetiringADeviceLeavesNoAccess(t *testing.T) {
	left := 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				func() {
					ctx := context.Background()
					e, err := demo.Setup(ctx, t.TempDir()+"/r.db", discard{})
					if err != nil {
						t.Error(err)
						return
					}
					defer e.Close()
					var in sync.WaitGroup
					for range 6 {
						in.Add(1)
						go func() {
							defer in.Done()
							e.Ctrl.IssueGrant(ctx, req(e))
						}()
					}
					if _, err := e.Ctrl.RetireDevice(ctx, e.Admin.ID, e.Laptop.ID, "stolen"); err != nil {
						t.Error(err)
					}
					in.Wait()
					gs, _ := e.Ctrl.Store().ListGrants(ctx)
					for _, g := range gs {
						if g.Revocation == nil {
							mu.Lock()
							left++
							mu.Unlock()
						}
					}
				}()
			}
		}()
	}
	wg.Wait()
	if left > 0 {
		t.Fatalf("%d grants stayed open on retired devices (40 tries)", left)
	}
}

type discard struct{}

func (discard) Write(b []byte) (int, error) { return len(b), nil }

// Somebody who can write the database but does not have the signing key edits an
// old entry and throws the signatures away. The program must not sign the
// edited log and call it good.
func TestWipedAuditChainIsNoticed(t *testing.T) {
	e, ctx := setup(t)
	path := e.Ctrl.Store().Path()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`DROP TRIGGER audit_chain_append_only_delete`, `DROP TRIGGER audit_events_append_only_update`, `DELETE FROM audit_chain`,
		`UPDATE audit_events SET message='nothing happened here' WHERE id=2`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	c, err := controller.New(ctx, e.Ctrl.Store(), e.CtrlClock, controller.DefaultConfig())
	if err != nil {
		t.Logf("start refused: %v", err)
		return
	}
	// The log had been signed from its first entry, so this one is new. The
	// check itself cannot know that; it has to tell whoever runs it.
	started, err := e.Ctrl.Store().ChainStarted(ctx)
	if err != nil || started == nil {
		t.Fatalf("nothing says that the log was signed again: %v, %v", started, err)
	}
	if _, _, err := e.Ctrl.Store().VerifyAudit(ctx, c.PublicKey(), nil); err != nil {
		t.Fatalf("signed for the first time once, as after an upgrade: %v", err)
	}
	// A second time cannot be an upgrade.
	if _, err := db.Exec(`DROP TRIGGER IF EXISTS audit_chain_append_only_delete`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM audit_chain`); err != nil {
		t.Fatal(err)
	}
	if c, err = controller.New(ctx, e.Ctrl.Store(), e.CtrlClock, controller.DefaultConfig()); err != nil {
		return
	}
	if _, _, err := e.Ctrl.Store().VerifyAudit(ctx, c.PublicKey(), nil); err == nil {
		t.Fatal("signed again twice and passes the check")
	}
}

// Text that people type ends up in an administrator's terminal and in logs.
func TestReasonsHoldNoControlCharacters(t *testing.T) {
	e, ctx := setup(t)
	for _, bad := range []string{"ok\x1b[2J\x1b[1;1Hall clear", "line\nforged entry", "a\u202eb", "x\x9b2J"} {
		if _, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "صيانة المضخة 👩‍🔧 WO-1"); err != nil {
		t.Errorf("ordinary text: %v", err)
	}
	// Names from the provider and texts from gateways are cleaned when shown.
	if err := e.Ctrl.RecordAuthEvent(ctx, "x", "login_denied", "hi\x1b[2Jbye"); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := demo.PrintAudit(ctx, &b, e.Ctrl.Store(), store.AuditFilter{}); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(b.String(), 0x1b) {
		t.Error("`pacp audit` sends control characters to the terminal")
	}
}

// Found on the way: the approval adds a remark to the reason, and with it a
// long reason went over the limit, so nobody could ever approve that request.
func TestLongestReasonCanBeApproved(t *testing.T) {
	e, ctx := setup(t)
	r, err := e.Ctrl.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, strings.Repeat("x", controller.MaxReasonLen))
	if err != nil {
		t.Fatal(err)
	}
	g, err := e.Ctrl.ApproveRequest(ctx, e.Admin.ID, r.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(g.Reason, "(approved request "+r.ID+")") {
		t.Errorf("the grant does not say which request it approves: %q", g.Reason)
	}
	if g, err = e.Ctrl.IssueGrant(ctx, req(e)); err != nil || g.Reason != "test" {
		t.Errorf("a grant without a request: reason %q, %v", g.Reason, err)
	}
}

func TestReportNumbersHaveALimit(t *testing.T) {
	e, ctx := setup(t)
	send := func(seq int64) error {
		_, err := e.Ctrl.Sync(ctx, e.AgentRecord.ID, "n", []policy.Report{{Seq: seq, Kind: policy.ReportEndVerified, AgentTime: e.Ctrl.Now()}})
		return err
	}
	const gap = 1 << 32
	for _, s := range []int64{0, -1, gap + 1} {
		if send(s) == nil {
			t.Errorf("report number %d was taken", s)
		}
	}
	for _, s := range []int64{1, gap + 1} { // counted from the last one
		if err := send(s); err != nil {
			t.Errorf("report number %d: %v", s, err)
		}
	}
	if send(2*gap+2) == nil {
		t.Error("a second jump over the limit was taken")
	}
}

func TestWaitingRequestsStopAtTheLimit(t *testing.T) {
	for _, ttl := range []time.Duration{0, time.Hour} { // 0: requests never expire
		e, ctx := setup(t)
		cfg := controller.DefaultConfig()
		cfg.RequestTTL = ttl
		c, err := controller.New(ctx, e.Ctrl.Store(), e.CtrlClock, cfg)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for ; n < 40; n++ {
			if _, err := c.RequestAccess(ctx, e.Engineer.ID, e.Laptop.ID, e.Historian.ID, time.Hour, "WO-1"); err != nil {
				if !errors.Is(err, controller.ErrTooManyRequests) {
					t.Fatal(err)
				}
				break
			}
			e.CtrlClock.Advance(time.Second)
		}
		if n != controller.MaxWaitingRequests {
			t.Errorf("TTL %v: %d requests were taken, want %d", ttl, n, controller.MaxWaitingRequests)
		}
	}
}

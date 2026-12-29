package httpapi_test

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth/oidctest"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Tests from the review "as an outsider" (docs/SECURITY_REVIEW.md). Each one
// is an attack that worked before it was fixed.

func count(t *testing.T, st *store.Store, query string) int {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+st.Path()+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An offboarded person whose account at the identity provider still works must
// not get back in through it.
func TestOffboardedPersonCannotSignInAgain(t *testing.T) {
	r := newSSORig(t)
	ctx := context.Background()
	sam := oidctest.User{Subject: "sam", Email: r.e.Engineer.Email, EmailVerified: true, Name: "Sam", Groups: []string{"pacp-engineers"}}
	b := r.browser(t)
	r.signIn(t, b, sam).Body.Close()
	if _, code := me(t, b, r.srv.URL); code != 200 {
		t.Fatalf("first sign-in: %d", code)
	}
	if _, err := r.e.Ctrl.Offboard(ctx, r.e.Admin.ID, r.e.Engineer.ID, "left"); err != nil {
		t.Fatal(err)
	}
	b2 := r.browser(t)
	res := r.signIn(t, b2, sam)
	res.Body.Close()
	if _, code := me(t, b2, r.srv.URL); code == 200 || res.StatusCode != http.StatusForbidden {
		t.Fatalf("offboarded person signed in again: callback %d, /api/me %d", res.StatusCode, code)
	}
	// "New token" is how an administrator lets them back in.
	if _, err := r.e.Ctrl.ReplaceToken(ctx, r.e.Admin.ID, r.e.Engineer.ID); err != nil {
		t.Fatal(err)
	}
	b3 := r.browser(t)
	r.signIn(t, b3, sam).Body.Close()
	if _, code := me(t, b3, r.srv.URL); code != 200 {
		t.Fatalf("after a new token: %d", code)
	}
}

// Somebody taken out of every group is refused at sign-in. Their other open
// sessions must end then too.
func TestRefusedSignInEndsOpenSessions(t *testing.T) {
	r := newSSORig(t)
	dana := oidctest.User{Subject: "dana", Email: r.e.Admin.Email, EmailVerified: true, Name: "Dana", Groups: []string{"pacp-admins"}}
	old := r.browser(t)
	r.signIn(t, old, dana).Body.Close()
	dana.Groups = nil
	res := r.signIn(t, r.browser(t), dana)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("callback %d", res.StatusCode)
	}
	if v, code := me(t, old, r.srv.URL); code == 200 {
		t.Fatalf("the old session still works, with role %s", v.Role)
	}
}

// Nobody signed in may fill the disk: sign-ins that were started and dropped
// are cleaned up, and refused ones do not write to the permanent log.
func TestStrangerCannotFillTheDatabase(t *testing.T) {
	r := newSSORig(t)
	st := r.e.Ctrl.Store()
	c := r.browser(t)
	get := func(path string) *http.Response {
		res, err := c.Get(r.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	for range 50 {
		get("/auth/login")
	}
	r.e.CtrlClock.Advance(11 * time.Minute)
	get("/auth/login")
	if n := count(t, st, `SELECT COUNT(*) FROM oidc_login_states`); n != 1 {
		t.Errorf("%d started sign-ins are kept after they expired", n)
	}
	before := count(t, st, `SELECT COUNT(*) FROM audit_events`)
	for range 50 {
		get("/auth/callback?state=x&code=y")
	}
	if n := count(t, st, `SELECT COUNT(*) FROM audit_events`) - before; n > 0 {
		t.Errorf("50 requests from a stranger wrote %d permanent log entries", n)
	}
	// With a real state the stranger chooses the "provider error" text.
	loc, _ := url.Parse(get("/auth/login").Header.Get("Location"))
	get("/auth/callback?state=" + loc.Query().Get("state") + "&error=" + strings.Repeat("A", 100_000))
	if n := count(t, st, `SELECT MAX(LENGTH(message)) FROM audit_events`); n > 2000 {
		t.Errorf("a stranger wrote %d bytes into one log entry", n)
	}
}

// A stolen gateway file must not be able to break the log or the gateway for
// good: both tables are append-only, so a bad row could never be removed.
func TestStolenGatewayFileCannotPoisonTheLog(t *testing.T) {
	yes := true
	for name, rep := range map[string]policy.Report{
		"year 10000":  {Seq: 1, AgentTime: time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -23*3600))},
		"year -1":     {Seq: 1, AgentTime: time.Date(0, 1, 1, 0, 0, 0, 0, time.FixedZone("", 23*3600))},
		"last number": {Seq: math.MaxInt64, AgentTime: time.Now()},
		"negative":    {Seq: -5, AgentTime: time.Now()},
		"big detail":  {Seq: 1, AgentTime: time.Now(), Detail: strings.Repeat("A", 900_000)},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			rep.Kind, rep.Allowed = policy.ReportDecision, &yes
			_, err := r.client.Sync(context.Background(), r.e.AgentRecord.ID, "n", []policy.Report{rep})
			t.Logf("sync: %v", err)
			if code, _ := r.do(t, "GET", "/api/audit", r.danaTok, r.e.Admin.Email, nil); code != 200 {
				t.Errorf("the activity log answers %d from now on", code)
			}
			if n, _ := r.e.Ctrl.Store().LastReportSeq(context.Background(), r.e.AgentRecord.ID); n > 1<<40 {
				t.Errorf("report numbers are used up: %d", n)
			}
			if n := count(t, r.e.Ctrl.Store(), `SELECT MAX(LENGTH(message)) FROM audit_events`); n > 10_000 {
				t.Errorf("one report wrote %d bytes into the log", n)
			}
			// The real gateway comes back and must still work.
			if code, out := r.do(t, "POST", "/api/grants", r.danaTok, r.e.Admin.Email, issueBody()); code != 201 {
				t.Fatalf("issue: %d %v", code, out)
			}
			if err := r.ag.Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			_, out := r.do(t, "GET", "/api/grants", r.danaTok, r.e.Admin.Email, nil)
			if s := fmt.Sprint(out["grants"]); !strings.Contains(s, "ACTIVE (agent confirmed)") {
				t.Errorf("the gateway's confirmation is lost: %.200s", s)
			}
		})
	}
}

// One person may not have an unlimited number of requests waiting: every one is
// kept for good and shown to every administrator every few seconds.
func TestRequestsWaitingAreLimited(t *testing.T) {
	r := newRig(t)
	made := 0
	for range 200 {
		if code, _ := r.do(t, "POST", "/api/requests", r.engTok, r.e.Engineer.Email, issueBody()); code == 201 {
			made++
		}
	}
	if made > 50 {
		t.Fatalf("%d requests waiting from one person", made)
	}
}

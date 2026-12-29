//go:build hard

package httpapi_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	_ "modernc.org/sqlite"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth/oidctest"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

type fz struct {
	e                   *demo.Env
	h                   http.Handler
	adminTok, admin2Tok string
	engTok, agentTok    string
	admin2              store.User
	admin2Dev           store.Device
	ro                  *sql.DB
}

func newFz(f *testing.F, auth func(*demo.Env) *oidcauth.Authenticator) *fz {
	f.Helper()
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(f.TempDir(), "fuzz.db"), io.Discard)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { e.Close() })
	z := &fz{e: e}
	srv := &httpapi.Server{C: e.Ctrl, Sessions: httpapi.SessionConfig{TTL: 8 * time.Hour, Idle: time.Hour}}
	if auth != nil {
		srv.Auth = auth(e)
	}
	z.h = srv.Handler()
	tok := func(s string, err error) string {
		if err != nil {
			f.Fatal(err)
		}
		return s
	}
	z.adminTok = tok(e.Ctrl.IssueUserToken(ctx, e.Admin.ID))
	z.engTok = tok(e.Ctrl.IssueUserToken(ctx, e.Engineer.ID))
	z.agentTok = tok(e.Ctrl.IssueAgentToken(ctx, e.AgentRecord.ID))
	z.admin2, err = e.Ctrl.CreateUser(ctx, "admin2@example.com", "Admin Two", "admin")
	if err != nil {
		f.Fatal(err)
	}
	z.admin2Tok = tok(e.Ctrl.IssueUserToken(ctx, z.admin2.ID))
	k, _ := wgtypes.GeneratePrivateKey()
	if z.admin2Dev, err = e.Ctrl.RegisterDevice(ctx, z.admin2.ID, "admin2-laptop", k.PublicKey()); err != nil {
		f.Fatal(err)
	}
	z.ro, err = sql.Open("sqlite", "file:"+e.DBPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { z.ro.Close() })
	return z
}

func (z *fz) do(method, path, actor, tok string, body []byte) (int, []byte) {
	req := httptest.NewRequest(method, "/", bytes.NewReader(body))
	req.URL.Path = path
	req.URL.RawPath = ""
	req.Header.Set("Authorization", "Bearer "+tok)
	if actor != "" {
		req.Header.Set("X-PACP-Actor", actor)
	}
	rec := httptest.NewRecorder()
	z.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (z *fz) n(t *testing.T, q string, args ...any) int {
	var n int
	if err := z.ro.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func no5xx(t *testing.T, what string, code int, body []byte) {
	t.Helper()
	if code >= 500 {
		t.Fatalf("%s answered %d: %s", what, code, body)
	}
}

// ---- POST /api/agent/sync ----------------------------------------------------------

func FuzzAgentSync(f *testing.F) {
	z := newFz(f, nil)
	aid := z.e.AgentRecord.ID
	now := z.e.CtrlClock.Now()
	allowed := true
	seed := httpapi.SyncBody{AgentID: aid, Reports: []policy.Report{
		{Seq: 1, Kind: policy.ReportInstalled, GrantID: "grt_x", DeviceKey: "k", ServiceID: z.e.Historian.ID, AgentTime: now},
		{Seq: 2, Kind: policy.ReportDecision, Allowed: &allowed, DeviceKey: "k", ServiceID: "svc_nope", AgentTime: now},
		{Seq: 3, Kind: policy.ReportRemoved, GrantID: "", AgentTime: now},
		{Seq: 4, Kind: "weird", Detail: "x", AgentTime: now},
	}}
	b, _ := json.Marshal(seed)
	f.Add(b, true)
	f.Add(b, false)
	f.Add([]byte(`{"agent_id":"`+aid+`","reports":[{"seq":-5,"kind":"removed","grant_id":"grt_zz"}]}`), true)
	f.Add([]byte(`{"agent_id":"`+aid+`","reports":null}`), true)
	f.Add([]byte(`[]`), true)
	f.Fuzz(func(t *testing.T, body []byte, good bool) {
		tok := "wrong"
		if good {
			tok = z.agentTok
		}
		before := z.n(t, `SELECT count(*) FROM audit_events`)
		code, out := z.do("POST", "/api/agent/sync", "", tok, body)
		no5xx(t, "POST /api/agent/sync", code, out)
		if !good {
			if code == 200 {
				t.Fatalf("sync accepted with a wrong token")
			}
			if after := z.n(t, `SELECT count(*) FROM audit_events`); after != before {
				t.Fatalf("unauthenticated sync wrote %d audit rows", after-before)
			}
			return
		}
		if code == 200 {
			var s policy.Snapshot
			if err := json.Unmarshal(out, &s); err != nil || s.AgentID != aid {
				t.Fatalf("snapshot for wrong agent or unparsable: %v %q", err, s.AgentID)
			}
		}
	})
}

// ---- POST /api/grants ------------------------------------------------------------------

func FuzzIssueGrant(f *testing.F) {
	z := newFz(f, nil)
	good, _ := json.Marshal(httpapi.IssueBody{UserEmail: z.e.Engineer.Email, Device: z.e.Laptop.Name, Service: z.e.Historian.Name, Duration: "1h", Reason: "r"})
	f.Add(good, 0)
	f.Add(good, 1)
	f.Add(good, 2)
	f.Add([]byte(`{"user_email":"admin2@example.com","device":"admin2-laptop","service":"plant-historian","duration":"1h","reason":"self"}`), 1)
	f.Add([]byte(`{"duration":"9223372036854775807ns"}`), 0)
	f.Fuzz(func(t *testing.T, body []byte, who int) {
		var actor, tok string
		switch ((who % 3) + 3) % 3 {
		case 0:
			actor, tok = z.e.Admin.Email, z.adminTok
		case 1:
			actor, tok = z.admin2.Email, z.admin2Tok
		default:
			actor, tok = z.e.Engineer.Email, z.engTok
		}
		code, out := z.do("POST", "/api/grants", actor, tok, body)
		no5xx(t, "POST /api/grants", code, out)
		if code/100 == 2 {
			if actor == z.e.Engineer.Email {
				t.Fatalf("engineer issued a grant: %s", out)
			}
			var v httpapi.GrantView
			json.Unmarshal(out, &v)
			if v.UserEmail == actor {
				t.Fatalf("administrator granted themselves access: %s", out)
			}
			if d := v.Recorded.ExpiresAt.Sub(v.Recorded.IssuedAt); d <= 0 || d > 8*time.Hour {
				t.Fatalf("grant lifetime %s outside (0, 8h]", d)
			}
		}
	})
}

// ---- POST /api/requests ---------------------------------------------------------------------

func FuzzCreateRequest(f *testing.F) {
	z := newFz(f, nil)
	good, _ := json.Marshal(httpapi.IssueBody{Device: z.e.Laptop.Name, Service: z.e.SCADA.Name, Duration: "30m", Reason: "need"})
	f.Add(good)
	f.Add([]byte(`{"user_email":"dana.admin@example.com","device":"sam-phone","service":"scada-hmi","duration":"1h","reason":"x"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		code, out := z.do("POST", "/api/requests", z.e.Engineer.Email, z.engTok, body)
		no5xx(t, "POST /api/requests", code, out)
		if code == 201 {
			var v httpapi.RequestView
			json.Unmarshal(out, &v)
			if v.Requester != z.e.Engineer.Email || v.Status != "pending" {
				t.Fatalf("request not recorded as the caller's pending request: %s", out)
			}
		}
	})
}

// ---- approve / deny -----------------------------------------------------------------------------

func FuzzApproveRequest(f *testing.F) {
	z := newFz(f, nil)
	f.Add([]byte(`{"reason":"ok"}`), false, false)
	f.Add([]byte(``), false, true)
	f.Add([]byte(`{"reason":"self"}`), true, false)
	f.Fuzz(func(t *testing.T, body []byte, self, deny bool) {
		ctx := context.Background()
		var rq store.AccessRequest
		var err error
		actor, tok := z.e.Admin.Email, z.adminTok
		if self {
			rq, err = z.e.Ctrl.RequestAccess(ctx, z.admin2.ID, z.admin2Dev.ID, z.e.Historian.ID, time.Hour, "fuzz")
			actor, tok = z.admin2.Email, z.admin2Tok
		} else {
			rq, err = z.e.Ctrl.RequestAccess(ctx, z.e.Engineer.ID, z.e.Laptop.ID, z.e.Historian.ID, time.Hour, "fuzz")
		}
		if err != nil {
			t.Fatal(err)
		}
		defer z.e.Ctrl.DenyRequest(ctx, z.e.Admin.ID, rq.ID, "still waiting") // a person may leave only a few open
		verb := "approve"
		if deny {
			verb = "deny"
		}
		code, out := z.do("POST", "/api/requests/"+rq.ID+"/"+verb, actor, tok, body)
		no5xx(t, "POST /api/requests/{id}/"+verb, code, out)
		if self && code == 200 {
			t.Fatalf("administrator decided their own request: %s", out)
		}
		if code == 200 {
			var st string
			z.ro.QueryRow(`SELECT status FROM access_requests WHERE id=?`, rq.ID).Scan(&st)
			want := "approved"
			if deny {
				want = "denied"
			}
			if st != want {
				t.Fatalf("answered 200 but request status is %q", st)
			}
			if !deny && z.n(t, `SELECT count(*) FROM grants WHERE id=(SELECT grant_id FROM access_requests WHERE id=?)`, rq.ID) != 1 {
				t.Fatalf("approved without a grant row")
			}
		} else if st := func() string {
			var s string
			z.ro.QueryRow(`SELECT status FROM access_requests WHERE id=?`, rq.ID).Scan(&s)
			return s
		}(); st != "pending" {
			t.Fatalf("answered %d but the request moved to %q", code, st)
		}
	})
}

// ---- revoke ---------------------------------------------------------------------------------------

func FuzzRevokeGrant(f *testing.F) {
	z := newFz(f, nil)
	f.Add([]byte(`{"reason":"bye"}`), false)
	f.Add([]byte(`{}`), false)
	f.Add([]byte(`{"reason":"x"}`), true)
	f.Fuzz(func(t *testing.T, body []byte, asEngineer bool) {
		g, err := z.e.Ctrl.IssueGrant(context.Background(), controllerIssue(z))
		if err != nil {
			t.Fatal(err)
		}
		actor, tok := z.e.Admin.Email, z.adminTok
		if asEngineer {
			actor, tok = z.e.Engineer.Email, z.engTok
		}
		code, out := z.do("POST", "/api/grants/"+g.ID+"/revoke", actor, tok, body)
		no5xx(t, "POST /api/grants/{id}/revoke", code, out)
		n := z.n(t, `SELECT count(*) FROM revocations WHERE grant_id=?`, g.ID)
		if asEngineer && (code/100 == 2 || n != 0) {
			t.Fatalf("engineer revoked a grant: %d", code)
		}
		if (code == 200) != (n == 1) {
			t.Fatalf("status %d but %d revocation rows", code, n)
		}
	})
}

// ---- service mode ------------------------------------------------------------------------------------

func FuzzServiceMode(f *testing.F) {
	z := newFz(f, nil)
	f.Add([]byte(`{"max_offline":"6s"}`), false)
	f.Add([]byte(`{"max_offline":"0"}`), false)
	f.Add([]byte(`{"max_offline":""}`), false)
	f.Add([]byte(`{"max_offline":"-1s"}`), false)
	f.Add([]byte(`{"max_offline":"5s"}`), true)
	f.Fuzz(func(t *testing.T, body []byte, asEngineer bool) {
		actor, tok := z.e.Admin.Email, z.adminTok
		if asEngineer {
			actor, tok = z.e.Engineer.Email, z.engTok
		}
		var before int64
		z.ro.QueryRow(`SELECT max_offline_ns FROM services WHERE id=?`, z.e.SCADA.ID).Scan(&before)
		code, out := z.do("POST", "/api/services/"+z.e.SCADA.ID+"/mode", actor, tok, body)
		no5xx(t, "POST /api/services/{id}/mode", code, out)
		var after int64
		z.ro.QueryRow(`SELECT max_offline_ns FROM services WHERE id=?`, z.e.SCADA.ID).Scan(&after)
		if asEngineer && (code/100 == 2 || after != before) {
			t.Fatalf("engineer changed the service mode: %d", code)
		}
		// invariant: whatever was stored, LastSeenAt+MaxOffline+ExpiryGrace must not overflow int64
		grace := int64(z.e.Ctrl.Config().ExpiryGrace)
		if after < 0 || after > (1<<63-1)-grace {
			t.Fatalf("stored max_offline %d ns overflows when the controller adds ExpiryGrace (%d ns)", after, grace)
		}
		if code != 200 && after != before {
			t.Fatalf("answered %d but the stored mode changed %d -> %d", code, before, after)
		}
	})
}

// ---- /auth/callback -----------------------------------------------------------------------------------------

func FuzzAuthCallback(f *testing.F) {
	idp := oidctest.New("pacp", "secret")
	f.Cleanup(idp.Close)
	z := newFz(f, func(e *demo.Env) *oidcauth.Authenticator {
		a, err := oidcauth.New(context.Background(), oidcauth.Config{Issuer: idp.URL, ClientID: "pacp", ClientSecret: "secret",
			RedirectURL: "https://pacp.test/auth/callback", AdminGroups: []string{"pacp-admins"}, EngineerGroups: []string{"pacp-engineers"}}, e.Ctrl.Store(), e.Ctrl.Now)
		if err != nil {
			f.Fatal(err)
		}
		return a
	})
	f.Add("state=abc&code=def", "abc")
	f.Add("error=access_denied&error_description=nope", "")
	f.Add("", "")
	f.Add("code=%00&state=%ff", "x")
	f.Add("state=&code=", "")
	f.Fuzz(func(t *testing.T, query, cookie string) {
		sessions := z.n(t, `SELECT count(*) FROM sessions`)
		req := httptest.NewRequest("GET", "/auth/callback", nil)
		req.URL.RawQuery = query
		if cookie != "" && !strings.ContainsAny(cookie, "\r\n;,\" \\") {
			req.AddCookie(&http.Cookie{Name: "__Host-pacp_login", Value: cookie})
		}
		rec := httptest.NewRecorder()
		z.h.ServeHTTP(rec, req)
		if rec.Code >= 500 {
			t.Fatalf("GET /auth/callback?%q answered %d: %s", query, rec.Code, rec.Body.String())
		}
		if rec.Code/100 == 3 || rec.Code == 200 {
			t.Fatalf("callback with an unknown state/code was accepted: %d", rec.Code)
		}
		if after := z.n(t, `SELECT count(*) FROM sessions`); after != sessions {
			t.Fatalf("a refused callback created %d session(s)", after-sessions)
		}
		for _, c := range rec.Result().Cookies() {
			if strings.Contains(c.Name, "session") && c.MaxAge > 0 {
				t.Fatalf("session cookie set on refused callback")
			}
		}
	})
}

func controllerIssue(z *fz) controller.IssueRequest {
	return controller.IssueRequest{ActorID: z.e.Admin.ID, UserID: z.e.Engineer.ID, DeviceID: z.e.Laptop.ID, ServiceID: z.e.Historian.ID, Duration: time.Hour, Reason: "fuzz"}
}

// ---- gateways and the log -------------------------------------------------------------------------

func FuzzCreateGateway(f *testing.F) {
	z := newFz(f, nil)
	for _, s := range []string{`{"name":"gw-9"}`, `{"name":"../x"}`, `{"name":"a\u0000"}`, `{"name":"بوابة"}`, `[]`, ``} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		code, out := z.do("POST", "/api/agents", z.e.Admin.Email, z.adminTok, body)
		no5xx(t, "POST /api/agents", code, out)
		if code == 201 {
			var v struct{ Filename string }
			json.Unmarshal(out, &v)
			if v.Filename != filepath.Base(v.Filename) || strings.ContainsAny(v.Filename, "\\/\r\n\"<> ") {
				t.Fatalf("file name %q is not safe to save", v.Filename)
			}
		}
	})
}

// Whatever people typed, the CSV reads back whole and no cell is a formula.
func FuzzAuditCSV(f *testing.F) {
	for _, s := range []string{"=1+1", "\t=1", "a,\"b\"\n", "\r\n=x", "مرحبا", "\x00", "'"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, actor, msg string) {
		var b bytes.Buffer
		if err := httpapi.WriteAuditCSV(&b, []store.AuditEvent{{ID: 7, Actor: actor, Message: msg}}); err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(b.String(), "\ufeff"))).ReadAll()
		if err != nil || len(rows) != 2 || len(rows[1]) != 10 {
			t.Fatalf("does not read back: %v %q", err, rows)
		}
		for i, want := range map[int]string{3: actor, 9: msg} {
			got := rows[1][i]
			if got != "" && strings.ContainsRune("=+-@\t\r\n", rune(got[0])) {
				t.Fatalf("formula %q", got)
			}
			// encoding/csv reads \r\n inside a cell as \n.
			if norm := strings.ReplaceAll(want, "\r\n", "\n"); strings.TrimPrefix(got, "'") != strings.TrimPrefix(norm, "'") {
				t.Fatalf("got %q, want %q", got, norm)
			}
		}
	})
}

func FuzzListQuery(f *testing.F) {
	z := newFz(f, nil)
	f.Add("limit=5&q=%25&source=agent&grant=x&recent=3")
	f.Fuzz(func(t *testing.T, q string) {
		u := &url.URL{RawQuery: q}
		for _, p := range []string{"/api/audit", "/api/audit.csv", "/api/grants"} {
			code, out := z.do("GET", p+"?"+u.Query().Encode(), z.e.Admin.Email, z.adminTok, nil)
			no5xx(t, "GET "+p, code, out)
		}
	})
}

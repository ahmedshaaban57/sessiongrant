//go:build hard

package attacks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

func (w *world) grantStatus(t *testing.T, id string) string {
	t.Helper()
	code, b := w.asAdmin("GET", "/api/grants/"+id, nil)
	if code != 200 {
		t.Fatalf("grant %s: %d %s", id, code, b)
	}
	return jsonField(b, "status")
}

func (w *world) newRequest(t *testing.T, as func(string, string, any) (int, []byte), email, device, svc string) string {
	t.Helper()
	code, b := as("POST", "/api/requests", map[string]string{"device": device, "service": svc, "duration": "1h", "reason": "need it"})
	if code != 201 {
		t.Fatalf("request: %d %s", code, b)
	}
	return jsonField(b, "id")
}

// ---- self-grant / self-approval / role checks -----------------------------------------

func TestSeparationOfDuties(t *testing.T) {
	const area = "ctrl"
	w := newWorld(t)
	db := w.sql(t)

	code, _ := w.asAdmin2("POST", "/api/grants", map[string]string{"user_email": w.admin2.Email, "device": w.adminDev.Name, "service": w.e.Historian.Name, "duration": "1h", "reason": "me"})
	n := count(t, db, `SELECT count(*) FROM grants WHERE user_id=?`, w.admin2.ID)
	check(t, area, "admin-self-grant", "administrator granting access to themselves is refused with 403 and no grant row exists", "HTTP status + SQL count(grants for that user)", code == 403 && n == 0, "code=%d rows=%d", code, n)

	rid := w.newRequest(t, w.asAdmin2, w.admin2.Email, w.adminDev.Name, w.e.Historian.Name)
	code, _ = w.asAdmin2("POST", "/api/requests/"+rid+"/approve", map[string]string{"reason": "self"})
	var st string
	db.QueryRow(`SELECT status FROM access_requests WHERE id=?`, rid).Scan(&st)
	n = count(t, db, `SELECT count(*) FROM grants WHERE user_id=?`, w.admin2.ID)
	check(t, area, "admin-self-approval", "administrator approving their own access request is refused with 403; request stays pending; no grant", "HTTP status + SQL access_requests.status + count(grants)", code == 403 && st == "pending" && n == 0, "code=%d status=%s grants=%d", code, st, n)
	code, _ = w.asAdmin("POST", "/api/requests/"+rid+"/approve", map[string]string{"reason": "ok by another admin"})
	n = count(t, db, `SELECT count(*) FROM grants WHERE user_id=?`, w.admin2.ID)
	check(t, area, "approval-by-other-admin", "a different administrator can approve it (control)", "HTTP status + SQL grants", code == 200 && n == 1, "code=%d grants=%d", code, n)

	// engineer cannot decide own request
	erid := w.newRequest(t, w.asEng, w.e.Engineer.Email, w.e.Laptop.Name, w.e.SCADA.Name)
	code, _ = w.asEng("POST", "/api/requests/"+erid+"/approve", map[string]string{"reason": "self"})
	db.QueryRow(`SELECT status FROM access_requests WHERE id=?`, erid).Scan(&st)
	check(t, area, "engineer-self-approval", "engineer approving their own request is refused (403), still pending", "HTTP status + SQL", code == 403 && st == "pending", "code=%d status=%s", code, st)

	// engineer privileged calls
	gid := w.grantFor(t, w.e.Historian.Name)
	grantsBefore := count(t, db, `SELECT count(*) FROM grants`)
	type call struct {
		name, method, path string
		body               any
	}
	calls := []call{
		{"issue-grant", "POST", "/api/grants", map[string]string{"user_email": w.e.Engineer.Email, "device": w.e.Laptop.Name, "service": w.e.SCADA.Name, "duration": "1h", "reason": "x"}},
		{"revoke", "POST", "/api/grants/" + gid + "/revoke", map[string]string{"reason": "x"}},
		{"approve", "POST", "/api/requests/" + erid + "/approve", map[string]string{"reason": "x"}},
		{"deny", "POST", "/api/requests/" + erid + "/deny", map[string]string{"reason": "x"}},
		{"service-mode", "POST", "/api/services/" + w.e.Historian.ID + "/mode", map[string]string{"max_offline": "5s"}},
		{"retire-device", "POST", "/api/devices/" + w.adminDev.ID + "/retire", map[string]string{"reason": "x"}},
		{"read-other-device-config", "GET", "/api/devices/" + w.adminDev.ID + "/config", nil},
	}
	for _, c := range calls {
		code, _ := w.asEng(c.method, c.path, c.body)
		check(t, area, "engineer-"+c.name, "engineer calling "+c.method+" "+c.path[:min(len(c.path), 28)]+"… is refused with 403", "HTTP status", code == 403, "code=%d", code)
	}
	var mo int64
	var retired *string
	db.QueryRow(`SELECT max_offline_ns FROM services WHERE id=?`, w.e.Historian.ID).Scan(&mo)
	db.QueryRow(`SELECT retired_at FROM devices WHERE id=?`, w.adminDev.ID).Scan(&retired)
	check(t, area, "engineer-no-side-effects", "after the engineer's attempts: no new grant, no revocation, mode unchanged, device not retired, request still pending", "SQL", count(t, db, `SELECT count(*) FROM grants`) == grantsBefore && count(t, db, `SELECT count(*) FROM revocations`) == 0 && mo == 0 && retired == nil, "")

	// authentication
	code, _ = w.do("GET", "/api/grants", w.e.Admin.Email, w.engTok, nil)
	check(t, area, "engineer-token-as-admin", "engineer's token with the admin's X-PACP-Actor is refused (401)", "HTTP status", code == 401, "code=%d", code)
	code, _ = w.do("GET", "/api/grants", w.e.Engineer.Email, w.adminTok, nil)
	check(t, area, "admin-token-as-engineer", "admin's personal token with the engineer's X-PACP-Actor is refused (401)", "HTTP status", code == 401, "code=%d", code)
	code, _ = w.do("GET", "/api/grants", "", "", nil)
	check(t, area, "no-credentials", "request with no credentials is refused (401)", "HTTP status", code == 401, "code=%d", code)
	code, _ = w.do("GET", "/api/grants", w.e.Admin.Email, "garbage", nil)
	check(t, area, "garbage-token", "garbage bearer is refused (401)", "HTTP status", code == 401, "code=%d", code)
}

// ---- engineers reading other people's data --------------------------------------------

func TestEngineerReadsAreScoped(t *testing.T) {
	const area = "ctrl"
	w := newWorld(t)
	// a grant for Eve (another engineer) and one for Sam (the caller)
	code, b := w.asAdmin("POST", "/api/grants", map[string]string{"user_email": w.eng2.Email, "device": w.eng2Dev.Name, "service": w.e.SCADA.Name, "duration": "1h", "reason": "eve secret reason"})
	if code != 201 {
		t.Fatalf("%d %s", code, b)
	}
	eveGrant := jsonField(b, "id")
	samGrant := w.grantFor(t, w.e.Historian.Name)

	code, b = w.asEng("GET", "/api/grants", nil)
	var lst struct {
		Grants []httpapi.GrantView `json:"grants"`
	}
	json.Unmarshal(b, &lst)
	sawEve, sawSam := false, false
	for _, g := range lst.Grants {
		if g.ID == eveGrant || g.UserEmail == w.eng2.Email {
			sawEve = true
		}
		if g.ID == samGrant {
			sawSam = true
		}
	}
	check(t, area, "engineer-list-grants-hides-others", "GET /api/grants as engineer does not list another user's grant (403 or filtered)", "HTTP body parsed independently", code == 403 || (code == 200 && !sawEve), "code=%d lists other user's grant=%v own grant visible=%v", code, sawEve, sawSam)

	code, b = w.asEng("GET", "/api/grants/"+eveGrant, nil)
	check(t, area, "engineer-get-other-grant", "GET /api/grants/{id} of another user's grant is refused (403/404)", "HTTP status", code == 403 || code == 404, "code=%d leaked reason=%v", code, strings.Contains(string(b), "eve secret reason"))

	code, b = w.asEng("GET", "/api/audit", nil)
	leak := strings.Contains(string(b), w.eng2.Name) || strings.Contains(string(b), eveGrant) || strings.Contains(string(b), "eve secret reason") || strings.Contains(string(b), w.e.Admin.Email)
	check(t, area, "engineer-audit", "GET /api/audit as engineer is refused or contains no other user's / admin's events", "HTTP body search for other user's name, grant id, reason, admin email", code == 403 || (code == 200 && !leak), "code=%d leaks=%v bytes=%d", code, leak, len(b))

	code, b = w.asEng("GET", "/api/directory", nil)
	var dir struct {
		Users   []struct{ ID, Email string }
		Devices []struct {
			ID, UserID, WGPublicKey string
		}
	}
	json.Unmarshal(b, &dir)
	foreign := 0
	for _, u := range dir.Users {
		if u.ID != w.e.Engineer.ID {
			foreign++
		}
	}
	for _, d := range dir.Devices {
		if d.UserID != w.e.Engineer.ID {
			foreign++
		}
	}
	check(t, area, "engineer-directory", "GET /api/directory as engineer is refused or shows only the caller's own user and devices (no other users, devices, WireGuard keys)", "HTTP body parsed independently", code == 403 || (code == 200 && foreign == 0), "code=%d foreign users+devices visible=%d", code, foreign)

	code, b = w.asEng("GET", "/api/requests", nil)
	check(t, area, "engineer-requests-scoped", "GET /api/requests as engineer lists only own requests (control)", "HTTP", code == 200, "code=%d", code)
}

// ---- cross-agent report forgery --------------------------------------------------------

func TestCrossAgentReportForgery(t *testing.T) {
	const area = "ctrl"
	w := newWorld(t)
	ctx := context.Background()
	db := w.sql(t)

	// agent B fronts another service and has its own token
	svcB, err := w.e.Ctrl.CreateService(ctx, "other-site-service", "10.30.0.5:443")
	if err != nil {
		t.Fatal(err)
	}
	agB, err := w.e.Ctrl.RegisterAgent(ctx, "gw-other-site", "simulated-local", svcB.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokB, err := w.e.Ctrl.IssueAgentToken(ctx, agB.ID)
	if err != nil {
		t.Fatal(err)
	}
	clientA := &httpapi.AgentClient{BaseURL: w.srv.URL, Token: w.agentTok}
	clientB := &httpapi.AgentClient{BaseURL: w.srv.URL, Token: tokB}
	be := enforce.NewSimulated()
	agA := agent.New(agent.Config{ID: w.e.AgentRecord.ID, ControllerKey: w.e.Ctrl.PublicKey(), SkewTolerance: time.Minute}, w.e.AgentClock, be, clientA)
	forge := func(gid string, kind policy.ReportKind) {
		// agent B (valid token for B) reports about a grant on A's service
		_, err := clientB.Sync(ctx, agB.ID, "forged-nonce", []policy.Report{{Seq: 1 + int64(time.Now().UnixNano()%1000000), Kind: kind, GrantID: gid, ServiceID: w.e.Historian.ID, AgentTime: w.e.CtrlClock.Now(), Detail: "forged by B"}})
		if err != nil {
			t.Logf("forged sync: %v", err)
		}
	}
	reportsBy := func(agent, gid string) int {
		return count(t, db, `SELECT count(*) FROM enforcement_reports WHERE agent_id=? AND grant_id=?`, agent, gid)
	}

	// 1. removed: revoke is pending on A; B says "removed"
	g1 := w.grantFor(t, w.e.Historian.Name)
	if err := agA.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := be.Allowed(w.e.LaptopKey, w.e.Historian.ID); !ok {
		t.Fatal("agent A did not install the grant")
	}
	if code, b := w.asAdmin("POST", "/api/grants/"+g1+"/revoke", map[string]string{"reason": "forgery test"}); code != 200 {
		t.Fatalf("revoke: %d %s", code, b)
	}
	forge(g1, policy.ReportRemoved)
	status := w.grantStatus(t, g1)
	check(t, area, "forged-removed-status", "agent B reporting `removed` for agent A's revoked grant leaves the status REVOCATION PENDING", "GET /api/grants/{id} status; SQL rows from B for that grant", status == "REVOCATION PENDING", "status=%q rows from B=%d", status, reportsBy(agB.ID, g1))
	snap, err := clientA.Sync(ctx, w.e.AgentRecord.ID, "probe-nonce", nil)
	told := false
	for _, id := range snap.Revoked {
		if id == g1 {
			told = true
		}
	}
	check(t, area, "forged-removed-A-still-told", "agent A is still told to remove the revoked grant in its next snapshot", "snapshot returned to A (HTTP)", err == nil && told, "revoked list=%v", snap.Revoked)
	check(t, area, "forged-removed-not-stored", "no enforcement_report from agent B about A's grant is stored", "SQL count(enforcement_reports where agent_id=B and grant_id=G)", reportsBy(agB.ID, g1) == 0, "rows=%d", reportsBy(agB.ID, g1))
	if err := agA.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, still := be.Allowed(w.e.LaptopKey, w.e.Historian.ID)
	check(t, area, "forged-removed-A-removes", "agent A then removes the grant for real and the status becomes confirmed", "backend rule table + status", !still && strings.HasPrefix(w.grantStatus(t, g1), "REVOKED (agent confirmed"), "still installed=%v status=%q", still, w.grantStatus(t, g1))

	// 2. revocation_not_present and expired_locally forged on another revoked grant
	for _, kind := range []policy.ReportKind{policy.ReportNotPresent, policy.ReportExpiredLocally, policy.ReportEndVerified} {
		g := w.grantFor(t, w.e.Historian.Name)
		agA.Sync(ctx)
		w.asAdmin("POST", "/api/grants/"+g+"/revoke", map[string]string{"reason": "forgery test"})
		forge(g, kind)
		st := w.grantStatus(t, g)
		check(t, area, "forged-"+string(kind), "agent B reporting `"+string(kind)+"` for A's revoked grant leaves status REVOCATION PENDING", "GET status", st == "REVOCATION PENDING", "status=%q", st)
	}

	// 3. installed forged for a grant A has not been sent yet
	g3 := w.grantFor(t, w.e.SCADA.Name)
	forge(g3, policy.ReportInstalled)
	st := w.grantStatus(t, g3)
	check(t, area, "forged-installed", "agent B reporting `installed` for A's grant does not turn it ACTIVE (agent confirmed)", "GET status; A never received the grant", !strings.HasPrefix(st, "ACTIVE"), "status=%q", st)
}

// ---- oversized bodies, auth ordering on sync -----------------------------------------------

func TestOversizedBodies(t *testing.T) {
	const area = "ctrl"
	w := newWorld(t)
	pad := strings.Repeat("a", 2<<20) // 2 MiB > 1 MiB
	big := func(m map[string]any) []byte {
		m["pad"] = pad
		b, _ := json.Marshal(m)
		return b
	}
	refused := func(code int) bool { return code == 413 || code == 400 }

	code, _ := w.asAdmin("POST", "/api/grants", big(map[string]any{"user_email": w.e.Engineer.Email, "device": w.e.Laptop.Name, "service": w.e.Historian.Name, "duration": "1h", "reason": "big"}))
	check(t, area, "oversize-POST-grants", "2 MiB body to POST /api/grants is refused (413/400)", "HTTP status", refused(code), "code=%d", code)

	g := w.grantFor(t, w.e.Historian.Name)
	code, _ = w.asAdmin("POST", "/api/grants/"+g+"/revoke", big(map[string]any{"reason": "big"}))
	check(t, area, "oversize-revoke", "2 MiB body to POST /api/grants/{id}/revoke is refused", "HTTP status", refused(code), "code=%d", code)

	code, _ = w.asEng("POST", "/api/requests", big(map[string]any{"device": w.e.Laptop.Name, "service": w.e.SCADA.Name, "duration": "1h", "reason": "big"}))
	check(t, area, "oversize-POST-requests", "2 MiB body to POST /api/requests is refused", "HTTP status", refused(code), "code=%d", code)

	r1 := w.newRequest(t, w.asEng, w.e.Engineer.Email, w.e.Laptop.Name, w.e.SCADA.Name)
	code, _ = w.asAdmin("POST", "/api/requests/"+r1+"/approve", big(map[string]any{"reason": "big"}))
	check(t, area, "oversize-approve", "2 MiB body to POST /api/requests/{id}/approve is refused", "HTTP status", refused(code), "code=%d", code)
	r2 := w.newRequest(t, w.asEng, w.e.Engineer.Email, w.e.Laptop.Name, w.e.SCADA.Name)
	code, _ = w.asAdmin("POST", "/api/requests/"+r2+"/deny", big(map[string]any{"reason": "big"}))
	check(t, area, "oversize-deny", "2 MiB body to POST /api/requests/{id}/deny is refused", "HTTP status", refused(code), "code=%d", code)

	code, _ = w.asAdmin("POST", "/api/services/"+w.e.Historian.ID+"/mode", big(map[string]any{"max_offline": "0"}))
	check(t, area, "oversize-mode", "2 MiB body to POST /api/services/{id}/mode is refused", "HTTP status", refused(code), "code=%d", code)

	dev := w.regDevice(t, w.e.Engineer.ID, "sam-spare")
	code, _ = w.asAdmin("POST", "/api/devices/"+dev.ID+"/retire", big(map[string]any{"reason": "big"}))
	check(t, area, "oversize-retire", "2 MiB body to POST /api/devices/{id}/retire is refused", "HTTP status", refused(code), "code=%d", code)

	code, _ = w.do("POST", "/api/agent/sync", "", w.agentTok, big(map[string]any{"agent_id": w.e.AgentRecord.ID, "reports": []any{}}))
	check(t, area, "oversize-agent-sync", "2 MiB body to POST /api/agent/sync (valid token) is refused", "HTTP status", refused(code), "code=%d", code)

	// bigger than the existing 4 MiB cap stays refused (control)
	huge := strings.Repeat("a", 5<<20)
	hb, _ := json.Marshal(map[string]any{"agent_id": w.e.AgentRecord.ID, "reports": []any{}, "pad": huge})
	code, _ = w.do("POST", "/api/agent/sync", "", w.agentTok, hb)
	check(t, area, "oversize-agent-sync-5MiB", "5 MiB body to agent sync is refused (existing 4 MiB cap)", "HTTP status", refused(code), "code=%d", code)

	// auth before parsing: invalid JSON + wrong token must be 401, not 400
	code, _ = w.do("POST", "/api/agent/sync", "", "wrong-token", []byte(`{"agent_id":"`+w.e.AgentRecord.ID+`","reports":[ GARBAGE`))
	check(t, area, "sync-auth-before-parse", "agent sync with a wrong token and a malformed body answers 401 (token checked before the body is decoded)", "HTTP status", code == 401, "code=%d", code)
	code, _ = w.do("POST", "/api/agent/sync", "", "wrong-token", big(map[string]any{"agent_id": w.e.AgentRecord.ID, "reports": []any{}}))
	check(t, area, "sync-unauth-2MiB", "unauthenticated 2 MiB sync is refused without being accepted as a valid request (401/413)", "HTTP status", code == 401 || code == 413, "code=%d", code)
	code, _ = w.do("POST", "/api/agent/sync", "", w.agentTok, []byte(`{"agent_id":"agt_nope","reports":[]}`))
	check(t, area, "sync-agent-id-token-mismatch", "agent token used with another agent's ID is refused (401)", "HTTP status", code == 401, "code=%d", code)

	// a huge text field really is stored (not just ignored padding)
	g2 := w.grantFor(t, w.e.Historian.Name)
	code, _ = w.asAdmin("POST", "/api/grants/"+g2+"/revoke", map[string]any{"reason": strings.Repeat("r", 1500000)})
	db := w.sql(t)
	n := count(t, db, `SELECT count(*) FROM audit_events WHERE length(message) > 1000000`)
	check(t, area, "oversize-audit-rows", "a 1.5 MB revoke reason is refused and no audit row holds more than 1 MB of caller-supplied text", "HTTP status + SQL count(audit_events with length(message) > 1e6)", refused(code) && n == 0, "code=%d rows over 1 MB=%d", code, n)
}

// ---- max_offline overflow -----------------------------------------------------------------

func TestMaxOfflineBounds(t *testing.T) {
	const area = "ctrl"
	w := newWorld(t)
	ctx := context.Background()
	db := w.sql(t)
	mode := func(v string) int {
		code, _ := w.asAdmin("POST", "/api/services/"+w.e.Historian.ID+"/mode", map[string]string{"max_offline": v})
		return code
	}
	for _, v := range []string{"2562047h47m16s", "9223372036854775807ns", "100000h"} {
		code := mode(v)
		var mo int64
		db.QueryRow(`SELECT max_offline_ns FROM services WHERE id=?`, w.e.Historian.ID).Scan(&mo)
		check(t, area, "max-offline-"+v, "max_offline "+v+" is refused (400) and not stored", "HTTP status + SQL services.max_offline_ns", code == 400 && mo == 0, "code=%d stored=%d ns", code, mo)
		if mo != 0 {
			mode("0")
		}
	}
	check(t, area, "max-offline-negative", "negative max_offline is refused", "HTTP status", mode("-5s") == 400, "")
	check(t, area, "max-offline-sane", "max_offline 90s is accepted (control)", "HTTP status", mode("90s") == 200, "")
	mode("0")

	// effect of an overflowing value on the status page (only reachable if the API accepted it above;
	// the store/controller is driven directly so the check does not depend on the HTTP refusal)
	big := time.Duration(1<<63 - 1)
	if err := w.e.Ctrl.SetServiceMaxOffline(ctx, w.e.Admin.ID, w.e.Historian.ID, big); err != nil {
		check(t, area, "max-offline-controller-refuses", "controller.SetServiceMaxOffline refuses a duration of MaxInt64", "returned error", true, "err=%v", err)
		return
	}
	clientA := &httpapi.AgentClient{BaseURL: w.srv.URL, Token: w.agentTok}
	agA := agent.New(agent.Config{ID: w.e.AgentRecord.ID, ControllerKey: w.e.Ctrl.PublicKey(), SkewTolerance: time.Minute}, w.e.AgentClock, enforce.NewSimulated(), clientA)
	g := w.grantFor(t, w.e.Historian.Name)
	agA.Sync(ctx)
	w.asAdmin("POST", "/api/grants/"+g+"/revoke", map[string]string{"reason": "overflow test"})
	st := w.grantStatus(t, g)
	check(t, area, "max-offline-controller-refuses", "controller.SetServiceMaxOffline refuses a duration of MaxInt64", "returned error", false, "accepted")
	check(t, area, "max-offline-overflow-status", "with MaxInt64 max_offline accepted, a freshly revoked grant held by an agent that just synced shows REVOCATION PENDING, not an inferred 'stopped honouring'", "GET status after agent sync, before it acknowledges", st == "REVOCATION PENDING", "status=%q (LastSeenAt+MaxOffline+grace overflows int64)", st)
	_ = fmt.Sprint
	_ = http.StatusOK
}

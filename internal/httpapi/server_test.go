package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/brand"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
)

type rig struct {
	engTok  string
	danaTok string
	e       *demo.Env
	srv     *httptest.Server
	admin   string
	client  *httpapi.AgentClient
	ag      *agent.Agent
}

func newRig(t *testing.T) *rig {
	t.Helper()
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "api.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	srv := httptest.NewServer((&httpapi.Server{C: e.Ctrl}).Handler())
	t.Cleanup(srv.Close)
	admin, err := e.Ctrl.IssueAdminToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := e.Ctrl.IssueAgentToken(ctx, e.AgentRecord.ID)
	if err != nil {
		t.Fatal(err)
	}
	engTok, err := e.Ctrl.IssueUserToken(ctx, e.Engineer.ID)
	if err != nil {
		t.Fatal(err)
	}
	danaTok, err := e.Ctrl.IssueUserToken(ctx, e.Admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	client := &httpapi.AgentClient{BaseURL: srv.URL, Token: tok}
	ag := agent.New(agent.Config{ID: e.AgentRecord.ID, ControllerKey: e.Ctrl.PublicKey()}, e.AgentClock, enforce.NewSimulated(), client)
	return &rig{e: e, srv: srv, admin: admin, client: client, ag: ag, engTok: engTok, danaTok: danaTok}
}

func (r *rig) do(t *testing.T, method, path, token, actor string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, r.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-PACP-Actor", actor)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func issueBody() map[string]string {
	return map[string]string{"user_email": "sam.engineer@example.com", "device": "sam-maint-laptop", "service": "plant-historian", "duration": "2h", "reason": "WO-1"}
}

func TestAPIAuth(t *testing.T) {
	r := newRig(t)
	if code, _ := r.do(t, "GET", "/api/grants", "wrong", "dana.admin@example.com", nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	if code, _ := r.do(t, "GET", "/api/grants", r.admin, "nobody@example.com", nil); code != 401 {
		t.Fatalf("unknown actor: %d", code)
	}
	if code, _ := r.do(t, "POST", "/api/grants", r.admin, "sam.engineer@example.com", issueBody()); code != 401 {
		t.Fatalf("admin token must not authenticate a non-admin actor: %d", code)
	}
	if code, _ := r.do(t, "POST", "/api/grants", r.engTok, "sam.engineer@example.com", issueBody()); code != 403 {
		t.Fatalf("engineer issuing with own token: %d", code)
	}
	if code, _ := r.do(t, "GET", "/api/grants", r.engTok, "dana.admin@example.com", nil); code != 401 {
		t.Fatalf("engineer token impersonating admin: %d", code)
	}
	bad := &httpapi.AgentClient{BaseURL: r.srv.URL, Token: "nope"}
	if _, err := bad.Sync(context.Background(), r.e.AgentRecord.ID, "n", nil); err == nil || errors.Is(err, agent.ErrUnreachable) {
		t.Fatalf("bad agent token must be rejected (not treated as unreachable): %v", err)
	}
}

func TestAPIGrantLifecycleOverHTTP(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	code, g := r.do(t, "POST", "/api/grants", r.admin, "dana.admin@example.com", issueBody())
	if code != 201 {
		t.Fatalf("issue: %d %v", code, g)
	}
	id := g["id"].(string)
	if g["status"] != string(controller.StatusPendingAck) {
		t.Fatalf("status %v", g["status"])
	}
	rec := g["recorded"].(map[string]any)
	if rec["granted_by"] != "dana.admin@example.com" {
		t.Fatalf("granted_by %v", rec["granted_by"])
	}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, g = r.do(t, "GET", "/api/grants/"+id, r.admin, "dana.admin@example.com", nil)
	if g["status"] != string(controller.StatusActiveConfirmed) {
		t.Fatalf("status %v", g["status"])
	}
	if g["agent_confirmed"].(map[string]any)["installed"] == nil {
		t.Fatal("installed ack missing from agent_confirmed")
	}
	if !r.ag.Check(ctx, r.e.LaptopKey, r.e.Historian.ID).Allowed {
		t.Fatal("expected allow")
	}

	r.client.Partitioned.Store(true)
	code, g = r.do(t, "POST", "/api/grants/"+id+"/revoke", r.admin, "dana.admin@example.com", map[string]string{"reason": "cancelled"})
	if code != 200 || g["status"] != string(controller.StatusRevocationPending) {
		t.Fatalf("revoke: %d %v", code, g["status"])
	}
	if err := r.ag.Sync(ctx); !errors.Is(err, agent.ErrUnreachable) {
		t.Fatalf("partitioned sync: %v", err)
	}
	r.client.Partitioned.Store(false)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, g = r.do(t, "GET", "/api/grants/"+id, r.admin, "dana.admin@example.com", nil)
	if g["status"] != string(controller.StatusRevokedConfirmed) {
		t.Fatalf("status %v", g["status"])
	}
	if code, _ := r.do(t, "POST", "/api/grants/"+id+"/revoke", r.admin, "dana.admin@example.com", map[string]string{"reason": "again"}); code != 409 {
		t.Fatalf("double revoke: %d", code)
	}
	_, a := r.do(t, "GET", "/api/audit?source=agent", r.admin, "dana.admin@example.com", nil)
	if len(a["events"].([]any)) == 0 {
		t.Fatal("expected agent audit events")
	}
}

func TestConsoleServedAndLabelled(t *testing.T) {
	r := newRig(t)
	get := func(path string) (*http.Response, string) {
		resp, err := http.Get(r.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	files := map[string]struct {
		ct   string
		want []string
	}{
		"/": {"text/html", []string{"<title>" + brand.Name + "</title>", "Who can reach what right now", "Control plane recorded", "Gateway confirmed",
			"What each state means", "Blocking on this computer is SIMULATED"}},
		"/assets/app.js": {"text/javascript", []string{"SIMULATED", "REAL (kernel data plane)", "Give access", "Ask for access",
			"Pending: waiting for the gateway", "Revoke pending", "Revoked and confirmed"}},
		"/assets/theme.js": {"text/javascript", nil},
		"/assets/app.css":  {"text/css", nil},
		"/assets/icon.svg": {"image/svg+xml", nil},
	}
	for path, f := range files {
		resp, body := get(path)
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), f.ct) {
			t.Errorf("%s: %d %s", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: weak CSP %q", path, csp)
		}
		if strings.Contains(body, "{{") && path == "/" {
			t.Errorf("%s: unfilled placeholder", path)
		}
		for _, want := range f.want {
			if !strings.Contains(body, want) {
				t.Errorf("%s missing %q", path, want)
			}
		}
	}
	if resp, _ := get("/assets/index.html"); resp.StatusCode != 404 {
		t.Errorf("unlisted asset served: %d", resp.StatusCode)
	}
}

func TestIssueValidationOverHTTP(t *testing.T) {
	r := newRig(t)
	b := issueBody()
	b["device"] = "sam-phone-unknown"
	if code, _ := r.do(t, "POST", "/api/grants", r.admin, "dana.admin@example.com", b); code != 400 {
		t.Fatalf("unknown device: %d", code)
	}
	b = issueBody()
	b["duration"] = "9h"
	if code, _ := r.do(t, "POST", "/api/grants", r.admin, "dana.admin@example.com", b); code != 400 {
		t.Fatalf("too long: %d", code)
	}
}

// Own design (no upstream equivalent studied): engineer requests, a
// different admin approves, approval yields a normal pending-ack grant.
func TestAccessRequestApprovalOverHTTP(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	body := map[string]string{"device": "sam-maint-laptop", "service": "plant-historian", "duration": "2h", "reason": "WO-77 calibration"}
	code, req := r.do(t, "POST", "/api/requests", r.engTok, "sam.engineer@example.com", body)
	if code != 201 || req["status"] != "pending" {
		t.Fatalf("create: %d %v", code, req)
	}
	id := req["id"].(string)
	// Requests do not grant anything by themselves.
	_ = r.ag.Sync(ctx)
	if r.ag.Check(ctx, r.e.LaptopKey, r.e.Historian.ID).Allowed {
		t.Fatal("pending request must not allow access")
	}
	if code, _ := r.do(t, "POST", "/api/requests/"+id+"/approve", r.engTok, "sam.engineer@example.com", nil); code != 403 {
		t.Fatalf("engineer approving: %d", code)
	}
	code, req = r.do(t, "POST", "/api/requests/"+id+"/approve", r.danaTok, "dana.admin@example.com", map[string]string{"reason": "matches WO"})
	if code != 200 || req["status"] != "approved" || req["grant_id"] == nil || req["decided_by"] != "dana.admin@example.com" {
		t.Fatalf("approve: %d %v", code, req)
	}
	if code, _ := r.do(t, "POST", "/api/requests/"+id+"/deny", r.danaTok, "dana.admin@example.com", map[string]string{"reason": "late"}); code != 409 {
		t.Fatalf("deciding twice: %d", code)
	}
	gid := req["grant_id"].(string)
	_, g := r.do(t, "GET", "/api/grants/"+gid, r.danaTok, "dana.admin@example.com", nil)
	if g["status"] != string(controller.StatusPendingAck) || g["recorded"].(map[string]any)["granted_by"] != "dana.admin@example.com" {
		t.Fatalf("grant: %v", g)
	}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if !r.ag.Check(ctx, r.e.LaptopKey, r.e.Historian.ID).Allowed {
		t.Fatal("approved grant must allow after agent sync")
	}
	// Engineers see only their own requests.
	_, list := r.do(t, "GET", "/api/requests", r.engTok, "sam.engineer@example.com", nil)
	if len(list["requests"].([]any)) != 1 {
		t.Fatalf("list: %v", list)
	}
}

// Regression for the observed upstream shortcoming F3 (Headscale listed a
// frozen gateway as "online"): agent health comes from the last completed
// sync, so a silent agent turns "stale" even if nothing closed a socket.
func TestAgentHealthGoesStaleWithoutSync(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	code, g := r.do(t, "POST", "/api/grants", r.danaTok, "dana.admin@example.com", issueBody())
	if code != 201 {
		t.Fatal(code)
	}
	id := g["id"].(string)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, g = r.do(t, "GET", "/api/grants/"+id, r.danaTok, "dana.admin@example.com", nil)
	if h := g["agent_confirmed"].(map[string]any)["agent_health"]; h != "in-contact" {
		t.Fatalf("health %v", h)
	}
	r.e.Advance(31 * time.Second) // agent silent (frozen or partitioned)
	_, g = r.do(t, "GET", "/api/grants/"+id, r.danaTok, "dana.admin@example.com", nil)
	if h := g["agent_confirmed"].(map[string]any)["agent_health"]; h != "stale" {
		t.Fatalf("health %v, want stale", h)
	}
}

func TestServiceModeEndpoint(t *testing.T) {
	r := newRig(t)
	if code, _ := r.do(t, "POST", "/api/services/"+r.e.Historian.ID+"/mode", r.engTok, "sam.engineer@example.com", map[string]string{"max_offline": "5m"}); code != 403 {
		t.Fatalf("engineer: %d", code)
	}
	code, sv := r.do(t, "POST", "/api/services/"+r.e.Historian.ID+"/mode", r.danaTok, "dana.admin@example.com", map[string]string{"max_offline": "5m"})
	if code != 200 || sv["MaxOffline"].(float64) != float64(5*time.Minute) {
		t.Fatalf("mode: %d %v", code, sv)
	}
	_, g := r.do(t, "POST", "/api/grants", r.danaTok, "dana.admin@example.com", issueBody())
	if g["max_offline"] != "5m0s" {
		t.Fatalf("grant max_offline %v", g["max_offline"])
	}
}

func TestDeviceConfigAndRetireOverHTTP(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	sam, dana := r.e.Engineer.Email, r.e.Admin.Email
	code, out := r.do(t, "GET", "/api/devices/sam-maint-laptop/config", r.engTok, sam, nil)
	if code != 200 || out["tunnel_ip"] != "100.64.0.2" || out["address"] != "100.64.0.2/24" || out["gateway_tunnel_ip"] != "100.64.0.1" {
		t.Fatalf("owner reads own device config: %d %v", code, out)
	}
	if code, _ := r.do(t, "GET", "/api/devices/"+r.e.Laptop.ID+"/config", r.danaTok, dana, nil); code != 200 {
		t.Fatalf("admin reads device config by id: %d", code)
	}
	lee, err := r.e.Ctrl.CreateUser(ctx, "lee.eng@example.com", "Lee", "engineer")
	if err != nil {
		t.Fatal(err)
	}
	leeTok, _ := r.e.Ctrl.IssueUserToken(ctx, lee.ID)
	if code, _ := r.do(t, "GET", "/api/devices/sam-maint-laptop/config", leeTok, lee.Email, nil); code != 403 {
		t.Fatalf("another engineer must not read Sam's device config: %d", code)
	}
	code, out = r.do(t, "POST", "/api/grants", r.danaTok, dana, issueBody())
	if code != 200 && code != 201 {
		t.Fatalf("issue: %d %v", code, out)
	}
	gid := out["id"].(string)
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if code, _ := r.do(t, "POST", "/api/devices/sam-maint-laptop/retire", r.engTok, sam, map[string]string{"reason": "lost"}); code != 403 {
		t.Fatalf("engineer cannot retire: %d", code)
	}
	code, out = r.do(t, "POST", "/api/devices/sam-maint-laptop/retire", r.danaTok, dana, map[string]string{"reason": "laptop stolen"})
	if code != 200 {
		t.Fatalf("retire: %d %v", code, out)
	}
	if rv, _ := out["revoked_grants"].([]any); len(rv) != 1 || rv[0] != gid {
		t.Fatalf("retire must revoke the live grant: %v", out)
	}
	_, g := r.do(t, "GET", "/api/grants/"+gid, r.danaTok, dana, nil)
	if g["status"] != string(controller.StatusRevocationPending) {
		t.Fatalf("before agent sync: %v", g["status"])
	}
	if code, _ := r.do(t, "POST", "/api/grants", r.danaTok, dana, issueBody()); code != 400 {
		t.Fatalf("grant on retired device must be refused with 400, got %d", code)
	}
	if err := r.ag.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	_, g = r.do(t, "GET", "/api/grants/"+gid, r.danaTok, dana, nil)
	if g["status"] != string(controller.StatusRevokedConfirmed) {
		t.Fatalf("after agent sync: %v", g["status"])
	}
	_, out = r.do(t, "GET", "/api/devices/sam-maint-laptop/config", r.engTok, sam, nil)
	if out["retired"] != true || out["tunnel_ip"] != "100.64.0.2" {
		t.Fatalf("retired device keeps its address and shows retired: %v", out)
	}
}

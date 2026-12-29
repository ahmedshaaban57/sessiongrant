package httpapi_test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
)

func gatewayFile(t *testing.T, out map[string]any) (f controller.GatewayFile) {
	t.Helper()
	b, _ := json.Marshal(out["file"])
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// A gateway added over HTTP opens a service with nothing but its own file.
func TestAddGatewayOverHTTP(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	if code, _ := r.do(t, "POST", "/api/agents", r.engTok, "sam.engineer@example.com", map[string]string{"name": "gw-2"}); code != 403 {
		t.Fatalf("engineer: %d", code)
	}
	if code, _ := r.do(t, "POST", "/api/agents", r.admin, dana, map[string]string{"name": "gw-plant-1"}); code != 409 {
		t.Fatalf("taken name: %d", code)
	}
	code, out := r.do(t, "POST", "/api/agents", r.admin, dana, map[string]string{"name": "gw-2"})
	if code != 201 || out["filename"] != "gateway-gw-2.json" || out["only_this_computer"] != true {
		t.Fatalf("add: %d %v", code, out)
	}
	f := gatewayFile(t, out)
	if f.ControllerURL != r.srv.URL {
		t.Fatalf("address %q, want %q", f.ControllerURL, r.srv.URL)
	}
	client := &httpapi.AgentClient{BaseURL: f.ControllerURL, Token: f.AgentToken}
	ag := agent.New(agent.Config{ID: f.AgentID, Name: f.AgentName, ControllerKey: r.e.Ctrl.PublicKey()}, r.e.AgentClock, enforce.NewSimulated(), client)
	if code, s := r.do(t, "POST", "/api/services", r.admin, dana, map[string]string{"name": "printer", "address": "10.30.0.9:631", "agent_id": f.AgentID}); code != 201 {
		t.Fatalf("service: %d %v", code, s)
	}
	body := issueBody()
	body["service"] = "printer"
	code, g := r.do(t, "POST", "/api/grants", r.admin, dana, body)
	if code != 201 {
		t.Fatalf("grant: %d %v", code, g)
	}
	for range 2 {
		if err := r.ag.Sync(ctx); err != nil { // the other gateway must not answer for it
			t.Fatal(err)
		}
	}
	status := func() string {
		_, g := r.do(t, "GET", "/api/grants/"+g["id"].(string), r.admin, dana, nil)
		return g["status"].(string)
	}
	if s := status(); strings.HasPrefix(s, "ACTIVE") {
		t.Fatalf("before its own gateway ran: %s", s)
	}
	for range 2 {
		if err := ag.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if s := status(); !strings.HasPrefix(s, "ACTIVE") {
		t.Fatalf("after: %s", s)
	}

	if code, _ := r.do(t, "POST", "/api/agents/"+f.AgentID+"/file", r.engTok, "sam.engineer@example.com", map[string]string{}); code != 403 {
		t.Fatalf("engineer replaced a file: %d", code)
	}
	if code, _ := r.do(t, "POST", "/api/agents/agt-none/file", r.admin, dana, map[string]string{}); code != 404 {
		t.Fatalf("unknown gateway: %d", code)
	}
	if code, _ := r.do(t, "POST", "/api/agents/"+f.AgentID+"/file", r.admin, dana, map[string]string{}); code != 200 {
		t.Fatalf("replace: %d", code)
	}
	if err := ag.Sync(ctx); err == nil {
		t.Fatal("the old file still works")
	}
}

func TestGatewayFileUsesTheConfiguredAddress(t *testing.T) {
	r := newRig(t)
	srv := httptest.NewServer((&httpapi.Server{C: r.e.Ctrl, PublicURL: "https://access.example.com", CertPEM: func() ([]byte, error) { return []byte("PEM"), nil }}).Handler())
	defer srv.Close()
	r.srv = srv
	_, out := r.do(t, "POST", "/api/agents", r.admin, dana, map[string]string{"name": "gw-3"})
	if f := gatewayFile(t, out); f.ControllerURL != "https://access.example.com" || f.ControllerCertPEM != "PEM" || out["only_this_computer"] != false {
		t.Fatalf("%v", out)
	}
}

// The console warns when the file names an address other machines cannot use.
func TestGatewayFileForThisComputerOnly(t *testing.T) {
	r := newRig(t)
	for i, c := range []struct {
		url  string
		only bool
	}{{"https://localhost:8443", true}, {"https://127.0.0.9:8443", true}, {"https://[::1]:8443", true}, {"https://0.0.0.0:8443", true},
		{"https://192.168.1.5:8443", false}, {"https://[fd00::5]:8443", false}, {"https://access.example.com", false}, {"https://%zz", false}} {
		srv := httptest.NewServer((&httpapi.Server{C: r.e.Ctrl, PublicURL: c.url}).Handler())
		r.srv = srv
		if _, out := r.do(t, "POST", "/api/agents", r.admin, dana, map[string]string{"name": fmt.Sprint("gw-only-", i)}); out["only_this_computer"] != c.only {
			t.Errorf("%s: %v", c.url, out["only_this_computer"])
		}
		srv.Close()
	}
}

func TestAuditCSV(t *testing.T) {
	r := newRig(t)
	for _, reason := range []string{`=HYPERLINK("http://x","y")`, "+1", "-1", "@SUM(A1)", "صيانة, \"line\""} {
		body := issueBody()
		body["reason"] = reason
		if code, g := r.do(t, "POST", "/api/grants", r.admin, dana, body); code != 201 {
			t.Fatalf("grant: %d %v", code, g)
		}
	}
	r.e.Ctrl.RecordAuthEvent(context.Background(), "=cmd|' /C calc'!A0", "+x", "@evil")
	r.e.Ctrl.RecordAuthEvent(context.Background(), "x", "x", "two\nlines")
	get := func(tok, actor, query string) (*http.Response, []byte) {
		req, _ := http.NewRequest("GET", r.srv.URL+"/api/audit.csv"+query, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-PACP-Actor", actor)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	if resp, _ := get(r.engTok, "sam.engineer@example.com", ""); resp.StatusCode != 403 {
		t.Fatalf("engineer: %d", resp.StatusCode)
	}
	if resp, _ := get(r.admin, dana, "?limit=0"); resp.StatusCode != 400 {
		t.Fatalf("limit=0: %d", resp.StatusCode)
	}
	if resp, b := get(r.admin, dana, "?limit=1"); resp.StatusCode != 200 || strings.Count(string(b), "\n") < 2 {
		t.Fatalf("limit=1: %d %s", resp.StatusCode, b)
	}
	resp, b := get(r.admin, dana, "")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/csv") || !strings.HasPrefix(string(b), "\ufeff") {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b), "\ufeff"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	_, all := r.do(t, "GET", "/api/audit", r.admin, dana, nil)
	if n := len(all["events"].([]any)); len(rows) != n+1 {
		t.Fatalf("%d rows for %d events", len(rows)-1, n)
	}
	arabic := false
	for _, row := range rows {
		arabic = arabic || strings.Contains(row[9], "صيانة, \"line\"")
		for _, c := range row {
			if c != "" && strings.ContainsRune("=+-@", rune(c[0])) {
				t.Errorf("a spreadsheet would run %q", c)
			}
		}
	}
	if !arabic {
		t.Error("the Arabic reason did not come through whole")
	}
}

func TestListLimits(t *testing.T) {
	r := newRig(t)
	var first string
	for i := range 6 {
		code, g := r.do(t, "POST", "/api/grants", r.admin, dana, issueBody())
		if code != 201 {
			t.Fatal(code, g)
		}
		if i == 0 {
			first = g["id"].(string)
		} else if code, _ := r.do(t, "POST", "/api/grants/"+g["id"].(string)+"/revoke", r.admin, dana, map[string]string{"reason": "x"}); code != 200 {
			t.Fatal(code)
		}
	}
	for range 3 {
		if err := r.ag.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	_, out := r.do(t, "GET", "/api/grants?recent=2", r.admin, dana, nil)
	gs := out["grants"].([]any)
	// The two newest, and the oldest because it is still open.
	if len(gs) != 3 || out["total"] != 6.0 || gs[0].(map[string]any)["id"] != first && gs[2].(map[string]any)["id"] != first {
		t.Fatalf("%d grants, total %v", len(gs), out["total"])
	}
	for _, bad := range []string{"0", "-1", "x", "1e3"} {
		if code, _ := r.do(t, "GET", "/api/grants?recent="+bad, r.admin, dana, nil); code != 400 {
			t.Errorf("recent=%s: %d", bad, code)
		}
	}
	_, out = r.do(t, "GET", "/api/grants?recent=2", r.engTok, "sam.engineer@example.com", nil)
	if out["total"] != nil {
		t.Error("an engineer sees how many grants there are in total")
	}
	_, out = r.do(t, "GET", "/api/audit?limit=2&q=REVOKED", r.admin, dana, nil)
	if n := len(out["events"].([]any)); n != 2 {
		t.Errorf("limit=2: %d events", n)
	}
}

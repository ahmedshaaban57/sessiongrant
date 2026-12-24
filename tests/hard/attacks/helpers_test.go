//go:build hard

package attacks

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

var passN, failN atomic.Int64

func TestMain(m *testing.M) {
	code := m.Run()
	fmt.Printf("SUMMARY attacks: %d checks, %d PASS, %d FAIL\n", passN.Load()+failN.Load(), passN.Load(), failN.Load())
	os.Exit(code)
}

// check prints one result line in the phase-3 format and fails the test when !ok.
func check(t *testing.T, area, name, what, oracle string, ok bool, detail string, args ...any) {
	t.Helper()
	d := fmt.Sprintf(detail, args...)
	if d != "" {
		what += " [" + d + "]"
	}
	if ok {
		passN.Add(1)
		t.Logf("PASS %s %s: %s (oracle: %s)", area, name, what, oracle)
		return
	}
	failN.Add(1)
	t.Errorf("FAIL %s %s: %s (oracle: %s)", area, name, what, oracle)
}

// ---- HTTP world over demo.Env ------------------------------------------------

type world struct {
	e                 *demo.Env
	srv               *httptest.Server
	adminTok, engTok  string
	admin2            store.User
	admin2Tok         string
	eng2              store.User
	eng2Tok           string
	agentTok          string
	adminDev, eng2Dev store.Device
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "attacks.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	srv := httptest.NewServer((&httpapi.Server{C: e.Ctrl}).Handler())
	t.Cleanup(srv.Close)
	w := &world{e: e, srv: srv}
	must := func(s string, err error) string {
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	w.adminTok = must(e.Ctrl.IssueUserToken(ctx, e.Admin.ID))
	w.engTok = must(e.Ctrl.IssueUserToken(ctx, e.Engineer.ID))
	w.agentTok = must(e.Ctrl.IssueAgentToken(ctx, e.AgentRecord.ID))
	if w.admin2, err = e.Ctrl.CreateUser(ctx, "root2.admin@example.com", "Second Admin", "admin"); err != nil {
		t.Fatal(err)
	}
	w.admin2Tok = must(e.Ctrl.IssueUserToken(ctx, w.admin2.ID))
	if w.eng2, err = e.Ctrl.CreateUser(ctx, "eve.engineer@example.com", "Eve Other", "engineer"); err != nil {
		t.Fatal(err)
	}
	w.eng2Tok = must(e.Ctrl.IssueUserToken(ctx, w.eng2.ID))
	w.eng2Dev = w.regDevice(t, w.eng2.ID, "eve-laptop")
	w.adminDev = w.regDevice(t, w.admin2.ID, "root2-laptop")
	return w
}

func (w *world) regDevice(t *testing.T, userID, name string) store.Device {
	t.Helper()
	k, err := newKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := w.e.Ctrl.RegisterDevice(context.Background(), userID, name, k)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// do sends a JSON request as actor with the given bearer token.
func (w *world) do(method, path, actor, tok string, body any) (int, []byte) {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case io.Reader:
		rd = b
	default:
		j, _ := json.Marshal(body)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, w.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+tok)
	if actor != "" {
		req.Header.Set("X-PACP-Actor", actor)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return -1, []byte(err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (w *world) asAdmin(method, path string, body any) (int, []byte) {
	return w.do(method, path, w.e.Admin.Email, w.adminTok, body)
}
func (w *world) asAdmin2(method, path string, body any) (int, []byte) {
	return w.do(method, path, w.admin2.Email, w.admin2Tok, body)
}
func (w *world) asEng(method, path string, body any) (int, []byte) {
	return w.do(method, path, w.e.Engineer.Email, w.engTok, body)
}

// grantFor issues a grant to the engineer (Sam) / laptop / historian through
// the admin API and returns its ID.
func (w *world) grantFor(t *testing.T, svc string) string {
	t.Helper()
	code, b := w.asAdmin("POST", "/api/grants", map[string]string{"user_email": w.e.Engineer.Email, "device": w.e.Laptop.Name, "service": svc, "duration": "1h", "reason": "attack test"})
	if code != 201 {
		t.Fatalf("issue grant: %d %s", code, b)
	}
	var v struct {
		ID string `json:"id"`
	}
	json.Unmarshal(b, &v)
	return v.ID
}

// sql opens the SQLite file read-only, independent of the controller's handle.
func (w *world) sql(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+w.e.DBPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func count(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func jsonField(b []byte, key string) string {
	var m map[string]any
	json.Unmarshal(b, &m)
	s, _ := m[key].(string)
	return s
}

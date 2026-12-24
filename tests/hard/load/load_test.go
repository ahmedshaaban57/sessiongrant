//go:build hard

// Package load drives one controller with 300 concurrent grants and 300
// concurrent revokes over real HTTP while an agent syncs every 50 ms.
package load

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
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	_ "modernc.org/sqlite"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
)

var passN, failN atomic.Int64

func TestMain(m *testing.M) {
	code := m.Run()
	fmt.Printf("SUMMARY load: %d checks, %d PASS, %d FAIL\n", passN.Load()+failN.Load(), passN.Load(), failN.Load())
	os.Exit(code)
}

func check(t *testing.T, name, what, oracle string, ok bool, detail string, args ...any) {
	t.Helper()
	d := fmt.Sprintf(detail, args...)
	if d != "" {
		what += " [" + d + "]"
	}
	if ok {
		passN.Add(1)
		t.Logf("PASS load %s: %s (oracle: %s)", name, what, oracle)
		return
	}
	failN.Add(1)
	t.Errorf("FAIL load %s: %s (oracle: %s)", name, what, oracle)
}

const N = 300

type result struct {
	id      string
	code    int
	elapsed time.Duration
}

func TestConcurrentGrantsAndRevokes(t *testing.T) {
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "load.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	srv := httptest.NewServer((&httpapi.Server{C: e.Ctrl}).Handler())
	defer srv.Close()
	adminTok, _ := e.Ctrl.IssueUserToken(ctx, e.Admin.ID)
	agentTok, _ := e.Ctrl.IssueAgentToken(ctx, e.AgentRecord.ID)

	// 20 more engineers with one device each (the tunnel pool has room for ~250 devices)
	type person struct{ email, device string }
	people := []person{{e.Engineer.Email, e.Laptop.Name}}
	for i := 0; i < 20; i++ {
		u, err := e.Ctrl.CreateUser(ctx, fmt.Sprintf("eng%02d@example.com", i), fmt.Sprintf("Eng %02d", i), "engineer")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := wgtypes.GeneratePrivateKey()
		d, err := e.Ctrl.RegisterDevice(ctx, u.ID, fmt.Sprintf("dev-%02d", i), p.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		people = append(people, person{u.Email, d.Name})
	}
	services := []string{e.Historian.Name, e.SCADA.Name}

	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConns: 1000, MaxIdleConnsPerHost: 1000}}
	call := func(method, path string, body any) (int, []byte, time.Duration) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rd)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("X-PACP-Actor", e.Admin.Email)
		t0 := time.Now()
		resp, err := hc.Do(req)
		if err != nil {
			return -1, []byte(err.Error()), time.Since(t0)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b, time.Since(t0)
	}

	// the agent: real HTTP client, simulated backend, sync every 50 ms
	client := &httpapi.AgentClient{BaseURL: srv.URL, Token: agentTok, HTTP: &http.Client{Timeout: 30 * time.Second}}
	ag := agent.New(agent.Config{ID: e.AgentRecord.ID, ControllerKey: e.Ctrl.PublicKey(), SkewTolerance: time.Minute}, e.AgentClock, e.Backend, client)
	var syncs, syncErrs atomic.Int64
	var firstErr atomic.Value
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tk := time.NewTicker(50 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tk.C:
				syncs.Add(1)
				if err := ag.Sync(ctx); err != nil {
					syncErrs.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
				}
			}
		}
	}()

	issue := func(i int) result {
		p := people[i%len(people)]
		code, b, el := call("POST", "/api/grants", map[string]string{"user_email": p.email, "device": p.device, "service": services[i%2], "duration": "8h", "reason": fmt.Sprintf("load %d", i)})
		var v struct {
			ID string `json:"id"`
		}
		json.Unmarshal(b, &v)
		if code != 201 {
			t.Logf("issue %d: %d %s", i, code, string(b[:min(len(b), 200)]))
		}
		return result{v.ID, code, el}
	}
	revoke := func(id string) result {
		code, b, el := call("POST", "/api/grants/"+id+"/revoke", map[string]string{"reason": "load revoke"})
		if code != 200 {
			t.Logf("revoke %s: %d %s", id, code, string(b[:min(len(b), 200)]))
		}
		return result{id, code, el}
	}
	runAll := func(n int, f func(i int) result) []result {
		out := make([]result, n)
		var w sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			w.Add(1)
			go func(i int) { defer w.Done(); <-start; out[i] = f(i) }(i)
		}
		close(start)
		w.Wait()
		return out
	}

	// phase 1: 300 grants (the set that will be revoked), all concurrent
	t1 := time.Now()
	setR := runAll(N, issue)
	d1 := time.Since(t1)
	rIDs := map[string]bool{}
	for _, r := range setR {
		if r.code == 201 {
			rIDs[r.id] = true
		}
	}
	// wait until the agent has installed all of them (or time out)
	deadline := time.Now().Add(30 * time.Second)
	installed := func() map[string]bool {
		m := map[string]bool{}
		for _, ru := range e.Backend.Rules() {
			m[ru.GrantID] = true
		}
		return m
	}
	for time.Now().Before(deadline) {
		in := installed()
		all := true
		for id := range rIDs {
			if !in[id] {
				all = false
				break
			}
		}
		if all {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	rInstalledBefore := 0
	for id := range installed() {
		if rIDs[id] {
			rInstalledBefore++
		}
	}

	// phase 2: 300 NEW grants and 300 revokes of set R, all at once
	rList := make([]string, 0, N)
	for id := range rIDs {
		rList = append(rList, id)
	}
	sort.Strings(rList)
	t2 := time.Now()
	var w sync.WaitGroup
	var setN, revs []result
	w.Add(2)
	go func() { defer w.Done(); setN = runAll(N, func(i int) result { return issue(N + i) }) }()
	go func() { defer w.Done(); revs = runAll(len(rList), func(i int) result { return revoke(rList[i]) }) }()
	w.Wait()
	d2 := time.Since(t2)

	nIDs := map[string]bool{}
	var lats []time.Duration
	bad := 0
	for _, r := range append(append(append([]result{}, setR...), setN...), revs...) {
		lats = append(lats, r.elapsed)
		if r.code >= 500 || r.code == -1 {
			bad++
		}
	}
	grantOK, revokeOK := 0, 0
	for _, r := range setR {
		if r.code == 201 {
			grantOK++
		}
	}
	for _, r := range setN {
		if r.code == 201 {
			grantOK++
			nIDs[r.id] = true
		}
	}
	for _, r := range revs {
		if r.code == 200 {
			revokeOK++
		}
	}
	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
	t.Logf("MEASURE phase1: %d grants in %s; phase2: %d grants + %d revokes in %s; request latency p50=%s p95=%s max=%s over %d requests",
		N, d1.Round(time.Millisecond), N, len(rList), d2.Round(time.Millisecond), lats[len(lats)/2].Round(time.Millisecond), lats[len(lats)*95/100].Round(time.Millisecond), lats[len(lats)-1].Round(time.Millisecond), len(lats))
	check(t, "grants-created", "600 concurrent POST /api/grants all answered 201", "HTTP status of each request", grantOK == 2*N, "created=%d", grantOK)
	check(t, "revokes-accepted", "300 concurrent POST revoke all answered 200", "HTTP status of each request", revokeOK == N, "revoked=%d", revokeOK)
	check(t, "no-5xx-or-transport-errors", "no 5xx and no transport error on any of the 900 requests", "HTTP status", bad == 0, "bad=%d", bad)
	check(t, "phase1-all-installed-before-revoke", "all 300 phase-1 grants were installed on the agent before the revokes started", "agent backend rule table", rInstalledBefore == len(rIDs), "installed=%d/%d", rInstalledBefore, len(rIDs))

	// wait for convergence: every R removed from the backend and every N installed, then the statuses
	statusOf := func() (map[string]string, int) {
		code, b, _ := call("GET", "/api/grants", nil)
		var l struct {
			Grants []httpapi.GrantView `json:"grants"`
		}
		json.Unmarshal(b, &l)
		m := map[string]string{}
		for _, g := range l.Grants {
			m[g.ID] = g.Status
		}
		return m, code
	}
	converged := false
	tc := time.Now()
	var st map[string]string
	for time.Now().Before(tc.Add(60 * time.Second)) {
		in := installed()
		ok := true
		for id := range nIDs {
			if !in[id] {
				ok = false
				break
			}
		}
		for id := range rIDs {
			if in[id] {
				ok = false
				break
			}
		}
		if ok {
			st, _ = statusOf()
			ok = true
			for id := range rIDs {
				if st[id] != "REVOKED (agent confirmed removal)" {
					ok = false
					break
				}
			}
			for id := range nIDs {
				if st[id] != "ACTIVE (agent confirmed)" {
					ok = false
					break
				}
			}
		}
		if ok {
			converged = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	convTime := time.Since(tc)
	close(stop)
	wg.Wait()
	t.Logf("MEASURE convergence after the last request: %s; agent syncs=%d errors=%d (first: %v)", convTime.Round(time.Millisecond), syncs.Load(), syncErrs.Load(), firstErr.Load())
	check(t, "converged", "within 60 s: every revoked grant is gone from the agent and REVOKED (agent confirmed removal); every live grant is installed and ACTIVE (agent confirmed)", "agent backend rule table + GET /api/grants status", converged, "converged=%v after %s", converged, convTime.Round(time.Millisecond))
	check(t, "agent-sync-errors", "the agent's 50 ms sync loop saw no error", "error count of agent.Sync", syncErrs.Load() == 0, "errors=%d/%d first=%v", syncErrs.Load(), syncs.Load(), firstErr.Load())

	// independent verdict from the backend
	in := installed()
	rLeft, nMissing := 0, 0
	for id := range rIDs {
		if in[id] {
			rLeft++
		}
	}
	for id := range nIDs {
		if !in[id] {
			nMissing++
		}
	}
	extra := 0
	for id := range in {
		if !rIDs[id] && !nIDs[id] {
			extra++
		}
	}
	check(t, "backend-set", "agent backend holds exactly the 300 live grants: no revoked grant left, none missing, none unknown", "enforce.Simulated rule table compared with the IDs the HTTP API returned", rLeft == 0 && nMissing == 0 && extra == 0 && len(in) == N, "revoked-left=%d live-missing=%d unknown=%d total=%d", rLeft, nMissing, extra, len(in))
	allStatus := 0
	for id := range rIDs {
		if st[id] == "REVOKED (agent confirmed removal)" {
			allStatus++
		}
	}
	for id := range nIDs {
		if st[id] == "ACTIVE (agent confirmed)" {
			allStatus++
		}
	}
	check(t, "statuses", "all 300 revoked grants REVOKED (agent confirmed removal), all 300 live ACTIVE (agent confirmed)", "GET /api/grants", allStatus == 2*N, "matching=%d/%d", allStatus, 2*N)
	ids := map[string]bool{}
	for _, r := range append(append([]result{}, setR...), setN...) {
		ids[r.id] = true
	}
	check(t, "unique-ids", "600 distinct grant IDs returned", "set of IDs from the HTTP responses", len(ids) == 2*N, "distinct=%d", len(ids))

	// SQL oracle on the file, through its own connection
	db, err := sql.Open("sqlite", "file:"+e.DBPath+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	one := func(q string, args ...any) int {
		var n int
		if err := db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	var rows, distinct int
	db.QueryRow(`SELECT count(*), count(DISTINCT id) FROM grants`).Scan(&rows, &distinct)
	check(t, "sql-grants", "grants table: 600 rows, 600 distinct IDs", "SQL count(*), count(distinct id)", rows == 2*N && distinct == 2*N, "rows=%d distinct=%d", rows, distinct)
	revRows := one(`SELECT count(*) FROM revocations`)
	revJoin := one(`SELECT count(*) FROM revocations r JOIN grants g ON g.id=r.grant_id`)
	check(t, "sql-revocations", "revocations table: exactly 300 rows, each for an existing grant", "SQL", revRows == N && revJoin == N, "rows=%d joined=%d", revRows, revJoin)
	kinds := map[string]int{}
	rs, _ := db.Query(`SELECT kind, count(*) FROM audit_events WHERE kind IN ('grant_issued','grant_revoked','grant_sent','revocation_sent','installed','removed') GROUP BY kind`)
	for rs.Next() {
		var k string
		var n int
		rs.Scan(&k, &n)
		kinds[k] = n
	}
	rs.Close()
	check(t, "sql-audit-issued-revoked", "audit rows: 600 grant_issued and 300 grant_revoked (none lost)", "SQL count(audit_events by kind)", kinds["grant_issued"] == 2*N && kinds["grant_revoked"] == N, "grant_issued=%d grant_revoked=%d", kinds["grant_issued"], kinds["grant_revoked"])
	check(t, "sql-audit-sent", "audit rows: 600 grant_sent (each grant delivered once) and 300 revocation_sent", "SQL", kinds["grant_sent"] == 2*N && kinds["revocation_sent"] == N, "grant_sent=%d revocation_sent=%d", kinds["grant_sent"], kinds["revocation_sent"])
	check(t, "sql-audit-agent", "audit rows from the agent: 600 installed and 300 removed", "SQL", kinds["installed"] == 2*N && kinds["removed"] == N, "installed=%d removed=%d", kinds["installed"], kinds["removed"])
	dupSeq := one(`SELECT count(*) - count(DISTINCT agent_seq) FROM audit_events WHERE source='agent' AND agent_id IS NOT NULL`)
	repRows := one(`SELECT count(*) FROM enforcement_reports`)
	repDistinct := one(`SELECT count(*) FROM (SELECT DISTINCT agent_id, seq FROM enforcement_reports)`)
	check(t, "sql-no-duplicate-reports", "no duplicated agent sequence number in audit rows or enforcement_reports", "SQL", dupSeq == 0 && repRows == repDistinct, "dup audit seq=%d reports=%d distinct=%d", dupSeq, repRows, repDistinct)
	removedDistinct := one(`SELECT count(DISTINCT grant_id) FROM enforcement_reports WHERE kind='removed'`)
	unrevokedRemoved := one(`SELECT count(*) FROM enforcement_reports e WHERE kind='removed' AND NOT EXISTS (SELECT 1 FROM revocations r WHERE r.grant_id=e.grant_id)`)
	check(t, "sql-removed-reports", "300 distinct grants have a `removed` report and none of them lacks a revocation", "SQL", removedDistinct == N && unrevokedRemoved == 0, "distinct removed=%d removed-without-revocation=%d", removedDistinct, unrevokedRemoved)
	var integrity string
	db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity)
	var fk int
	if r, err := db.Query(`PRAGMA foreign_key_check`); err == nil {
		for r.Next() {
			fk++
		}
		r.Close()
	}
	check(t, "sql-integrity", "SQLite integrity_check ok and foreign_key_check clean", "PRAGMA", integrity == "ok" && fk == 0, "integrity=%s fk-violations=%d", integrity, fk)
}

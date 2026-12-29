//go:build hard

package load

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// TestLongHistory fills a server with the history of years (PACP_HISTORY
// grants, default 20,000, each given, confirmed, ended and confirmed again)
// and measures what people and gateways then wait for.
func TestLongHistory(t *testing.T) {
	n := 20000
	if v, err := strconv.Atoi(os.Getenv("PACP_HISTORY")); err == nil {
		n = v
	}
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "size.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	sync := func() {
		if err := e.Agent.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	give := func(k int) {
		for i := range k {
			r := controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: e.Laptop.ID, ServiceID: []string{e.Historian.ID, e.SCADA.ID}[i%2],
				Duration: time.Hour, Reason: fmt.Sprintf("work order %d", i)}
			if _, err := e.Ctrl.IssueGrant(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		sync()
	}
	const batch = 500
	t0 := time.Now()
	for done := 0; done < n; done += batch {
		give(batch)
		e.Advance(61 * time.Minute)
		e.Agent.Tick(ctx)
		sync()
	}
	fill := time.Since(t0)
	give(100) // open now
	sync()

	srv := httptest.NewServer((&httpapi.Server{C: e.Ctrl}).Handler())
	defer srv.Close()
	tok, _ := e.Ctrl.IssueUserToken(ctx, e.Admin.ID)
	get := func(path string) (int, []byte, time.Duration) {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-PACP-Actor", e.Admin.Email)
		var best time.Duration
		var b []byte
		var code int
		for i := range 5 { // the middle of five would do as well; the best is the steadiest
			t0 := time.Now()
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			code = resp.StatusCode
			if d := time.Since(t0); i == 0 || d < best {
				best = d
			}
		}
		return code, b, best
	}
	ms := func(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }

	t0 = time.Now()
	for range 20 {
		sync()
	}
	each := time.Since(t0) / 20
	check(t, "history/sync", "a gateway's question is answered fast", "wall clock", each < 200*time.Millisecond, "%d old grants, 100 open: %s", n, ms(each))

	code, b, d := get("/api/grants?recent=200")
	var page struct{ Grants []json.RawMessage }
	json.Unmarshal(b, &page)
	check(t, "history/access page", "the Access page opens fast and is not huge", "wall clock, body size", code == 200 && d < time.Second && len(b) < 2<<20 && len(page.Grants) >= 100, "%s, %d KB, %d grants", ms(d), len(b)/1024, len(page.Grants))
	code, b, d = get("/api/audit?limit=200")
	check(t, "history/activity page", "the Activity page opens fast", "wall clock", code == 200 && d < time.Second, "%s, %d KB", ms(d), len(b)/1024)
	code, _, d = get("/api/audit?limit=200&q=no-such-text")
	check(t, "history/search", "a search that finds nothing reads the whole log", "wall clock", code == 200 && d < 5*time.Second, "%s", ms(d))
	code, b, d = get("/api/audit.csv")
	check(t, "history/csv", "the whole log downloads", "wall clock", code == 200 && d < 30*time.Second, "%s, %.1f MB", ms(d), float64(len(b))/(1<<20))

	t0 = time.Now()
	_, events, err := e.Ctrl.Store().VerifyAudit(ctx, e.Ctrl.PublicKey(), nil)
	d = time.Since(t0)
	check(t, "history/verify", "every log entry's link and signature is checked", "SHA-256 and Ed25519", err == nil && d < time.Minute, "%d entries in %s", events, ms(d))
	evs, _ := e.Ctrl.Store().ListAudit(ctx, store.AuditFilter{})
	check(t, "history/complete", "no entry was lost", "count", events == len(evs) && events >= 4*n, "%d", len(evs))

	var size int64
	for _, s := range []string{"", "-wal"} {
		if st, err := os.Stat(e.DBPath + s); err == nil {
			size += st.Size()
		}
	}
	check(t, "history/disk", "disk use per finished grant", "file size", size/int64(n) < 16<<10, "%.0f MB, %.1f KB per grant", float64(size)/(1<<20), float64(size)/1024/float64(n))
	evs = nil
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	check(t, "history/memory", "server and gateway together keep little in memory", "Go heap after a collection", m.HeapAlloc < 128<<20, "%.0f MB", float64(m.HeapAlloc)/(1<<20))
	t.Logf("filled in %s", fill.Round(time.Second))
}

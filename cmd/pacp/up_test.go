package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/tlsutil"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestUpServesHTTPSAndAgentConfirms runs `pacp up` end to end: first run
// creates everything, the console and API are HTTPS only, the agent syncs
// over the pinned certificate and confirms a grant, a second run reuses
// the same data, and a client that does not pin the certificate is refused.
func TestUpServesHTTPSAndAgentConfirms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	run := func() (*upRunning, context.CancelFunc) {
		ctx, cancel := context.WithCancel(context.Background())
		var out bytes.Buffer
		u, err := startUp(ctx, upConfig{Dir: dir, Addr: freeAddr(t), AgentAddr: freeAddr(t), Backend: "simulated", Out: &out})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), " is running") || !strings.Contains(u.LoginURL, "#actor=") {
			t.Fatalf("startup output/login link: %s / %s", out.String(), u.LoginURL)
		}
		return u, cancel
	}
	u, cancel := run()
	cert, err := tlsutil.Ensure(filepath.Join(dir, "tls"))
	if err != nil {
		t.Fatal(err)
	}
	hc, err := tlsutil.PinnedClient(cert, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tok, actor := u.Seed.UserTokens[u.Seed.AdminEmail], u.Seed.AdminEmail
	call := func(method, path, body string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest(method, strings.TrimSuffix(u.URL, "/")+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-PACP-Actor", actor)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil || resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, b)
		}
		return m
	}
	g := call("POST", "/api/grants", `{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"10m","reason":"up test"}`)
	id := fmt.Sprint(g["id"])
	waitStatus := func(want string) {
		t.Helper()
		var got string
		for i := 0; i < 50; i++ {
			got = fmt.Sprint(call("GET", "/api/grants/"+id, "")["status"])
			if got == want {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("grant %s: want %q got %q", id, want, got)
	}
	waitStatus("ACTIVE (agent confirmed)")

	// Not pinned: the system trust store does not know this certificate.
	if _, err := (&http.Client{Timeout: 2 * time.Second}).Get(u.URL); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unpinned client must refuse the self-signed certificate, got %v", err)
	}
	// Plain HTTP to the HTTPS port is not served.
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get(strings.Replace(u.URL, "https://", "http://", 1)); err == nil {
		resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Fatalf("plain HTTP must not be served, got %d", resp.StatusCode)
		}
	}
	cancel()
	if err := u.Wait(); err != nil {
		t.Fatalf("shutdown: %v", err)
	}

	// Second run: same data, same certificate, the grant is still there.
	u2, cancel2 := run()
	defer cancel2()
	if u2.Seed.AgentToken != u.Seed.AgentToken {
		t.Fatal("second run must reuse the seed, not reseed")
	}
	u = u2
	time.Sleep(2500 * time.Millisecond) // the new agent process reinstalls the live grant on its first sync
	call("POST", "/api/grants/"+id+"/revoke", `{"reason":"up test done"}`)
	waitStatus("REVOKED (agent confirmed removal)")
}

// "All addresses" is right for listening, but no browser can open it.
func TestUpOnAllAddresses(t *testing.T) {
	for in, want := range map[string]string{"0.0.0.0:8443": "127.0.0.1:8443", ":8443": "127.0.0.1:8443", "[::]:8443": "127.0.0.1:8443",
		"127.0.0.1:8443": "127.0.0.1:8443", "192.168.1.5:8443": "192.168.1.5:8443", "server.lan:8443": "server.lan:8443", "[::1]:8443": "[::1]:8443"} {
		if got := openableAddr(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]string{"[::1]:8443": "::1", "server.lan:8443": "server.lan", ":8443": ""} {
		if got := hostOf(in); got != want {
			t.Errorf("host of %s: %q, want %q", in, got, want)
		}
	}
	_, port, _ := net.SplitHostPort(freeAddr(t))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u, err := startUp(ctx, upConfig{Dir: t.TempDir(), Addr: "0.0.0.0:" + port, AgentAddr: freeAddr(t), Backend: "simulated", Out: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if u.URL != "https://127.0.0.1:"+port+"/" {
		t.Errorf("console address: %s", u.URL)
	}
	cancel()
	u.Wait()
}

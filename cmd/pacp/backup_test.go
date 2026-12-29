package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/tlsutil"
)

// Back up a running setup, restore it into a new folder and start that: it
// serves with the same certificate, its own agent confirms new access, and the
// access and tokens from before are gone.
func TestBackupAndRestoreARunningSetup(t *testing.T) {
	root := t.TempDir()
	dir, zipPath, restored := filepath.Join(root, "data"), filepath.Join(root, "b.zip"), filepath.Join(root, "restored")
	start := func(dir string) (u *upRunning, call func(method, path, actor, tok, body string) (int, map[string]any), stop func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		u, err := startUp(ctx, upConfig{Dir: dir, Addr: freeAddr(t), AgentAddr: freeAddr(t), Backend: "simulated", Out: io.Discard})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		hc, err := tlsutil.PinnedClient([]byte(u.Seed.ControllerCertPEM), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return u, func(method, path, actor, tok, body string) (int, map[string]any) {
			t.Helper()
			req, _ := http.NewRequest(method, strings.TrimSuffix(u.URL, "/")+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("X-PACP-Actor", actor)
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var m map[string]any
			json.NewDecoder(resp.Body).Decode(&m)
			return resp.StatusCode, m
		}, sync.OnceFunc(func() { cancel(); u.Wait() })
	}
	type caller func(method, path, actor, tok, body string) (int, map[string]any)
	waitFor := func(call caller, actor, tok, id, want string) {
		t.Helper()
		var got any
		for i := 0; i < 80; i++ {
			_, m := call("GET", "/api/grants/"+id, actor, tok, "")
			if got = m["status"]; got == want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Errorf("grant %s: %v, want %s", id, got, want)
	}
	const grant = `{"user_email":"sam.engineer@example.com","device":"sam-maint-laptop","service":"plant-historian","duration":"1h","reason":"backup test"}`
	u, call, stop := start(dir)
	defer stop()
	admin, tok := u.Seed.AdminEmail, u.Seed.UserTokens[u.Seed.AdminEmail]
	code, g := call("POST", "/api/grants", admin, tok, grant)
	if code != 201 {
		t.Fatalf("grant: %d %v", code, g)
	}
	waitFor(call, admin, tok, g["id"].(string), "ACTIVE (agent confirmed)")
	if err := backup(context.Background(), dir, zipPath, ""); err != nil {
		t.Fatalf("backup while running: %v", err)
	}
	if fi, _ := os.Stat(zipPath); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("backup file mode %v, want 0600", fi.Mode())
	}
	if backup(context.Background(), dir, zipPath, "") == nil {
		t.Error("backup overwrote an existing file")
	}
	stop()
	// A backup without the signing key could not be used, so it must not be made.
	key := filepath.Join(dir, keyName)
	if err := os.Rename(key, key+".away"); err != nil {
		t.Fatal(err)
	}
	if err := backup(context.Background(), dir, filepath.Join(root, "nokey.zip"), ""); err == nil {
		t.Error("made a backup without the signing key")
	}
	if err := os.Rename(key+".away", key); err != nil {
		t.Fatal(err)
	}

	if _, _, err := restore(context.Background(), zipPath, dir, "", ""); err == nil {
		t.Error("restore wrote into a folder that holds data")
	}
	b, _ := os.ReadFile(zipPath)
	bad := filepath.Join(root, "bad.zip")
	os.WriteFile(bad, append(bytes.Clone(b[:len(b)/3]), b[len(b)/3+1:]...), 0o600)
	for _, from := range []string{bad, filepath.Join(dir, "seed.json")} {
		if _, _, err := restore(context.Background(), from, filepath.Join(root, "bad"), "", ""); err == nil {
			t.Errorf("restored from the bad file %s", from)
		}
	}
	_, res, err := restore(context.Background(), zipPath, restored, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(root, ".pacp-*")); len(left) > 0 {
		t.Errorf("left temporary files behind: %v", left)
	}

	u2, call, stop2 := start(restored)
	defer stop2()
	if u2.Seed.ControllerCertPEM != u.Seed.ControllerCertPEM || u2.Seed.ControllerPubKey != u.Seed.ControllerPubKey {
		t.Error("the restored server has another certificate or signing key, so gateways would refuse it")
	}
	if code, _ := call("GET", "/api/me", admin, tok, ""); code != 401 {
		t.Errorf("the old token: %d, want 401", code)
	}
	waitFor(call, admin, res.Token, g["id"].(string), "REVOKED (agent confirmed after restart: not in data plane)")
	code, g = call("POST", "/api/grants", admin, res.Token, grant)
	if code != 201 {
		t.Fatalf("grant after restore: %d %v", code, g)
	}
	waitFor(call, admin, res.Token, g["id"].(string), "ACTIVE (agent confirmed)")
}

package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func demoDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "data")
	if err := runInit(context.Background(), []string{"-dir", dir, "-admin-email", "me@example.com", "-admin-name", "Me", "-url", "https://127.0.0.1:18443"}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// output runs fn and returns what it printed.
func output(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	c := make(chan string)
	go func() { b, _ := io.ReadAll(r); c <- string(b) }()
	err = fn()
	os.Stdout = old
	w.Close()
	return <-c, err
}

func TestEncryptedBackup(t *testing.T) {
	ctx, dir := context.Background(), demoDir(t)
	root := filepath.Dir(dir)
	write := func(name, text string) string {
		p := filepath.Join(root, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, wrong, short := write("good", "correct horse battery\r\nsecond line"), write("wrong", "correct horse batterx"), write("short", "12345678901")
	out := filepath.Join(root, "b.zip.age")
	if err := runBackup(ctx, []string{"-dir", dir, "-out", out, "-passphrase-file", short}); err == nil {
		t.Fatal("a short passphrase was accepted")
	}
	if err := runBackup(ctx, []string{"-dir", dir, "-out", out, "-passphrase-file", good}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(out)
	for _, plain := range []string{"PK\x03\x04", "pacp.db", "me@example.com", "PRIVATE KEY"} {
		if strings.Contains(string(b), plain) {
			t.Errorf("the encrypted file shows %q", plain)
		}
	}
	to := func(n string) string { return filepath.Join(root, n) }
	for name, args := range map[string][]string{
		"no passphrase":    {"-from", out, "-dir", to("r1")},
		"wrong passphrase": {"-from", out, "-dir", to("r1"), "-passphrase-file", wrong},
	} {
		if err := runRestore(ctx, args); err == nil {
			t.Errorf("restored with %s", name)
		}
	}
	// Any changed or missing byte must stop the restore.
	for i, bad := range [][]byte{b[:len(b)-1], b[:len(b)/2], slices.Concat(b[:len(b)-40], []byte{b[len(b)-40] ^ 1}, b[len(b)-39:]), append(slices.Clone(b), 0)} {
		if err := runRestore(ctx, []string{"-from", write("bad", string(bad)), "-dir", to("r1"), "-passphrase-file", good}); err == nil {
			t.Errorf("restored from damaged file %d", i)
		}
	}
	if _, err := os.Stat(to("r1")); err == nil {
		t.Error("a failed restore left a data folder")
	}
	if err := runRestore(ctx, []string{"-from", out, "-dir", to("r2"), "-passphrase-file", good}); err != nil {
		t.Fatal(err)
	}
	if err := runAuditVerify(ctx, []string{"-dir", to("r2")}); err != nil {
		t.Errorf("the log after a restore: %v", err)
	}
}

// The commands say whether a backup is encrypted, name it so, and refuse what
// they cannot do.
func TestBackupCommandEdges(t *testing.T) {
	ctx, dir, series := context.Background(), demoDir(t), t.TempDir()
	pass := filepath.Join(t.TempDir(), "p")
	if err := os.WriteFile(pass, []byte("123456789012"), 0o600); err != nil { // the shortest allowed
		t.Fatal(err)
	}
	for _, c := range []struct {
		args        []string
		suffix, say string
	}{{nil, ".zip", "This file holds keys and tokens."}, {[]string{"-passphrase-file", pass}, ".zip.age", "It is encrypted."}} {
		text, err := output(t, func() error { return runBackup(ctx, append([]string{"-dir", dir, "-out-dir", series}, c.args...)) })
		if err != nil || !strings.Contains(text, c.suffix+".\n") || !strings.Contains(text, c.say) {
			t.Errorf("%v: %v\n%s", c.args, err, text)
		}
	}
	files, _ := filepath.Glob(filepath.Join(series, "*.zip"))
	if len(files) != 1 {
		t.Fatalf("%v", files)
	}
	fresh := func() string { return filepath.Join(t.TempDir(), "d") }
	for _, args := range [][]string{{"-from", files[0]}, {"-dir", fresh()}, {}} {
		if err := runRestore(ctx, args); err == nil || !strings.Contains(err.Error(), "are required") {
			t.Errorf("%v: %v", args, err)
		}
	}
	full, empty := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(full, "mine"), nil, 0o600)
	if err := runRestore(ctx, []string{"-from", files[0], "-dir", full}); err == nil || !strings.Contains(err.Error(), "is not empty") {
		t.Errorf("into a full folder: %v", err)
	}
	if err := runRestore(ctx, []string{"-from", files[0], "-dir", empty}); err != nil {
		t.Errorf("into an empty folder: %v", err)
	}
	// new-token by data folder and by database path.
	for _, args := range [][]string{{"-dir", dir}, {"-db", filepath.Join(dir, dbName), "-dir", "/nonexistent"}} {
		if _, err := output(t, func() error { return runNewToken(ctx, append(args, "-email", "me@example.com")) }); err != nil {
			t.Errorf("new-token %v: %v", args, err)
		}
	}
	// Without its key file a backup would be useless.
	key := filepath.Join(dir, keyName)
	if err := os.Rename(key, key+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := runBackup(ctx, []string{"-dir", dir, "-out", filepath.Join(t.TempDir(), "x.zip")}); err == nil {
		t.Error("a backup without the signing key was made")
	}
	// A key kept elsewhere is found through the setting the server uses.
	t.Setenv("PACP_SIGNING_KEY_FILE", key+".moved")
	if err := runBackup(ctx, []string{"-dir", dir, "-out", filepath.Join(t.TempDir(), "y.zip")}); err != nil {
		t.Errorf("key kept elsewhere: %v", err)
	}
	// Other files may be missing.
	os.Remove(filepath.Join(dir, "tls", "key.pem"))
	if err := runBackup(ctx, []string{"-dir", dir, "-out", filepath.Join(t.TempDir(), "z.zip")}); err != nil {
		t.Errorf("without a certificate: %v", err)
	}
}

func TestBackupSeriesKeepsOnlyItsNewest(t *testing.T) {
	ctx, dir, series := context.Background(), demoDir(t), t.TempDir()
	other := []string{"pacp-backup-mine.zip", "notes.txt", "pacp-backup-20200101-000000.zip.old", "backup.zip"}
	for _, n := range append([]string{"pacp-backup-20200101-000000.zip", "pacp-backup-20200102-000000.zip.age", "pacp-backup-20200103-000000.zip"}, other...) {
		os.WriteFile(filepath.Join(series, n), nil, 0o600)
	}
	if err := runBackup(ctx, []string{"-dir", dir, "-out-dir", series, "-keep", "2"}); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(series)
	var got []string
	for _, e := range es {
		if !slices.Contains(other, e.Name()) {
			got = append(got, e.Name())
		}
	}
	if len(es) != len(other)+2 || got[0] != "pacp-backup-20200103-000000.zip" {
		t.Fatalf("left: %v (of %d files)", got, len(es))
	}
	for _, args := range [][]string{{"-dir", dir}, {"-dir", dir, "-out", "x", "-out-dir", "y"}, {"-dir", dir, "-out", "x", "-keep", "2"}, {"-dir", dir, "-out-dir", t.TempDir(), "-keep", "-1"}} {
		if err := runBackup(ctx, args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestAddGatewayCommand(t *testing.T) {
	ctx, dir := context.Background(), demoDir(t)
	out := filepath.Join(t.TempDir(), "g.json")
	text, err := output(t, func() error { return runAddGateway(ctx, []string{"-dir", dir, "-name", "plant-2", "-out", out}) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "only works on this computer") {
		t.Errorf("no word about the local address: %s", text)
	}
	if fi, _ := os.Stat(out); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	sf, err := readSeed(out)
	if err != nil || sf.AgentToken == "" || sf.ControllerCertPEM == "" || len(sf.UserTokens) > 0 || sf.AdminEmail != "" {
		t.Fatalf("file: %+v, %v", sf, err)
	}
	out2 := filepath.Join(t.TempDir(), "g2.json")
	for _, args := range [][]string{{"-name", "plant-2", "-out", out}, {"-name", "plant-2", "-out", out2}, {"-name", "nope", "-replace", "-out", out2}, {"-out", out2}, {"-name", "a b", "-out", out2}} {
		if err := runAddGateway(ctx, append([]string{"-dir", dir}, args...)); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	if _, err := os.Stat(out2); err == nil {
		t.Error("a failed command left a file")
	}
	if again, _ := readSeed(out); again.AgentToken != sf.AgentToken {
		t.Error("a failed command changed the first file")
	}
	if err := runAddGateway(ctx, []string{"-dir", dir, "-name", "plant-2", "-replace", "-url", "https://10.0.0.5:8443", "-out", out2}); err != nil {
		t.Fatal(err)
	}
	if n, _ := readSeed(out2); n.AgentID != sf.AgentID || n.AgentToken == sf.AgentToken || n.ControllerURL != "https://10.0.0.5:8443" {
		t.Errorf("replaced file: %+v", n)
	}
}

func TestAuditCommands(t *testing.T) {
	ctx, dir := context.Background(), demoDir(t)
	text, err := output(t, func() error { return runAuditVerify(ctx, []string{"-dir", dir}) })
	if err != nil {
		t.Fatal(err)
	}
	head := regexp.MustCompile(`(?m)^Head: (\S+)$`).FindStringSubmatch(text)
	if head == nil {
		t.Fatalf("no head in %s", text)
	}
	if err := runAddGateway(ctx, []string{"-dir", dir, "-name", "plant-2", "-out", filepath.Join(t.TempDir(), "g.json")}); err != nil {
		t.Fatal(err)
	}
	if err := runAuditVerify(ctx, []string{"-dir", dir, "-head", head[1]}); err != nil {
		t.Errorf("an older head: %v", err)
	}
	if err := runAuditVerify(ctx, []string{"-dir", dir, "-head", "9999:" + strings.Repeat("0", 64)}); err == nil {
		t.Error("a head from another log was accepted")
	}
	csv := filepath.Join(t.TempDir(), "a.csv")
	if err := runAuditExport(ctx, []string{"-dir", dir, "-out", csv}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(csv); !strings.Contains(string(b), "plant-2") {
		t.Error("the export misses an entry")
	}
	if runAuditExport(ctx, []string{"-dir", dir, "-out", csv}) == nil {
		t.Error("overwrote a file")
	}
}

func TestReplaceKeyCommand(t *testing.T) {
	ctx, dir := context.Background(), demoDir(t)
	if err := runAddGateway(ctx, []string{"-dir", dir, "-name", "plant-2", "-out", filepath.Join(t.TempDir(), "g.json")}); err != nil {
		t.Fatal(err)
	}
	before, _ := readSeed(filepath.Join(dir, seedName))
	out := filepath.Join(t.TempDir(), "files")
	free := freeAddr(t)
	busy := httptest.NewServer(http.NotFoundHandler())
	defer busy.Close()
	if err := runReplaceKey(ctx, []string{"-dir", dir, "-admin-email", "me@example.com", "-out-dir", out, "-addr", strings.TrimPrefix(busy.URL, "http://")}); err == nil {
		t.Fatal("replaced the key under a running server")
	}
	if err := runReplaceKey(ctx, []string{"-dir", dir, "-admin-email", "no@example.com", "-out-dir", out, "-addr", free}); err == nil {
		t.Fatal("an unknown administrator was accepted")
	}
	if err := runReplaceKey(ctx, []string{"-dir", dir, "-admin-email", "me@example.com", "-out-dir", out, "-addr", free}); err != nil {
		t.Fatal(err)
	}
	after, _ := readSeed(filepath.Join(dir, seedName))
	if after.ControllerPubKey == before.ControllerPubKey || after.AgentToken == before.AgentToken || after.UserTokens["me@example.com"] != before.UserTokens["me@example.com"] {
		t.Errorf("seed.json: %+v", after)
	}
	files, _ := filepath.Glob(filepath.Join(out, "*.json"))
	if len(files) != 2 {
		t.Fatalf("files: %v", files)
	}
	st, c, err := openController(ctx, filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, f := range files {
		sf, err := readSeed(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CheckAgentToken(ctx, sf.AgentID, sf.AgentToken); err != nil || sf.ControllerPubKey != after.ControllerPubKey {
			t.Errorf("%s: %v", f, err)
		}
	}
	if err := runAuditVerify(ctx, []string{"-dir", dir}); err != nil {
		t.Errorf("the log across the change: %v", err)
	}
}

// The agent's local API must not answer a web page that the person at the
// gateway happens to have open, whatever name that page gives it.
func TestLocalOnly(t *testing.T) {
	h := localOnly(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for _, c := range []struct {
		host, origin, site string
		want               int
	}{
		{"127.0.0.1:8081", "", "", 200}, {"localhost:8081", "", "", 200}, {"[::1]:8081", "", "", 200}, {"127.0.0.1:8081", "", "none", 200},
		{"127.0.0.1:8081", "https://evil.example", "", 403}, {"127.0.0.1:8081", "null", "", 403}, {"127.0.0.1:8081", "", "cross-site", 403},
		{"evil.example:8081", "", "", 403}, {"localhost.evil.example", "", "", 403}, {"", "", "", 403},
	} {
		r := httptest.NewRequest("POST", "/partition", nil)
		r.Host = c.host
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%+v: got %d", c, w.Code)
		}
	}
}

func TestServerNoticesAReplacedKey(t *testing.T) {
	ctx, dir := context.Background(), demoDir(t)
	st, err := store.Open(filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := controllerServer(ctx, st, "127.0.0.1:0", filepath.Join(dir, "tls"), serverOptions{})
	if err != nil {
		t.Fatal(err)
	}
	get := func() int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/me", nil)
		sf, _ := readSeed(filepath.Join(dir, seedName))
		r.Header.Set("Authorization", "Bearer "+sf.UserTokens["me@example.com"])
		r.Header.Set("X-PACP-Actor", "me@example.com")
		srv.Handler.ServeHTTP(w, r)
		return w.Code
	}
	if c := get(); c != 200 {
		t.Fatalf("before: %d", c)
	}
	if err := runReplaceKey(ctx, []string{"-dir", dir, "-admin-email", "me@example.com", "-out-dir", filepath.Join(t.TempDir(), "f"), "-addr", freeAddr(t)}); err != nil {
		t.Fatal(err)
	}
	if c := get(); c == 200 {
		t.Fatal("a server with the old key still answers")
	}
}

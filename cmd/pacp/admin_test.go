package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// `pacp init` makes a setup with no sample data. Every list in the directory
// must be [] and not null, or the console cannot draw the empty page.
func TestInitStartsEmpty(t *testing.T) {
	ctx, dir := context.Background(), filepath.Join(t.TempDir(), "own")
	args := []string{"-dir", dir, "-admin-email", "me@example.com", "-admin-name", "Me"}
	if err := runInit(ctx, args); err != nil {
		t.Fatal(err)
	}
	if err := runInit(ctx, args); err == nil {
		t.Fatal("a second init must not overwrite the database")
	}
	b, err := os.ReadFile(filepath.Join(dir, "seed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sf SeedFile
	if err := json.Unmarshal(b, &sf); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "pacp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c, err := controller.New(ctx, st, clock.Real{}, controller.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&httpapi.Server{C: c}).Handler())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/directory", nil)
	req.Header.Set("Authorization", "Bearer "+sf.UserTokens["me@example.com"])
	req.Header.Set("X-PACP-Actor", "me@example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string][]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
		t.Fatalf("directory: %d %v", resp.StatusCode, err)
	}
	for k, n := range map[string]int{"users": 1, "agents": 1, "devices": 0, "services": 0} {
		if out[k] == nil || len(out[k]) != n {
			t.Errorf("%s: want a list of %d, got %v", k, n, out[k])
		}
	}
}

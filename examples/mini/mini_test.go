package main

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type lab struct {
	t   *testing.T
	srv *httptest.Server
	gw  *Gateway
}

func newLab(t *testing.T) *lab {
	pub, key, _ := ed25519.GenerateKey(nil)
	srv := httptest.NewServer((&Server{key: key, all: map[string]*record{}}).handler())
	t.Cleanup(srv.Close)
	return &lab{t, srv, &Gateway{url: srv.URL, pub: pub, door: pretendDoor{}, open: map[string]openGrant{}}}
}

func (l *lab) ask(path string, v url.Values) string {
	resp, err := http.PostForm(l.srv.URL+path, v)
	if path == "/list" {
		resp, err = http.Get(l.srv.URL + path)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return strings.TrimSpace(string(b))
}

func (l *lab) sync() {
	if err := l.gw.Sync(); err != nil {
		l.t.Fatal(err)
	}
}

func (l *lab) want(s string) {
	l.t.Helper()
	if got := l.ask("/list", nil); !strings.Contains(got, s) {
		l.t.Fatalf("want %q in:\n%s", s, got)
	}
}

func TestDecidedIsNotConfirmed(t *testing.T) {
	l := newLab(t)
	id := l.ask("/give", url.Values{"device": {"laptop"}, "service": {"files:443"}, "for": {"1h"}})
	l.want("PENDING")
	l.sync()
	l.sync()
	l.want("OPEN (gateway confirmed)")
	l.ask("/revoke", url.Values{"id": {id}})
	l.want("REVOKE PENDING")
	l.sync()
	l.want("REVOKE PENDING") // the gateway knows, the server does not know that yet
	l.sync()
	l.want("CLOSED (gateway confirmed)")
}

func TestTimeEndsWithoutServer(t *testing.T) {
	l := newLab(t)
	l.ask("/give", url.Values{"device": {"laptop"}, "service": {"files:443"}, "for": {"300ms"}})
	l.sync()
	l.srv.Close()
	if l.gw.Tick(); len(l.gw.open) != 1 {
		t.Fatal("closed too early")
	}
	time.Sleep(350 * time.Millisecond)
	if l.gw.Tick(); len(l.gw.open) != 0 {
		t.Fatal("still open after its time, with the server gone")
	}
}

func TestForgedAndOldAnswersAreRefused(t *testing.T) {
	l := newLab(t)
	_, thief, _ := ed25519.GenerateKey(nil)
	fake := httptest.NewServer((&Server{key: thief, all: map[string]*record{}}).handler())
	defer fake.Close()
	l.gw.url = fake.URL
	if err := l.gw.Sync(); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("an answer signed with another key: %v", err)
	}
	resp, err := http.Post(l.srv.URL+"/sync", "application/json", strings.NewReader(`{"Nonce":"yesterday"}`))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := io.ReadAll(resp.Body)
	replay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.Copy(w, bytes.NewReader(old)) }))
	defer replay.Close()
	l.gw.url = replay.URL
	if err := l.gw.Sync(); err == nil || !strings.Contains(err.Error(), "old answer") {
		t.Fatalf("yesterday's answer: %v", err)
	}
}

func TestFirewallTakesOnlyAddresses(t *testing.T) {
	if e, err := element(Grant{Device: "10.1.0.2", Service: "10.2.0.2:8000"}); err != nil || e != "10.1.0.2 . 10.2.0.2 . 8000" {
		t.Fatal(e, err)
	}
	for _, g := range []Grant{{Device: "10.1.0.2 }; flush ruleset #", Service: "10.2.0.2:8000"}, {Device: "laptop", Service: "10.2.0.2:8000"}, {Device: "10.1.0.2", Service: "10.2.0.2:8000 }"}, {Device: "10.1.0.2", Service: "10.2.0.2"}} {
		if e, err := element(g); err == nil {
			t.Errorf("%v became %q", g, e)
		}
	}
}

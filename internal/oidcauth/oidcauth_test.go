package oidcauth_test

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth/oidctest"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

const redirect = "https://localhost:8443/auth/callback"

var (
	alice = oidctest.User{Subject: "sub-alice", Email: "alice@example.com", Name: "Alice", EmailVerified: true, Groups: []string{"pacp-admins"}}
	bob   = oidctest.User{Subject: "sub-bob", Email: "bob@example.com", Name: "Bob", EmailVerified: true, Groups: []string{"pacp-engineers"}}
)

type env struct {
	ctx context.Context
	idp *oidctest.Provider
	st  *store.Store
	a   *oidcauth.Authenticator
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	idp := oidctest.New("pacp", "secret")
	t.Cleanup(idp.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "oidc.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a, err := oidcauth.New(ctx, oidcauth.Config{Issuer: idp.URL, ClientID: "pacp", ClientSecret: "secret", RedirectURL: redirect,
		AdminGroups: []string{"pacp-admins"}, EngineerGroups: []string{"pacp-engineers"}}, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &env{ctx, idp, st, a}
}

// login runs Begin, the provider's authorization step and Finish.
func (e *env) login(t *testing.T, u oidctest.User) (oidcauth.Claims, error) {
	t.Helper()
	authURL, state, err := e.a.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := e.idp.Authorize(authURL, u)
	if err != nil {
		t.Fatal(err)
	}
	return e.a.Finish(e.ctx, state, cb.Get("state"), cb.Get("code"), "")
}

func TestLoginWithPKCE(t *testing.T) {
	e := setup(t)
	authURL, _, err := e.a.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(authURL)
	for k, want := range map[string]string{"code_challenge_method": "S256", "client_id": "pacp", "redirect_uri": redirect, "scope": "openid email profile groups"} {
		if got := q.Query().Get(k); got != want {
			t.Errorf("auth URL %s = %q, want %q", k, got, want)
		}
	}
	c, err := e.login(t, alice)
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != e.idp.URL || c.Subject != "sub-alice" || c.Email != "alice@example.com" || c.Groups[0] != "pacp-admins" {
		t.Fatalf("claims = %+v", c)
	}
}

func TestFinishRefuses(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   error
	}{
		{"wrong nonce", func(c map[string]any) { c["nonce"] = "other" }, oidcauth.ErrNonce},
		{"wrong audience", func(c map[string]any) { c["aud"] = "someone-else" }, oidcauth.ErrDenied},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://evil.example" }, oidcauth.ErrDenied},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }, oidcauth.ErrDenied},
		{"email not verified", func(c map[string]any) { c["email_verified"] = false }, oidcauth.ErrEmailUnverified},
		{"no email", func(c map[string]any) { delete(c, "email") }, oidcauth.ErrEmailUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t)
			e.idp.Mutate = tc.mutate
			if _, err := e.login(t, alice); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestStateChecks(t *testing.T) {
	e := setup(t)
	authURL, state, _ := e.a.Begin(e.ctx)
	cb, _ := e.idp.Authorize(authURL, alice)

	// Callback state that does not match the browser's: refused, and the
	// provider is never asked.
	if _, err := e.a.Finish(e.ctx, "browser-has-other", cb.Get("state"), cb.Get("code"), ""); !errors.Is(err, oidcauth.ErrBadState) {
		t.Fatalf("mismatched browser state: %v", err)
	}
	if e.idp.TokenRequests != 0 {
		t.Fatal("token endpoint called for a mismatched state")
	}
	if _, err := e.a.Finish(e.ctx, state, cb.Get("state"), cb.Get("code"), ""); err != nil {
		t.Fatal(err)
	}
	// Replay of the same callback.
	if _, err := e.a.Finish(e.ctx, state, cb.Get("state"), cb.Get("code"), ""); !errors.Is(err, oidcauth.ErrBadState) {
		t.Fatalf("replayed state: %v", err)
	}
	// A provider error burns the state.
	_, state2, _ := e.a.Begin(e.ctx)
	if _, err := e.a.Finish(e.ctx, state2, state2, "", "access_denied"); !errors.Is(err, oidcauth.ErrProviderError) {
		t.Fatalf("provider error: %v", err)
	}
	if _, err := e.a.Finish(e.ctx, state2, state2, "x", ""); !errors.Is(err, oidcauth.ErrBadState) {
		t.Fatalf("state reused after provider error: %v", err)
	}
}

func TestStateExpires(t *testing.T) {
	ctx := context.Background()
	idp := oidctest.New("pacp", "secret")
	defer idp.Close()
	st, _ := store.Open(filepath.Join(t.TempDir(), "oidc.db"))
	defer st.Close()
	now := time.Now()
	a, err := oidcauth.New(ctx, oidcauth.Config{Issuer: idp.URL, ClientID: "pacp", ClientSecret: "secret", RedirectURL: redirect,
		AdminGroups: []string{"pacp-admins"}, StateTTL: time.Minute}, st, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	authURL, state, _ := a.Begin(ctx)
	cb, _ := idp.Authorize(authURL, alice)
	now = now.Add(2 * time.Minute)
	if _, err := a.Finish(ctx, state, cb.Get("state"), cb.Get("code"), ""); !errors.Is(err, oidcauth.ErrBadState) {
		t.Fatalf("expired state: %v", err)
	}
}

func TestWrongClientSecretRefused(t *testing.T) {
	e := setup(t)
	e.idp.ClientSecret = "rotated"
	if _, err := e.login(t, alice); !errors.Is(err, oidcauth.ErrDenied) {
		t.Fatalf("err = %v", err)
	}
}

func TestRoleFromGroups(t *testing.T) {
	e := setup(t)
	for _, c := range []struct {
		groups []string
		want   string
	}{
		{[]string{"pacp-admins"}, "admin"},
		{[]string{"pacp-engineers", "pacp-admins"}, "admin"},
		{[]string{"other", "pacp-engineers"}, "engineer"},
	} {
		if got, err := e.a.RoleFor(c.groups); err != nil || got != c.want {
			t.Errorf("RoleFor(%v) = %q, %v; want %q", c.groups, got, err, c.want)
		}
	}
	for _, g := range [][]string{nil, {"other"}} {
		if _, err := e.a.RoleFor(g); !errors.Is(err, oidcauth.ErrNoRole) {
			t.Errorf("RoleFor(%v): %v, want ErrNoRole", g, err)
		}
	}
}

func TestMapUserCreatesLinksAndFollowsGroups(t *testing.T) {
	e := setup(t)
	c, err := e.login(t, alice)
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.a.MapUser(e.ctx, c)
	if err != nil || !out.Created || !out.Linked || out.User.Role != "admin" {
		t.Fatalf("first login: %+v, %v", out, err)
	}
	// Second login: same user, nothing created.
	again, err := e.a.MapUser(e.ctx, c)
	if err != nil || again.Created || again.Linked || again.User.ID != out.User.ID {
		t.Fatalf("second login: %+v, %v", again, err)
	}
	// The email changes at the provider: still the same user (keyed by sub).
	c.Email = "alice.new@example.com"
	moved, err := e.a.MapUser(e.ctx, c)
	if err != nil || moved.User.ID != out.User.ID {
		t.Fatalf("after email change: %+v, %v", moved, err)
	}
	// Removed from admins: becomes engineer and loses her live sessions.
	now := time.Now()
	h := []byte("session-hash")
	if err := e.st.InsertSession(e.ctx, store.Session{IDHash: h, UserID: out.User.ID, CSRF: "c", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeen: now}); err != nil {
		t.Fatal(err)
	}
	c.Groups = []string{"pacp-engineers"}
	down, err := e.a.MapUser(e.ctx, c)
	if err != nil || down.User.Role != "engineer" || down.PreviousRole != "admin" || down.SessionsRevoked != 1 {
		t.Fatalf("downgrade: %+v, %v", down, err)
	}
	if u, _ := e.st.GetUser(e.ctx, out.User.ID); u.Role != "engineer" {
		t.Fatalf("stored role = %q", u.Role)
	}
	// No allowed group: refused, nothing changes.
	c.Groups = []string{"contractors"}
	if _, err := e.a.MapUser(e.ctx, c); !errors.Is(err, oidcauth.ErrNoRole) {
		t.Fatalf("no group: %v", err)
	}
}

func TestMapUserLinksSeededUserOnceByEmail(t *testing.T) {
	e := setup(t)
	seeded := store.User{ID: "usr_seed", Email: "bob@example.com", Name: "Bob (seed)", Role: "admin", CreatedAt: time.Now()}
	if err := e.st.InsertUser(e.ctx, seeded); err != nil {
		t.Fatal(err)
	}
	c, err := e.login(t, bob)
	if err != nil {
		t.Fatal(err)
	}
	out, err := e.a.MapUser(e.ctx, c)
	if err != nil || out.Created || !out.Linked || out.User.ID != "usr_seed" || out.User.Role != "engineer" {
		t.Fatalf("link seeded: %+v, %v", out, err)
	}
	// A different subject arriving later with the same email must not take
	// over the already-linked user.
	c.Subject = "sub-impostor"
	if _, err := e.a.MapUser(e.ctx, c); !errors.Is(err, oidcauth.ErrEmailTaken) {
		t.Fatalf("second subject with same email: %v", err)
	}
}

func TestNewRejectsConfigWithNoGroups(t *testing.T) {
	idp := oidctest.New("pacp", "secret")
	defer idp.Close()
	if _, err := oidcauth.New(context.Background(), oidcauth.Config{Issuer: idp.URL, ClientID: "pacp", RedirectURL: redirect}, nil, nil); err == nil {
		t.Fatal("config with no groups accepted")
	}
}

func TestNewNeedsEverySetting(t *testing.T) {
	e := setup(t)
	full := oidcauth.Config{Issuer: e.idp.URL, ClientID: "pacp", RedirectURL: redirect, AdminGroups: []string{"a"}}
	for name, drop := range map[string]func(*oidcauth.Config){"issuer": func(c *oidcauth.Config) { c.Issuer = "" }, "client": func(c *oidcauth.Config) { c.ClientID = "" }, "redirect": func(c *oidcauth.Config) { c.RedirectURL = "" }} {
		cfg := full
		drop(&cfg)
		if _, err := oidcauth.New(e.ctx, cfg, e.st, nil); err == nil || !strings.Contains(err.Error(), "are required") {
			t.Errorf("without %s: %v", name, err)
		}
	}
}

func TestMapUserNeedsAVerifiedEmail(t *testing.T) {
	e := setup(t)
	c := oidcauth.Claims{Issuer: e.idp.URL, Subject: "x", Email: "x@example.com", EmailVerified: true, Groups: []string{"pacp-engineers"}}
	for name, bad := range map[string]func(*oidcauth.Claims){"not verified": func(c *oidcauth.Claims) { c.EmailVerified = false }, "no e-mail": func(c *oidcauth.Claims) { c.Email = "" }} {
		b := c
		bad(&b)
		if _, err := e.a.MapUser(e.ctx, b); !errors.Is(err, oidcauth.ErrEmailUnverified) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNamesFromTheProvider(t *testing.T) {
	e := setup(t)
	long := strings.Repeat("n", 100)
	for _, c := range []struct{ in, want string }{{"Mona Ali", "Mona Ali"}, {"", "x@example.com"}, {"Mona\x1b[2J\u202e \xff", "Mona[2J"}, {long, long}, {long + "n", long}, {"منى علي", "منى علي"}} {
		out, err := e.a.MapUser(e.ctx, oidcauth.Claims{Issuer: e.idp.URL, Subject: "x", Email: "x@example.com", EmailVerified: true, Name: c.in, Groups: []string{"pacp-engineers"}})
		if err != nil {
			t.Fatal(err)
		}
		kept, err := e.st.GetUser(e.ctx, out.User.ID)
		if err != nil || out.User.Name != c.want || kept.Name != c.want {
			t.Errorf("name %q became %q and was kept as %q, want %q (%v)", c.in, out.User.Name, kept.Name, c.want, err)
		}
	}
}

package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/demo"
	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth/oidctest"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

type ssoRig struct {
	e   *demo.Env
	idp *oidctest.Provider
	srv *httptest.Server
}

func newSSORig(t *testing.T) *ssoRig {
	t.Helper()
	ctx := context.Background()
	e, err := demo.Setup(ctx, filepath.Join(t.TempDir(), "sso.db"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	idp := oidctest.New("pacp", "secret")
	t.Cleanup(idp.Close)
	idp.Now = e.CtrlClock.Now
	api := &httpapi.Server{C: e.Ctrl, Sessions: httpapi.SessionConfig{TTL: 8 * time.Hour, Idle: time.Hour}}
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	api.Auth, err = oidcauth.New(ctx, oidcauth.Config{Issuer: idp.URL, ClientID: "pacp", ClientSecret: "secret",
		RedirectURL: srv.URL + "/auth/callback", AdminGroups: []string{"pacp-admins"}, EngineerGroups: []string{"pacp-engineers"}},
		e.Ctrl.Store(), e.Ctrl.Now)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = api.Handler()
	return &ssoRig{e, idp, srv}
}

// browser is a client with a cookie jar that does not follow redirects.
func (r *ssoRig) browser(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	c := *r.srv.Client() // copy: Client() returns the server's shared client
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// signIn runs the whole browser flow and returns the callback response.
func (r *ssoRig) signIn(t *testing.T, c *http.Client, u oidctest.User) *http.Response {
	t.Helper()
	res, err := c.Get(r.srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), r.idp.URL) {
		t.Fatalf("login: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	cb, err := r.idp.Authorize(res.Header.Get("Location"), u)
	if err != nil {
		t.Fatal(err)
	}
	res, err = c.Get(r.srv.URL + "/auth/callback?" + cb.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func me(t *testing.T, c *http.Client, base string) (httpapi.MeView, int) {
	t.Helper()
	res, err := c.Get(base + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var v httpapi.MeView
	json.NewDecoder(res.Body).Decode(&v)
	return v, res.StatusCode
}

func post(t *testing.T, c *http.Client, u string, hdr map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader("{}"))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

func TestSSOSignInLinksSeededAdminAndSetsSafeCookie(t *testing.T) {
	r := newSSORig(t)
	c := r.browser(t)
	res := r.signIn(t, c, oidctest.User{Subject: "dex-dana", Email: r.e.Admin.Email, Name: "Dana", EmailVerified: true, Groups: []string{"pacp-admins"}})
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("callback: %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	var sc *http.Cookie
	for _, ck := range res.Cookies() {
		if ck.Name == "__Host-pacp_session" {
			sc = ck
		}
	}
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" || sc.Domain != "" {
		t.Fatalf("session cookie = %+v", sc)
	}
	v, code := me(t, c, r.srv.URL)
	if code != 200 || v.Via != "session" || v.Email != r.e.Admin.Email || v.Role != "admin" || v.CSRF == "" {
		t.Fatalf("/api/me = %d %+v", code, v)
	}
	// The database never holds the cookie value itself.
	if _, err := r.e.Ctrl.Store().GetSession(context.Background(), []byte(sc.Value)); err == nil {
		t.Fatal("session found by raw cookie value")
	}
	// Audit shows the link and the login.
	evs, _ := r.e.Ctrl.Store().ListAudit(context.Background(), store.AuditFilter{})
	kinds := map[string]bool{}
	for _, ev := range evs {
		kinds[ev.Kind] = true
	}
	if !kinds["identity_linked"] || !kinds["login_succeeded"] {
		t.Fatalf("audit kinds = %v", kinds)
	}
}

func TestSSOStateChangingCallsNeedCSRFAndSameOrigin(t *testing.T) {
	r := newSSORig(t)
	c := r.browser(t)
	r.signIn(t, c, oidctest.User{Subject: "dex-dana", Email: r.e.Admin.Email, EmailVerified: true, Groups: []string{"pacp-admins"}}).Body.Close()
	v, _ := me(t, c, r.srv.URL)
	u := r.srv.URL + "/api/services/" + r.e.Historian.ID + "/mode"
	if code := post(t, c, u, nil); code != http.StatusForbidden {
		t.Fatalf("POST without CSRF = %d, want 403", code)
	}
	if code := post(t, c, u, map[string]string{"X-PACP-CSRF": "wrong"}); code != http.StatusForbidden {
		t.Fatalf("POST with wrong CSRF = %d, want 403", code)
	}
	if code := post(t, c, u, map[string]string{"X-PACP-CSRF": v.CSRF, "Origin": "https://evil.example"}); code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", code)
	}
	// With the right CSRF value the request reaches the handler (which then
	// rejects the empty body, not the caller).
	if code := post(t, c, u, map[string]string{"X-PACP-CSRF": v.CSRF, "Origin": r.srv.URL}); code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Fatalf("same-origin POST with CSRF = %d, want it authenticated", code)
	}
}

func TestSSOLogoutAndIdleExpiryDoNotFallBack(t *testing.T) {
	r := newSSORig(t)
	c := r.browser(t)
	r.signIn(t, c, oidctest.User{Subject: "dex-dana", Email: r.e.Admin.Email, EmailVerified: true, Groups: []string{"pacp-admins"}}).Body.Close()
	v, _ := me(t, c, r.srv.URL)
	if code := post(t, c, r.srv.URL+"/auth/logout", map[string]string{"X-PACP-CSRF": v.CSRF}); code != 200 {
		t.Fatalf("logout = %d", code)
	}
	if _, code := me(t, c, r.srv.URL); code != http.StatusUnauthorized {
		t.Fatalf("/api/me after logout = %d, want 401", code)
	}

	// Idle timeout, on the controller clock.
	c2 := r.browser(t)
	r.signIn(t, c2, oidctest.User{Subject: "dex-dana", Email: r.e.Admin.Email, EmailVerified: true, Groups: []string{"pacp-admins"}}).Body.Close()
	if _, code := me(t, c2, r.srv.URL); code != 200 {
		t.Fatalf("fresh session = %d", code)
	}
	r.e.CtrlClock.Advance(61 * time.Minute)
	if _, code := me(t, c2, r.srv.URL); code != http.StatusUnauthorized {
		t.Fatalf("idle session = %d, want 401", code)
	}
	// A dead cookie is refused even when valid token headers are also sent.
	tok, _ := r.e.Ctrl.IssueUserToken(context.Background(), r.e.Admin.ID)
	req, _ := http.NewRequest(http.MethodGet, r.srv.URL+"/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-PACP-Actor", r.e.Admin.Email)
	res, err := c2.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("dead cookie + token = %d, want 401", res.StatusCode)
	}
	// Token callers without a cookie still work. (A fresh request: the jar
	// added the cookie to req itself.)
	req, _ = http.NewRequest(http.MethodGet, r.srv.URL+"/api/me", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-PACP-Actor", r.e.Admin.Email)
	res, err = r.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("token caller = %d, want 200", res.StatusCode)
	}
}

func TestSSORefusals(t *testing.T) {
	r := newSSORig(t)
	// In no allowed group.
	res := r.signIn(t, r.browser(t), oidctest.User{Subject: "dex-x", Email: "contractor@example.com", EmailVerified: true, Groups: []string{"contractors"}})
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("no group: %d, want 403", res.StatusCode)
	}
	// Callback in a browser that never started the login (no login cookie).
	c := r.browser(t)
	lr, _ := c.Get(r.srv.URL + "/auth/login")
	lr.Body.Close()
	cb, _ := r.idp.Authorize(lr.Header.Get("Location"), oidctest.User{Subject: "dex-dana", Email: r.e.Admin.Email, EmailVerified: true, Groups: []string{"pacp-admins"}})
	other := r.browser(t)
	res, err := other.Get(r.srv.URL + "/auth/callback?" + cb.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("callback without login cookie: %d, want 403", res.StatusCode)
	}
	// Provider error.
	res, err = c.Get(r.srv.URL + "/auth/callback?" + url.Values{"state": {cb.Get("state")}, "error": {"access_denied"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("provider error: %d, want 403", res.StatusCode)
	}
	evs, _ := r.e.Ctrl.Store().ListAudit(context.Background(), store.AuditFilter{})
	denied := 0
	for _, ev := range evs {
		if ev.Kind == "login_denied" {
			denied++
		}
	}
	if denied != 1 { // only the one whose identity was proved; the other two could be anybody
		t.Fatalf("login_denied events = %d, want 1", denied)
	}
}

func TestSSOEngineerRoleAndConfigEndpoint(t *testing.T) {
	r := newSSORig(t)
	c := r.browser(t)
	r.signIn(t, c, oidctest.User{Subject: "dex-new", Email: "new.eng@example.com", Name: "New Eng", EmailVerified: true, Groups: []string{"pacp-engineers"}}).Body.Close()
	v, code := me(t, c, r.srv.URL)
	if code != 200 || v.Role != "engineer" || v.Email != "new.eng@example.com" {
		t.Fatalf("/api/me = %d %+v", code, v)
	}
	cres, err := r.srv.Client().Get(r.srv.URL + "/api/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]bool
	json.NewDecoder(cres.Body).Decode(&cfg)
	cres.Body.Close()
	if !cfg["sso"] {
		t.Fatal("auth config does not report SSO")
	}
}

// Admin actions from a console session need a recent sign-in (M5). After the
// freshness window the action is refused with reauth_required; signing in
// again (which re-reads groups at the provider) makes it work. Reads keep
// working with the older session.
func TestSSOAdminActionsNeedRecentSignIn(t *testing.T) {
	r := newSSORig(t)
	ctx := context.Background()
	g, err := r.e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: r.e.Admin.ID, UserID: r.e.Engineer.ID, DeviceID: r.e.Laptop.ID,
		ServiceID: r.e.Historian.ID, Duration: time.Hour, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	dana := oidctest.User{Subject: "dex-dana", Email: r.e.Admin.Email, EmailVerified: true, Groups: []string{"pacp-admins"}}
	c := r.browser(t)
	r.signIn(t, c, dana).Body.Close()
	v, _ := me(t, c, r.srv.URL)
	r.e.CtrlClock.Advance(16 * time.Minute) // past the 15 min default, inside the 1 h idle timeout
	if _, code := me(t, c, r.srv.URL); code != 200 {
		t.Fatalf("read with an older session = %d, want 200", code)
	}
	revoke := r.srv.URL + "/api/grants/" + g.ID + "/revoke"
	if code := post(t, c, revoke, map[string]string{"X-PACP-CSRF": v.CSRF}); code != http.StatusUnauthorized {
		t.Fatalf("admin action with a 16 min old sign-in = %d, want 401 reauth_required", code)
	}
	// Sign in again: the action goes through the freshness check.
	r.signIn(t, c, dana).Body.Close()
	v, _ = me(t, c, r.srv.URL)
	if code := post(t, c, revoke, map[string]string{"X-PACP-CSRF": v.CSRF}); code == http.StatusUnauthorized {
		t.Fatalf("admin action right after signing in again = %d", code)
	}
}

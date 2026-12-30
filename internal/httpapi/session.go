package httpapi

// Sign-in through a company account: cookies, sessions and their
// protection.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/oidcauth"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Console sign-in through OIDC. The controller is the OIDC client; the
// browser only ever holds an opaque session cookie (HttpOnly, Secure,
// SameSite=Lax, __Host- prefix). The database stores the cookie's SHA-256.
// Requests that change state with a session cookie must carry the session's
// CSRF value in X-PACP-CSRF and, when the browser sends Origin, come from
// this origin.

const (
	sessionCookie = "__Host-pacp_session"
	loginCookie   = "__Host-pacp_login"
	csrfHeader    = "X-PACP-CSRF"
)

// SessionConfig bounds console sessions. Zero values take the defaults.
type SessionConfig struct {
	TTL  time.Duration // absolute lifetime (default 8h)
	Idle time.Duration // idle timeout (default 1h)
	// AdminFreshness: administrator actions (grant, revoke, approve, deny,
	// service mode, retire) from a console session need a sign-in no older
	// than this (default 15m). A fresh sign-in re-reads the user's groups at
	// the identity provider, so a role removed there stops admin actions
	// within this window instead of at the end of the 8 h session.
	// Bearer-token callers (scripts, `pacp up`) are not affected.
	AdminFreshness time.Duration
}

// adminFreshness is how old a sign-in may be for an administrator's action.
func (s *Server) adminFreshness() time.Duration {
	if s.Sessions.AdminFreshness > 0 {
		return s.Sessions.AdminFreshness
	}
	return 15 * time.Minute
}

// errReauth tells the console to send the browser through sign-in again.
const errReauth = "reauth_required"

// fresh refuses an administrator action made with a console session whose
// sign-in is older than AdminFreshness. The console answers by signing in
// again; nothing else changes.
func (s *Server) fresh(h func(http.ResponseWriter, *http.Request, store.User)) func(http.ResponseWriter, *http.Request, store.User) {
	return func(w http.ResponseWriter, r *http.Request, u store.User) {
		if se, ok := sessionFrom(r); ok && s.C.Now().Sub(se.CreatedAt) > s.adminFreshness() {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: errReauth})
			return
		}
		h(w, r, u)
	}
}

// sessionTTL is how long a sign-in lasts at most.
func (s *Server) sessionTTL() time.Duration {
	if s.Sessions.TTL > 0 {
		return s.Sessions.TTL
	}
	return 8 * time.Hour
}

// sessionIdle is how long a sign-in lasts without being used.
func (s *Server) sessionIdle() time.Duration {
	if s.Sessions.Idle > 0 {
		return s.Sessions.Idle
	}
	return time.Hour
}

// randomToken is a value nobody can guess.
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// hashCookie is the cookie's fingerprint; only that is stored.
func hashCookie(v string) []byte {
	h := sha256.Sum256([]byte(v))
	return h[:]
}

// setCookie sets a cookie that scripts cannot read and that travels only
// over HTTPS.
func setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
}

// authLogin sends the browser to the identity provider.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	u, state, err := s.Auth.Begin(r.Context())
	if err != nil {
		fail(w, err)
		return
	}
	setCookie(w, loginCookie, state, 600)
	http.Redirect(w, r, u, http.StatusFound)
}

// authCallback is where the browser comes back: check the answer, find the
// person, start a session.
func (s *Server) authCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	browserState := ""
	if c, err := r.Cookie(loginCookie); err == nil {
		browserState = c.Value
	}
	setCookie(w, loginCookie, "", -1)
	deny := func(who string, err error) {
		if who != "" {
			s.C.RecordAuthEvent(ctx, who, "login_denied", err.Error())
		} else {
			// Nobody has proved who they are yet, so this could be anybody, as
			// often as they like. The activity log is kept for good.
			log.Printf("sign-in refused: %.300q", err.Error())
		}
		code := http.StatusForbidden
		if !errors.Is(err, oidcauth.ErrDenied) {
			code = http.StatusInternalServerError
			log.Printf("oidc callback: %v", err)
		}
		reason := "The server could not finish the sign-in. The server log has the details."
		if code == http.StatusForbidden {
			reason = strings.TrimPrefix(err.Error(), oidcauth.ErrDenied.Error()+": ")
			reason = strings.ToUpper(reason[:1]) + reason[1:] + "."
		}
		consoleHeaders(w, "text/html; charset=utf-8")
		w.WriteHeader(code)
		w.Write(bytes.Replace(refusedPage, []byte("{{REASON}}"), []byte(html.EscapeString(reason)), 1))
	}
	claims, err := s.Auth.Finish(ctx, browserState, q.Get("state"), q.Get("code"), q.Get("error"))
	if err != nil {
		deny(claims.Email, err)
		return
	}
	out, err := s.Auth.MapUser(ctx, claims)
	if err != nil {
		deny(claims.Email, err)
		return
	}
	who := out.User.Email
	if out.Created {
		s.C.RecordAuthEvent(ctx, who, "user_created", fmt.Sprintf("user %s <%s> created at first OIDC sign-in with role %s", out.User.Name, who, out.User.Role))
	}
	if out.Linked {
		s.C.RecordAuthEvent(ctx, who, "identity_linked", fmt.Sprintf("OIDC identity %s (issuer %s) linked to %s", claims.Subject, claims.Issuer, out.User.ID))
	}
	if out.PreviousRole != "" {
		s.C.RecordAuthEvent(ctx, who, "role_changed", fmt.Sprintf("role %s -> %s from provider groups; %d live sessions revoked", out.PreviousRole, out.User.Role, out.SessionsRevoked))
	}
	cookie, now := randomToken(), s.C.Now()
	if err := s.C.Store().InsertSession(ctx, store.Session{IDHash: hashCookie(cookie), UserID: out.User.ID, CSRF: randomToken(),
		CreatedAt: now, ExpiresAt: now.Add(s.sessionTTL()), LastSeen: now}); err != nil {
		fail(w, err)
		return
	}
	s.C.RecordAuthEvent(ctx, who, "login_succeeded", fmt.Sprintf("signed in through OIDC as %s", out.User.Role))
	setCookie(w, sessionCookie, cookie, int(s.sessionTTL().Seconds()))
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// authLogout ends the session on the server, not only in the browser.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request, actor store.User) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if err := s.C.Store().RevokeSession(r.Context(), hashCookie(c.Value), s.C.Now()); err != nil {
			fail(w, err)
			return
		}
		s.C.RecordAuthEvent(r.Context(), actor.Email, "logout", "session ended")
	}
	setCookie(w, sessionCookie, "", -1)
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed out"})
}

// MeView describes the caller.
type MeView struct {
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	Via   string `json:"via"`            // "session" or "token"
	CSRF  string `json:"csrf,omitempty"` // for session callers
	SSO   bool   `json:"sso"`            // OIDC sign-in is configured
}

// me answers GET /api/me: who is signed in, and how.
func (s *Server) me(w http.ResponseWriter, r *http.Request, actor store.User) {
	v := MeView{Email: actor.Email, Name: actor.Name, Role: actor.Role, Via: "token", SSO: s.Auth != nil}
	if se, ok := sessionFrom(r); ok {
		v.Via, v.CSRF = "session", se.CSRF
	}
	writeJSON(w, http.StatusOK, v)
}

// authConfig tells the console whether SSO is available (no auth needed).
func (s *Server) authConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"sso": s.Auth != nil})
}

// fromSession authenticates a request carrying the session cookie. ok is
// false when there is no cookie; err is set when the cookie is not usable
// or the request fails the CSRF checks.
func (s *Server) fromSession(r *http.Request) (u store.User, se store.Session, ok bool, err error) {
	c, cerr := r.Cookie(sessionCookie)
	if cerr != nil || c.Value == "" {
		return u, se, false, nil
	}
	ctx, now := r.Context(), s.C.Now()
	se, err = s.C.Store().GetSession(ctx, hashCookie(c.Value))
	if err != nil || !se.Valid(now, s.sessionIdle()) {
		return u, se, true, fmt.Errorf("%w: session expired or signed out, sign in again", controller.ErrBadToken)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		got := r.Header.Get(csrfHeader)
		if subtle.ConstantTimeCompare([]byte(got), []byte(se.CSRF)) != 1 {
			return u, se, true, fmt.Errorf("%w: missing or wrong %s", controller.ErrNotAdmin, csrfHeader)
		}
		if o := r.Header.Get("Origin"); o != "" {
			ou, perr := url.Parse(o)
			if perr != nil || ou.Host != r.Host {
				return u, se, true, fmt.Errorf("%w: cross-origin request", controller.ErrNotAdmin)
			}
		}
	}
	if now.Sub(se.LastSeen) > time.Minute {
		if err := s.C.Store().TouchSession(ctx, se.IDHash, now); err != nil {
			return u, se, true, err
		}
	}
	if u, err = s.C.Store().GetUser(ctx, se.UserID); err != nil {
		return u, se, true, err
	}
	// A sign-in that was half way through when the person was offboarded.
	off, err := s.C.Store().Offboarded(ctx, u.ID)
	if err == nil && off {
		err = fmt.Errorf("%w: this person was offboarded", controller.ErrBadToken)
	}
	return u, se, true, err
}

type sessionKey struct{}

// withSession and sessionFrom carry the session from the check to the work.
func withSession(ctx context.Context, se store.Session) context.Context {
	return context.WithValue(ctx, sessionKey{}, se)
}

func sessionFrom(r *http.Request) (store.Session, bool) {
	se, ok := r.Context().Value(sessionKey{}).(store.Session)
	return se, ok
}

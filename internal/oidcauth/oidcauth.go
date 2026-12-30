// Package oidcauth signs console users in through an OpenID Connect provider
// (Dex in development) with the authorization code flow and PKCE (S256).
//
// The controller is the OIDC client: the browser never sees a provider token.
// Begin starts a login and returns the provider URL to redirect to; Finish
// checks the callback, exchanges the code with the PKCE verifier, verifies the
// ID token and returns its claims; MapUser turns verified claims into a pacp
// user. Sessions and HTTP wiring live elsewhere.
package oidcauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Errors returned by Finish and MapUser. ErrDenied wraps every reason a
// login is refused, so callers can map it to one HTTP status.
var (
	ErrDenied          = errors.New("oidcauth: login denied")
	ErrBadState        = fmt.Errorf("%w: unknown, reused or expired state", ErrDenied)
	ErrProviderError   = fmt.Errorf("%w: provider returned an error", ErrDenied)
	ErrNonce           = fmt.Errorf("%w: ID token nonce does not match", ErrDenied)
	ErrEmailUnverified = fmt.Errorf("%w: email not verified by the provider", ErrDenied)
	ErrNoRole          = fmt.Errorf("%w: user is in no group allowed to sign in", ErrDenied)
	ErrOffboarded      = fmt.Errorf("%w: this person was offboarded; an administrator can let them back in with a new token", ErrDenied)
	ErrEmailTaken      = fmt.Errorf("%w: email belongs to a user already linked to another identity", ErrDenied)
)

// Config configures the OIDC client.
type Config struct {
	Issuer       string // e.g. http://127.0.0.1:5556/dex
	ClientID     string
	ClientSecret string
	RedirectURL  string // e.g. https://localhost:8443/auth/callback
	// Group names that map to the pacp roles. A user in an admin group is an
	// admin; otherwise a user in an engineer group is an engineer; otherwise
	// the login is refused.
	AdminGroups, EngineerGroups []string
	// StateTTL bounds how long a started login may take (default 10 min).
	StateTTL time.Duration
}

// Claims are the verified ID token claims pacp uses.
type Claims struct {
	Issuer, Subject, Email, Name string
	EmailVerified                bool
	Groups                       []string
}

// Authenticator runs logins against one provider.
type Authenticator struct {
	cfg      Config
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	st       *store.Store
	now      func() time.Time
	mu       sync.Mutex
	cleaned  time.Time // last cleanUp
}

// New discovers the provider at cfg.Issuer. ctx is also used for the
// provider's key fetches, so pass a context that lives as long as the
// Authenticator. now is the controller clock (nil: time.Now).
func New(ctx context.Context, cfg Config, st *store.Store, now func() time.Time) (*Authenticator, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.RedirectURL == "" {
		return nil, errors.New("oidcauth: issuer, client ID and redirect URL are required")
	}
	if len(cfg.AdminGroups) == 0 && len(cfg.EngineerGroups) == 0 {
		return nil, errors.New("oidcauth: no admin or engineer groups configured: nobody could sign in")
	}
	if cfg.StateTTL <= 0 {
		cfg.StateTTL = 10 * time.Minute
	}
	if now == nil {
		now = time.Now
	}
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidcauth: discover %s: %w", cfg.Issuer, err)
	}
	return &Authenticator{
		cfg: cfg,
		oauth: oauth2.Config{
			ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, RedirectURL: cfg.RedirectURL,
			Endpoint: p.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "email", "profile", "groups"},
		},
		verifier: p.Verifier(&oidc.Config{ClientID: cfg.ClientID, Now: now}),
		st:       st,
		now:      now,
	}, nil
}

// random is a value nobody can guess.
func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Begin starts a login: it stores a fresh state, PKCE verifier and nonce and
// returns the provider URL and the state (which the caller also binds to the
// browser, e.g. in a short-lived cookie).
func (a *Authenticator) Begin(ctx context.Context) (authURL, state string, err error) {
	now := a.now()
	l := store.LoginState{State: random(), CodeVerifier: oauth2.GenerateVerifier(), Nonce: random(),
		CreatedAt: now, ExpiresAt: now.Add(a.cfg.StateTTL)}
	if err := a.cleanUp(ctx, now); err != nil {
		return "", "", err
	}
	if err := a.st.InsertLoginState(ctx, l); err != nil {
		return "", "", err
	}
	u := a.oauth.AuthCodeURL(l.State, oauth2.S256ChallengeOption(l.CodeVerifier), oidc.Nonce(l.Nonce))
	return u, l.State, nil
}

// cleanUp deletes started sign-ins that nobody finished and sessions that ended
// a month ago, at most once a minute.
func (a *Authenticator) cleanUp(ctx context.Context, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if now.Sub(a.cleaned) < time.Minute {
		return nil
	}
	a.cleaned = now
	return a.st.PurgeExpiredAuth(ctx, now, 30*24*time.Hour)
}

// Finish completes a login from the callback's query values. browserState
// is the state the caller bound to the browser in Begin; it must equal the
// callback's state.
func (a *Authenticator) Finish(ctx context.Context, browserState, state, code, providerErr string) (Claims, error) {
	if state == "" || state != browserState {
		return Claims{}, ErrBadState
	}
	// Consume the state first, so an error callback also burns it.
	l, err := a.st.TakeLoginState(ctx, state, a.now())
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrExpired) {
		return Claims{}, ErrBadState
	}
	if err != nil {
		return Claims{}, err
	}
	if providerErr != "" {
		return Claims{}, fmt.Errorf("%w: %s", ErrProviderError, providerErr)
	}
	if code == "" {
		return Claims{}, fmt.Errorf("%w: no code in callback", ErrDenied)
	}
	tok, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(l.CodeVerifier))
	if err != nil {
		return Claims{}, fmt.Errorf("%w: code exchange: %v", ErrDenied, err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return Claims{}, fmt.Errorf("%w: token response has no id_token", ErrDenied)
	}
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	if idt.Nonce != l.Nonce {
		return Claims{}, ErrNonce
	}
	var c struct {
		Email         string   `json:"email"`
		EmailVerified bool     `json:"email_verified"`
		Name          string   `json:"name"`
		Groups        []string `json:"groups"`
	}
	if err := idt.Claims(&c); err != nil {
		return Claims{}, fmt.Errorf("%w: claims: %v", ErrDenied, err)
	}
	out := Claims{Issuer: idt.Issuer, Subject: idt.Subject, Email: strings.ToLower(strings.TrimSpace(c.Email)),
		Name: c.Name, EmailVerified: c.EmailVerified, Groups: c.Groups}
	if out.Email == "" || !out.EmailVerified {
		return out, ErrEmailUnverified
	}
	return out, nil
}

// RoleFor maps groups to a pacp role.
func (a *Authenticator) RoleFor(groups []string) (string, error) {
	in := func(want []string) bool {
		return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(want, g) })
	}
	switch {
	case in(a.cfg.AdminGroups):
		return "admin", nil
	case in(a.cfg.EngineerGroups):
		return "engineer", nil
	}
	return "", ErrNoRole
}

// Outcome says what MapUser changed, for the caller's audit log.
type Outcome struct {
	User            store.User
	Created         bool   // a new pacp user was created
	Linked          bool   // the identity was linked to a user (first login)
	PreviousRole    string // set when the role changed
	SessionsRevoked int64  // live sessions revoked because the role went down
}

// MapUser resolves verified claims to a pacp user:
//   - a known (issuer, subject) is that user;
//   - otherwise an existing user with the same verified email, not yet linked
//     to an identity from this issuer, is linked once;
//   - otherwise a new user is created.
//
// The role is recomputed from groups at every login. A user who drops from
// admin to engineer has every live session revoked. So has one who is in no
// allowed group any more; that sign-in is refused.
func (a *Authenticator) MapUser(ctx context.Context, c Claims) (Outcome, error) {
	if c.Email == "" || !c.EmailVerified {
		return Outcome{}, ErrEmailUnverified
	}
	now := a.now()
	id, err := a.st.IdentityBySubject(ctx, c.Issuer, c.Subject)
	role, rerr := a.RoleFor(c.Groups)
	if rerr != nil {
		var out Outcome
		if err == nil {
			if out.SessionsRevoked, err = a.st.RevokeUserSessions(ctx, id.UserID, now); err != nil {
				return out, err
			}
		}
		return out, rerr
	}
	name := cleanName(c.Name)
	if name == "" {
		name = c.Email
	}
	var out Outcome
	switch {
	case err == nil:
		if out.User, err = a.st.GetUser(ctx, id.UserID); err != nil {
			return Outcome{}, err
		}
		if err := a.st.TouchIdentity(ctx, c.Issuer, c.Subject, c.Email, now); err != nil {
			return Outcome{}, err
		}
	case errors.Is(err, store.ErrNotFound):
		u, err := a.st.UserByEmail(ctx, c.Email)
		switch {
		case err == nil:
			linked, err := a.st.UserHasIdentity(ctx, c.Issuer, u.ID)
			if err != nil {
				return Outcome{}, err
			}
			if linked {
				return Outcome{}, ErrEmailTaken
			}
			out.User = u
		case errors.Is(err, store.ErrNotFound):
			out.User = store.User{ID: store.NewID("usr"), Email: c.Email, Name: name, Role: role, CreatedAt: now}
			if err := a.st.InsertUser(ctx, out.User); err != nil {
				return Outcome{}, err
			}
			out.Created = true
		default:
			return Outcome{}, err
		}
		if err := a.st.LinkIdentity(ctx, store.Identity{Issuer: c.Issuer, Subject: c.Subject, UserID: out.User.ID,
			Email: c.Email, LinkedAt: now, LastLogin: now}); err != nil {
			return Outcome{}, err
		}
		out.Linked = true
	default:
		return Outcome{}, err
	}
	if off, err := a.st.Offboarded(ctx, out.User.ID); err != nil {
		return Outcome{}, err
	} else if off {
		return Outcome{}, ErrOffboarded
	}
	if out.User.Role != role || out.User.Name != name {
		if out.User.Role != role {
			out.PreviousRole = out.User.Role
		}
		if err := a.st.UpdateUserProfile(ctx, out.User.ID, name, role); err != nil {
			return Outcome{}, err
		}
		if out.PreviousRole == "admin" {
			if out.SessionsRevoked, err = a.st.RevokeUserSessions(ctx, out.User.ID, now); err != nil {
				return Outcome{}, err
			}
		}
		out.User.Role, out.User.Name = role, name
	}
	return out, nil
}

// cleanName bounds a name that people can often set themselves at the provider.
func cleanName(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || store.Unprintable(r) {
			return -1
		}
		return r
	}, s))
	if len(s) > 100 {
		s = strings.ToValidUTF8(s[:100], "")
	}
	return s
}

package controller

// Tokens for people, for gateways and for the administrator's scripts.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Bearer tokens for the HTTP API. Only SHA-256 digests are stored. This is
// demo-grade authentication: a production deployment would put admins behind
// OIDC and agents behind mutual TLS bound to their identity.

// ErrBadToken is returned when a token does not match.
var ErrBadToken = errors.New("controller: invalid token")

// newToken makes a random token and its fingerprint. Only the fingerprint
// is stored.
func newToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(tok))
	return tok, sum[:], nil
}

// issueToken stores the fingerprint of a new token under key, in place of
// the one before.
func (c *Controller) issueToken(ctx context.Context, key string) (string, error) {
	tok, sum, err := newToken()
	if err != nil {
		return "", err
	}
	return tok, c.st.PutSetting(ctx, key, sum)
}

// checkToken compares fingerprints, in a time that gives nothing away.
func (c *Controller) checkToken(ctx context.Context, key, tok string) error {
	want, err := c.st.GetSetting(ctx, key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return ErrBadToken
		}
		return err
	}
	got := sha256.Sum256([]byte(tok))
	if subtle.ConstantTimeCompare(want, got[:]) != 1 {
		return ErrBadToken
	}
	return nil
}

// IssueAdminToken creates (or replaces) the admin API token.
func (c *Controller) IssueAdminToken(ctx context.Context) (string, error) {
	return c.issueToken(ctx, "admin_token_sha256")
}

// CheckAdminToken verifies the admin API token.
func (c *Controller) CheckAdminToken(ctx context.Context, tok string) error {
	return c.checkToken(ctx, "admin_token_sha256", tok)
}

// agentTokenKey is where a gateway's token fingerprint is stored.
func agentTokenKey(agentID string) string { return "agent_token_sha256:" + agentID }

// IssueAgentToken creates (or replaces) an agent's sync token.
func (c *Controller) IssueAgentToken(ctx context.Context, agentID string) (string, error) {
	if _, err := c.st.GetAgent(ctx, agentID); err != nil {
		return "", err
	}
	return c.issueToken(ctx, agentTokenKey(agentID))
}

// CheckAgentToken verifies an agent's sync token.
func (c *Controller) CheckAgentToken(ctx context.Context, agentID, tok string) error {
	return c.checkToken(ctx, agentTokenKey(agentID), tok)
}

// AgentByToken finds the agent a bearer token belongs to, so the sync
// endpoint can authenticate before it reads the request body.
func (c *Controller) AgentByToken(ctx context.Context, tok string) (string, error) {
	if tok == "" {
		return "", ErrBadToken
	}
	// One small query: anybody can send a wrong token, as often as they like.
	// Looking up the digest gives nothing away, it cannot be chosen.
	sum := sha256.Sum256([]byte(tok))
	key, err := c.st.SettingKey(ctx, agentTokenKey(""), sum[:])
	if errors.Is(err, store.ErrNotFound) {
		return "", ErrBadToken
	}
	return strings.TrimPrefix(key, agentTokenKey("")), err
}

// IssueUserToken creates (or replaces) a personal API token for a user. It is
// also how somebody who was offboarded is let back in.
func (c *Controller) IssueUserToken(ctx context.Context, userID string) (string, error) {
	if _, err := c.st.GetUser(ctx, userID); err != nil {
		return "", err
	}
	if err := c.st.DeleteSetting(ctx, store.OffboardedSetting(userID)); err != nil {
		return "", err
	}
	return c.issueToken(ctx, "user_token_sha256:"+userID)
}

// Authenticate resolves the caller: a user's personal token authenticates
// that user; the shared admin token authenticates only users with the admin
// role (break-glass / demo convenience).
func (c *Controller) Authenticate(ctx context.Context, actorEmail, tok string) (store.User, error) {
	u, err := c.st.UserByEmail(ctx, actorEmail)
	if err != nil {
		return store.User{}, ErrBadToken
	}
	if c.checkToken(ctx, "user_token_sha256:"+u.ID, tok) == nil {
		return u, nil
	}
	if u.Role == "admin" && !c.cfg.DisableAdminToken && c.CheckAdminToken(ctx, tok) == nil {
		return u, nil
	}
	return store.User{}, ErrBadToken
}

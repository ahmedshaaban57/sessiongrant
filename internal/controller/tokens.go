package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Bearer tokens for the HTTP API. Only SHA-256 digests are stored. This is
// demo-grade authentication: a production deployment would put admins behind
// OIDC and agents behind mutual TLS bound to their identity.

// ErrBadToken is returned when a token does not match.
var ErrBadToken = errors.New("controller: invalid token")

func newToken() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(tok))
	return tok, sum[:], nil
}

func (c *Controller) issueToken(ctx context.Context, key string) (string, error) {
	tok, sum, err := newToken()
	if err != nil {
		return "", err
	}
	return tok, c.st.PutSetting(ctx, key, sum)
}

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
	_, _, _, agents, err := c.st.Directory(ctx)
	if err != nil {
		return "", err
	}
	for _, a := range agents {
		if c.CheckAgentToken(ctx, a.ID, tok) == nil {
			return a.ID, nil
		}
	}
	return "", ErrBadToken
}

// IssueUserToken creates (or replaces) a personal API token for a user.
func (c *Controller) IssueUserToken(ctx context.Context, userID string) (string, error) {
	if _, err := c.st.GetUser(ctx, userID); err != nil {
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

package store

// Sign-ins: external identities, sessions and sign-ins that are half way
// through.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Records for OIDC sign-in: linked external identities, console sessions and
// in-flight login states. Nothing here talks to an identity provider; the
// controller decides what to store.

// ErrExpired is returned when a login state or session exists but is no
// longer valid.
var ErrExpired = errors.New("store: expired")

// Identity links an external OIDC identity (issuer + subject) to a user.
type Identity struct {
	Issuer, Subject, UserID, Email string
	LinkedAt, LastLogin            time.Time
}

// LinkIdentity records that (issuer, subject) belongs to userID. Linking an
// identity that is already linked fails: an identity is linked once.
func (s *Store) LinkIdentity(ctx context.Context, id Identity) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO user_identities(issuer,subject,user_id,email,linked_at,last_login) VALUES(?,?,?,?,?,?)`,
		id.Issuer, id.Subject, id.UserID, id.Email, ts(id.LinkedAt), ts(id.LastLogin))
	return err
}

// IdentityBySubject looks up a linked identity.
func (s *Store) IdentityBySubject(ctx context.Context, issuer, subject string) (Identity, error) {
	id := Identity{Issuer: issuer, Subject: subject}
	var linked, last string
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id,email,linked_at,last_login FROM user_identities WHERE issuer=? AND subject=?`, issuer, subject).
		Scan(&id.UserID, &id.Email, &linked, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return id, fmt.Errorf("identity %s %s: %w", issuer, subject, ErrNotFound)
	}
	if err != nil {
		return id, err
	}
	id.LinkedAt, id.LastLogin = parseTS(linked), parseTS(last)
	return id, nil
}

// TouchIdentity records a successful login and the email the provider sent.
func (s *Store) TouchIdentity(ctx context.Context, issuer, subject, email string, at time.Time) error {
	return mustAffect(s.db.ExecContext(ctx,
		`UPDATE user_identities SET email=?, last_login=? WHERE issuer=? AND subject=?`, email, ts(at), issuer, subject))
}

// UpdateUserProfile sets a user's display name and role (role comes from the
// identity provider's groups at each login).
func (s *Store) UpdateUserProfile(ctx context.Context, userID, name, role string) error {
	return mustAffect(s.db.ExecContext(ctx, `UPDATE users SET name=?, role=? WHERE id=?`, name, role, userID))
}

// Session is a console session. IDHash is the SHA-256 of the cookie value.
type Session struct {
	IDHash    []byte
	UserID    string
	CSRF      string
	CreatedAt time.Time
	ExpiresAt time.Time
	LastSeen  time.Time
	RevokedAt *time.Time
}

// InsertSession stores a new session.
func (s *Store) InsertSession(ctx context.Context, se Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions(id_sha256,user_id,csrf,created_at,expires_at,last_seen) VALUES(?,?,?,?,?,?)`,
		se.IDHash, se.UserID, se.CSRF, ts(se.CreatedAt), ts(se.ExpiresAt), ts(se.LastSeen))
	return err
}

// GetSession returns a session by hash, whatever its state; callers check
// Valid.
func (s *Store) GetSession(ctx context.Context, idHash []byte) (Session, error) {
	se := Session{IDHash: idHash}
	var c, e, l string
	var r sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id,csrf,created_at,expires_at,last_seen,revoked_at FROM sessions WHERE id_sha256=?`, idHash).
		Scan(&se.UserID, &se.CSRF, &c, &e, &l, &r)
	if errors.Is(err, sql.ErrNoRows) {
		return se, fmt.Errorf("session: %w", ErrNotFound)
	}
	if err != nil {
		return se, err
	}
	se.CreatedAt, se.ExpiresAt, se.LastSeen, se.RevokedAt = parseTS(c), parseTS(e), parseTS(l), nullTS(r)
	return se, nil
}

// Valid reports whether the session may be used at now: not revoked, before
// its absolute expiry, and seen within idle.
func (se Session) Valid(now time.Time, idle time.Duration) bool {
	return se.RevokedAt == nil && now.Before(se.ExpiresAt) && now.Sub(se.LastSeen) < idle
}

// TouchSession updates a session's last-seen time.
func (s *Store) TouchSession(ctx context.Context, idHash []byte, at time.Time) error {
	return mustAffect(s.db.ExecContext(ctx, `UPDATE sessions SET last_seen=? WHERE id_sha256=?`, ts(at), idHash))
}

// RevokeSession revokes one session (logout). Revoking twice keeps the first
// time.
func (s *Store) RevokeSession(ctx context.Context, idHash []byte, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET revoked_at=? WHERE id_sha256=? AND revoked_at IS NULL`, ts(at), idHash)
	return err
}

// RevokeUserSessions revokes every live session of a user (role downgrade)
// and returns how many it revoked.
func (s *Store) RevokeUserSessions(ctx context.Context, userID string, at time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL`, ts(at), userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LoginState is an in-flight OIDC login.
type LoginState struct {
	State, CodeVerifier, Nonce string
	CreatedAt, ExpiresAt       time.Time
}

// InsertLoginState stores an in-flight login.
func (s *Store) InsertLoginState(ctx context.Context, l LoginState) error {
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO oidc_login_states(state,code_verifier,nonce,created_at,expires_at) VALUES(?,?,?,?,?)`,
		l.State, l.CodeVerifier, l.Nonce, ts(l.CreatedAt), ts(l.ExpiresAt)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM oidc_login_states WHERE rowid<=(SELECT MAX(rowid) FROM oidc_login_states)-?`, maxLoginStates)
	return err
}

// maxLoginStates bounds what strangers can make the server keep: starting a
// sign-in needs no account. The oldest go first.
const maxLoginStates = 50_000

// TakeLoginState deletes and returns the login state: each state can be used
// once, even if it turns out to be expired (ErrExpired).
func (s *Store) TakeLoginState(ctx context.Context, state string, now time.Time) (LoginState, error) {
	l := LoginState{State: state}
	var c, e string
	err := s.db.QueryRowContext(ctx,
		`DELETE FROM oidc_login_states WHERE state=? RETURNING code_verifier,nonce,created_at,expires_at`, state).
		Scan(&l.CodeVerifier, &l.Nonce, &c, &e)
	if errors.Is(err, sql.ErrNoRows) {
		return l, fmt.Errorf("login state: %w", ErrNotFound)
	}
	if err != nil {
		return l, err
	}
	l.CreatedAt, l.ExpiresAt = parseTS(c), parseTS(e)
	if !now.Before(l.ExpiresAt) {
		return l, fmt.Errorf("login state: %w", ErrExpired)
	}
	return l, nil
}

// PurgeExpiredAuth deletes login states and sessions that can no longer be
// used (sessions are kept for keep after expiry or revocation, for audit).
// Times are compared with julianday(): RFC3339Nano strings drop trailing
// zeros, so they do not sort correctly as text.
func (s *Store) PurgeExpiredAuth(ctx context.Context, now time.Time, keep time.Duration) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM oidc_login_states WHERE julianday(expires_at)<=julianday(?)`, ts(now)); err != nil {
		return err
	}
	cut := ts(now.Add(-keep))
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM sessions WHERE julianday(expires_at)<=julianday(?) OR (revoked_at IS NOT NULL AND julianday(revoked_at)<=julianday(?))`, cut, cut)
	return err
}

// mustAffect turns "no row was changed" into ErrNotFound.
func mustAffect(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UserHasIdentity reports whether userID already has an identity from issuer.
func (s *Store) UserHasIdentity(ctx context.Context, issuer, userID string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM user_identities WHERE issuer=? AND user_id=?`, issuer, userID).Scan(&n)
	return n > 0, err
}

// OffboardedSetting is the setting that says a person was offboarded. It keeps
// them out however they sign in; their account at the identity provider may
// still work for a while.
func OffboardedSetting(userID string) string { return "offboarded:" + userID }

// Offboarded reports whether the person was offboarded and not let back in.
func (s *Store) Offboarded(ctx context.Context, userID string) (bool, error) {
	_, err := s.GetSetting(ctx, OffboardedSetting(userID))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

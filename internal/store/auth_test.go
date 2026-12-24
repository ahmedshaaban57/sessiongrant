package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func addUser(t *testing.T, st *Store, email, role string) User {
	t.Helper()
	u := User{ID: NewID("usr"), Email: email, Name: email, Role: role, CreatedAt: time.Now()}
	if err := st.InsertUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestIdentityLinkedOncePerIssuerSubject(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	a := addUser(t, st, "a@example.com", "admin")
	b := addUser(t, st, "b@example.com", "engineer")
	now := time.Now()
	id := Identity{Issuer: "http://127.0.0.1:5556/dex", Subject: "sub-1", UserID: a.ID, Email: a.Email, LinkedAt: now, LastLogin: now}
	if err := st.LinkIdentity(ctx, id); err != nil {
		t.Fatal(err)
	}
	id.UserID = b.ID
	if err := st.LinkIdentity(ctx, id); err == nil {
		t.Fatal("same (issuer, subject) linked to a second user")
	}
	// Same subject from another issuer is a different identity.
	id.Issuer = "https://other.example"
	if err := st.LinkIdentity(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, err := st.IdentityBySubject(ctx, "http://127.0.0.1:5556/dex", "sub-1")
	if err != nil || got.UserID != a.ID {
		t.Fatalf("lookup = %+v, %v; want user %s", got, err, a.ID)
	}
	if _, err := st.IdentityBySubject(ctx, "http://127.0.0.1:5556/dex", "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown subject: err = %v, want ErrNotFound", err)
	}
	later := now.Add(time.Hour)
	if err := st.TouchIdentity(ctx, got.Issuer, got.Subject, "a2@example.com", later); err != nil {
		t.Fatal(err)
	}
	got, _ = st.IdentityBySubject(ctx, got.Issuer, got.Subject)
	if got.Email != "a2@example.com" || !got.LastLogin.Equal(later) {
		t.Fatalf("after touch: %+v", got)
	}
	if err := st.TouchIdentity(ctx, "x", "y", "z", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("touch unknown: %v", err)
	}
}

func TestUpdateUserProfileKeepsRoleCheck(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	u := addUser(t, st, "a@example.com", "admin")
	if err := st.UpdateUserProfile(ctx, u.ID, "Alice", "engineer"); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetUser(ctx, u.ID)
	if got.Name != "Alice" || got.Role != "engineer" {
		t.Fatalf("got %+v", got)
	}
	if err := st.UpdateUserProfile(ctx, u.ID, "Alice", "root"); err == nil {
		t.Fatal("role outside admin/engineer accepted")
	}
}

func TestSessionLifecycle(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	u := addUser(t, st, "a@example.com", "admin")
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	h := sha256.Sum256([]byte("cookie-value"))
	se := Session{IDHash: h[:], UserID: u.ID, CSRF: "csrf", CreatedAt: t0, ExpiresAt: t0.Add(8 * time.Hour), LastSeen: t0}
	if err := st.InsertSession(ctx, se); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSession(ctx, h[:])
	if err != nil || got.UserID != u.ID || got.CSRF != "csrf" {
		t.Fatalf("get = %+v, %v", got, err)
	}
	idle := time.Hour
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{t0.Add(59 * time.Minute), true},
		{t0.Add(61 * time.Minute), false}, // idle
	} {
		if v := got.Valid(c.at, idle); v != c.want {
			t.Errorf("Valid(%v) = %v, want %v", c.at.Sub(t0), v, c.want)
		}
	}
	// Touching keeps it alive up to, but not past, the absolute expiry.
	if err := st.TouchSession(ctx, h[:], t0.Add(7*time.Hour+30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetSession(ctx, h[:])
	if !got.Valid(t0.Add(7*time.Hour+45*time.Minute), idle) {
		t.Error("touched session not valid")
	}
	if got.Valid(t0.Add(8*time.Hour), idle) {
		t.Error("session valid at absolute expiry")
	}
	if err := st.RevokeSession(ctx, h[:], t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeSession(ctx, h[:], t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetSession(ctx, h[:])
	if got.RevokedAt == nil || !got.RevokedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("revoked_at = %v, want first revocation time", got.RevokedAt)
	}
	if got.Valid(t0.Add(time.Hour+time.Minute), idle) {
		t.Error("revoked session valid")
	}
	if _, err := st.GetSession(ctx, []byte("nope")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown session: %v", err)
	}
}

func TestRevokeUserSessionsOnlyThatUser(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	a := addUser(t, st, "a@example.com", "admin")
	b := addUser(t, st, "b@example.com", "engineer")
	now := time.Now()
	for i, uid := range []string{a.ID, a.ID, b.ID} {
		h := sha256.Sum256([]byte{byte(i)})
		if err := st.InsertSession(ctx, Session{IDHash: h[:], UserID: uid, CSRF: "c", CreatedAt: now, ExpiresAt: now.Add(time.Hour), LastSeen: now}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := st.RevokeUserSessions(ctx, a.ID, now)
	if err != nil || n != 2 {
		t.Fatalf("revoked %d, %v; want 2", n, err)
	}
	h := sha256.Sum256([]byte{2})
	if got, _ := st.GetSession(ctx, h[:]); got.RevokedAt != nil {
		t.Fatal("other user's session revoked")
	}
}

func TestLoginStateSingleUseAndExpiry(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	l := LoginState{State: "s1", CodeVerifier: "v", Nonce: "n", CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}
	if err := st.InsertLoginState(ctx, l); err != nil {
		t.Fatal(err)
	}
	got, err := st.TakeLoginState(ctx, "s1", t0.Add(time.Minute))
	if err != nil || got.CodeVerifier != "v" || got.Nonce != "n" {
		t.Fatalf("take = %+v, %v", got, err)
	}
	if _, err := st.TakeLoginState(ctx, "s1", t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second take: %v, want ErrNotFound (replay)", err)
	}
	l.State = "s2"
	if err := st.InsertLoginState(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := st.TakeLoginState(ctx, "s2", t0.Add(10*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired take: %v, want ErrExpired", err)
	}
	if _, err := st.TakeLoginState(ctx, "s2", t0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired state was not consumed: %v", err)
	}
}

func TestPurgeExpiredAuthComparesTimesNotText(t *testing.T) {
	ctx, st := context.Background(), openTest(t)
	u := addUser(t, st, "a@example.com", "admin")
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	// As text, "12:00:00.5Z" sorts after "12:00:00.55Z"; as times it is before.
	now := t0.Add(550 * time.Millisecond)
	for _, l := range []LoginState{
		{State: "gone", ExpiresAt: t0.Add(500 * time.Millisecond)},
		{State: "kept", ExpiresAt: t0.Add(600 * time.Millisecond)},
	} {
		l.CodeVerifier, l.Nonce, l.CreatedAt = "v", "n", t0
		if err := st.InsertLoginState(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	live := sha256.Sum256([]byte("live"))
	old := sha256.Sum256([]byte("old"))
	revoked := sha256.Sum256([]byte("revoked"))
	for _, se := range []Session{
		{IDHash: live[:], ExpiresAt: t0.Add(time.Hour)},
		{IDHash: old[:], ExpiresAt: t0.Add(-25 * time.Hour)},
		{IDHash: revoked[:], ExpiresAt: t0.Add(time.Hour)},
	} {
		se.UserID, se.CSRF, se.CreatedAt, se.LastSeen = u.ID, "c", t0.Add(-26*time.Hour), t0
		if err := st.InsertSession(ctx, se); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RevokeSession(ctx, revoked[:], t0.Add(-30*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeExpiredAuth(ctx, now, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	var states []string
	rows, _ := st.db.QueryContext(ctx, `SELECT state FROM oidc_login_states ORDER BY state`)
	for rows.Next() {
		var s string
		rows.Scan(&s)
		states = append(states, s)
	}
	rows.Close()
	if len(states) != 1 || states[0] != "kept" {
		t.Fatalf("login states after purge = %v, want [kept]", states)
	}
	if _, err := st.GetSession(ctx, live[:]); err != nil {
		t.Errorf("live session purged: %v", err)
	}
	for name, h := range map[string][]byte{"expired": old[:], "revoked": revoked[:]} {
		if _, err := st.GetSession(ctx, h); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s session not purged: %v", name, err)
		}
	}
}

func TestOldDatabaseGetsAuthTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL CHECK (role IN ('admin','engineer')), created_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users VALUES('usr_old','old@example.com','Old','admin','2026-12-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	if err := st.LinkIdentity(context.Background(), Identity{Issuer: "i", Subject: "s", UserID: "usr_old", Email: "old@example.com", LinkedAt: now, LastLogin: now}); err != nil {
		t.Fatalf("link on migrated database: %v", err)
	}
	// Foreign keys hold on the new tables.
	if err := st.LinkIdentity(context.Background(), Identity{Issuer: "i", Subject: "s2", UserID: "usr_missing", Email: "x", LinkedAt: now, LastLogin: now}); err == nil {
		t.Fatal("identity linked to a user that does not exist")
	}
}

// The history tables are append-only (M4): SQLite itself refuses edits and
// deletes, so a bug or a hand edit cannot rewrite who was given what.
func TestHistoryTablesAreAppendOnly(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='trigger'`)
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		have[n] = true
	}
	rows.Close()
	for _, tbl := range []string{"grants", "revocations", "enforcement_reports", "audit_events"} {
		for _, op := range []string{"update", "delete"} {
			if !have[tbl+"_append_only_"+op] {
				t.Errorf("missing trigger %s_append_only_%s", tbl, op)
			}
		}
	}
	// And the effect on a real row: an audit event cannot be edited or removed.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO audit_events(recorded_at, source, actor, kind, message) VALUES('2026-12-20T00:00:00Z','controller','t','k','m')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE audit_events SET message='rewritten'`); err == nil {
		t.Error("audit event was edited")
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM audit_events`); err == nil {
		t.Error("audit event was deleted")
	}
}

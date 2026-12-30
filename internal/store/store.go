// Package store persists control-plane state in SQLite (modernc.org/sqlite,
// pure Go, no cgo).
//
// Two kinds of record are kept strictly apart:
//
//   - controller records: users, devices, services, grants, revocations, and
//     audit events with source='controller'. These say what the control plane
//     decided or sent.
//   - agent reports: enforcement_reports and audit events with source='agent'.
//     These are only written when an enforcement agent tells us something,
//     and carry the agent's own timestamp and sequence number.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	_ "modernc.org/sqlite"
)

const schema = `
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id         TEXT PRIMARY KEY,
  email      TEXT NOT NULL UNIQUE,
  name       TEXT NOT NULL,
  role       TEXT NOT NULL CHECK (role IN ('admin','engineer')),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
  id            TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL REFERENCES users(id),
  name          TEXT NOT NULL,
  wg_public_key TEXT NOT NULL UNIQUE,
  created_at    TEXT NOT NULL,
  tunnel_ip     TEXT,
  retired_at    TEXT,
  retired_by    TEXT REFERENCES users(id),
  retire_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS services (
  id         TEXT PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE,
  address    TEXT NOT NULL,
  max_offline_ns INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  backend      TEXT NOT NULL,
  wg_public_key TEXT NOT NULL DEFAULT '',
  wg_endpoint  TEXT NOT NULL DEFAULT '',
  last_seen_at TEXT,
  created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_services (
  agent_id   TEXT NOT NULL REFERENCES agents(id),
  service_id TEXT NOT NULL REFERENCES services(id),
  PRIMARY KEY (agent_id, service_id)
);
CREATE TABLE IF NOT EXISTS grants (
  id         TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id),
  device_id  TEXT NOT NULL REFERENCES devices(id),
  service_id TEXT NOT NULL REFERENCES services(id),
  granted_by TEXT NOT NULL REFERENCES users(id),
  reason     TEXT NOT NULL,
  issued_at  TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  max_offline_ns INTEGER NOT NULL DEFAULT 0,
  signature  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocations (
  grant_id   TEXT PRIMARY KEY REFERENCES grants(id),
  revoked_by TEXT NOT NULL REFERENCES users(id),
  reason     TEXT NOT NULL,
  revoked_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS enforcement_reports (
  agent_id           TEXT NOT NULL REFERENCES agents(id),
  seq                INTEGER NOT NULL,
  kind               TEXT NOT NULL,
  grant_id           TEXT,
  device_key         TEXT,
  service_id         TEXT,
  allowed            INTEGER,
  agent_time         TEXT NOT NULL,
  agent_monotonic_ns INTEGER NOT NULL,
  detail             TEXT NOT NULL DEFAULT '',
  simulated          INTEGER NOT NULL,
  received_at        TEXT NOT NULL,
  PRIMARY KEY (agent_id, seq)
);
CREATE TABLE IF NOT EXISTS audit_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  recorded_at TEXT NOT NULL,
  source      TEXT NOT NULL CHECK (source IN ('controller','agent')),
  actor       TEXT NOT NULL,
  kind        TEXT NOT NULL,
  grant_id    TEXT,
  agent_id    TEXT,
  agent_time  TEXT,
  agent_seq   INTEGER,
  simulated   INTEGER NOT NULL DEFAULT 0,
  message     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS deliveries (
  grant_id      TEXT NOT NULL REFERENCES grants(id),
  agent_id      TEXT NOT NULL REFERENCES agents(id),
  kind          TEXT NOT NULL CHECK (kind IN ('grant','revocation')),
  first_sent_at TEXT NOT NULL,
  PRIMARY KEY (grant_id, agent_id, kind)
);
CREATE TABLE IF NOT EXISTS access_requests (
  id              TEXT PRIMARY KEY,
  requester_id    TEXT NOT NULL REFERENCES users(id),
  device_id       TEXT NOT NULL REFERENCES devices(id),
  service_id      TEXT NOT NULL REFERENCES services(id),
  duration_ns     INTEGER NOT NULL,
  reason          TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('pending','approved','denied')),
  created_at      TEXT NOT NULL,
  decided_by      TEXT REFERENCES users(id),
  decided_at      TEXT,
  decision_reason TEXT NOT NULL DEFAULT '',
  grant_id        TEXT REFERENCES grants(id)
);
CREATE INDEX IF NOT EXISTS audit_grant ON audit_events(grant_id);
-- OIDC sign-in (docs: plan "OIDC sign-in with Dex"). An external identity is
-- keyed by (issuer, subject), never by email: emails change and get reused.
CREATE TABLE IF NOT EXISTS user_identities (
  issuer     TEXT NOT NULL,
  subject    TEXT NOT NULL,
  user_id    TEXT NOT NULL REFERENCES users(id),
  email      TEXT NOT NULL,
  linked_at  TEXT NOT NULL,
  last_login TEXT NOT NULL,
  PRIMARY KEY (issuer, subject)
);
-- Console sessions. Only the SHA-256 of the cookie value is stored.
CREATE TABLE IF NOT EXISTS sessions (
  id_sha256  BLOB PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id),
  csrf       TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
-- In-flight logins: state -> PKCE verifier + nonce, single use, short-lived.
CREATE TABLE IF NOT EXISTS oidc_login_states (
  state         TEXT PRIMARY KEY,
  code_verifier TEXT NOT NULL,
  nonce         TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  expires_at    TEXT NOT NULL
);
`

// schemaAfterMigrate runs after migrate() has added any columns an older
// database lacks.
//
// Tunnel addresses are never reused (finding A: Headscale v0.29.8 handed a
// deleted node's 100.64.0.1 to a different node after a restart). The
// enforcement data plane keys kernel state by tunnel address, so a reused
// address would let a new device inherit a dead device's live nftables
// element. Devices are therefore retired, never deleted, and a device's
// address can be set once and never changed. SQLite enforces both.
//
// The record of who was given what, who took it away, what the agents
// reported and the audit log are append-only for the same reason: the
// console's "recorded vs confirmed" view is only as honest as these rows.
// SQLite refuses any UPDATE or DELETE on them (an attacker with write access
// to the file can still drop the triggers; auditchain.go makes a change to the
// audit log visible afterwards).
const schemaAfterMigrate = `
CREATE UNIQUE INDEX IF NOT EXISTS devices_tunnel_ip ON devices(tunnel_ip) WHERE tunnel_ip IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS devices_never_deleted BEFORE DELETE ON devices
BEGIN SELECT RAISE(ABORT, 'devices are retired, never deleted: their tunnel address must never be reused'); END;
CREATE TRIGGER IF NOT EXISTS devices_tunnel_ip_immutable BEFORE UPDATE OF tunnel_ip ON devices
WHEN OLD.tunnel_ip IS NOT NULL AND NEW.tunnel_ip IS NOT OLD.tunnel_ip
BEGIN SELECT RAISE(ABORT, 'a device tunnel address is assigned once and never changed'); END;
CREATE INDEX IF NOT EXISTS reports_grant ON enforcement_reports(grant_id);
CREATE INDEX IF NOT EXISTS reports_problem ON enforcement_reports(agent_id,seq) WHERE kind='problem';
CREATE TRIGGER IF NOT EXISTS grants_open AFTER INSERT ON grants
BEGIN INSERT INTO open_grants(grant_id) VALUES(NEW.id); END;
CREATE TRIGGER IF NOT EXISTS audit_chain_append_only_update BEFORE UPDATE ON audit_chain
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_chain_append_only_delete BEFORE DELETE ON audit_chain
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS grants_append_only_update BEFORE UPDATE ON grants
BEGIN SELECT RAISE(ABORT, 'a grant is never edited or deleted: revocation is a separate row'); END;
CREATE TRIGGER IF NOT EXISTS grants_append_only_delete BEFORE DELETE ON grants
BEGIN SELECT RAISE(ABORT, 'a grant is never edited or deleted: revocation is a separate row'); END;
CREATE TRIGGER IF NOT EXISTS revocations_append_only_update BEFORE UPDATE ON revocations
BEGIN SELECT RAISE(ABORT, 'a revocation is never edited or deleted'); END;
CREATE TRIGGER IF NOT EXISTS revocations_append_only_delete BEFORE DELETE ON revocations
BEGIN SELECT RAISE(ABORT, 'a revocation is never edited or deleted'); END;
CREATE TRIGGER IF NOT EXISTS enforcement_reports_append_only_update BEFORE UPDATE ON enforcement_reports
BEGIN SELECT RAISE(ABORT, 'an agent report is never edited or deleted'); END;
CREATE TRIGGER IF NOT EXISTS enforcement_reports_append_only_delete BEFORE DELETE ON enforcement_reports
BEGIN SELECT RAISE(ABORT, 'an agent report is never edited or deleted'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_append_only_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_append_only_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS access_requests_decided_once BEFORE UPDATE ON access_requests
WHEN OLD.status <> 'pending'
BEGIN SELECT RAISE(ABORT, 'an access request is decided once and never changed'); END;
CREATE TRIGGER IF NOT EXISTS access_requests_never_deleted BEFORE DELETE ON access_requests
BEGIN SELECT RAISE(ABORT, 'access requests are never deleted'); END;
`

// Store wraps a SQLite database.
type Store struct {
	db   *sql.DB
	path string
	// auditSign signs audit events; nil until SetAuditSigner.
	auditSign func([]byte) []byte
}

// Open opens (creating if needed) the database at path and applies the schema.
func Open(path string) (*Store, error) {
	// Transactions take the write lock when they begin: a command run on the
	// server while the controller is running then waits its turn instead of
	// failing half way, and the audit chain never forks.
	dsn := "file:" + path + "?_txlock=immediate&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: serialise writers, keeps transactions simple
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if _, err := db.Exec(auditSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	if _, err := db.Exec(schemaAfterMigrate + removeSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return &Store{db: db, path: path}, nil
}

// migrate adds columns introduced after a database was created.
func migrate(db *sql.DB) error {
	want := map[string][]string{
		"devices":  {"tunnel_ip TEXT", "retired_at TEXT", "retired_by TEXT REFERENCES users(id)", "retire_reason TEXT NOT NULL DEFAULT ''"},
		"agents":   {"wg_public_key TEXT NOT NULL DEFAULT ''", "wg_endpoint TEXT NOT NULL DEFAULT ''", "removed_at TEXT"},
		"services": {"removed_at TEXT"},
	}
	for table, cols := range want {
		have := map[string]bool{}
		rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				rows.Close()
				return err
			}
			have[n] = true
		}
		rows.Close()
		for _, c := range cols {
			if name := strings.Fields(c)[0]; !have[name] {
				if _, err := db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + c); err != nil {
					return fmt.Errorf("add %s.%s: %w", table, name, err)
				}
			}
		}
	}
	// open_grants lists the grants that agents still have to hear about, so a
	// sync does not read every grant ever given. A database without it gets
	// every grant; the first syncs take out the finished ones.
	var have bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='open_grants')`).Scan(&have); err != nil || have {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`CREATE TABLE open_grants (grant_id TEXT PRIMARY KEY REFERENCES grants(id)) WITHOUT ROWID;
		INSERT INTO open_grants SELECT id FROM grants`); err != nil {
		return fmt.Errorf("add open_grants: %w", err)
	}
	return tx.Commit()
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// NewID returns a short random identifier with the given prefix.
func NewID(prefix string) string {
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// ErrNotFound is returned when a lookup finds no row.
var ErrNotFound = errors.New("store: not found")

// ts is how every time is stored: UTC, as text.
func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// parseTS reads a stored time. One that cannot be read becomes year 1, which is
// in the past for every deadline (fail closed). It must not stop the program: a
// bad row in an append-only table would then break it for good.
func parseTS(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// nullTS is nil for a time that is not there.
func nullTS(ns sql.NullString) *time.Time {
	if !ns.Valid {
		return nil
	}
	t := parseTS(ns.String)
	return &t
}

// ---- settings -------------------------------------------------------------

// GetSetting returns a setting value or ErrNotFound.
func (s *Store) GetSetting(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return v, err
}

// PutSetting stores a setting value.
func (s *Store) PutSetting(ctx context.Context, key string, v []byte) error {
	return putSetting(ctx, s.db, key, v)
}

// putSetting stores a value under key, in place of the one before.
func putSetting(ctx context.Context, x execer, key string, v []byte) error {
	_, err := x.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, v)
	return err
}

// SettingKey returns the key that starts with prefix and holds v, or
// ErrNotFound.
func (s *Store) SettingKey(ctx context.Context, prefix string, v []byte) (string, error) {
	var key string
	err := s.db.QueryRowContext(ctx, `SELECT key FROM settings WHERE substr(key,1,?)=? AND value=?`, len(prefix), prefix, v).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return key, err
}

// DeleteSetting removes a setting; a missing one is not an error.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, key)
	return err
}

// ---- directory: users, devices, services, agents ---------------------------

type User struct {
	ID, Email, Name, Role string
	CreatedAt             time.Time
}

type Device struct {
	ID, UserID, Name, WGPublicKey string
	CreatedAt                     time.Time
	// TunnelIP is the device's address inside the WireGuard network,
	// assigned by the controller. Empty only for rows created before
	// addresses were assigned (the controller backfills them on start).
	TunnelIP string
	// RetiredAt is set when the device was retired (lost, replaced). A
	// retired device gets no new grants; its address is never reused.
	RetiredAt    *time.Time
	RetiredBy    string
	RetireReason string
}

const deviceSelect = `SELECT id,user_id,name,wg_public_key,created_at,tunnel_ip,retired_at,retired_by,retire_reason FROM devices`

// scanDevice reads one device from a query's answer.
func scanDevice(sc interface{ Scan(...any) error }) (Device, error) {
	var d Device
	var c string
	var tip, rAt, rBy sql.NullString
	if err := sc.Scan(&d.ID, &d.UserID, &d.Name, &d.WGPublicKey, &c, &tip, &rAt, &rBy, &d.RetireReason); err != nil {
		return d, err
	}
	d.CreatedAt, d.TunnelIP, d.RetiredAt, d.RetiredBy = parseTS(c), tip.String, nullTS(rAt), rBy.String
	return d, nil
}

type Service struct {
	ID, Name, Address string
	// MaxOffline > 0 puts the service in strict mode: an agent stops
	// allowing access once it has had no successful controller contact for
	// this long. 0 means best effort (keep enforcing local grants until
	// they expire).
	MaxOffline time.Duration
	CreatedAt  time.Time
	RemovedAt  *time.Time `json:",omitempty"`
}

type Agent struct {
	ID, Name, Backend string
	LastSeenAt        *time.Time
	CreatedAt         time.Time
	ServiceIDs        []string
	// WGPublicKey and WGEndpoint (host:port) are how devices reach this
	// gateway's WireGuard interface. An administrator sets them; both are empty
	// until then.
	WGPublicKey, WGEndpoint string
	RemovedAt               *time.Time `json:",omitempty"`
}

// InsertUser stores a new person.
func (s *Store) InsertUser(ctx context.Context, u User) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO users(id,email,name,role,created_at) VALUES(?,?,?,?,?)`,
		u.ID, u.Email, u.Name, u.Role, ts(u.CreatedAt))
	return err
}

// GetUser returns a person by ID.
func (s *Store) GetUser(ctx context.Context, id string) (User, error) {
	var u User
	var c string
	err := s.db.QueryRowContext(ctx, `SELECT id,email,name,role,created_at FROM users WHERE id=?`, id).
		Scan(&u.ID, &u.Email, &u.Name, &u.Role, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return u, fmt.Errorf("user %s: %w", id, ErrNotFound)
	}
	u.CreatedAt = parseTS(c)
	return u, err
}

// InsertDevice inserts a device row. Prefer Tx.InsertDevice, which the
// controller uses to allocate the tunnel address in the same transaction.
func (s *Store) InsertDevice(ctx context.Context, d Device) error {
	return insertDevice(ctx, s.db, d)
}

// insertDevice stores a new device, inside a transaction or not.
func insertDevice(ctx context.Context, x execer, d Device) error {
	_, err := x.ExecContext(ctx, `INSERT INTO devices(id,user_id,name,wg_public_key,created_at,tunnel_ip) VALUES(?,?,?,?,?,?)`,
		d.ID, d.UserID, d.Name, d.WGPublicKey, ts(d.CreatedAt), nullStr(d.TunnelIP))
	return err
}

// InsertDevice stores a new device as part of a transaction.
func (t *Tx) InsertDevice(ctx context.Context, d Device) error { return insertDevice(ctx, t.tx, d) }

// AssignedTunnelIPs returns every tunnel address ever assigned, including
// those of retired devices (rows are never deleted).
func (t *Tx) AssignedTunnelIPs(ctx context.Context) ([]string, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT tunnel_ip FROM devices WHERE tunnel_ip IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DevicesWithoutTunnelIP lists devices created before addresses were assigned.
func (t *Tx) DevicesWithoutTunnelIP(ctx context.Context) ([]string, error) {
	rows, err := t.tx.QueryContext(ctx, `SELECT id FROM devices WHERE tunnel_ip IS NULL ORDER BY created_at,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetTunnelIP assigns an address to a device that has none. The schema
// refuses to change an address once set.
func (t *Tx) SetTunnelIP(ctx context.Context, deviceID, addr string) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE devices SET tunnel_ip=? WHERE id=?`, addr, deviceID)
	return err
}

// MayGrant reports, inside the transaction that writes a grant, whether the
// device and the service are still in use and the administrator still is one.
func (t *Tx) MayGrant(ctx context.Context, deviceID, serviceID, adminID string) (deviceOK, serviceOK, adminOK bool, err error) {
	err = t.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM devices WHERE id=? AND retired_at IS NULL), EXISTS(SELECT 1 FROM services WHERE id=? AND removed_at IS NULL), EXISTS(SELECT 1 FROM users WHERE id=? AND role='admin')`,
		deviceID, serviceID, adminID).Scan(&deviceOK, &serviceOK, &adminOK)
	return deviceOK, serviceOK, adminOK, err
}

// RetireDevice marks a device retired. Its row and address stay.
func (t *Tx) RetireDevice(ctx context.Context, deviceID, by, reason string, at time.Time) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE devices SET retired_at=?, retired_by=?, retire_reason=? WHERE id=? AND retired_at IS NULL`,
		ts(at), by, reason, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("device %s: %w (or already retired)", deviceID, ErrNotFound)
	}
	return nil
}

// DeleteDeviceRow exists only so tests can prove the schema refuses it.
func (s *Store) DeleteDeviceRow(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id=?`, id)
	return err
}

// GetDevice returns a device by ID, also a retired one.
func (s *Store) GetDevice(ctx context.Context, id string) (Device, error) {
	d, err := scanDevice(s.db.QueryRowContext(ctx, deviceSelect+` WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, fmt.Errorf("device %s: %w", id, ErrNotFound)
	}
	return d, err
}

// InsertService stores a new service.
func (s *Store) InsertService(ctx context.Context, sv Service) error {
	return insertService(ctx, s.db, sv)
}

// InsertServiceFor adds a service and puts it behind an existing agent.
func (t *Tx) InsertServiceFor(ctx context.Context, sv Service, agentID string) error {
	if err := insertService(ctx, t.tx, sv); err != nil {
		return err
	}
	_, err := t.tx.ExecContext(ctx, `INSERT INTO agent_services(agent_id,service_id) VALUES(?,?)`, agentID, sv.ID)
	return err
}

// insertService stores a new service, inside a transaction or not.
func insertService(ctx context.Context, x execer, sv Service) error {
	_, err := x.ExecContext(ctx, `INSERT INTO services(id,name,address,max_offline_ns,created_at) VALUES(?,?,?,?,?)`,
		sv.ID, sv.Name, sv.Address, int64(sv.MaxOffline), ts(sv.CreatedAt))
	return err
}

// durScan scans an INTEGER nanosecond column into a time.Duration.
type durScan time.Duration

// Scan reads a length of time that was stored as a number.
func (d *durScan) Scan(v any) error {
	n, ok := v.(int64)
	if !ok {
		return fmt.Errorf("store: duration column has type %T", v)
	}
	*d = durScan(n)
	return nil
}

// SetServiceMaxOffline updates a service's strict-mode bound.
func (t *Tx) SetServiceMaxOffline(ctx context.Context, id string, d time.Duration) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE services SET max_offline_ns=? WHERE id=?`, int64(d), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("service %s: %w", id, ErrNotFound)
	}
	return nil
}

// GetService returns a service by ID, also a removed one.
func (s *Store) GetService(ctx context.Context, id string) (Service, error) {
	var sv Service
	var c string
	var removed sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id,name,address,max_offline_ns,created_at,removed_at FROM services WHERE id=?`, id).
		Scan(&sv.ID, &sv.Name, &sv.Address, (*durScan)(&sv.MaxOffline), &c, &removed)
	if errors.Is(err, sql.ErrNoRows) {
		return sv, fmt.Errorf("service %s: %w", id, ErrNotFound)
	}
	sv.CreatedAt, sv.RemovedAt = parseTS(c), nullTS(removed)
	return sv, err
}

// InsertAgent stores a new gateway and the services behind it.
func (s *Store) InsertAgent(ctx context.Context, a Agent) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := (&Tx{tx: tx, s: s}).InsertAgent(ctx, a); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertAgent inserts an agent and the services it fronts.
func (t *Tx) InsertAgent(ctx context.Context, a Agent) error {
	if _, err := t.tx.ExecContext(ctx, `INSERT INTO agents(id,name,backend,created_at) VALUES(?,?,?,?)`,
		a.ID, a.Name, a.Backend, ts(a.CreatedAt)); err != nil {
		return err
	}
	for _, sid := range a.ServiceIDs {
		if _, err := t.tx.ExecContext(ctx, `INSERT INTO agent_services(agent_id,service_id) VALUES(?,?)`, a.ID, sid); err != nil {
			return err
		}
	}
	return nil
}

// GetAgent returns a gateway and the IDs of its services.
func (s *Store) GetAgent(ctx context.Context, id string) (Agent, error) {
	var a Agent
	var c string
	var seen, removed sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT id,name,backend,last_seen_at,created_at,wg_public_key,wg_endpoint,removed_at FROM agents WHERE id=?`, id).
		Scan(&a.ID, &a.Name, &a.Backend, &seen, &c, &a.WGPublicKey, &a.WGEndpoint, &removed)
	if errors.Is(err, sql.ErrNoRows) {
		return a, fmt.Errorf("agent %s: %w", id, ErrNotFound)
	}
	if err != nil {
		return a, err
	}
	a.CreatedAt = parseTS(c)
	a.LastSeenAt, a.RemovedAt = nullTS(seen), nullTS(removed)
	rows, err := s.db.QueryContext(ctx, `SELECT service_id FROM agent_services WHERE agent_id=? ORDER BY service_id`, id)
	if err != nil {
		return a, err
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return a, err
		}
		a.ServiceIDs = append(a.ServiceIDs, sid)
	}
	return a, rows.Err()
}

// SetAgentWireGuard stores how devices reach the agent's WireGuard interface.
func (t *Tx) SetAgentWireGuard(ctx context.Context, id, publicKey, endpoint string) error {
	_, err := t.tx.ExecContext(ctx, `UPDATE agents SET wg_public_key=?, wg_endpoint=? WHERE id=?`, publicKey, endpoint, id)
	return err
}

// AgentForService returns the agent that enforces serviceID, if any.
func (s *Store) AgentForService(ctx context.Context, serviceID string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT agent_id FROM agent_services WHERE service_id=? LIMIT 1`, serviceID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// LastReportSeq returns the highest stored report sequence number for an
// agent, or 0.
func (s *Store) LastReportSeq(ctx context.Context, agentID string) (int64, error) {
	var n sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(seq) FROM enforcement_reports WHERE agent_id=?`, agentID).Scan(&n)
	return n.Int64, err
}

// TouchAgent notes that a gateway was just in contact.
func (s *Store) TouchAgent(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE agents SET last_seen_at=? WHERE id=?`, ts(at), id)
	return err
}

// UserByEmail looks up a user by email, in any letter case: Mona@example.com and
// mona@example.com are one person. Identity providers and people write them
// differently. Should an older database hold both, the exact one wins.
func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	var u User
	var c string
	err := s.db.QueryRowContext(ctx, `SELECT id,email,name,role,created_at FROM users WHERE lower(email)=lower(?) ORDER BY email=? DESC, created_at LIMIT 1`, email, email).
		Scan(&u.ID, &u.Email, &u.Name, &u.Role, &c)
	if errors.Is(err, sql.ErrNoRows) {
		return u, fmt.Errorf("user %s: %w", email, ErrNotFound)
	}
	u.CreatedAt = parseTS(c)
	return u, err
}

// Directory lists users, devices, services and agents (for the console).
func (s *Store) Directory(ctx context.Context) (users []User, devices []Device, services []Service, agents []Agent, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,email,name,role,created_at FROM users ORDER BY created_at,id`)
	if err != nil {
		return
	}
	for rows.Next() {
		var u User
		var c string
		if err = rows.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &c); err != nil {
			rows.Close()
			return
		}
		u.CreatedAt = parseTS(c)
		users = append(users, u)
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, deviceSelect+` ORDER BY created_at,id`)
	if err != nil {
		return
	}
	for rows.Next() {
		var d Device
		if d, err = scanDevice(rows); err != nil {
			rows.Close()
			return
		}
		devices = append(devices, d)
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT id,name,address,max_offline_ns,created_at FROM services WHERE removed_at IS NULL ORDER BY created_at,id`)
	if err != nil {
		return
	}
	for rows.Next() {
		var sv Service
		var c string
		if err = rows.Scan(&sv.ID, &sv.Name, &sv.Address, (*durScan)(&sv.MaxOffline), &c); err != nil {
			rows.Close()
			return
		}
		sv.CreatedAt = parseTS(c)
		services = append(services, sv)
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT id FROM agents WHERE removed_at IS NULL ORDER BY created_at,id`)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		var a Agent
		if a, err = s.GetAgent(ctx, id); err != nil {
			return
		}
		agents = append(agents, a)
	}
	return
}

// DeviceByKey looks up a device by its WireGuard public key.
func (s *Store) DeviceByKey(ctx context.Context, key string) (Device, error) {
	d, err := scanDevice(s.db.QueryRowContext(ctx, deviceSelect+` WHERE wg_public_key=?`, key))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// RecordDelivery notes that the controller sent a grant or revocation to an
// agent. It returns true the first time only. This is a controller-side fact
// ("we sent it"), not confirmation that the agent applied it.
func (s *Store) RecordDelivery(ctx context.Context, grantID, agentID, kind string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO deliveries(grant_id,agent_id,kind,first_sent_at) VALUES(?,?,?,?)
		ON CONFLICT DO NOTHING`, grantID, agentID, kind, ts(at))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// FirstDelivery returns when a grant or revocation was first sent, if ever.
func (s *Store) FirstDelivery(ctx context.Context, grantID, kind string) (*time.Time, error) {
	var at sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT MIN(first_sent_at) FROM deliveries WHERE grant_id=? AND kind=?`, grantID, kind).Scan(&at)
	if err != nil {
		return nil, err
	}
	return nullTS(at), nil
}

// ---- grants and revocations ------------------------------------------------

type Grant struct {
	ID, UserID, DeviceID, ServiceID, GrantedBy, Reason string
	IssuedAt, ExpiresAt                                time.Time
	MaxOffline                                         time.Duration // strict-mode bound copied from the service at issue
	Signature                                          string
	Revocation                                         *Revocation
}

type Revocation struct {
	GrantID, RevokedBy, Reason string
	RevokedAt                  time.Time
}

const grantSelect = `SELECT g.id,g.user_id,g.device_id,g.service_id,g.granted_by,g.reason,g.issued_at,g.expires_at,g.max_offline_ns,g.signature,
	r.revoked_by,r.reason,r.revoked_at
	FROM grants g LEFT JOIN revocations r ON r.grant_id=g.id`

// scanGrant reads one grant and its revocation from a query's answer.
func scanGrant(sc interface{ Scan(...any) error }) (Grant, error) {
	var g Grant
	var issued, expires string
	var rBy, rReason, rAt sql.NullString
	if err := sc.Scan(&g.ID, &g.UserID, &g.DeviceID, &g.ServiceID, &g.GrantedBy, &g.Reason, &issued, &expires, (*durScan)(&g.MaxOffline), &g.Signature,
		&rBy, &rReason, &rAt); err != nil {
		return g, err
	}
	g.IssuedAt, g.ExpiresAt = parseTS(issued), parseTS(expires)
	if rAt.Valid {
		g.Revocation = &Revocation{GrantID: g.ID, RevokedBy: rBy.String, Reason: rReason.String, RevokedAt: parseTS(rAt.String)}
	}
	return g, nil
}

// GetGrant returns a grant by ID.
func (s *Store) GetGrant(ctx context.Context, id string) (Grant, error) {
	g, err := scanGrant(s.db.QueryRowContext(ctx, grantSelect+` WHERE g.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return g, fmt.Errorf("grant %s: %w", id, ErrNotFound)
	}
	return g, err
}

// ListGrants returns grants, optionally restricted to the given service IDs.
func (s *Store) ListGrants(ctx context.Context, serviceIDs ...string) ([]Grant, error) {
	if len(serviceIDs) == 0 {
		return s.queryGrants(ctx, ``)
	}
	in, args := inList(serviceIDs)
	return s.queryGrants(ctx, ` WHERE g.service_id IN `+in, args...)
}

// OpenGrants returns the grants on these services that an agent still has to
// hear about: active ones, and ended ones whose end is not confirmed.
func (s *Store) OpenGrants(ctx context.Context, serviceIDs ...string) ([]Grant, error) {
	if len(serviceIDs) == 0 {
		return nil, nil
	}
	in, args := inList(serviceIDs)
	return s.queryGrants(ctx, ` WHERE g.id IN (SELECT grant_id FROM open_grants) AND g.service_id IN `+in, args...)
}

// CloseGrant takes a finished grant off the open list. It says nothing about
// the grant itself, whose rows never change.
func (s *Store) CloseGrant(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM open_grants WHERE grant_id=?`, id)
	return err
}

// RecentGrants returns every open grant and the newest n others, and how many
// grants there are in total.
func (s *Store) RecentGrants(ctx context.Context, n int) (gs []Grant, total int, err error) {
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM grants`).Scan(&total); err != nil {
		return nil, 0, err
	}
	gs, err = s.queryGrants(ctx, ` WHERE g.id IN (SELECT grant_id FROM open_grants) OR g.id IN (SELECT id FROM grants ORDER BY rowid DESC LIMIT ?)`, n)
	return gs, total, err
}

// inList makes the "(?,?,?)" of a query and its values.
func inList(ids []string) (string, []any) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	return `(?` + strings.Repeat(",?", len(ids)-1) + `)`, args
}

// GrantsOnDevice returns every grant of a device.
func (t *Tx) GrantsOnDevice(ctx context.Context, deviceID string) ([]Grant, error) {
	return queryGrants(ctx, t.tx, ` WHERE g.device_id=?`, deviceID)
}

// queryGrants returns the grants that fit where.
func (s *Store) queryGrants(ctx context.Context, where string, args ...any) ([]Grant, error) {
	return queryGrants(ctx, s.db, where, args...)
}

type queryer interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
}

// queryGrants returns grants in the order they were given (the row order:
// grants are never deleted).
func queryGrants(ctx context.Context, x queryer, where string, args ...any) ([]Grant, error) {
	rows, err := x.QueryContext(ctx, grantSelect+where+` ORDER BY g.rowid`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ---- access requests --------------------------------------------------------

type AccessRequest struct {
	ID, RequesterID, DeviceID, ServiceID string
	Duration                             time.Duration
	Reason, Status                       string
	CreatedAt                            time.Time
	DecidedBy                            string
	DecidedAt                            *time.Time
	DecisionReason                       string
	GrantID                              string
}

// InsertRequest stores a new access request.
func (t *Tx) InsertRequest(ctx context.Context, r AccessRequest) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO access_requests(id,requester_id,device_id,service_id,duration_ns,reason,status,created_at)
		VALUES(?,?,?,?,?,?,?,?)`, r.ID, r.RequesterID, r.DeviceID, r.ServiceID, int64(r.Duration), r.Reason, r.Status, ts(r.CreatedAt))
	return err
}

// WaitingRequests counts a person's requests made after since that nobody has
// decided.
func (t *Tx) WaitingRequests(ctx context.Context, requesterID string, since time.Time) (n int, err error) {
	err = t.tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE requester_id=? AND status='pending' AND julianday(created_at)>julianday(?)`,
		requesterID, ts(since)).Scan(&n)
	return n, err
}

// DecideRequest moves a pending request to approved/denied. It fails if the
// request is no longer pending (so two admins cannot both decide it).
func (t *Tx) DecideRequest(ctx context.Context, id, status, by, reason, grantID string, at time.Time) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE access_requests SET status=?, decided_by=?, decided_at=?, decision_reason=?, grant_id=?
		WHERE id=? AND status='pending'`, status, by, ts(at), reason, nullStr(grantID), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrNotPending
	}
	return nil
}

// ErrStillInUse is returned when removing a gateway that still has services.
var ErrStillInUse = errors.New("store: still in use")

// ErrNotPending is returned when deciding a request that was already decided.
var ErrNotPending = errors.New("store: access request is not pending")

const requestSelect = `SELECT id,requester_id,device_id,service_id,duration_ns,reason,status,created_at,COALESCE(decided_by,''),decided_at,decision_reason,COALESCE(grant_id,'') FROM access_requests`

// scanRequest reads one access request from a query's answer.
func scanRequest(sc interface{ Scan(...any) error }) (AccessRequest, error) {
	var r AccessRequest
	var dur int64
	var created string
	var decided sql.NullString
	err := sc.Scan(&r.ID, &r.RequesterID, &r.DeviceID, &r.ServiceID, &dur, &r.Reason, &r.Status, &created, &r.DecidedBy, &decided, &r.DecisionReason, &r.GrantID)
	if err != nil {
		return r, err
	}
	r.Duration, r.CreatedAt, r.DecidedAt = time.Duration(dur), parseTS(created), nullTS(decided)
	return r, nil
}

// GetRequest returns an access request by ID.
func (s *Store) GetRequest(ctx context.Context, id string) (AccessRequest, error) {
	r, err := scanRequest(s.db.QueryRowContext(ctx, requestSelect+` WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("access request %s: %w", id, ErrNotFound)
	}
	return r, err
}

// ListRequests returns all access requests, newest first.
func (s *Store) ListRequests(ctx context.Context) ([]AccessRequest, error) {
	rows, err := s.db.QueryContext(ctx, requestSelect+` ORDER BY rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessRequest
	for rows.Next() {
		r, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---- enforcement reports (agent-confirmed facts) ---------------------------

type EnforcementReport struct {
	AgentID        string
	Seq            int64
	Kind           string
	GrantID        string
	DeviceKey      string
	ServiceID      string
	Allowed        *bool
	AgentTime      time.Time
	AgentMonotonic time.Duration
	Detail         string
	Simulated      bool
	ReceivedAt     time.Time
}

// InsertReport stores an agent report. It returns inserted=false if a report
// with the same (agent, seq) was already stored, making re-delivery harmless.
func (s *Store) InsertReport(ctx context.Context, r EnforcementReport, audit AuditEvent) (inserted bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var allowed any
	if r.Allowed != nil {
		allowed = boolInt(*r.Allowed)
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO enforcement_reports(agent_id,seq,kind,grant_id,device_key,service_id,allowed,agent_time,agent_monotonic_ns,detail,simulated,received_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(agent_id,seq) DO NOTHING`,
		r.AgentID, r.Seq, r.Kind, nullStr(r.GrantID), nullStr(r.DeviceKey), nullStr(r.ServiceID), allowed,
		ts(r.AgentTime), int64(r.AgentMonotonic), r.Detail, boolInt(r.Simulated), ts(r.ReceivedAt))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	if err := s.insertAudit(ctx, tx, audit); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// ReportsForGrant returns the reports about a grant from the agent that fronts
// its service, oldest first. Reports from any other agent are ignored, even if
// an older database holds some.
func (s *Store) ReportsForGrant(ctx context.Context, grantID string) ([]EnforcementReport, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT agent_id,seq,kind,COALESCE(grant_id,''),COALESCE(device_key,''),COALESCE(service_id,''),allowed,
		agent_time,agent_monotonic_ns,detail,simulated,received_at FROM enforcement_reports WHERE grant_id=?
		AND agent_id IN (SELECT agent_id FROM agent_services WHERE service_id=(SELECT service_id FROM grants WHERE id=?))
		ORDER BY agent_id, seq`, grantID, grantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnforcementReport
	for rows.Next() {
		var r EnforcementReport
		var allowed sql.NullInt64
		var at, recv string
		var mono int64
		var sim int
		if err := rows.Scan(&r.AgentID, &r.Seq, &r.Kind, &r.GrantID, &r.DeviceKey, &r.ServiceID, &allowed, &at, &mono, &r.Detail, &sim, &recv); err != nil {
			return nil, err
		}
		if allowed.Valid {
			b := allowed.Int64 == 1
			r.Allowed = &b
		}
		r.AgentTime, r.ReceivedAt, r.AgentMonotonic, r.Simulated = parseTS(at), parseTS(recv), time.Duration(mono), sim == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// LastReportSimulated tells whether the agent's newest report came from a
// simulated data plane; nil when the agent has not reported anything yet.
func (s *Store) LastReportSimulated(ctx context.Context, agentID string) (*bool, error) {
	var sim bool
	err := s.db.QueryRowContext(ctx, `SELECT simulated FROM enforcement_reports WHERE agent_id=? ORDER BY seq DESC LIMIT 1`, agentID).Scan(&sim)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &sim, err
}

// Problem is something a gateway said went wrong on it.
type Problem struct {
	At     time.Time `json:"at"`
	Detail string    `json:"detail"`
}

// LastProblem returns the agent's newest problem report received after since,
// or nil.
func (s *Store) LastProblem(ctx context.Context, agentID string, since time.Time) (*Problem, error) {
	var p Problem
	var at string
	err := s.db.QueryRowContext(ctx, `SELECT received_at,detail FROM enforcement_reports WHERE agent_id=? AND kind='problem' ORDER BY seq DESC LIMIT 1`, agentID).Scan(&at, &p.Detail)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.At = parseTS(at); !p.At.After(since) {
		return nil, nil
	}
	return &p, nil
}

// ---- audit ----------------------------------------------------------------

type AuditEvent struct {
	ID         int64
	RecordedAt time.Time // controller clock when the event was written
	Source     string    // "controller" or "agent"
	Actor      string
	Kind       string
	GrantID    string
	AgentID    string
	AgentTime  *time.Time // agent clock, only for source=agent
	AgentSeq   *int64
	Simulated  bool
	Message    string
}

type execer interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
}

// insertAudit writes one line of the log and links it into the signed
// chain.
func (s *Store) insertAudit(ctx context.Context, tx *sql.Tx, e AuditEvent) error {
	var at any
	if e.AgentTime != nil {
		at = ts(*e.AgentTime)
	}
	var seq any
	if e.AgentSeq != nil {
		seq = *e.AgentSeq
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO audit_events(recorded_at,source,actor,kind,grant_id,agent_id,agent_time,agent_seq,simulated,message)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, ts(e.RecordedAt), e.Source, e.Actor, e.Kind, nullStr(e.GrantID), nullStr(e.AgentID), at, seq, boolInt(e.Simulated), e.Message)
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	return s.chain(ctx, tx, id)
}

// AppendAudit records a controller audit event.
func (s *Store) AppendAudit(ctx context.Context, e AuditEvent) error {
	return s.InTx(ctx, func(tx *Tx) error { return tx.AppendAudit(ctx, e) })
}

// InTx runs fn inside a transaction; fn receives a Store bound to it.
func (s *Store) InTx(ctx context.Context, fn func(tx *Tx) error) error {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer t.Rollback()
	if err := fn(&Tx{tx: t, s: s}); err != nil {
		return err
	}
	return t.Commit()
}

// Tx exposes the writes the controller needs to make atomically with an
// audit record.
type Tx struct {
	tx *sql.Tx
	s  *Store
}

// InsertGrant stores a new grant. Nothing can edit or delete it afterwards.
func (t *Tx) InsertGrant(ctx context.Context, g Grant) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO grants(id,user_id,device_id,service_id,granted_by,reason,issued_at,expires_at,max_offline_ns,signature)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, g.ID, g.UserID, g.DeviceID, g.ServiceID, g.GrantedBy, g.Reason, ts(g.IssuedAt), ts(g.ExpiresAt), int64(g.MaxOffline), g.Signature)
	return err
}

// InsertRevocation stores that a grant was taken back. It is a row of its
// own; the grant stays as it was.
func (t *Tx) InsertRevocation(ctx context.Context, r Revocation) error {
	_, err := t.tx.ExecContext(ctx, `INSERT INTO revocations(grant_id,revoked_by,reason,revoked_at) VALUES(?,?,?,?)`,
		r.GrantID, r.RevokedBy, r.Reason, ts(r.RevokedAt))
	return err
}

// AppendAudit writes one line of the log as part of a transaction.
func (t *Tx) AppendAudit(ctx context.Context, e AuditEvent) error {
	return t.s.insertAudit(ctx, t.tx, e)
}

// AuditFilter narrows ListAudit.
type AuditFilter struct {
	GrantIDs []string
	Source   string
	AfterID  int64  // only events with id > AfterID
	Text     string // only events that contain this, in any letter case
	Newest   int    // only the newest N of them; 0 = all
}

// LastAuditID returns the highest audit event id (0 if none).
func (s *Store) LastAuditID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(id) FROM audit_events`).Scan(&id)
	return id.Int64, err
}

// ListAudit returns audit events in insertion order.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	q := `SELECT id,recorded_at,source,actor,kind,COALESCE(grant_id,''),COALESCE(agent_id,''),agent_time,agent_seq,simulated,message FROM audit_events WHERE 1=1`
	var args []any
	if len(f.GrantIDs) > 0 {
		q += ` AND grant_id IN (?` + strings.Repeat(",?", len(f.GrantIDs)-1) + `)`
		for _, id := range f.GrantIDs {
			args = append(args, id)
		}
	}
	if f.AfterID > 0 {
		q += ` AND id > ?`
		args = append(args, f.AfterID)
	}
	if f.Source != "" {
		q += ` AND source=?`
		args = append(args, f.Source)
	}
	if f.Text != "" {
		q += ` AND (instr(lower(message),lower(?1))>0 OR instr(lower(actor),lower(?1))>0 OR instr(replace(kind,'_',' '),replace(lower(?1),'_',' '))>0 OR grant_id=?1)`
		q = strings.ReplaceAll(q, "?1", "?")
		args = append(args, f.Text, f.Text, f.Text, f.Text)
	}
	if f.Newest > 0 {
		q = `SELECT * FROM (` + q + ` ORDER BY id DESC LIMIT ?) ORDER BY 1`
		args = append(args, f.Newest)
	} else {
		q += ` ORDER BY id`
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		var rec string
		var at sql.NullString
		var seq sql.NullInt64
		var sim int
		if err := rows.Scan(&e.ID, &rec, &e.Source, &e.Actor, &e.Kind, &e.GrantID, &e.AgentID, &at, &seq, &sim, &e.Message); err != nil {
			return nil, err
		}
		e.RecordedAt = parseTS(rec)
		e.AgentTime = nullTS(at)
		if seq.Valid {
			v := seq.Int64
			e.AgentSeq = &v
		}
		e.Simulated = sim == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// Unprintable reports characters that people do not type but that can rewrite
// what a terminal or a page shows: control characters, and the ones that force
// the direction of the text after them.
func Unprintable(r rune) bool { return unicode.IsControl(r) || r == '\u202d' || r == '\u202e' }

// nullStr stores an empty text as "nothing".
func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// boolInt is how SQLite stores yes and no.
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

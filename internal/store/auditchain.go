package store

// The signed chain over the activity log.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The audit chain makes edits to the audit log visible.
//
// Every audit event gets a row in audit_chain: a SHA-256 hash over the event
// and the hash before it, signed with the controller's signing key. The key is
// in its own file, so somebody who can write the database but not read that
// file cannot change, insert or remove an event without VerifyAudit noticing.
//
// Cutting off the newest events leaves a shorter chain that is still valid. To
// notice that, keep the head that VerifyAudit returns somewhere else and
// compare it later (AuditHead). Somebody who has the signing key can rewrite
// everything; only a head kept elsewhere shows that.

const auditSchema = `
CREATE TABLE IF NOT EXISTS audit_chain (
  event_id  INTEGER PRIMARY KEY REFERENCES audit_events(id),
  hash      BLOB NOT NULL,
  signature BLOB NOT NULL
);`

// KindKeyReplaced is the audit event that a new signing key writes first. Its
// message ends with the old public key, which vouches for the older events.
const KindKeyReplaced = "signing_key_replaced"

// KindChainStarted is written when the log is signed for the first time although
// it already holds entries. That is normal once, when a database from before
// the chain is upgraded. It also happens if somebody removes every signature, so
// whoever checks the log must be told about it (ChainStarted).
const KindChainStarted = "audit_chain_started"

// ChainStarted returns the KindChainStarted event, or nil: a log that was signed
// from its first entry has none.
func (s *Store) ChainStarted(ctx context.Context) (*AuditEvent, error) {
	var e AuditEvent
	var at string
	err := s.db.QueryRowContext(ctx, `SELECT id,recorded_at,message FROM audit_events WHERE kind=? AND source='controller' ORDER BY id DESC LIMIT 1`, KindChainStarted).Scan(&e.ID, &at, &e.Message)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	e.RecordedAt = parseTS(at)
	return &e, err
}

// OldKeyMark precedes the old public key (base64) in a KindKeyReplaced message.
const OldKeyMark = "old public key: "

// SetAuditSigner turns the audit chain on for this process. The first call on a
// database without a chain also chains the events that are already there, and
// returns how many. They are vouched for only from this moment on.
func (s *Store) SetAuditSigner(ctx context.Context, sign func([]byte) []byte) (adopted int, err error) {
	s.auditSign = sign
	err = s.InTx(ctx, func(tx *Tx) error {
		var has bool
		if err := tx.tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_chain)`).Scan(&has); err != nil || has {
			return err
		}
		rows, err := tx.tx.QueryContext(ctx, auditRawSelect+` ORDER BY id`)
		if err != nil {
			return err
		}
		type link struct {
			id   int64
			hash []byte
		}
		var links []link
		var prev []byte
		for rows.Next() {
			id, _, _, raw, err := scanAuditRaw(rows)
			if err != nil {
				rows.Close()
				return err
			}
			prev = auditHash(prev, raw)
			links = append(links, link{id, prev})
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, l := range links {
			if err := s.link(ctx, tx.tx, l.id, l.hash); err != nil {
				return err
			}
		}
		adopted = len(links)
		return nil
	})
	return adopted, err
}

const auditRawSelect = `SELECT id,kind,message,recorded_at,source,actor,grant_id,agent_id,agent_time,agent_seq,simulated FROM audit_events`

// scanAuditRaw returns an event's canonical form: a JSON list of its columns
// exactly as stored.
func scanAuditRaw(sc interface{ Scan(...any) error }) (id int64, kind, message string, raw []byte, err error) {
	var rec, source, actor string
	var grant, agent, at *string
	var seq *int64
	var sim int64
	if err = sc.Scan(&id, &kind, &message, &rec, &source, &actor, &grant, &agent, &at, &seq, &sim); err != nil {
		return
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err = enc.Encode([]any{id, rec, source, actor, kind, grant, agent, at, seq, sim, message})
	return id, kind, message, b.Bytes(), err
}

// auditHash is an entry's fingerprint. The one before it goes in, so the
// entries hang together like a chain.
func auditHash(prev, raw []byte) []byte {
	h := sha256.New()
	h.Write([]byte("pacp audit event v1\n"))
	h.Write(prev)
	h.Write(raw)
	return h.Sum(nil)
}

// auditSigned is what the key signs. The words in front keep the signature
// from fitting anything else.
func auditSigned(hash []byte) []byte { return append([]byte("pacp audit head v1\n"), hash...) }

// link stores an entry's fingerprint and its signature.
func (s *Store) link(ctx context.Context, tx *sql.Tx, id int64, hash []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_chain(event_id,hash,signature) VALUES(?,?,?)`, id, hash, s.auditSign(auditSigned(hash)))
	return err
}

// chain links the event just inserted. The transaction already holds the write
// lock (see Open), so no other process can add one in between.
func (s *Store) chain(ctx context.Context, tx *sql.Tx, id int64) error {
	if s.auditSign == nil {
		return nil
	}
	var prev []byte
	err := tx.QueryRowContext(ctx, `SELECT hash FROM audit_chain ORDER BY event_id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	_, _, _, raw, err := scanAuditRaw(tx.QueryRowContext(ctx, auditRawSelect+` WHERE id=?`, id))
	if err != nil {
		return err
	}
	return s.link(ctx, tx, id, auditHash(prev, raw))
}

// AuditHead names the newest event and its hash, as ID:HASH.
type AuditHead struct {
	ID   int64
	Hash []byte
}

// String writes a head the way ParseAuditHead reads it.
func (h AuditHead) String() string { return fmt.Sprintf("%d:%s", h.ID, hex.EncodeToString(h.Hash)) }

// ParseAuditHead reads what AuditHead.String wrote.
func ParseAuditHead(s string) (AuditHead, error) {
	var h AuditHead
	id, hash, ok := strings.Cut(strings.TrimSpace(s), ":")
	if _, err := fmt.Sscanf(id, "%d", &h.ID); err != nil || !ok {
		return h, fmt.Errorf("%q is not an audit head (want ID:HASH as printed by audit-verify)", s)
	}
	b, err := hex.DecodeString(hash)
	if err != nil || len(b) != sha256.Size {
		return h, fmt.Errorf("%q is not an audit head (want ID:HASH as printed by audit-verify)", s)
	}
	h.Hash = b
	return h, nil
}

// ErrAuditBroken: the audit log is not what the controller wrote.
var ErrAuditBroken = errors.New("the audit log was changed outside the program")

// VerifyAudit checks every audit event against the chain. key is the
// controller's current public key. saved, if not nil, is a head returned by an
// earlier call: the log must still contain it. It returns the current head and
// the number of events.
func (s *Store) VerifyAudit(ctx context.Context, key ed25519.PublicKey, saved *AuditHead) (head AuditHead, events int, err error) {
	broken := func(id int64, why string) error { return fmt.Errorf("%w: event %d %s", ErrAuditBroken, id, why) }
	rows, err := s.db.QueryContext(ctx, `SELECT c.hash,c.signature,c.event_id,`+strings.TrimPrefix(auditRawSelect, "SELECT ")+
		` a LEFT JOIN audit_chain c ON c.event_id=a.id ORDER BY a.id`)
	if err != nil {
		return head, 0, err
	}
	defer rows.Close()
	type signed struct {
		id        int64
		hash, sig []byte
		oldKey    string // set on a KindKeyReplaced event
	}
	var list []signed
	savedFound, starts := saved == nil, 0
	for rows.Next() {
		var l signed
		var linked *int64
		id, kind, msg, raw, err := scanAuditRaw(prefixScan{rows, []any{&l.hash, &l.sig, &linked}})
		if err != nil {
			return head, events, err
		}
		if linked == nil {
			return head, events, broken(id, "was not written by the controller (it has no signature)")
		}
		if !bytes.Equal(l.hash, auditHash(head.Hash, raw)) {
			return head, events, broken(id, "does not match its hash: it, or an event before it, was edited, inserted or removed")
		}
		l.id = id
		if kind == KindKeyReplaced {
			_, l.oldKey, _ = strings.Cut(msg, OldKeyMark)
		}
		if kind == KindChainStarted {
			if starts++; starts > 1 {
				return head, events, broken(id, "says that the whole log was signed again: somebody removed the signatures before it")
			}
		}
		list = append(list, l)
		head, events = AuditHead{id, l.hash}, events+1
		if saved != nil && saved.ID == id {
			if !bytes.Equal(saved.Hash, l.hash) {
				return head, events, broken(id, "is not the one that was there when the head was saved")
			}
			savedFound = true
		}
	}
	if err := rows.Err(); err != nil {
		return head, events, err
	}
	var extra int64
	switch err := s.db.QueryRowContext(ctx, `SELECT event_id FROM audit_chain WHERE event_id NOT IN (SELECT id FROM audit_events) LIMIT 1`).Scan(&extra); {
	case err == nil:
		return head, events, broken(extra, "was removed")
	case !errors.Is(err, sql.ErrNoRows):
		return head, events, err
	}
	// Newest first: the current key vouches for the newest events, and the
	// event that announced it names the key before it.
	for i := len(list) - 1; i >= 0; i-- {
		l := list[i]
		if !ed25519.Verify(key, auditSigned(l.hash), l.sig) {
			return head, events, broken(l.id, "is not signed by the controller's key")
		}
		if l.oldKey != "" {
			b, err := base64.StdEncoding.DecodeString(l.oldKey)
			if err != nil || len(b) != ed25519.PublicKeySize {
				return head, events, broken(l.id, "names no valid old key")
			}
			key = b
		}
	}
	if !savedFound {
		return head, events, fmt.Errorf("%w: event %d, which was there when the head was saved, is gone: the newest events were cut off", ErrAuditBroken, saved.ID)
	}
	return head, events, nil
}

// prefixScan scans some leading columns before the ones its caller asks for.
type prefixScan struct {
	rows  *sql.Rows
	first []any
}

// Scan fills the chain's columns and the event's columns in one go.
func (p prefixScan) Scan(dst ...any) error { return p.rows.Scan(append(p.first, dst...)...) }

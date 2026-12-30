package controller

// A new signing key, after the old one may have leaked.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Replacing the signing key.
//
// This is for a key that somebody else may have. The old key must not vouch for
// the new one, since whoever has it could do the same. So nothing is handed
// over automatically: every open grant is revoked, and every gateway needs a
// new file, carried to it by the administrator, before it obeys the controller
// again. Until then a gateway trusts only the old key; its open grants end at
// their own deadlines.

const keySinceSetting = "signing_key_since"

// keyReplacedAt is when the signing key was last replaced; zero if never.
func keyReplacedAt(ctx context.Context, st *store.Store) (time.Time, error) {
	v, err := optionalSetting(ctx, st, keySinceSetting)
	if v == nil || err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, string(v))
}

// ReplaceSigningKey makes a new signing key for the database, whose controller
// must not be running. The grants it revokes are recorded under adminEmail. It
// returns a controller that uses the new key and how many grants it revoked.
func ReplaceSigningKey(ctx context.Context, st *store.Store, clk clock.Clock, cfg Config, adminEmail string) (*Controller, int, error) {
	old, err := New(ctx, st, clk, cfg) // checks the old key, finishes an unfinished move
	if err != nil {
		return nil, 0, err
	}
	admin, err := st.UserByEmail(ctx, adminEmail)
	if err != nil {
		return nil, 0, err
	}
	if admin.Role != "admin" {
		return nil, 0, ErrNotAdmin
	}
	grants, err := st.ListGrants(ctx)
	if err != nil {
		return nil, 0, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, 0, err
	}
	path := cfg.SigningKeyFile
	if path == "" {
		path = SigningKeyFile(st.Path())
	}
	// The new key waits next to the old one until the database names it. A
	// crash before that leaves the old key in place and working; a crash after
	// it is finished by the rename below or, at the next start, by
	// finishKeyReplacement.
	next := path + nextKeySuffix
	if err := os.Remove(next); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	if err := writeSigningKey(next, st.Path(), key); err != nil {
		return nil, 0, err
	}
	now, revoked := old.Now(), 0
	if _, err := st.SetAuditSigner(ctx, func(msg []byte) []byte { return ed25519.Sign(key, msg) }); err != nil {
		return nil, 0, err
	}
	err = st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.PutSetting(ctx, signingPublicSetting, pub); err != nil {
			return err
		}
		if err := tx.PutSetting(ctx, keySinceSetting, []byte(now.Format(time.RFC3339Nano))); err != nil {
			return err
		}
		if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: admin.Email, Kind: store.KindKeyReplaced,
			Message: "the signing key was replaced; every gateway needs a new file. " + store.OldKeyMark + base64.StdEncoding.EncodeToString(old.PublicKey())}); err != nil {
			return err
		}
		for _, g := range grants {
			if g.Revocation != nil || !now.Before(g.ExpiresAt) {
				continue
			}
			if err := tx.InsertRevocation(ctx, store.Revocation{GrantID: g.ID, RevokedBy: admin.ID, Reason: "the signing key was replaced", RevokedAt: now}); err != nil {
				return err
			}
			if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: admin.Email, Kind: "grant_revoked", GrantID: g.ID,
				Message: "grant revoked because the signing key was replaced. Recorded by controller; enforcement removal not yet confirmed"}); err != nil {
				return err
			}
			revoked++
		}
		return nil
	})
	if err != nil {
		return nil, 0, fmt.Errorf("the signing key was not replaced: %w", errors.Join(err, os.Remove(next)))
	}
	c, err := New(ctx, st, clk, cfg)
	return c, revoked, err
}

const nextKeySuffix = ".next"

// finishKeyReplacement puts the new key in place if the database already names
// it, and drops a new key that the database never got to name.
func finishKeyReplacement(path string, pub ed25519.PublicKey) error {
	next := path + nextKeySuffix
	key, err := readSigningKey(next)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if pub != nil && key.Public().(ed25519.PublicKey).Equal(pub) {
		return os.Rename(next, path)
	}
	return os.Remove(next)
}

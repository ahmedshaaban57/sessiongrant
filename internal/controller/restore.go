package controller

// What must happen after a backup was restored.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Restoring from a backup.
//
// A backup is a picture of the past. Everything taken away since then would
// come back: revoked grants, replaced tokens, the sign-in of a person who was
// offboarded. AfterRestore therefore starts from "nobody has access": it
// revokes every grant that has not expired and ends every sign-in. An
// administrator then gives access again, knowing what happened since.
//
// Gateways may also hold grants issued after the backup, which the restored
// database does not know. The new restore ID in the signed snapshots tells each
// gateway to drop everything it holds (agent.startAfterRestore).

const restoreIDSetting = "restore_id"

// restoreID is empty until the first restore.
func (c *Controller) restoreID(ctx context.Context) (string, error) {
	v, err := c.st.GetSetting(ctx, restoreIDSetting)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return string(v), err
}

// RestoreResult says what AfterRestore changed.
type RestoreResult struct {
	Admin   store.User
	Token   string // the administrator's new personal token
	Revoked int
}

// AfterRestore must run once on a restored database before it is used.
// adminEmail is the administrator doing the restore: the revocations are
// recorded under their name, and only they get a new token.
func (c *Controller) AfterRestore(ctx context.Context, adminEmail string, takenAt time.Time) (RestoreResult, error) {
	var res RestoreResult
	admin, err := c.st.UserByEmail(ctx, adminEmail)
	if err != nil {
		return res, err
	}
	if admin.Role != "admin" {
		return res, ErrNotAdmin
	}
	grants, err := c.st.ListGrants(ctx)
	if err != nil {
		return res, err
	}
	tok, sum, err := newToken()
	if err != nil {
		return res, err
	}
	now := c.Now()
	reason := "restored from the backup of " + takenAt.UTC().Format(time.RFC3339) + ": all open access was closed"
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.EndAllSignIns(ctx); err != nil {
			return err
		}
		if err := tx.PutSetting(ctx, "user_token_sha256:"+admin.ID, sum); err != nil {
			return err
		}
		if err := tx.PutSetting(ctx, restoreIDSetting, []byte(store.NewID("rst"))); err != nil {
			return err
		}
		for _, g := range grants {
			if g.Revocation != nil || !now.Before(g.ExpiresAt) {
				continue
			}
			if err := tx.InsertRevocation(ctx, store.Revocation{GrantID: g.ID, RevokedBy: admin.ID, Reason: reason, RevokedAt: now}); err != nil {
				return err
			}
			if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: admin.Email, Kind: "grant_revoked", GrantID: g.ID,
				Message: "grant revoked because the data was " + reason + ". Recorded by controller; enforcement removal not yet confirmed"}); err != nil {
				return err
			}
			res.Revoked++
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: admin.Email, Kind: "restored_from_backup",
			Message: fmt.Sprintf("%s restored the backup of %s: %d open grant(s) revoked, every personal token and session ended. Anything that changed after the backup is not in this log",
				admin.Name, takenAt.UTC().Format(time.RFC3339), res.Revoked)})
	})
	res.Admin, res.Token = admin, tok
	return res, err
}

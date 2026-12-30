package store

// Taking services and gateways out of use in the database.

import (
	"context"
	"fmt"
	"time"
)

// A service or gateway that is taken out of use keeps its row: old grants, the
// log and unconfirmed revocations point at it. Its name is changed, so that the
// name can be used again, and Directory no longer lists it.

// removeSchema: a grant can never be given on a removed service or a retired
// device, also when both happen at the same moment.
const removeSchema = `
CREATE TRIGGER IF NOT EXISTS grants_need_live_targets BEFORE INSERT ON grants
WHEN EXISTS(SELECT 1 FROM services WHERE id=NEW.service_id AND removed_at IS NOT NULL)
  OR EXISTS(SELECT 1 FROM devices WHERE id=NEW.device_id AND retired_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'the service was removed or the device retired'); END;
`

// remove marks a row as removed and frees its name for a new one. The row
// stays, because the history points to it.
func (t *Tx) remove(ctx context.Context, table, id string, at time.Time) error {
	res, err := t.tx.ExecContext(ctx, `UPDATE `+table+` SET removed_at=?, name=name||' (removed '||substr(id,-6)||')' WHERE id=? AND removed_at IS NULL`, ts(at), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("%s %s: %w (or already removed)", table, id, ErrNotFound)
	}
	return nil
}

// RemoveService takes a service out of use. It returns the grants on it that
// are still running and the requests for it that nobody has decided, read in
// the same transaction, so none can slip in between.
func (t *Tx) RemoveService(ctx context.Context, id string, at time.Time) (grants, requests []string, err error) {
	if err := t.remove(ctx, "services", id, at); err != nil {
		return nil, nil, err
	}
	if grants, err = t.ids(ctx, `SELECT id FROM grants WHERE service_id=? AND substr(expires_at,1,19)>=substr(?,1,19) AND id NOT IN (SELECT grant_id FROM revocations) ORDER BY id`, id, ts(at)); err != nil {
		return nil, nil, err
	}
	requests, err = t.ids(ctx, `SELECT id FROM access_requests WHERE service_id=? AND status='pending' ORDER BY id`, id)
	return grants, requests, err
}

// RemoveAgent takes a gateway out of use and ends its token.
func (t *Tx) RemoveAgent(ctx context.Context, id, tokenSetting string, at time.Time) error {
	left, err := t.ids(ctx, `SELECT s.name FROM services s JOIN agent_services a ON a.service_id=s.id WHERE a.agent_id=? AND s.removed_at IS NULL`, id)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("%w: %d", ErrStillInUse, len(left))
	}
	if err := t.remove(ctx, "agents", id, at); err != nil {
		return err
	}
	_, err = t.tx.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, tokenSetting)
	return err
}

// ids runs a query for IDs.
func (t *Tx) ids(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := t.tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

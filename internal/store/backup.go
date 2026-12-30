package store

// A copy of the running database, and checks on it.

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// BackupTo writes a consistent copy of the database to a new file at path. It
// is safe while the controller is running and writing.
func (s *Store) BackupTo(ctx context.Context, path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // VACUUM INTO accepts an empty file
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `VACUUM INTO ?`, path)
	return err
}

// Check runs SQLite's own consistency checks on the whole file.
func (s *Store) Check(ctx context.Context) error {
	var res string
	if err := s.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("database is damaged: %s", res)
	}
	rows, err := s.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("database is damaged: a row refers to one that does not exist")
	}
	return rows.Err()
}

// EndAllSignIns removes every person's token, the shared admin token and every
// console session. Gateway tokens stay.
func (t *Tx) EndAllSignIns(ctx context.Context) error {
	for _, q := range []string{
		`DELETE FROM settings WHERE key='admin_token_sha256' OR substr(key,1,18)='user_token_sha256:'`,
		`DELETE FROM sessions`,
		`DELETE FROM oidc_login_states`,
	} {
		if _, err := t.tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// PutSetting stores a setting value.
func (t *Tx) PutSetting(ctx context.Context, key string, v []byte) error {
	return putSetting(ctx, t.tx, key, v)
}

// EraseSetting replaces a secret setting and leaves no trace of the old value
// in the database files. SQLite normally keeps deleted data in free space and in
// the write-ahead log until it is overwritten.
func (s *Store) EraseSetting(ctx context.Context, key string, replacement []byte) error {
	// VACUUM first, while the old value is still in place: it drops stale copies
	// from free space. If it fails, nothing has changed and the caller retries.
	for _, q := range []string{`PRAGMA secure_delete=ON`, `VACUUM`} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if err := s.PutSetting(ctx, key, replacement); err != nil {
		return err
	}
	// If another program has the database open, this checkpoint is partial, and
	// SQLite finishes it when the last one closes the database.
	_, err := s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

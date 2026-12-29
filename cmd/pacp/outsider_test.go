package main

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// Somebody who can write to the database file removes every signature. The next
// start signs what is left, so the check has to say so.
func TestAuditVerifyTellsAboutASecondSigning(t *testing.T) {
	ctx, dir := context.Background(), demoDir(t)
	verify := func() (string, error) {
		return output(t, func() error { return runAuditVerify(ctx, []string{"-dir", dir}) })
	}
	if text, err := verify(); err != nil || strings.Contains(text, "CHECK THIS") {
		t.Fatalf("untouched log: %v\n%s", err, text)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, dbName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`DROP TRIGGER audit_chain_append_only_delete`, `DROP TRIGGER audit_events_append_only_update`, `DELETE FROM audit_chain`,
		`UPDATE audit_events SET message='nothing happened here' WHERE id=1`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if text, err := verify(); err == nil && !strings.Contains(text, "CHECK THIS") {
		t.Fatalf("not a word about it:\n%s", text)
	}
}

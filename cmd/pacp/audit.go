package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ahmedshaaban57/sessiongrant/internal/httpapi"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// runAuditVerify checks that nobody changed the audit log outside the program.
func runAuditVerify(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit-verify", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder")
	headFlag := fs.String("head", "", "a head printed by an earlier run: also check that the log still contains it")
	fs.Parse(args)
	var saved *store.AuditHead
	if *headFlag != "" {
		h, err := store.ParseAuditHead(*headFlag)
		if err != nil {
			return err
		}
		saved = &h
	}
	st, c, err := openController(ctx, filepath.Join(*dir, dbName))
	if err != nil {
		return err
	}
	defer st.Close()
	head, n, err := st.VerifyAudit(ctx, c.PublicKey(), saved)
	if err != nil {
		return err
	}
	fmt.Printf("OK: all %d entries of the activity log are as the server wrote them.\n", n)
	if saved != nil {
		fmt.Printf("Nothing up to entry %d was changed or removed since you saved that head.\n", saved.ID)
	}
	fmt.Printf("\nHead: %s\nKeep this line somewhere else. Next time run: pacp audit-verify -dir %s -head %s\n", head, *dir, head)
	return nil
}

// runAuditExport writes the audit log as a CSV file.
func runAuditExport(ctx context.Context, args []string) (err error) {
	fs := flag.NewFlagSet("audit-export", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder")
	out := fs.String("out", "", "CSV file to create (required; must not exist)")
	fs.Parse(args)
	if *out == "" {
		return errors.New("-out is required, for example: pacp audit-export -out activity.csv")
	}
	st, err := openExisting(filepath.Join(*dir, dbName))
	if err != nil {
		return err
	}
	defer st.Close()
	evs, err := st.ListAudit(ctx, store.AuditFilter{})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(httpapi.WriteAuditCSV(f, evs), f.Close()); err != nil {
		return err
	}
	fmt.Printf("Saved %d entries to %s.\n", len(evs), *out)
	return nil
}

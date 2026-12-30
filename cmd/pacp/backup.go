package main

// pacp backup, pacp restore and pacp new-token.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// A backup is one zip file: the database, the signing key, seed.json, the HTTPS certificate and
// manifest.json with a checksum of each. The checksums find damage, not
// tampering: whoever can edit the zip can edit them too.

const (
	dbName       = "pacp.db"
	keyName      = "pacp.db.signing-key" // controller.SigningKeyFile(dbName)
	seedName     = "seed.json"
	manifestName = "manifest.json"
	backupFormat = 1
)

// backupFiles are the files of a data folder besides the database. The signing
// key is missing only from a database that an older pacp made; `pacp serve`
// setups may lack the others.
var backupFiles = []string{keyName, seedName, "tls/cert.pem", "tls/key.pem"}

type manifest struct {
	Format  int               `json:"format"`
	TakenAt time.Time         `json:"taken_at"`
	Version string            `json:"pacp_version"`
	SHA256  map[string]string `json:"sha256"`
}

// runBackup reads the options of `pacp backup`, writes the backup, and
// removes old ones if asked to.
func runBackup(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder to back up")
	out := fs.String("out", "", "backup file to create (must not exist)")
	outDir := fs.String("out-dir", "", "instead of -out: folder for a series of backups, each named by its time")
	keep := fs.Int("keep", 0, "with -out-dir: keep only the newest N backups of the series (0: all)")
	passFile := fs.String("passphrase-file", "", "encrypt the backup with the passphrase in this file (the age format)")
	fs.Parse(args)
	if (*out == "") == (*outDir == "") {
		return errors.New("give -out FILE or -out-dir FOLDER, for example: pacp backup -out pacp-backup.zip")
	}
	if *keep < 0 || *keep > 0 && *outDir == "" {
		return errors.New("-keep needs a number above 0, and -out-dir")
	}
	pass, err := readPassphrase(*passFile)
	if err != nil {
		return err
	}
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o700); err != nil {
			return err
		}
		*out = filepath.Join(*outDir, seriesPrefix+time.Now().UTC().Format("20060102-150405")+".zip")
		if pass != "" {
			*out += ".age"
		}
	}
	if err := backup(ctx, *dir, *out, pass); err != nil {
		return err
	}
	fmt.Printf("Saved %s to %s.\n", *dir, *out)
	if pass == "" {
		fmt.Println("This file holds keys and tokens. Keep it as safe as the server itself, and on another computer.")
	} else {
		fmt.Println("It is encrypted. Without the passphrase nobody can read it, you included: keep the passphrase somewhere else.")
	}
	if *keep > 0 {
		return prune(*outDir, *keep)
	}
	return nil
}

const seriesPrefix = "pacp-backup-"

// prune deletes all but the newest keep backups of a series. The names sort by
// time. Files that are not named like the series are never touched.
func prune(dir string, keep int) error {
	es, err := os.ReadDir(dir) // sorted by name
	if err != nil {
		return err
	}
	var mine []string
	for _, e := range es {
		stamp, ok := strings.CutPrefix(e.Name(), seriesPrefix)
		stamp = strings.TrimSuffix(strings.TrimSuffix(stamp, ".age"), ".zip")
		if _, err := time.Parse("20060102-150405", stamp); ok && err == nil && e.Type().IsRegular() {
			mine = append(mine, e.Name())
		}
	}
	for _, n := range mine[:max(0, len(mine)-keep)] {
		if err := os.Remove(filepath.Join(dir, n)); err != nil {
			return err
		}
		fmt.Printf("Deleted the old backup %s.\n", n)
	}
	return nil
}

// readPassphrase returns the first line of the file, or "" without one.
func readPassphrase(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	line = strings.TrimSuffix(line, "\r")
	if len(line) < 12 {
		return "", fmt.Errorf("the passphrase in %s is shorter than 12 characters; whoever gets the backup could guess it", path)
	}
	return line, nil
}

// backup writes one zip file with the database, the signing key and the
// certificate, encrypted if pass is not empty.
func backup(ctx context.Context, dir, out, pass string) (err error) {
	st, err := openExisting(filepath.Join(dir, dbName))
	if err != nil {
		return err
	}
	defer st.Close()
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s already exists; choose another name", out)
	}
	// Everything is built next to the target and renamed at the end, so a
	// backup that failed half way never looks like a good one.
	tmp, err := os.MkdirTemp(filepath.Dir(out), ".pacp-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	m := manifest{Format: backupFormat, TakenAt: time.Now().UTC(), Version: version, SHA256: map[string]string{}}
	if err := st.BackupTo(ctx, filepath.Join(tmp, dbName)); err != nil {
		return err
	}
	part := filepath.Join(tmp, "backup.zip")
	f, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	var w io.WriteCloser = nopCloser{f}
	if pass != "" {
		to, err := age.NewScryptRecipient(pass)
		if err != nil {
			return err
		}
		if w, err = age.Encrypt(f, to); err != nil {
			return err
		}
	}
	z := zip.NewWriter(w)
	add := func(name, path string) error {
		src, err := os.Open(path)
		if err != nil {
			return err
		}
		defer src.Close()
		w, err := z.Create(name)
		if err != nil {
			return err
		}
		h := sha256.New()
		if _, err := io.Copy(io.MultiWriter(w, h), src); err != nil {
			return err
		}
		m.SHA256[name] = hex.EncodeToString(h.Sum(nil))
		return nil
	}
	if err := add(dbName, filepath.Join(tmp, dbName)); err != nil {
		return err
	}
	needKey, err := controller.HasSigningKeyFile(ctx, st)
	if err != nil {
		return err
	}
	for _, name := range backupFiles {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if other := controllerConfig().SigningKeyFile; name == keyName && other != "" {
			path = other
		}
		if err := add(name, path); err != nil && (!errors.Is(err, os.ErrNotExist) || name == keyName && needKey) {
			return err
		}
	}
	mw, err := z.Create(manifestName)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(mw).Encode(m); err != nil {
		return err
	}
	if err := errors.Join(z.Close(), w.Close(), f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(part, out)
}

type nopCloser struct{ io.Writer }

// Close does nothing: whoever opened the file closes it.
func (nopCloser) Close() error { return nil }

const ageHeader = "age-encryption.org/"

// openBackup returns the zip in the backup file, decrypted if it needs to be.
func openBackup(path, pass string) (*zip.Reader, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(b, []byte(ageHeader)) {
		if pass == "" {
			return nil, fmt.Errorf("%s is encrypted; add -passphrase-file with the file that holds its passphrase", path)
		}
		id, err := age.NewScryptIdentity(pass)
		if err != nil {
			return nil, err
		}
		r, err := age.Decrypt(bytes.NewReader(b), id)
		if err != nil {
			return nil, fmt.Errorf("%s: wrong passphrase, or the file is damaged: %w", path, err)
		}
		if b, err = io.ReadAll(r); err != nil {
			return nil, fmt.Errorf("%s is damaged: %w", path, err)
		}
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return z, nil
}

// runRestore reads the options of `pacp restore` and tells the person what
// to do next.
func runRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	from := fs.String("from", "", "backup file made by `pacp backup` (required)")
	dir := fs.String("dir", "", "new data folder to create (required; must not exist or be empty)")
	email := fs.String("admin-email", "", "administrator who does the restore and gets a new token (default: the one in the backup's seed.json)")
	passFile := fs.String("passphrase-file", "", "file with the passphrase, if the backup is encrypted")
	fs.Parse(args)
	if *from == "" || *dir == "" {
		return errors.New("-from and -dir are required, for example: pacp restore -from pacp-backup.zip -dir restored-data")
	}
	pass, err := readPassphrase(*passFile)
	if err != nil {
		return err
	}
	m, res, err := restore(ctx, *from, *dir, *email, pass)
	if err != nil {
		return err
	}
	at := m.TakenAt.Local().Format("2006-01-02 15:04")
	fmt.Printf(`Restored the backup of %s into %s.

For safety, nobody has access yet:
  - %d open access grant(s) were revoked. Give access again to those who still need it.
  - All personal tokens stopped working. Use "New token" in Setup, or: pacp new-token -dir %s -email ...
  - Your new token (%s): %s

Changes made after %s are gone. Before you give access, check in Setup:
  - people who left and devices that were lost after that time are back in the lists; offboard and retire them again
  - people, devices and services added after that time must be added again

Stop the old server, then start this one: pacp up -dir %s
`, at, *dir, res.Revoked, *dir, res.Admin.Email, res.Token, at, *dir)
	return nil
}

// restore unpacks a backup into a new folder, checks it, and closes every
// access that was open in it.
func restore(ctx context.Context, from, dir, adminEmail, pass string) (m manifest, res controller.RestoreResult, err error) {
	z, err := openBackup(from, pass)
	if err != nil {
		return m, res, err
	}
	b, err := readZip(z, manifestName)
	if err != nil {
		return m, res, fmt.Errorf("%s is not a pacp backup: %w", from, err)
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, res, fmt.Errorf("%s: %s: %w", from, manifestName, err)
	}
	if m.Format != backupFormat {
		return m, res, fmt.Errorf("%s has backup format %d; this version reads format %d", from, m.Format, backupFormat)
	}
	if es, err := os.ReadDir(dir); err == nil && len(es) > 0 {
		return m, res, fmt.Errorf("%s is not empty; restore into a new folder", dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return m, res, err
	}
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return m, res, err
	}
	// Built beside the target and renamed at the end: a folder whose access was
	// not closed yet must never be left where someone could start it.
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".pacp-restore-")
	if err != nil {
		return m, res, err
	}
	defer os.RemoveAll(tmp)
	for i, name := range append([]string{dbName}, backupFiles...) {
		want, listed := m.SHA256[name]
		if !listed && i > 0 {
			continue
		}
		b, err := readZip(z, name)
		if err != nil {
			return m, res, err
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != want {
			return m, res, fmt.Errorf("%s in the backup is damaged (checksum does not match)", name)
		}
		path := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return m, res, err
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return m, res, err
		}
	}
	seedPath := filepath.Join(tmp, seedName)
	sf, err := readSeed(seedPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return m, res, err
	}
	hasSeed := err == nil
	if adminEmail == "" {
		if adminEmail = sf.AdminEmail; adminEmail == "" {
			return m, res, errors.New("the backup does not name an administrator; add -admin-email")
		}
	}
	if res, err = closeRestored(ctx, filepath.Join(tmp, dbName), adminEmail, m.TakenAt); err != nil {
		return m, res, err
	}
	if hasSeed {
		// The old tokens no longer work; keep only what still does.
		sf.AdminEmail, sf.AdminToken, sf.UserTokens = res.Admin.Email, "", map[string]string{res.Admin.Email: res.Token}
		if err := writeSeed(seedPath, sf); err != nil {
			return m, res, err
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return m, res, err
	}
	return m, res, os.Rename(tmp, dir)
}

// closeRestored opens the restored database, checks it, and ends the old
// access and sign-ins.
func closeRestored(ctx context.Context, db, adminEmail string, takenAt time.Time) (res controller.RestoreResult, err error) {
	st, err := store.Open(db)
	if err != nil {
		return res, err
	}
	defer func() { err = errors.Join(err, st.Close()) }()
	if err := st.Check(ctx); err != nil {
		return res, err
	}
	c, err := controller.New(ctx, st, clock.Real{}, controller.DefaultConfig())
	if err != nil {
		return res, err
	}
	res, err = c.AfterRestore(ctx, adminEmail, takenAt)
	if err != nil {
		return res, fmt.Errorf("administrator %s: %w", adminEmail, err)
	}
	return res, nil
}

// readZip returns one file out of the backup.
func readZip(z *zip.Reader, name string) ([]byte, error) {
	f, err := z.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// runNewToken replaces a person's token on the server: the way back in for an
// administrator whose token was lost or ended by a restore.
func runNewToken(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("new-token", flag.ExitOnError)
	dir := fs.String("dir", "pacp-data", "data folder")
	dbFlag := fs.String("db", "", "SQLite database path (default DIR/pacp.db)")
	email := fs.String("email", "", "email address (required)")
	fs.Parse(args)
	db := *dbFlag
	if db == "" {
		db = filepath.Join(*dir, dbName)
	}
	st, err := openExisting(db)
	if err != nil {
		return err
	}
	defer st.Close()
	c, err := controller.New(ctx, st, clock.Real{}, controllerConfig())
	if err != nil {
		return err
	}
	u, err := st.UserByEmail(ctx, *email)
	if err != nil {
		return err
	}
	tok, err := c.IssueUserToken(ctx, u.ID)
	if err != nil {
		return err
	}
	if err := c.RecordAuthEvent(ctx, "system", "token_replaced", "personal token of "+u.Name+" replaced on the server; the old token no longer works"); err != nil {
		return err
	}
	fmt.Printf("New personal token for %s <%s> (shown only now): %s\n", u.Name, u.Email, tok)
	return nil
}

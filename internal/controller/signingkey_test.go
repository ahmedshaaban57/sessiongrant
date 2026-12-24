package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

type keyRig struct {
	t      *testing.T
	db     string
	keyDst string // Config.SigningKeyFile
}

// open starts a controller, runs fn, and closes the database.
func (r keyRig) open(fn func(c *Controller)) error {
	r.t.Helper()
	st, err := store.Open(r.db)
	if err != nil {
		r.t.Fatal(err)
	}
	defer st.Close()
	cfg := DefaultConfig()
	cfg.SigningKeyFile = r.keyDst
	c, err := New(context.Background(), st, clock.Real{}, cfg)
	if err == nil && fn != nil {
		fn(c)
	}
	return err
}

// makeOld turns the database into one an older pacp left behind: the key is
// inside it, and there is no key file.
func (r keyRig) makeOld() (seed []byte) {
	r.t.Helper()
	ctx := context.Background()
	if err := r.open(func(c *Controller) {
		seed = c.priv.Seed()
		if err := c.st.PutSetting(ctx, signingKeySetting, seed); err != nil {
			r.t.Fatal(err)
		}
		if err := c.st.DeleteSetting(ctx, signingPublicSetting); err != nil {
			r.t.Fatal(err)
		}
	}); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Remove(SigningKeyFile(r.db)); err != nil {
		r.t.Fatal(err)
	}
	if !r.dbHolds(seed) {
		r.t.Fatal("setup: the old database must hold the key")
	}
	return seed
}

func (r keyRig) dbHolds(secret []byte) bool {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if b, err := os.ReadFile(r.db + suffix); err == nil && bytes.Contains(b, secret) {
			return true
		}
	}
	return false
}

func TestSigningKeyIsNotInTheDatabase(t *testing.T) {
	r := keyRig{t: t, db: filepath.Join(t.TempDir(), "a.db")}
	var pub ed25519.PublicKey
	if err := r.open(func(c *Controller) {
		pub = c.PublicKey()
		if r.dbHolds(c.priv.Seed()) {
			t.Error("the database files hold the signing key")
		}
	}); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(SigningKeyFile(r.db)); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v, want mode 0600", fi, err)
	}
	if err := r.open(func(c *Controller) {
		if !c.PublicKey().Equal(pub) {
			t.Error("the key changed on the second start")
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestOldDatabaseMovesItsKeyOut(t *testing.T) {
	r := keyRig{t: t, db: filepath.Join(t.TempDir(), "a.db")}
	seed := r.makeOld()
	want := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	for i := range 2 { // the second start finds it already moved
		if err := r.open(func(c *Controller) {
			if !c.PublicKey().Equal(want) {
				t.Error("the move changed the key: every gateway would refuse this server")
			}
			evs, err := c.st.ListAudit(context.Background(), store.AuditFilter{})
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, e := range evs {
				if e.Kind == "signing_key_moved" {
					n++
				}
			}
			if n != 1 {
				t.Errorf("start %d: the move is in the audit log %d times, want once", i+1, n)
			}
			// An older pacp takes 32 bytes here as its key, and nothing here as
			// "make a new one". It must find neither.
			if v, err := c.st.GetSetting(context.Background(), signingKeySetting); err != nil || len(v) == ed25519.SeedSize {
				t.Errorf("old place: %d bytes, %v", len(v), err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if r.dbHolds(seed) {
			t.Error("the key can still be read from the database files")
		}
	}
}

// The first start after the upgrade was cut off after writing the file.
func TestInterruptedMoveIsFinished(t *testing.T) {
	r := keyRig{t: t, db: filepath.Join(t.TempDir(), "a.db")}
	seed := r.makeOld()
	if err := writeSigningKey(SigningKeyFile(r.db), r.db, ed25519.NewKeyFromSeed(seed)); err != nil {
		t.Fatal(err)
	}
	if err := r.open(nil); err != nil {
		t.Fatal(err)
	}
	if r.dbHolds(seed) {
		t.Error("the key can still be read from the database files")
	}
}

func TestBadSigningKeyFileStopsTheServer(t *testing.T) {
	dir := t.TempDir()
	r, other := keyRig{t: t, db: filepath.Join(dir, "a.db")}, keyRig{t: t, db: filepath.Join(dir, "b.db")}
	for _, x := range []keyRig{r, other} {
		if err := x.open(nil); err != nil {
			t.Fatal(err)
		}
	}
	path := SigningKeyFile(r.db)
	good, _ := os.ReadFile(path)
	foreign, _ := os.ReadFile(SigningKeyFile(other.db))
	refused := func(what, want string) {
		t.Helper()
		if err := r.open(nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error with %q", what, err, want)
		}
	}
	os.Remove(path)
	refused("missing file", "is missing")
	if _, err := os.Stat(path); err == nil {
		t.Error("a new key was made in place of the missing one")
	}
	os.WriteFile(path, foreign, 0o600)
	refused("another database's key", "another database")
	os.WriteFile(path, good[:len(good)/2], 0o600)
	refused("half a file", "not a signing key")
	os.WriteFile(path, good, 0o600)
	if runtime.GOOS != "windows" {
		os.Chmod(path, 0o644)
		refused("readable by everyone", "chmod 600")
		os.Chmod(path, 0o600)
	}
	if err := r.open(nil); err != nil {
		t.Errorf("the right file again: %v", err)
	}
	// The key may live elsewhere, for example on another disk.
	r.keyDst = filepath.Join(dir, "elsewhere.pem")
	if err := os.Rename(path, r.keyDst); err != nil {
		t.Fatal(err)
	}
	if err := r.open(nil); err != nil {
		t.Errorf("key in another place: %v", err)
	}
}

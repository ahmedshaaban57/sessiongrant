package controller

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

func TestReplaceSigningKey(t *testing.T) {
	ctx := context.Background()
	r := keyRig{t: t, db: filepath.Join(t.TempDir(), "k.db")}
	path := SigningKeyFile(r.db)
	var oldPub []byte
	if err := r.open(func(c *Controller) {
		oldPub = c.PublicKey()
		if _, err := c.CreateUser(ctx, "dana@example.com", "Dana", "admin"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.CreateUser(ctx, "sam@example.com", "Sam", "engineer"); err != nil {
			t.Fatal(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	oldFile, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// pub starts the controller, checks the audit log, and returns its key.
	pub := func() (p []byte) {
		t.Helper()
		if err := r.open(func(c *Controller) {
			p = c.PublicKey()
			if _, _, err := c.st.VerifyAudit(ctx, c.PublicKey(), nil); err != nil {
				t.Errorf("audit log: %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + nextKeySuffix); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the waiting key file is still there: %v", err)
		}
		return p
	}
	replace := func(email string) (*Controller, error) {
		st, err := store.Open(r.db)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		c, _, err := ReplaceSigningKey(ctx, st, clock.Real{}, DefaultConfig(), email)
		return c, err
	}

	for _, who := range []string{"sam@example.com", "nobody@example.com"} {
		if _, err := replace(who); err == nil {
			t.Errorf("%s replaced the key", who)
		}
	}
	if !bytes.Equal(pub(), oldPub) {
		t.Fatal("a refused replacement changed the key")
	}

	// Crash before the database names the new key: the old one stays.
	r2 := keyRig{t: t, db: filepath.Join(t.TempDir(), "other.db")}
	if err := r2.open(nil); err != nil {
		t.Fatal(err)
	}
	foreign, _ := os.ReadFile(SigningKeyFile(r2.db))
	os.WriteFile(path+nextKeySuffix, foreign, 0o600)
	if !bytes.Equal(pub(), oldPub) {
		t.Fatal("a crash before the switch changed the key")
	}

	// A running server must notice that its key is no longer the one.
	st, err := store.Open(r.db)
	if err != nil {
		t.Fatal(err)
	}
	running, err := New(ctx, st, clock.Real{}, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	c, err := replace("dana@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := running.CheckSigningKey(ctx); !errors.Is(err, ErrKeyReplaced) {
		t.Errorf("a server still running with the old key: %v", err)
	}
	st.Close()
	newPub := pub()
	if bytes.Equal(newPub, oldPub) || !bytes.Equal(newPub, c.PublicKey()) {
		t.Fatal("the key did not change")
	}

	// Crash after the database names the new key, before the rename.
	if err := os.Rename(path, path+nextKeySuffix); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, oldFile, 0o600)
	if !bytes.Equal(pub(), newPub) {
		t.Fatal("the next start did not finish the replacement")
	}

	// The old key put back by hand must not be used.
	os.WriteFile(path, oldFile, 0o600)
	if err := r.open(nil); err == nil {
		t.Fatal("started with the old key")
	}
}

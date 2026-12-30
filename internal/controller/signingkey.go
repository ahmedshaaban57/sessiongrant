package controller

// The file with the secret key that signs every grant.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// The signing key.
//
// Gateways obey whoever holds this key, so it lives in its own file and not in
// the database: a copied database, an SQL bug or a leaked query then does not
// give away the power to sign grants. The database keeps only the public half,
// to notice a missing or wrong file. A new key is never made for a database
// that already had one, because every gateway would refuse it.
//
// Databases from before this change hold the key themselves. The first start
// moves it: write the file, read it back, and only then erase it from the
// database. A crash at any point leaves at least one good copy, and the next
// start carries on.

const (
	signingKeySetting    = "controller_ed25519_seed" // the old place
	signingPublicSetting = "controller_ed25519_public"
	// signingKeyMoved replaces the key in the old place. It is not 32 bytes
	// long, so an older pacp stops at start instead of quietly making a new key.
	signingKeyMoved = "moved to the signing key file; this database needs a newer pacp"
	signingKeyPEM   = "PRIVATE KEY"
)

// SigningKeyFile is where the signing key of the database at dbPath lives,
// unless Config.SigningKeyFile names another place.
func SigningKeyFile(dbPath string) string { return dbPath + ".signing-key" }

// HasSigningKeyFile reports whether the database's signing key is in a file.
// It is false for a database that an older pacp made and that was not started
// since.
func HasSigningKeyFile(ctx context.Context, st *store.Store) (bool, error) {
	pub, err := optionalSetting(ctx, st, signingPublicSetting)
	return pub != nil, err
}

// optionalSetting reads a setting; nil if there is none.
func optionalSetting(ctx context.Context, st *store.Store, key string) ([]byte, error) {
	v, err := st.GetSetting(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return v, err
}

// loadSigningKey returns the key, and whether it was moved out of the database
// just now.
func loadSigningKey(ctx context.Context, st *store.Store, path string) (key ed25519.PrivateKey, moved bool, err error) {
	if path == "" {
		path = SigningKeyFile(st.Path())
	}
	old, err := optionalSetting(ctx, st, signingKeySetting)
	if err != nil {
		return nil, false, err
	}
	inDB := len(old) == ed25519.SeedSize
	pub, err := optionalSetting(ctx, st, signingPublicSetting)
	if err != nil {
		return nil, false, err
	}
	if err := finishKeyReplacement(path, pub); err != nil {
		return nil, false, err
	}
	key, err = readSigningKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		switch {
		case inDB:
			key = ed25519.NewKeyFromSeed(old)
		case pub != nil:
			return nil, false, fmt.Errorf("controller: the signing key file %s is missing; put it back (from a backup, for example). A new key is not made, because every gateway would refuse it", path)
		default:
			if _, key, err = ed25519.GenerateKey(rand.Reader); err != nil {
				return nil, false, err
			}
		}
		if err := writeSigningKey(path, st.Path(), key); err != nil {
			return nil, false, err
		}
		written := key
		if key, err = readSigningKey(path); err == nil && !key.Equal(written) {
			err = fmt.Errorf("controller: %s does not read back as written", path)
		}
	}
	if err != nil {
		return nil, false, err
	}
	if inDB && !key.Equal(ed25519.NewKeyFromSeed(old)) || pub != nil && !key.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) {
		return nil, false, fmt.Errorf("controller: the signing key in %s belongs to another database", path)
	}
	if pub == nil {
		if err := st.PutSetting(ctx, signingPublicSetting, key.Public().(ed25519.PublicKey)); err != nil {
			return nil, false, err
		}
	}
	if string(old) != signingKeyMoved {
		if err := st.EraseSetting(ctx, signingKeySetting, []byte(signingKeyMoved)); err != nil {
			return nil, false, fmt.Errorf("controller: erase the signing key from the database: %w", err)
		}
	}
	return key, inDB, nil
}

// readSigningKey reads the key file and checks that a key is in it.
func readSigningKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// Windows has no such mode bits; there the folder's permissions apply.
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("controller: other users can read the signing key %s (mode %04o); run: chmod 600 %s", path, fi.Mode().Perm(), path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(b); blk != nil && blk.Type == signingKeyPEM {
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if key, ok := k.(ed25519.PrivateKey); ok {
				return key, nil
			}
		}
	}
	return nil, fmt.Errorf("controller: %s is not a signing key (want an Ed25519 key in PKCS#8 PEM)", path)
}

// writeSigningKey writes the file under another name and renames it, so a
// half-written key never has the real name.
func writeSigningKey(path, dbPath string, key ed25519.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".signing-key-") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	werr := pem.Encode(f, &pem.Block{Type: signingKeyPEM, Bytes: der})
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := sameOwner(f.Name(), dbPath); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	// Make the new name survive a power cut before the old copy is erased.
	// Windows cannot sync a folder.
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// ErrKeyReplaced: the signing key was replaced while this process was running.
var ErrKeyReplaced = errors.New("controller: the signing key was replaced; restart this server")

// CheckSigningKey reports ErrKeyReplaced if the database now belongs to another
// key than the one this controller signs with.
func (c *Controller) CheckSigningKey(ctx context.Context) error {
	pub, err := c.st.GetSetting(ctx, signingPublicSetting)
	if err == nil && !c.PublicKey().Equal(ed25519.PublicKey(pub)) {
		err = ErrKeyReplaced
	}
	return err
}

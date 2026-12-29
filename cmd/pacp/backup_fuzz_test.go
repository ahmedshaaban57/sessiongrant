//go:build hard

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A file that is not exactly a backup never becomes a data folder and never
// writes outside it.
func FuzzRestore(f *testing.F) {
	dir := filepath.Join(f.TempDir(), "d")
	if err := runInit(context.Background(), []string{"-dir", dir, "-admin-email", "me@example.com", "-admin-name", "Me"}); err != nil {
		f.Fatal(err)
	}
	z := filepath.Join(f.TempDir(), "b.zip")
	if err := backup(context.Background(), dir, z, ""); err != nil {
		f.Fatal(err)
	}
	good, _ := os.ReadFile(z)
	f.Add(uint32(0), byte(0), uint32(0))
	f.Add(uint32(30), byte(1), uint32(0))
	f.Add(uint32(len(good)-30), byte(255), uint32(7))
	f.Fuzz(func(t *testing.T, at uint32, x byte, cut uint32) {
		b := append([]byte(nil), good...)
		b[int(at)%len(b)] ^= x
		b = b[:len(b)-int(cut)%len(b)]
		root := t.TempDir()
		in, out := filepath.Join(root, "in"), filepath.Join(root, "out")
		os.WriteFile(in, b, 0o600)
		_, _, err := restore(context.Background(), in, out, "", "")
		es, _ := os.ReadDir(root)
		if _, serr := os.Stat(out); (serr == nil) != (err == nil) {
			t.Fatalf("restore said %v, folder: %v", err, serr)
		}
		if want := map[bool]int{true: 2, false: 1}[err == nil]; len(es) != want {
			t.Fatalf("%d files beside the backup, want %d", len(es), want)
		}
	})
}

//go:build unix

package controller

// The key file belongs to whoever owns the database, also when root ran the
// command.

import (
	"os"
	"syscall"
)

// sameOwner gives path the owner of ref. When root runs a pacp command on the
// database of a service that runs as another user, that service must still be
// able to read the key.
func sameOwner(path, ref string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(ref)
	if err != nil {
		return err
	}
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return os.Chown(path, int(s.Uid), int(s.Gid))
	}
	return nil
}

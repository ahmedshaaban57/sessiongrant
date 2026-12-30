//go:build !linux

package main

// Which door the gateway uses, on every system except Linux.

import (
	"errors"
	"fmt"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
)

// The real WireGuard + nftables data plane is Linux only. On Windows and macOS pacp runs with the simulated backend: seed,
// serve, agent -backend simulated, demo, status, audit and make live work.
var errLinuxOnly = errors.New("needs Linux (WireGuard + nftables); use -backend simulated here, or run under Linux/WSL2")

// newBackend picks the gateway's door. Only the simulated one exists here.
func newBackend(kind, _, _ string, _ []string) (enforce.Backend, error) {
	switch kind {
	case "simulated":
		return enforce.NewSimulated(), nil
	case "wireguard":
		return nil, fmt.Errorf("backend wireguard: %w", errLinuxOnly)
	}
	return nil, fmt.Errorf("unknown backend %q (simulated|wireguard)", kind)
}

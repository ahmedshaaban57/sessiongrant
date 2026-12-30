//go:build linux

package main

import (
	"fmt"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
)

// newBackend picks the agent's data plane. Device tunnel addresses are not
// configured here: each signed grant carries its device's address.
func newBackend(kind, iface, stateFile string, services []string) (enforce.Backend, error) {
	switch kind {
	case "simulated":
		return enforce.NewSimulated(), nil
	case "wireguard":
		return enforce.NewWireGuard(enforce.WireGuardConfig{Interface: iface, StateFile: stateFile, Services: services})
	}
	return nil, fmt.Errorf("unknown backend %q (simulated|wireguard)", kind)
}

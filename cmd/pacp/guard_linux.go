//go:build linux

package main

// pacp guard: the block at boot.

import (
	"context"
	"flag"
	"fmt"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
)

// runGuard blocks plain traffic to this gateway's services at boot, before the
// network is up and long before the agent runs (pacp-guard.service).
func runGuard(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	seed := gatewayFlag(fs)
	wgIface := fs.String("wg-iface", "wg0", "WireGuard interface; it does not have to exist yet")
	fs.Parse(args)
	sf, err := readSeed(*seed)
	if err != nil {
		return err
	}
	n, installed, err := enforce.InstallGuard(enforce.WireGuardConfig{Interface: *wgIface, StateFile: agentStateFile(*seed), Services: sf.Fronted})
	switch {
	case err != nil:
		return err
	case !installed:
		fmt.Println("The firewall table is already there; nothing to do.")
	default:
		fmt.Printf("%d service(s) can now be reached only through the tunnel.\n", n)
	}
	return nil
}

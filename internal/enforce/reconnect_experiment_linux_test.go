//go:build linux

package enforce_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
)

// TestReconnectDelayExperiment measures, on the real fixture, how long a
// device that already had a working session waits for its first successful
// connection after access is taken away and given back, for three ways of
// taking it away:
//
//	remove-peer     the backend's original behaviour: delete the nftables
//	                element and remove the WireGuard peer.
//	keep-peer       nftables only: delete the element, keep the peer.
//	clear-allowedip keep the peer but set its AllowedIPs to none, so
//	                WireGuard itself drops its packets; restore them later.
//
// It is an experiment, not a regression test: run with
// PACP_EXPERIMENT=1 go test -run ReconnectDelayExperiment -v ./internal/enforce
func TestReconnectDelayExperiment(t *testing.T) {
	if os.Getenv("PACP_EXPERIMENT") != "1" && os.Getenv("PACP_IN_NETNS") != "1" {
		t.Skip("experiment; set PACP_EXPERIMENT=1")
	}
	if !inThrowawayNetns(t) {
		return
	}
	trials := 3
	var lines []string
	for _, mode := range []string{"remove-peer", "keep-peer", "clear-allowedip"} {
		for i := 0; i < trials; i++ {
			took, blocked, err := reconnectTrial(t, mode)
			if err != nil {
				t.Fatalf("%s trial %d: %v", mode, i+1, err)
			}
			lines = append(lines, fmt.Sprintf("RESULT mode=%s trial=%d blocked_while_removed=%v reconnect_ms=%d", mode, i+1, blocked, took.Milliseconds()))
		}
	}
	for _, l := range lines {
		t.Log(l)
	}
}

func reconnectTrial(t *testing.T, mode string) (time.Duration, bool, error) {
	r := newRig(t)
	defer r.lab.Close()
	defer r.wg.Teardown()
	ctx := context.Background()
	main := enforce.Rule{GrantID: "g", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "hist", ServiceAddr: historian, TTL: time.Hour}
	if err := r.wg.Apply(ctx, main); err != nil {
		return 0, false, err
	}
	if mode == "keep-peer" {
		// A second grant on another service keeps the peer configured,
		// so taking "g" away touches only nftables.
		if err := r.wg.Apply(ctx, enforce.Rule{GrantID: "keep", DeviceKey: r.laptop, TunnelIP: laptopIP, ServiceID: "scada", ServiceAddr: scada, TTL: time.Hour}); err != nil {
			return 0, false, err
		}
	}
	if !r.try(t, "laptop", historian, 20*time.Second).Connected {
		return 0, false, fmt.Errorf("first connection failed")
	}
	wc, err := wgctrl.New()
	if err != nil {
		return 0, false, err
	}
	defer wc.Close()
	switch mode {
	case "remove-peer", "keep-peer":
		if err := r.wg.Remove(ctx, "g"); err != nil {
			return 0, false, err
		}
	case "clear-allowedip":
		if err := wc.ConfigureDevice("pacpwg0", wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: r.laptop, UpdateOnly: true, ReplaceAllowedIPs: true}}}); err != nil {
			return 0, false, err
		}
	}
	// The device keeps trying while it has no access, as a user would.
	blocked := !r.try(t, "laptop", historian, 2*time.Second).Connected
	switch mode {
	case "remove-peer", "keep-peer":
		if err := r.wg.Apply(ctx, main); err != nil {
			return 0, false, err
		}
	case "clear-allowedip":
		if err := wc.ConfigureDevice("pacpwg0", wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: r.laptop, UpdateOnly: true, ReplaceAllowedIPs: true,
			AllowedIPs: []net.IPNet{{IP: laptopIP.AsSlice(), Mask: net.CIDRMask(32, 32)}}}}}); err != nil {
			return 0, false, err
		}
	}
	start := time.Now()
	res := r.try(t, "laptop", historian, 40*time.Second)
	if !res.Connected {
		return 0, blocked, fmt.Errorf("no reconnect within 40s: %s", strings.TrimSpace(res.Error))
	}
	return time.Since(start), blocked, nil
}

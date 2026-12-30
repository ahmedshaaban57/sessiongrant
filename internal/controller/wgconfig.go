package controller

// The ready WireGuard file for a device.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
	"github.com/ahmedshaaban57/sessiongrant/internal/svcaddr"
)

// WireGuard files for devices.
//
// The file is complete except for the private key. The server never sees a
// device's private key, so it writes PrivateKeyPlaceholder instead; the console
// fills the key in inside the browser when the key was made there.
//
// The gateway's public key and address are typed in by an administrator, not
// reported by the agent: a stolen agent token must not be able to point every
// device at another gateway.

// PrivateKeyPlaceholder stands where the device's own private key goes.
const PrivateKeyPlaceholder = "PASTE_THIS_DEVICES_PRIVATE_KEY_HERE"

// ErrNoGatewayAddress: no gateway that protects a service has its WireGuard key
// and address set yet.
var ErrNoGatewayAddress = errors.New("controller: no gateway with services has a WireGuard key and address yet; an administrator sets them in Setup")

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// checkEndpoint accepts host:port, where host is a DNS name or an IP address.
// The value ends up in a config file, so nothing else may pass.
func checkEndpoint(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err == nil {
		n, perr := strconv.ParseUint(port, 10, 16)
		ip, ierr := netip.ParseAddr(host)
		isIP := ierr == nil && ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
		if perr == nil && n > 0 && (isIP || ierr != nil && len(host) <= 253 && hostRE.MatchString(host)) {
			return nil
		}
	}
	return fmt.Errorf("%w: the address must be a host name or IP address and a UDP port, like vpn.example.com:51820", ErrBadInput)
}

// SetGatewayWireGuard records the public key and the address at which devices
// reach a gateway's WireGuard interface.
func (c *Controller) SetGatewayWireGuard(ctx context.Context, actorID, agentID, publicKey, endpoint string) (store.Agent, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return store.Agent{}, err
	}
	key, err := wgtypes.ParseKey(strings.TrimSpace(publicKey))
	if err != nil || key == (wgtypes.Key{}) {
		return store.Agent{}, fmt.Errorf("%w: that is not a WireGuard public key (44 characters ending in =)", ErrBadInput)
	}
	endpoint = strings.TrimSpace(endpoint)
	if err := checkEndpoint(endpoint); err != nil {
		return store.Agent{}, err
	}
	ag, err := c.st.GetAgent(ctx, agentID)
	if err != nil {
		return store.Agent{}, err
	}
	if ag.RemovedAt != nil {
		return store.Agent{}, fmt.Errorf("%w: this gateway was removed", ErrBadInput)
	}
	_, devs, _, agents, err := c.st.Directory(ctx)
	if err != nil {
		return store.Agent{}, err
	}
	for _, d := range devs {
		if d.WGPublicKey == key.String() {
			return store.Agent{}, fmt.Errorf("%w: this key belongs to device %q, not to a gateway", ErrExists, d.Name)
		}
	}
	for _, a := range agents {
		if a.ID != ag.ID && a.WGPublicKey == key.String() {
			return store.Agent{}, fmt.Errorf("%w: this key belongs to gateway %q", ErrExists, a.Name)
		}
	}
	ag.WGPublicKey, ag.WGEndpoint = key.String(), endpoint
	return ag, c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.SetAgentWireGuard(ctx, ag.ID, ag.WGPublicKey, ag.WGEndpoint); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: c.Now(), Source: "controller", Actor: actor.Email, Kind: "gateway_address_set", AgentID: ag.ID,
			Message: fmt.Sprintf("devices reach gateway %q at %s with WireGuard key %s", ag.Name, endpoint, ag.WGPublicKey)})
	})
}

// DeviceWireGuard writes the device's WireGuard file, with a placeholder where
// the private key goes. Only the services' own addresses are routed into the
// tunnel, so the device's other traffic is not affected. Being in the file
// opens nothing: the gateway drops everything that has no live grant.
func (c *Controller) DeviceWireGuard(ctx context.Context, d store.Device) (string, error) {
	if d.RetiredAt != nil {
		return "", ErrDeviceRetired
	}
	_, _, svcs, agents, err := c.st.Directory(ctx)
	if err != nil {
		return "", err
	}
	addr, v6 := map[string]netip.Addr{}, false
	for _, s := range svcs {
		if a, err := svcaddr.Parse(s.Address); err == nil {
			addr[s.ID] = a.Addr()
			v6 = v6 || a.Addr().Is6()
		}
	}
	own := d.TunnelIP + "/32"
	if ip, err := netip.ParseAddr(d.TunnelIP); err == nil && v6 {
		own += ", " + svcaddr.Tunnel6(ip).String() + "/128"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# WireGuard settings for %s\n[Interface]\nPrivateKey = %s\nAddress = %s\n", d.Name, PrivateKeyPlaceholder, own)
	peers, routed := 0, map[netip.Addr]string{}
	for _, a := range agents {
		if a.WGPublicKey == "" {
			continue
		}
		var ips []netip.Addr
		for _, id := range a.ServiceIDs {
			ip, ok := addr[id]
			if !ok || slices.Contains(ips, ip) {
				continue
			}
			// WireGuard sends each address to exactly one peer.
			if other, taken := routed[ip]; taken {
				return "", fmt.Errorf("%w: %s is behind both gateway %q and gateway %q; a device can reach it through only one", ErrBadInput, ip, other, a.Name)
			}
			routed[ip] = a.Name
			ips = append(ips, ip)
		}
		if len(ips) == 0 {
			continue
		}
		slices.SortFunc(ips, netip.Addr.Compare)
		allowed := make([]string, len(ips))
		for i, ip := range ips {
			allowed[i] = netip.PrefixFrom(ip, ip.BitLen()).String()
		}
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n", a.WGPublicKey, a.WGEndpoint, strings.Join(allowed, ", "))
		peers++
	}
	if peers == 0 {
		return "", ErrNoGatewayAddress
	}
	return b.String(), nil
}

// WireGuardFileName: WireGuard takes the tunnel name from the file name and
// allows at most 15 letters, digits and _=+.- in it.
func WireGuardFileName(device string) string {
	return device[:min(len(device), 15)] + ".conf"
}

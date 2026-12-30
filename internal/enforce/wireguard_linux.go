//go:build linux

package enforce

// The real door: WireGuard says which device is talking, nftables decides
// what it may reach.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/svcaddr"
)

// WireGuardConfig configures the WireGuard data plane.
type WireGuardConfig struct {
	// Interface is an existing WireGuard device (kernel module or a
	// userspace implementation reachable through its UAPI socket).
	Interface string
	// Table is the nftables table (family inet) this backend owns. It is
	// deleted and recreated by NewWireGuard. Default "pacp".
	Table string
	// PeerLinger is how long a device's peer stays "parked" after its last
	// rule is taken away by Park (local expiry, strict-mode suspension):
	// the peer stays configured with no AllowedIPs, so WireGuard itself
	// drops its packets, but its session survives and access given back
	// within the window works at once. Measured in the netns fixture:
	// removing the peer made the next connection wait 15.0 s (WireGuard's
	// keepalive + rekey timeouts) in 3/3 trials; a parked peer reconnected
	// in 1 ms. Zero means 10 minutes; negative disables parking. Remove
	// (revocation, retirement) always removes the peer at once. The
	// interface must be dedicated to pacp: peers found on it at start are
	// adopted and parked.
	PeerLinger time.Duration
	// StateFile, if set, is a file where the fronted-services list is kept
	// so the guard survives a full reboot (the kernel nftables table is
	// gone then, so the in-table carry-over cannot help, and the controller
	// may be unreachable at start). The controller stays the authority: the
	// first sync replaces whatever was loaded. Empty disables persistence.
	StateFile string
	// Services is the fronted-services list to start with when neither the
	// kernel nor StateFile has one (a gateway that never reached its
	// controller). Like StateFile, the first sync replaces it.
	Services []string
}

// Device identity on the data plane: each Rule carries the device's
// controller-assigned tunnel address (signed into the grant), and the IPv6
// address that follows from it (svcaddr.Tunnel6). WireGuard's cryptokey
// routing drops packets from a peer whose source address is outside its
// AllowedIPs, so with AllowedIPs = those two addresses a source address on
// the tunnel interface identifies the key that sent it. The controller never
// reuses an address (see store.schemaAfterMigrate), and Apply refuses a rule
// whose key/address pairing contradicts one already installed.

// WireGuard enforces grants on a real WireGuard interface:
//
//   - Apply makes sure the device is a peer on Interface (wgctrl, AllowedIPs
//     = its tunnel addresses) and adds the element (tunnel ip . service ip .
//     service port) to the nftables set for the service's IP version and
//     protocol (see kinds). The element carries the rule's TTL as a kernel
//     timeout, so access ends even if the agent dies.
//   - Every packet arriving on Interface, new or established, must match the
//     set (input and forward hooks); anything else from the tunnel is
//     dropped. Removing an element therefore also cuts open connections.
//   - Nothing may open a connection to a device: only answers to what a device
//     started leave through Interface.
//   - Remove deletes the element, and removes the peer when no rule needs it.
//   - Allowed reads the kernel's set and the device's peer list back; it does
//     not trust the backend's own bookkeeping.
//
// WireGuard has no notion of time-limited peers; expiry decisions stay in
// the agent, with the kernel timeout only as a backstop.
type WireGuard struct {
	cfg   WireGuardConfig
	mu    sync.Mutex
	nft   *nftables.Conn
	wg    *wgctrl.Client
	table *nftables.Table
	sets  [len(kinds)]*nftables.Set
	// fronted are sets of (service ip . service port). The chains drop
	// traffic to any element that did not arrive on the WireGuard
	// interface, so a fronted service is reachable only through the tunnel.
	fronted    [len(kinds)]*nftables.Set
	frontedCur map[element]bool
	// stateSaved: StateFile holds frontedCur. stateFailed: the last save
	// failed and was already reported.
	stateSaved, stateFailed bool
	rules                   map[string]wgRule    // by grant ID
	peers                   map[wgtypes.Key]bool // peers this backend added
	// atStart is what the previous table's set held when this backend
	// started, element key -> remaining kernel timeout (0 = none). Read
	// before the table is recreated, as evidence for grants that ended
	// while no agent was running.
	atStart map[element]time.Duration
	parked  map[wgtypes.Key]time.Time // parked peer -> when Sweep removes it
	// installed is the kernel's handles of this backend's rules, by chain,
	// as last written. Verify compares them with what is there now.
	installed map[string][]uint64
}

// kinds are the sorts of service, one pair of sets and rules each. The first
// is the only one versions before 0.6 had; it keeps their names and layout, so
// an upgraded agent can read the table an older one left.
var kinds = [4]struct {
	suffix  string
	v6, udp bool
}{{"", false, false}, {"_udp", false, true}, {"6", true, false}, {"6_udp", true, true}}

// addrLen is the size of an address of the kind.
func addrLen(kind int) int {
	if kinds[kind].v6 {
		return 16
	}
	return 4
}

// element is a key in one of the sets of a kind: addresses, then the port in
// four bytes. key holds the bytes, a string so that it can be compared.
type element struct {
	kind int
	key  string
}

// elementOf builds the bytes of a set element: the addresses in before, the
// service's address, its port.
func elementOf(a svcaddr.Addr, before ...netip.Addr) element {
	e := element{}
	for i, k := range kinds {
		if k.v6 == a.Addr().Is6() && k.udp == a.UDP {
			e.kind = i
		}
	}
	var b []byte
	for _, ip := range append(before, a.Addr()) {
		b = append(b, ip.AsSlice()...)
	}
	b = binary.BigEndian.AppendUint16(b, a.Port())
	e.key = string(append(b, 0, 0))
	return e
}

// String is the element the way nft prints it.
func (e element) String() string {
	n, out := addrLen(e.kind), ""
	for k := e.key; len(k) > 4; k = k[n:] {
		ip, _ := netip.AddrFromSlice([]byte(k[:n]))
		out += ip.String() + " . "
	}
	return out + strconv.Itoa(int(binary.BigEndian.Uint16([]byte(e.key[len(e.key)-4:]))))
}

type wgRule struct {
	Rule
	key     element
	expires time.Time // zero = no data-plane expiry
	// leaving: the rule was taken away but the kernel refused part of that.
	// It is kept so the next Remove, Park or Sweep tries again; park says
	// which of the two was asked.
	leaving, park bool
}

// NewWireGuard checks the interface exists and installs a fresh nftables
// table. Any previous table of the same name is deleted first, so an agent
// restart starts closed and reinstalls from the controller's snapshot.
func NewWireGuard(cfg WireGuardConfig) (*WireGuard, error) {
	if cfg.Table == "" {
		cfg.Table = "pacp"
	}
	if cfg.PeerLinger == 0 {
		cfg.PeerLinger = 10 * time.Minute
	}
	if cfg.Interface == "" || len(cfg.Interface) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("wireguard: bad interface name %q", cfg.Interface)
	}
	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("wireguard: wgctrl: %w", err)
	}
	if _, err := wg.Device(cfg.Interface); err != nil {
		wg.Close()
		return nil, fmt.Errorf("wireguard: device %s: %w", cfg.Interface, err)
	}
	nft, err := nftables.New()
	if err != nil {
		wg.Close()
		return nil, fmt.Errorf("wireguard: nftables: %w", err)
	}
	w := &WireGuard{cfg: cfg, nft: nft, wg: wg, rules: map[string]wgRule{}, peers: map[wgtypes.Key]bool{}, atStart: map[element]time.Duration{}, parked: map[wgtypes.Key]time.Time{}, frontedCur: map[element]bool{}}
	if err := w.install(); err != nil {
		wg.Close()
		return nil, err
	}
	if err := w.adoptPeers(); err != nil {
		wg.Close()
		return nil, err
	}
	return w, nil
}

// adoptPeers takes over peers left on the interface by a previous agent
// process. Without this they would keep their AllowedIPs forever (the
// fresh nftables table still drops their traffic, but nothing would ever
// remove them). Each is parked: no AllowedIPs, removed after PeerLinger
// unless a grant re-applies it, in which case its session is reused.
func (w *WireGuard) adoptPeers() error {
	dev, err := w.wg.Device(w.cfg.Interface)
	if err != nil {
		return fmt.Errorf("wireguard: read peers: %w", err)
	}
	for _, p := range dev.Peers {
		w.peers[p.PublicKey] = true
		if err := w.parkPeer(p.PublicKey); err != nil {
			return err
		}
	}
	return nil
}

// parkPeer clears a peer's AllowedIPs and schedules its removal, or removes
// it now if parking is disabled. Caller holds w.mu (or is the constructor).
func (w *WireGuard) parkPeer(k wgtypes.Key) error {
	if w.cfg.PeerLinger < 0 {
		return w.removePeer(k)
	}
	if err := w.wg.ConfigureDevice(w.cfg.Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: k, UpdateOnly: true, ReplaceAllowedIPs: true}}}); err != nil {
		return fmt.Errorf("park peer: %w", err)
	}
	w.parked[k] = time.Now().Add(w.cfg.PeerLinger)
	return nil
}

// removePeer takes a device out of WireGuard. Caller holds w.mu.
func (w *WireGuard) removePeer(k wgtypes.Key) error {
	delete(w.parked, k)
	if !w.peers[k] {
		return nil
	}
	if err := w.wg.ConfigureDevice(w.cfg.Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: k, Remove: true}}}); err != nil {
		return fmt.Errorf("remove peer: %w", err)
	}
	delete(w.peers, k)
	return nil
}

// sweep removes parked peers whose linger has passed. Caller holds w.mu.
func (w *WireGuard) sweep() error {
	var errs []error
	for k, at := range w.parked {
		if !time.Now().Before(at) {
			errs = append(errs, w.removePeer(k))
		}
	}
	for id, r := range w.rules {
		if r.leaving {
			errs = append(errs, w.finish(id))
		}
	}
	return errors.Join(errs...)
}

// Sweep removes parked peers whose linger has passed and finishes removals
// that failed. The agent calls it on every tick.
func (w *WireGuard) Sweep() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sweep()
}

// Parked lists parked peers, for display.
func (w *WireGuard) Parked() []ParkedPeer {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]ParkedPeer, 0, len(w.parked))
	for k, at := range w.parked {
		out = append(out, ParkedPeer{DeviceKey: k.String(), RemoveAt: at.UTC()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceKey < out[j].DeviceKey })
	return out
}

// ifname is an interface name the way the kernel compares it: 16 bytes,
// filled up with zeros.
func ifname(n string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, n)
	return b
}

// install writes the firewall table at the start. What an earlier process
// left in it about fronted services is carried over.
func (w *WireGuard) install() error {
	tables, err := w.nft.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("wireguard: list tables: %w", err)
	}
	// The services the previous agent kept tunnel-only. They carry over in
	// the same transaction that replaces the table, because this agent learns
	// its own list from the controller and that may be unreachable now.
	w.frontedCur = map[element]bool{}
	exists := false
	for _, t := range tables {
		if t.Name == w.cfg.Table {
			for i, kind := range kinds {
				if old, err := w.nft.GetSetByName(t, "fronted"+kind.suffix); err == nil {
					els, err := w.nft.GetSetElements(old)
					if err != nil {
						return fmt.Errorf("wireguard: read fronted set: %w", err)
					}
					for _, e := range els {
						if len(e.Key) == addrLen(i)+4 {
							w.frontedCur[element{i, string(e.Key)}] = true
						}
					}
				}
				if old, err := w.nft.GetSetByName(t, "grants"+kind.suffix); err == nil {
					if els, err := w.nft.GetSetElements(old); err == nil {
						for _, e := range els {
							if len(e.Key) == 2*addrLen(i)+4 {
								w.atStart[element{i, string(e.Key)}] = e.Expires
							}
						}
					}
				}
			}
			exists = true
		}
	}
	// A full reboot loses the kernel table, so nothing was carried over
	// above. Re-apply the last persisted list, if any, so the guard is on
	// from the first moment even before the controller can be reached. A
	// stale list can only over-block non-tunnel traffic (fail-safe); the
	// first sync reconciles it.
	if len(w.frontedCur) == 0 && w.cfg.StateFile != "" {
		for _, k := range loadFronted(w.cfg.StateFile) {
			w.frontedCur[k] = true
		}
	}
	if len(w.frontedCur) == 0 {
		for _, a := range w.cfg.Services {
			k, err := frontedKey(a)
			if err != nil {
				return fmt.Errorf("wireguard: %w", err)
			}
			w.frontedCur[k] = true
		}
	}
	return w.write(exists)
}

// matchKind passes only packets of the kind's IP version and protocol.
func matchKind(kind int) []expr.Any {
	family, proto := byte(unix.NFPROTO_IPV4), byte(unix.IPPROTO_TCP)
	if kinds[kind].v6 {
		family = unix.NFPROTO_IPV6
	}
	if kinds[kind].udp {
		proto = unix.IPPROTO_UDP
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
	}
}

// regAfter is the register that follows n addresses of the kind in a set key.
// The kernel has registers 1 to 4 of 16 bytes, and 8 to 23 of 4 bytes over the
// same memory: 8 to 11 are register 1.
func regAfter(kind, n int) uint32 { return uint32(8 + n*addrLen(kind)/4) }

// saddr loads the packet's sender address into a register.
func saddr(kind int, reg uint32) expr.Any {
	off := uint32(12)
	if kinds[kind].v6 {
		off = 8
	}
	return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: uint32(addrLen(kind))}
}

// daddr loads the packet's receiver address into a register.
func daddr(kind int, reg uint32) expr.Any {
	off := uint32(16)
	if kinds[kind].v6 {
		off = 24
	}
	return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: uint32(addrLen(kind))}
}

// dport reads the destination port, in the same place for TCP and UDP.
func dport(reg uint32) expr.Any {
	return &expr.Payload{DestRegister: reg, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}
}

// maxElements per netlink message: one message holds at most 64 KiB.
const maxElements = 500

// addElements adds elements to a set in portions that fit into one message
// to the kernel.
func (w *WireGuard) addElements(set *nftables.Set, els []nftables.SetElement) error {
	for c := range slices.Chunk(els, maxElements) {
		if err := w.nft.SetAddElements(set, c); err != nil {
			return err
		}
	}
	return nil
}

// write puts the whole table in place in one transaction, from frontedCur and
// rules, replacing the table of that name if replace is set. Caller holds w.mu
// (or is the constructor).
func (w *WireGuard) write(replace bool) error {
	if replace {
		w.nft.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: w.cfg.Table})
	}
	var fronted, grants [len(kinds)][]nftables.SetElement
	for k := range w.frontedCur {
		fronted[k.kind] = append(fronted[k.kind], nftables.SetElement{Key: []byte(k.key)})
	}
	done := map[element]bool{}
	for _, r := range w.rules {
		if done[r.key] {
			continue
		}
		done[r.key] = true
		if need, ttl := w.needs(r.key); need {
			grants[r.key.kind] = append(grants[r.key.kind], nftables.SetElement{Key: []byte(r.key.key), Timeout: ttl})
		}
	}
	w.table = w.nft.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: w.cfg.Table})
	for i, kind := range kinds {
		ip := nftables.TypeIPAddr
		if kind.v6 {
			ip = nftables.TypeIP6Addr
		}
		w.sets[i] = &nftables.Set{Table: w.table, Name: "grants" + kind.suffix, HasTimeout: true, Concatenation: true,
			KeyType: nftables.MustConcatSetType(ip, ip, nftables.TypeInetService)}
		w.fronted[i] = &nftables.Set{Table: w.table, Name: "fronted" + kind.suffix, Concatenation: true,
			KeyType: nftables.MustConcatSetType(ip, nftables.TypeInetService)}
		for set, els := range map[*nftables.Set][]nftables.SetElement{w.sets[i]: grants[i], w.fronted[i]: fronted[i]} {
			if err := w.nft.AddSet(set, nil); err != nil {
				return fmt.Errorf("wireguard: add set %s: %w", set.Name, err)
			}
			if err := w.addElements(set, els); err != nil {
				return fmt.Errorf("wireguard: fill set %s: %w", set.Name, err)
			}
		}
	}
	accept := nftables.ChainPolicyAccept
	for _, hook := range []struct {
		name string
		hook *nftables.ChainHook
	}{{"input", nftables.ChainHookInput}, {"forward", nftables.ChainHookForward}} {
		ch := w.nft.AddChain(&nftables.Chain{Name: hook.name, Table: w.table, Type: nftables.ChainTypeFilter,
			Hooknum: hook.hook, Priority: nftables.ChainPriorityFilter, Policy: &accept})
		// iifname != wg . daddr . dport @fronted drop, for each kind
		// A fronted service may be reached only through the tunnel; any other
		// path to it is dropped before the grant rules run. Forward: another
		// host behind the gateway, or the gateway routing plain traffic.
		// Input: a service on the gateway machine itself, reached from its
		// ordinary network. Loopback stays open: the machine may use its own
		// services.
		guard := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifname(w.cfg.Interface)},
		}
		if hook.name == "input" {
			guard = append(guard, &expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: ifname("lo")})
		}
		for i := range kinds {
			w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: slices.Concat(guard, matchKind(i), []expr.Any{
				daddr(i, 1), dport(regAfter(i, 1)),
				&expr.Lookup{SourceRegister: 1, SetName: w.fronted[i].Name, SetID: w.fronted[i].ID},
				&expr.Verdict{Kind: expr.VerdictDrop},
			})})
		}
		iif := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(w.cfg.Interface)},
		}
		// iifname wg . saddr . daddr . dport @grants accept, for each kind
		for i := range kinds {
			w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: slices.Concat(iif, matchKind(i), []expr.Any{
				saddr(i, 1), daddr(i, regAfter(i, 1)), dport(regAfter(i, 2)),
				&expr.Lookup{SourceRegister: 1, SetName: w.sets[i].Name, SetID: w.sets[i].ID},
				&expr.Verdict{Kind: expr.VerdictAccept},
			})})
		}
		// iifname wg drop
		w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: append(append([]expr.Any{}, iif...), &expr.Verdict{Kind: expr.VerdictDrop})})
	}
	// oifname wg . ct state not established, not related: drop
	// A grant lets a device open connections, never the other way round. The
	// grants rule looks at each packet by itself, so without this a service
	// that was broken into could connect to the device from its own port: the
	// device's answers look exactly like granted traffic. Output: the same for
	// a service on the gateway machine.
	for _, hook := range []struct {
		name string
		hook *nftables.ChainHook
	}{{"forward", nftables.ChainHookForward}, {"output", nftables.ChainHookOutput}} {
		// Adding a chain that is there already changes nothing.
		ch := w.nft.AddChain(&nftables.Chain{Name: hook.name, Table: w.table, Type: nftables.ChainTypeFilter,
			Hooknum: hook.hook, Priority: nftables.ChainPriorityFilter, Policy: &accept})
		w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(w.cfg.Interface)},
			&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4,
				Mask: binary.NativeEndian.AppendUint32(nil, expr.CtStateBitESTABLISHED|expr.CtStateBitRELATED), Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: make([]byte, 4)},
			&expr.Verdict{Kind: expr.VerdictDrop},
		}})
	}
	if err := w.nft.Flush(); err != nil {
		return fmt.Errorf("wireguard: install nftables table %s: %w", w.cfg.Table, err)
	}
	var err error
	if w.installed, err = w.handles(); err != nil {
		return fmt.Errorf("wireguard: read back table %s: %w", w.cfg.Table, err)
	}
	return nil
}

// handles reads the kernel's handles of the rules in this backend's chains.
// The kernel gives every rule a new one, so a table that was deleted, flushed,
// edited or put back by something else reads differently. An absent table
// reads as empty.
func (w *WireGuard) handles() (map[string][]uint64, error) {
	chains, err := w.nft.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, err
	}
	out := map[string][]uint64{}
	for _, c := range chains {
		if c.Table.Name != w.cfg.Table || c.Hooknum == nil {
			continue
		}
		rules, err := w.nft.GetRules(c.Table, c)
		if err != nil {
			return nil, err
		}
		out[c.Name] = []uint64{}
		for _, r := range rules {
			out[c.Name] = append(out[c.Name], r.Handle)
		}
	}
	return out, nil
}

// Verify checks that the kernel still holds this backend's table and the peers
// of its rules, and puts back what is missing. Other software on the gateway
// can take the table away without meaning to: "nft flush ruleset", which is
// what restarting nftables.service does on many systems, deletes every table,
// and with it all the filtering of tunnel traffic. repaired says what was
// wrong, "" if nothing was.
func (w *WireGuard) Verify() (repaired string, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now, err := w.handles()
	if err != nil {
		return "", fmt.Errorf("read firewall rules: %w", err)
	}
	if !maps.EqualFunc(now, w.installed, slices.Equal) {
		tables, err := w.nft.ListTablesOfFamily(nftables.TableFamilyINet)
		if err != nil {
			return "", fmt.Errorf("read firewall tables: %w", err)
		}
		exists := slices.ContainsFunc(tables, func(t *nftables.Table) bool { return t.Name == w.cfg.Table })
		if err := w.write(exists); err != nil {
			return "", err
		}
		repaired = "firewall table " + w.cfg.Table + " was removed by other software on the gateway"
		if exists {
			repaired = "firewall rules in table " + w.cfg.Table + " were changed by other software on the gateway"
		}
	}
	peers, err := w.restorePeers()
	if err != nil {
		return repaired, err
	}
	if peers > 0 {
		if repaired != "" {
			repaired += "; "
		}
		repaired += fmt.Sprintf("%d device(s) were missing from the WireGuard interface", peers)
	}
	return repaired, nil
}

// restorePeers adds the peers that installed rules need and the interface no
// longer has (it was taken down and up again). Caller holds w.mu.
func (w *WireGuard) restorePeers() (int, error) {
	if len(w.rules) == 0 {
		return 0, nil
	}
	dev, err := w.wg.Device(w.cfg.Interface)
	if err != nil {
		return 0, fmt.Errorf("read wireguard device: %w", err)
	}
	have := map[wgtypes.Key]bool{}
	for _, p := range dev.Peers {
		have[p.PublicKey] = true
	}
	n := 0
	for _, r := range w.rules {
		if r.leaving || have[r.DeviceKey] {
			continue
		}
		if err := w.setPeer(r.DeviceKey, r.TunnelIP); err != nil {
			return n, err
		}
		have[r.DeviceKey] = true
		n++
	}
	return n, nil
}

// setPeer makes the device a peer that may use exactly its tunnel addresses.
func (w *WireGuard) setPeer(k wgtypes.Key, ip netip.Addr) error {
	return w.wg.ConfigureDevice(w.cfg.Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey: k, ReplaceAllowedIPs: true,
		AllowedIPs: []net.IPNet{{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)},
			{IP: svcaddr.Tunnel6(ip).AsSlice(), Mask: net.CIDRMask(128, 128)}},
	}}})
}

// InstallGuard puts the firewall table in place before the agent runs, from
// the saved list of services (StateFile, else Services), so a gateway that
// boots does not route plain traffic to them in between. The interface does
// not have to exist yet. A table that is already there is left alone: it
// belongs to a running or earlier agent. It returns how many services the
// table guards.
func InstallGuard(cfg WireGuardConfig) (services int, installed bool, err error) {
	if cfg.Table == "" {
		cfg.Table = "pacp"
	}
	if cfg.Interface == "" || len(cfg.Interface) >= unix.IFNAMSIZ {
		return 0, false, fmt.Errorf("wireguard: bad interface name %q", cfg.Interface)
	}
	if b, err := os.ReadFile(cfg.StateFile); err == nil {
		var l []string
		if err := json.Unmarshal(b, &l); err != nil {
			return 0, false, fmt.Errorf("saved list %s is damaged: %w", cfg.StateFile, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, false, err
	}
	nft, err := nftables.New()
	if err != nil {
		return 0, false, fmt.Errorf("wireguard: nftables: %w", err)
	}
	tables, err := nft.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return 0, false, fmt.Errorf("wireguard: list tables: %w", err)
	}
	if slices.ContainsFunc(tables, func(t *nftables.Table) bool { return t.Name == cfg.Table }) {
		return 0, false, nil
	}
	w := &WireGuard{cfg: cfg, nft: nft}
	if err := w.install(); err != nil {
		return 0, false, err
	}
	return len(w.frontedCur), true, nil
}

// Name and Simulated are part of the Backend interface.
func (w *WireGuard) Name() string    { return "wireguard:" + w.cfg.Interface }
func (w *WireGuard) Simulated() bool { return false }

// frontedKey builds the (ip . port) element for a service address.
func frontedKey(addr string) (element, error) {
	a, err := svcaddr.Parse(addr)
	if err != nil {
		return element{}, err
	}
	return elementOf(a), nil
}

// loadFronted reads the persisted fronted-services keys. A missing or
// unreadable file yields nothing: the guard then waits for the first sync,
// the same as before persistence existed.
func loadFronted(path string) []element {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var addrs []string
	if err := json.Unmarshal(b, &addrs); err != nil {
		return nil
	}
	var out []element
	for _, a := range addrs {
		if k, err := frontedKey(a); err == nil {
			out = append(out, k)
		}
	}
	return out
}

// saveFronted persists the fronted-services list atomically: write a temp
// file, rename it, and sync both to disk (the point is to survive a power cut).
func saveFronted(path string, addrs []string) error {
	addrs = append([]string{}, addrs...) // the caller's slice is the snapshot's
	sort.Strings(addrs)
	b, err := json.Marshal(addrs)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync() // the rename itself
}

// GuardServices makes exactly addrs reachable only through the tunnel: the
// forward chain's guard rule drops traffic to any of them that did not come
// in on the WireGuard interface. It is idempotent and only touches the kernel
// when the set actually changes, so the agent can call it on every sync.
func (w *WireGuard) GuardServices(addrs []string) error {
	want := make(map[element]bool, len(addrs))
	for _, a := range addrs {
		k, err := frontedKey(a)
		if err != nil {
			return fmt.Errorf("wireguard guard: %w", err)
		}
		want[k] = true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var add, del [len(kinds)][]nftables.SetElement
	changed := false
	for k := range want {
		if !w.frontedCur[k] {
			add[k.kind] = append(add[k.kind], nftables.SetElement{Key: []byte(k.key)})
			changed = true
		}
	}
	for k := range w.frontedCur {
		if !want[k] {
			del[k.kind] = append(del[k.kind], nftables.SetElement{Key: []byte(k.key)})
			changed = true
		}
	}
	if !changed {
		// Still save: the list may have been carried over from the old table,
		// or an earlier save may have failed.
		return w.saveState(addrs)
	}
	for i := range kinds {
		for c := range slices.Chunk(del[i], maxElements) {
			if err := w.nft.SetDeleteElements(w.fronted[i], c); err != nil {
				return fmt.Errorf("wireguard guard: delete elements: %w", err)
			}
		}
		if err := w.addElements(w.fronted[i], add[i]); err != nil {
			return fmt.Errorf("wireguard guard: add elements: %w", err)
		}
	}
	if err := w.nft.Flush(); err != nil {
		return fmt.Errorf("wireguard guard: flush: %w", err)
	}
	w.frontedCur = want
	w.stateSaved = false
	return w.saveState(addrs)
}

// saveState writes the list to StateFile unless it is already there. A failed
// save is retried on every call but reported once, so an unwritable directory
// does not add a report per sync. Caller holds w.mu.
func (w *WireGuard) saveState(addrs []string) error {
	if w.cfg.StateFile == "" || w.stateSaved {
		return nil
	}
	if err := saveFronted(w.cfg.StateFile, addrs); err != nil {
		if w.stateFailed {
			return nil
		}
		w.stateFailed = true
		return fmt.Errorf("wireguard guard: active now, but not saved for the next reboot: %w", err)
	}
	w.stateSaved, w.stateFailed = true, false
	return nil
}

// elementKey is the element that lets r's traffic through: from the device's
// tunnel address of the service's IP version.
func (w *WireGuard) elementKey(r Rule) (element, error) {
	src := r.TunnelIP
	if !src.IsValid() || !src.Is4() {
		return element{}, fmt.Errorf("no IPv4 tunnel address assigned to device %s", r.DeviceKey)
	}
	a, err := svcaddr.Parse(r.ServiceAddr)
	if err != nil {
		return element{}, err
	}
	if a.Addr().Is6() {
		src = svcaddr.Tunnel6(src)
	}
	return elementOf(a, src), nil
}

// Apply installs or refreshes the rule for r.GrantID.
func (w *WireGuard) Apply(_ context.Context, r Rule) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	key, err := w.elementKey(r)
	src := r.TunnelIP
	if err != nil {
		return fmt.Errorf("wireguard apply %s: %w", r.GrantID, err)
	}
	if r.TTL < 0 || (r.TTL > 0 && r.TTL < time.Millisecond) {
		return fmt.Errorf("wireguard apply %s: TTL %s already elapsed", r.GrantID, r.TTL)
	}
	// One key, one address, both ways. A contradiction means the controller
	// reassigned an address or a key, which it must never do; refuse rather
	// than move the /32 to another peer (WireGuard would silently do so).
	for id, other := range w.rules {
		if id == r.GrantID {
			continue
		}
		if other.DeviceKey == r.DeviceKey && other.TunnelIP != src {
			return fmt.Errorf("wireguard apply %s: device %s already installed with tunnel address %s, not %s", r.GrantID, r.DeviceKey, other.TunnelIP, src)
		}
		if other.TunnelIP == src && other.DeviceKey != r.DeviceKey {
			return fmt.Errorf("wireguard apply %s: tunnel address %s already belongs to another device's installed grant %s", r.GrantID, src, id)
		}
	}
	if err := w.setPeer(r.DeviceKey, src); err != nil {
		return fmt.Errorf("wireguard apply %s: configure peer: %w", r.GrantID, err)
	}
	w.peers[r.DeviceKey] = true
	delete(w.parked, r.DeviceKey) // un-park: same peer, so its session is reused
	wr := wgRule{Rule: r, key: key}
	if r.TTL > 0 {
		wr.expires = time.Now().Add(r.TTL)
	}
	w.rules[r.GrantID] = wr
	return w.syncElement(key)
}

// needs reports whether a rule still needs the kernel element key, and the
// longest remaining TTL among those rules (0 = no timeout). Caller holds w.mu.
func (w *WireGuard) needs(key element) (need bool, ttl time.Duration) {
	forever := false
	for _, r := range w.rules {
		if r.key != key || r.leaving {
			continue
		}
		if r.expires.IsZero() {
			need, forever = true, true
			continue
		}
		if left := time.Until(r.expires); left >= time.Millisecond {
			need = true
			if left > ttl {
				ttl = left
			}
		}
	}
	if forever {
		ttl = 0
	}
	return need, ttl
}

// syncElement makes the kernel element for key match the rules that need it:
// present with the longest remaining TTL among them, or absent. An error means
// that the kernel does not hold what it should. Caller holds w.mu.
func (w *WireGuard) syncElement(key element) error {
	need, ttl := w.needs(key)
	// Delete then re-add: the kernel keeps an element's original timeout
	// when it is added again, so a changed TTL needs a fresh element.
	if err := w.nft.SetDeleteElements(w.sets[key.kind], []nftables.SetElement{{Key: []byte(key.key)}}); err != nil {
		return err
	}
	if err := w.nft.Flush(); err != nil {
		// Normal when the element is not there. Anything else, a missing
		// table included, must not pass for a removal.
		els, rerr := w.nft.GetSetElements(w.sets[key.kind])
		if rerr != nil {
			return fmt.Errorf("delete nftables element: %w", errors.Join(err, rerr))
		}
		if slices.ContainsFunc(els, func(e nftables.SetElement) bool { return string(e.Key) == key.key }) {
			return fmt.Errorf("delete nftables element: %w", err)
		}
	}
	if !need {
		return nil
	}
	if err := w.nft.SetAddElements(w.sets[key.kind], []nftables.SetElement{{Key: []byte(key.key), Timeout: ttl}}); err != nil {
		return err
	}
	if err := w.nft.Flush(); err != nil {
		return fmt.Errorf("add nftables element: %w", err)
	}
	return nil
}

// Remove deletes the rule for grantID and, if no other rule needs the
// device, removes its WireGuard peer at once (revocation, retirement). A
// missing rule is not an error.
func (w *WireGuard) Remove(_ context.Context, grantID string) error {
	return w.take(grantID, false)
}

// Park deletes the rule for grantID like Remove, but if it was the
// device's last rule the peer is parked (no AllowedIPs) for PeerLinger
// instead of removed, so access given back soon reconnects at once. Used
// for local expiry and strict-mode suspension.
func (w *WireGuard) Park(_ context.Context, grantID string) error {
	return w.take(grantID, true)
}

// take marks a grant's rule as leaving and takes it out of the kernel. park
// keeps the device's WireGuard session for a while.
func (w *WireGuard) take(grantID string, park bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	r, ok := w.rules[grantID]
	if !ok {
		return nil
	}
	r.leaving, r.park = true, park
	w.rules[grantID] = r
	return w.finish(grantID)
}

// finish takes a leaving rule out of the kernel and forgets it once that
// worked. Caller holds w.mu.
func (w *WireGuard) finish(grantID string) error {
	r := w.rules[grantID]
	if err := w.syncElement(r.key); err != nil {
		return fmt.Errorf("wireguard remove %s: %w", grantID, err)
	}
	for _, other := range w.rules {
		if other.DeviceKey == r.DeviceKey && !other.leaving {
			delete(w.rules, grantID)
			return nil
		}
	}
	var err error
	if r.park {
		err = w.parkPeer(r.DeviceKey)
	} else {
		err = w.removePeer(r.DeviceKey)
	}
	if err != nil {
		return fmt.Errorf("wireguard remove %s: %w", grantID, err)
	}
	delete(w.rules, grantID)
	return nil
}

// ForgetDevice implements DeviceForgetter: it removes the device's peer
// (for example one adopted and parked after a restart) unless a rule still
// uses it.
func (w *WireGuard) ForgetDevice(k wgtypes.Key) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, r := range w.rules {
		if r.DeviceKey == k {
			return false, nil
		}
	}
	if !w.peers[k] {
		return false, nil
	}
	if err := w.removePeer(k); err != nil {
		return false, err
	}
	return true, nil
}

// Allowed probes the kernel: the set element and the WireGuard peer must
// both be present.
func (w *WireGuard) Allowed(device wgtypes.Key, serviceID string) (string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	inst, err := w.readBack()
	if err != nil {
		return "", false // fail closed
	}
	ids := make([]string, 0, len(inst))
	for id := range inst {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := w.rules[id]
		if r.DeviceKey == device && r.ServiceID == serviceID && inst[id].PeerOK && inst[id].Element != "" {
			return id, true
		}
	}
	return "", false
}

// Permits reads the kernel set and peer list and reports whether r's
// traffic (its tunnel address to its service address) would pass now.
func (w *WireGuard) Permits(r Rule) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	key, err := w.elementKey(r)
	if err != nil {
		return false, err
	}
	els, err := w.nft.GetSetElements(w.sets[key.kind])
	if err != nil {
		return false, fmt.Errorf("read nftables set: %w", err)
	}
	for _, e := range els {
		if string(e.Key) == key.key {
			return true, nil
		}
	}
	return false, nil
}

// AtStart reports whether r's element was in the previous table when this
// backend started, and its remaining kernel timeout then.
func (w *WireGuard) AtStart(r Rule) (bool, time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	key, err := w.elementKey(r)
	if err != nil {
		return false, 0, false
	}
	left, ok := w.atStart[key]
	return ok, left, true
}

// Installed returns the kernel state for every rule the backend manages.
func (w *WireGuard) Installed() ([]Installed, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	m, err := w.readBack()
	if err != nil {
		return nil, err
	}
	out := make([]Installed, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GrantID < out[j].GrantID })
	return out, nil
}

// readBack returns, per managed grant, what the kernel holds. Grants whose
// element is gone (for example removed by the kernel timeout) have an empty
// Element. Caller holds w.mu.
func (w *WireGuard) readBack() (map[string]Installed, error) {
	byKey := map[element]nftables.SetElement{}
	for i, set := range w.sets {
		els, err := w.nft.GetSetElements(set)
		if err != nil {
			return nil, fmt.Errorf("read nftables set: %w", err)
		}
		for _, e := range els {
			byKey[element{i, string(e.Key)}] = e
		}
	}
	dev, err := w.wg.Device(w.cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("read wireguard device: %w", err)
	}
	peerHas := map[wgtypes.Key][]net.IPNet{}
	for _, p := range dev.Peers {
		peerHas[p.PublicKey] = p.AllowedIPs
	}
	peerOK := func(r wgRule) bool {
		ip, bits := r.TunnelIP, 32
		if kinds[r.key.kind].v6 {
			ip, bits = svcaddr.Tunnel6(ip), 128
		}
		return slices.ContainsFunc(peerHas[r.DeviceKey], func(a net.IPNet) bool {
			ones, _ := a.Mask.Size()
			return ones == bits && a.IP.Equal(ip.AsSlice())
		})
	}
	out := map[string]Installed{}
	for id, r := range w.rules {
		in := Installed{GrantID: id, PeerOK: peerOK(r)}
		if e, ok := byKey[r.key]; ok {
			in.Element = r.key.String()
			in.Remaining = e.Expires
		}
		out[id] = in
	}
	return out, nil
}

// Teardown deletes the nftables table and the peers this backend added.
// Agents normally do not call it: leaving the table lets the kernel timeouts
// keep bounding access after the agent exits.
func (w *WireGuard) Teardown() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var errs []error
	w.nft.DelTable(w.table)
	errs = append(errs, w.nft.Flush())
	var pcs []wgtypes.PeerConfig
	for k := range w.peers {
		pcs = append(pcs, wgtypes.PeerConfig{PublicKey: k, Remove: true})
	}
	if len(pcs) > 0 {
		errs = append(errs, w.wg.ConfigureDevice(w.cfg.Interface, wgtypes.Config{Peers: pcs}))
	}
	errs = append(errs, w.wg.Close())
	return errors.Join(errs...)
}

var (
	_ Backend      = (*WireGuard)(nil)
	_ Prober       = (*WireGuard)(nil)
	_ Parker       = (*WireGuard)(nil)
	_ Sweeper      = (*WireGuard)(nil)
	_ Verifier     = (*WireGuard)(nil)
	_ ServiceGuard = (*WireGuard)(nil)
)

//go:build linux

package enforce

import (
	"bytes"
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
// controller-assigned tunnel address (signed into the grant). WireGuard's
// cryptokey routing drops packets from a peer whose source address is
// outside its AllowedIPs, so with AllowedIPs = that /32 a source address on
// the tunnel interface identifies the key that sent it. The controller never
// reuses an address (see store.schemaAfterMigrate), and Apply refuses a rule
// whose key/address pairing contradicts one already installed.

// WireGuard enforces grants on a real WireGuard interface:
//
//   - Apply makes sure the device is a peer on Interface (wgctrl, AllowedIPs
//     = its tunnel /32) and adds the element (tunnel ip . service ip .
//     service port) to an nftables set. The element carries the rule's TTL
//     as a kernel timeout, so access ends even if the agent dies.
//   - Every packet arriving on Interface, new or established, must match the
//     set (input and forward hooks); anything else from the tunnel is
//     dropped. Removing an element therefore also cuts open connections.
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
	set   *nftables.Set
	// fronted is a set of (service ip . service port). The forward chain
	// drops traffic to any element that did not arrive on the WireGuard
	// interface, so a fronted service is reachable only through the tunnel.
	fronted    *nftables.Set
	frontedCur map[[8]byte]bool
	// stateSaved: StateFile holds frontedCur. stateFailed: the last save
	// failed and was already reported.
	stateSaved, stateFailed bool
	rules                   map[string]wgRule    // by grant ID
	peers                   map[wgtypes.Key]bool // peers this backend added
	// atStart is what the previous table's set held when this backend
	// started, element key -> remaining kernel timeout (0 = none). Read
	// before the table is recreated, as evidence for grants that ended
	// while no agent was running.
	atStart map[[12]byte]time.Duration
	parked  map[wgtypes.Key]time.Time // parked peer -> when Sweep removes it
	// installed is the kernel's handles of this backend's rules, by chain,
	// as last written. Verify compares them with what is there now.
	installed map[string][]uint64
}

type wgRule struct {
	Rule
	key     [12]byte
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
	w := &WireGuard{cfg: cfg, nft: nft, wg: wg, rules: map[string]wgRule{}, peers: map[wgtypes.Key]bool{}, atStart: map[[12]byte]time.Duration{}, parked: map[wgtypes.Key]time.Time{}, frontedCur: map[[8]byte]bool{}}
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

func ifname(n string) []byte {
	b := make([]byte, unix.IFNAMSIZ)
	copy(b, n)
	return b
}

func (w *WireGuard) install() error {
	tables, err := w.nft.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return fmt.Errorf("wireguard: list tables: %w", err)
	}
	// The services the previous agent kept tunnel-only. They carry over in
	// the same transaction that replaces the table, because this agent learns
	// its own list from the controller and that may be unreachable now.
	w.frontedCur = map[[8]byte]bool{}
	exists := false
	for _, t := range tables {
		if t.Name == w.cfg.Table {
			if old, err := w.nft.GetSetByName(t, "fronted"); err == nil {
				els, err := w.nft.GetSetElements(old)
				if err != nil {
					return fmt.Errorf("wireguard: read fronted set: %w", err)
				}
				for _, e := range els {
					var k [8]byte
					if len(e.Key) == len(k) {
						copy(k[:], e.Key)
						w.frontedCur[k] = true
					}
				}
			}
			if old, err := w.nft.GetSetByName(t, "grants"); err == nil {
				if els, err := w.nft.GetSetElements(old); err == nil {
					for _, e := range els {
						var k [12]byte
						if len(e.Key) == len(k) {
							copy(k[:], e.Key)
							w.atStart[k] = e.Expires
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

// maxElements per netlink message: one message holds at most 64 KiB.
const maxElements = 500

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
	var fronted, grants []nftables.SetElement
	for k := range w.frontedCur {
		fronted = append(fronted, nftables.SetElement{Key: bytes.Clone(k[:])})
	}
	done := map[[12]byte]bool{}
	for _, r := range w.rules {
		if done[r.key] {
			continue
		}
		done[r.key] = true
		if need, ttl := w.needs(r.key); need {
			grants = append(grants, nftables.SetElement{Key: bytes.Clone(r.key[:]), Timeout: ttl})
		}
	}
	w.table = w.nft.AddTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: w.cfg.Table})
	w.set = &nftables.Set{Table: w.table, Name: "grants", HasTimeout: true, Concatenation: true,
		KeyType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeIPAddr, nftables.TypeInetService)}
	if err := w.nft.AddSet(w.set, nil); err != nil {
		return fmt.Errorf("wireguard: add set: %w", err)
	}
	if err := w.addElements(w.set, grants); err != nil {
		return fmt.Errorf("wireguard: fill set: %w", err)
	}
	w.fronted = &nftables.Set{Table: w.table, Name: "fronted", Concatenation: true,
		KeyType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeInetService)}
	if err := w.nft.AddSet(w.fronted, nil); err != nil {
		return fmt.Errorf("wireguard: add fronted set: %w", err)
	}
	if err := w.addElements(w.fronted, fronted); err != nil {
		return fmt.Errorf("wireguard: fill fronted set: %w", err)
	}
	accept := nftables.ChainPolicyAccept
	for _, hook := range []struct {
		name string
		hook *nftables.ChainHook
	}{{"input", nftables.ChainHookInput}, {"forward", nftables.ChainHookForward}} {
		ch := w.nft.AddChain(&nftables.Chain{Name: hook.name, Table: w.table, Type: nftables.ChainTypeFilter,
			Hooknum: hook.hook, Priority: nftables.ChainPriorityFilter, Policy: &accept})
		// iifname != wg . ip daddr . tcp dport @fronted drop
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
		w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: append(guard,
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
			&expr.Payload{DestRegister: 9, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Lookup{SourceRegister: 1, SetName: w.fronted.Name, SetID: w.fronted.ID},
			&expr.Verdict{Kind: expr.VerdictDrop},
		)})
		iif := []expr.Any{
			&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(w.cfg.Interface)},
		}
		// iifname wg . ip saddr . ip daddr . tcp dport @grants accept
		match := append(append([]expr.Any{}, iif...),
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
			&expr.Payload{DestRegister: 9, Base: expr.PayloadBaseNetworkHeader, Offset: 16, Len: 4},
			&expr.Payload{DestRegister: 10, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Lookup{SourceRegister: 1, SetName: w.set.Name, SetID: w.set.ID},
			&expr.Verdict{Kind: expr.VerdictAccept},
		)
		w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: match})
		// iifname wg drop
		w.nft.AddRule(&nftables.Rule{Table: w.table, Chain: ch, Exprs: append(append([]expr.Any{}, iif...), &expr.Verdict{Kind: expr.VerdictDrop})})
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

// setPeer makes the device a peer that may use exactly its tunnel address.
func (w *WireGuard) setPeer(k wgtypes.Key, ip netip.Addr) error {
	return w.wg.ConfigureDevice(w.cfg.Interface, wgtypes.Config{Peers: []wgtypes.PeerConfig{{
		PublicKey: k, ReplaceAllowedIPs: true,
		AllowedIPs: []net.IPNet{{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)}},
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

func (w *WireGuard) Name() string    { return "wireguard:" + w.cfg.Interface }
func (w *WireGuard) Simulated() bool { return false }

// frontedKey builds the (ipv4 . port) element for a service address.
func frontedKey(addr string) ([8]byte, error) {
	var k [8]byte
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return k, fmt.Errorf("service address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() {
		return k, fmt.Errorf("service address %q: need an IPv4 address", addr)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return k, fmt.Errorf("service address %q: bad port", addr)
	}
	b4 := ip.As4()
	copy(k[0:4], b4[:])
	binary.BigEndian.PutUint16(k[4:6], uint16(p))
	return k, nil
}

// loadFronted reads the persisted fronted-services keys. A missing or
// unreadable file yields nothing: the guard then waits for the first sync,
// the same as before persistence existed.
func loadFronted(path string) [][8]byte {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var addrs []string
	if err := json.Unmarshal(b, &addrs); err != nil {
		return nil
	}
	var out [][8]byte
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
	want := make(map[[8]byte]bool, len(addrs))
	for _, a := range addrs {
		k, err := frontedKey(a)
		if err != nil {
			return fmt.Errorf("wireguard guard: %w", err)
		}
		want[k] = true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var add, del []nftables.SetElement
	for k := range want {
		if !w.frontedCur[k] {
			kk := k
			add = append(add, nftables.SetElement{Key: kk[:]})
		}
	}
	for k := range w.frontedCur {
		if !want[k] {
			kk := k
			del = append(del, nftables.SetElement{Key: kk[:]})
		}
	}
	if len(add) == 0 && len(del) == 0 {
		// Still save: the list may have been carried over from the old table,
		// or an earlier save may have failed.
		return w.saveState(addrs)
	}
	for c := range slices.Chunk(del, maxElements) {
		if err := w.nft.SetDeleteElements(w.fronted, c); err != nil {
			return fmt.Errorf("wireguard guard: delete elements: %w", err)
		}
	}
	if err := w.addElements(w.fronted, add); err != nil {
		return fmt.Errorf("wireguard guard: add elements: %w", err)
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

func (w *WireGuard) elementKey(r Rule) ([12]byte, netip.Addr, error) {
	var k [12]byte
	src := r.TunnelIP
	if !src.IsValid() || !src.Is4() {
		return k, src, fmt.Errorf("no IPv4 tunnel address assigned to device %s", r.DeviceKey)
	}
	host, port, err := net.SplitHostPort(r.ServiceAddr)
	if err != nil {
		return k, src, fmt.Errorf("service address %q: %w", r.ServiceAddr, err)
	}
	dst, err := netip.ParseAddr(host)
	if err != nil || !dst.Is4() {
		return k, src, fmt.Errorf("service address %q: need an IPv4 address", r.ServiceAddr)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return k, src, fmt.Errorf("service address %q: bad port", r.ServiceAddr)
	}
	s4, d4 := src.As4(), dst.As4()
	copy(k[0:4], s4[:])
	copy(k[4:8], d4[:])
	binary.BigEndian.PutUint16(k[8:10], uint16(p))
	return k, src, nil
}

// Apply installs or refreshes the rule for r.GrantID.
func (w *WireGuard) Apply(_ context.Context, r Rule) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	key, src, err := w.elementKey(r)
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
func (w *WireGuard) needs(key [12]byte) (need bool, ttl time.Duration) {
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
func (w *WireGuard) syncElement(key [12]byte) error {
	need, ttl := w.needs(key)
	// Delete then re-add: the kernel keeps an element's original timeout
	// when it is added again, so a changed TTL needs a fresh element.
	if err := w.nft.SetDeleteElements(w.set, []nftables.SetElement{{Key: key[:]}}); err != nil {
		return err
	}
	if err := w.nft.Flush(); err != nil {
		// Normal when the element is not there. Anything else, a missing
		// table included, must not pass for a removal.
		els, rerr := w.nft.GetSetElements(w.set)
		if rerr != nil {
			return fmt.Errorf("delete nftables element: %w", errors.Join(err, rerr))
		}
		if slices.ContainsFunc(els, func(e nftables.SetElement) bool { return bytes.Equal(e.Key, key[:]) }) {
			return fmt.Errorf("delete nftables element: %w", err)
		}
	}
	if !need {
		return nil
	}
	if err := w.nft.SetAddElements(w.set, []nftables.SetElement{{Key: key[:], Timeout: ttl}}); err != nil {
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
	key, _, err := w.elementKey(r)
	if err != nil {
		return false, err
	}
	els, err := w.nft.GetSetElements(w.set)
	if err != nil {
		return false, fmt.Errorf("read nftables set: %w", err)
	}
	for _, e := range els {
		if string(e.Key) == string(key[:]) {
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
	key, _, err := w.elementKey(r)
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
	els, err := w.nft.GetSetElements(w.set)
	if err != nil {
		return nil, fmt.Errorf("read nftables set: %w", err)
	}
	byKey := map[[12]byte]nftables.SetElement{}
	for _, e := range els {
		var k [12]byte
		if len(e.Key) != len(k) {
			continue
		}
		copy(k[:], e.Key)
		byKey[k] = e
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
		for _, a := range peerHas[r.DeviceKey] {
			ones, _ := a.Mask.Size()
			if ones == 32 && a.IP.Equal(r.TunnelIP.AsSlice()) {
				return true
			}
		}
		return false
	}
	out := map[string]Installed{}
	for id, r := range w.rules {
		in := Installed{GrantID: id, PeerOK: peerOK(r)}
		if e, ok := byKey[r.key]; ok {
			s, d := netip.AddrFrom4([4]byte(r.key[0:4])), netip.AddrFrom4([4]byte(r.key[4:8]))
			in.Element = fmt.Sprintf("%s . %s . %d", s, d, binary.BigEndian.Uint16(r.key[8:10]))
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

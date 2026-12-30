// Package enforce defines the data-plane interface an enforcement agent drives.
//
// The agent owns policy logic (verification, local expiry, revocation). A
// Backend only knows how to permit or stop one device reaching one service.
// That split is deliberate: WireGuard has no notion of time-limited peers, so
// expiry must live in the agent, not in the data plane.
package enforce

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Rule permits one device (identified by its WireGuard public key) to reach
// one service address.
type Rule struct {
	GrantID   string
	DeviceKey wgtypes.Key
	// TunnelIP is the device's controller-assigned tunnel address (from
	// the signed grant). A real data plane matches packets on it.
	TunnelIP    netip.Addr
	ServiceID   string
	ServiceAddr string // host:port
	// TTL, when positive, is how long the data plane itself may keep the
	// rule. A real backend hands it to the kernel (nftables element
	// timeout) as a backstop that removes access even if the agent process
	// dies. The agent still removes the rule at its own deadline, which is
	// never later than TTL. Zero means no data-plane expiry.
	TTL time.Duration
}

// Backend applies and removes rules on a data plane.
type Backend interface {
	// Name identifies the backend in logs and audit records.
	Name() string
	// Simulated reports whether decisions are simulated (no packets are
	// actually filtered). Callers must label simulated results as such.
	Simulated() bool
	// Apply installs a rule. It must be idempotent for the same GrantID.
	Apply(ctx context.Context, r Rule) error
	// Remove deletes the rule for grantID. Removing an absent rule is not an
	// error.
	Remove(ctx context.Context, grantID string) error
	// Allowed reports whether traffic from device to service would pass, and
	// which grant permits it. For a real backend this is a probe of the
	// installed configuration; for the simulator it is the decision itself.
	Allowed(device wgtypes.Key, serviceID string) (grantID string, ok bool)
}

// Simulated is an in-memory Backend. It filters no traffic: it records which
// rules would be installed and answers Allowed from that table.
type Simulated struct {
	mu    sync.Mutex
	rules map[string]Rule // by grant ID
}

// NewSimulated returns an empty simulated backend.
func NewSimulated() *Simulated { return &Simulated{rules: map[string]Rule{}} }

// Name, Simulated, Apply, Remove and Allowed are the Backend interface,
// done with a table in memory.
func (s *Simulated) Name() string    { return "simulated-local" }
func (s *Simulated) Simulated() bool { return true }

func (s *Simulated) Apply(_ context.Context, r Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules[r.GrantID] = r
	return nil
}

func (s *Simulated) Remove(_ context.Context, grantID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rules, grantID)
	return nil
}

func (s *Simulated) Allowed(device wgtypes.Key, serviceID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, r := range s.rules {
		if r.DeviceKey == device && r.ServiceID == serviceID {
			return id, true
		}
	}
	return "", false
}

// Rules returns a copy of the installed rules (for display and tests).
func (s *Simulated) Rules() []Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Rule, 0, len(s.rules))
	for _, r := range s.rules {
		out = append(out, r)
	}
	return out
}

// Installed is, for a real backend, what the kernel holds for one grant, read back for display.
type Installed struct {
	GrantID   string        `json:"grant_id"`
	Element   string        `json:"nft_element"`            // "src . dst . port"; empty if the kernel no longer holds it
	Remaining time.Duration `json:"kernel_timeout_left_ns"` // 0 = none
	PeerOK    bool          `json:"wg_peer_ok"`             // device is a peer with its tunnel /32
}

// Parker is implemented by backends that can take a rule away while
// keeping the device's tunnel session warm for a while (see
// WireGuardConfig.PeerLinger). The agent parks on local expiry and
// strict-mode suspension, and removes on revocation.
type Parker interface {
	Park(ctx context.Context, grantID string) error
}

// ParkedPeer is a peer kept with no AllowedIPs until RemoveAt.
type ParkedPeer struct {
	DeviceKey string    `json:"device_key"`
	RemoveAt  time.Time `json:"remove_at"`
}

// ServiceGuard is implemented by a real backend that can make the services
// it fronts reachable only through the tunnel. The agent passes the full set
// of fronted service addresses on every sync; the backend drops traffic to
// them that did not arrive on the WireGuard interface. This closes a gap the
// grant rules alone do not: the gateway routes between networks, so a host
// that is compromised behind the gateway could otherwise reach another
// fronted service by plain routing, with no grant.
type ServiceGuard interface {
	// GuardServices makes exactly these service addresses (host:port)
	// tunnel-only. An empty list clears the guard.
	GuardServices(addrs []string) error
}

// Sweeper is implemented by backends with deferred clean-up (parked peers).
type Sweeper interface {
	Sweep() error
}

// Verifier is implemented by backends whose rules other software can remove or
// change. Verify puts them back and says what was wrong ("" if nothing).
type Verifier interface {
	Verify() (repaired string, err error)
}

// Prober is implemented by backends that can say whether the data plane
// would let a rule's traffic through right now, without the backend having
// installed that rule itself (for example after an agent restart).
type Prober interface {
	// Permits reports whether traffic matching r passes the data plane now.
	Permits(r Rule) (bool, error)
	// AtStart reports what the data plane held for r when the backend
	// started (before it reset its state). known is false if the backend
	// has no record of that.
	AtStart(r Rule) (present bool, remaining time.Duration, known bool)
}

// Permits implements Prober for the simulator.
func (s *Simulated) Permits(r Rule) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.rules {
		if x.DeviceKey == r.DeviceKey && x.ServiceID == r.ServiceID {
			return true, nil
		}
	}
	return false, nil
}

// DeviceForgetter is implemented by backends that keep per-device state
// apart from rules (WireGuard peers adopted and parked after a restart).
// The agent calls it when a grant is revoked that the agent process never
// held, so the device's parked peer is dropped at once instead of after
// its linger, the same as a revocation of a held grant.
type DeviceForgetter interface {
	// ForgetDevice removes the device's tunnel state if no installed rule
	// uses it. removed reports whether anything was removed.
	ForgetDevice(device wgtypes.Key) (removed bool, err error)
}

// AtStart implements Prober: the simulator keeps nothing across restarts.
func (s *Simulated) AtStart(Rule) (bool, time.Duration, bool) { return false, 0, false }

// KernelReader is implemented by backends that can show installed kernel
// state.
type KernelReader interface {
	Installed() ([]Installed, error)
}

var (
	_ Backend = (*Simulated)(nil)
	_ Prober  = (*Simulated)(nil)
)

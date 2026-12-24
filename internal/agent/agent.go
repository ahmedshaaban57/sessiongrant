// Package agent is the enforcement agent. It runs next to the protected
// services, pulls signed grants from the controller, applies them to an
// enforce.Backend, and — crucially — keeps enforcing grant expiry on its own
// clock when the controller cannot be reached.
//
// Fail-closed rules:
//   - A grant is only applied after its controller signature verifies.
//   - Each grant gets a local deadline measured on the agent's monotonic
//     clock: request-sent time + (expires_at - controller_time in the
//     snapshot). Because the controller stamps controller_time after the
//     request was sent, network delay can only make that deadline earlier
//     in true time.
//   - The grant is also dropped if the agent's wall clock passes expires_at,
//     so a fast wall clock can only shorten access.
//   - Agent state is in memory: if the agent restarts while offline it has
//     no grants and denies everything until it can sync.
package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/enforce"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
)

// Clock is what the agent needs: wall time (for timestamps and the
// expires_at check) plus a monotonic reading (for local deadlines).
type Clock interface {
	clock.Clock
	clock.Monotonic
}

// ControlPlane is the agent's only dependency on the controller.
type ControlPlane interface {
	Sync(ctx context.Context, agentID, nonce string, reports []policy.Report) (policy.Snapshot, error)
}

// ErrUnreachable is returned by a ControlPlane when the controller cannot be
// contacted.
var ErrUnreachable = errors.New("agent: controller unreachable")

// Config configures an agent.
type Config struct {
	ID            string
	Name          string
	ControllerKey ed25519.PublicKey
	// SkewTolerance: if the agent's wall clock differs from the controller's
	// by more than this at sync time, the agent reports a warning.
	SkewTolerance time.Duration
}

type localGrant struct {
	spec         policy.GrantSpec
	deviceKey    wgtypes.Key
	tunnelIP     netip.Addr
	deadlineMono time.Duration // on the agent's monotonic clock
	// suspended is true while a strict-mode grant is out of contact for
	// longer than MaxOffline: its rule is removed from the data plane and
	// re-applied after a successful sync.
	suspended bool
}

type expiredGrant struct {
	at  time.Time
	why string
}

// Agent is a simulated (or, with a different Backend, real) enforcement agent.
type Agent struct {
	cfg     Config
	clk     Clock
	backend enforce.Backend
	cp      ControlPlane

	mu sync.Mutex
	// syncMu serialises Sync calls. Sync releases mu while it waits for the
	// controller, so Tick (local expiry, strict mode) keeps running on time
	// even when a request hangs until its timeout (hard-test bug B8).
	syncMu   sync.Mutex
	grants   map[string]*localGrant
	expired  map[string]expiredGrant
	revAcked map[string]bool
	// removeFailed marks revoked grants whose removal failed and was
	// reported, so a retry on every sync does not repeat the report.
	removeFailed map[string]bool
	// revUnchecked marks revocations that came without a signed spec and
	// were reported once as not checkable (they stay pending).
	revUnchecked map[string]bool
	endDone      map[string]bool             // Snapshot.Ended entries already verified and reported
	specs        map[string]policy.GrantSpec // every grant ever installed, for explaining denials
	outbox       []policy.Report
	seq          int64
	lastSync     *time.Time // agent wall clock of last successful sync
	reachable    bool
	lastSkew     *time.Duration // last skew reported, to avoid repeating warnings
	// lastContactMono is the monotonic anchor (request-sent time) of the
	// most recent successful sync; hasContact is false until the first one.
	lastContactMono time.Duration
	hasContact      bool
	seqAligned      bool // report numbering aligned with the controller
	// restoreID is the controller's Snapshot.RestoreID as of the last snapshot
	// applied; restoreKnown is false until the first one.
	restoreID    string
	restoreKnown bool
	// maxControllerTime is the latest controller_time accepted so far. A
	// snapshot that carries an earlier one (replayed, or from a controller
	// whose clock was set back) must not make a grant look younger.
	maxControllerTime time.Time
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// New constructs an agent.
func New(cfg Config, clk Clock, backend enforce.Backend, cp ControlPlane) *Agent {
	return &Agent{cfg: cfg, clk: clk, backend: backend, cp: cp,
		grants: map[string]*localGrant{}, expired: map[string]expiredGrant{}, revAcked: map[string]bool{}, removeFailed: map[string]bool{}, revUnchecked: map[string]bool{}, endDone: map[string]bool{}, specs: map[string]policy.GrantSpec{}}
}

// ID returns the agent's ID.
func (a *Agent) ID() string { return a.cfg.ID }

// Backend returns the agent's enforcement backend.
func (a *Agent) Backend() enforce.Backend { return a.backend }

// queue appends a report to the outbox. Caller holds a.mu.
func (a *Agent) queue(r policy.Report) {
	a.seq++
	r.Seq = a.seq
	r.AgentTime = a.clk.Now().UTC()
	r.AgentMonotonic = a.clk.Monotonic()
	r.Simulated = a.backend.Simulated()
	a.outbox = append(a.outbox, r)
}

// expireDue removes every grant whose local deadline has passed. Caller
// holds a.mu.
func (a *Agent) expireDue(ctx context.Context) {
	mono := a.clk.Monotonic()
	wall := a.clk.Now()
	ids := make([]string, 0, len(a.grants))
	for id := range a.grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		g := a.grants[id]
		var why string
		switch {
		case mono >= g.deadlineMono:
			why = "local deadline reached on agent monotonic clock"
		case !wall.Before(g.spec.ExpiresAt):
			why = "agent wall clock passed expires_at"
		default:
			continue
		}
		// Removal from a simulated backend cannot fail; a real backend
		// failure is reported and the grant is still dropped from the local
		// table so Check denies (fail closed).
		detail := why
		if err := a.takeAway(ctx, id); err != nil {
			detail += "; backend remove failed: " + err.Error()
		}
		delete(a.grants, id)
		a.expired[id] = expiredGrant{at: wall, why: why}
		a.queue(policy.Report{Kind: policy.ReportExpiredLocally, GrantID: id, DeviceKey: g.spec.DevicePubKey, ServiceID: g.spec.ServiceID, Detail: detail})
	}
	a.enforceStrict(ctx)
}

// enforceStrict takes strict-mode grants off the data plane once the agent
// has been out of contact for longer than their MaxOffline, and puts them
// back once contact is restored and they are still valid. With a real
// backend this is what makes strict mode stop packets, not just answers.
// Caller holds a.mu.
func (a *Agent) enforceStrict(ctx context.Context) {
	ids := make([]string, 0, len(a.grants))
	for id := range a.grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		g := a.grants[id]
		stale, _ := a.staleFor(g)
		switch {
		case stale && !g.suspended:
			if err := a.takeAway(ctx, id); err != nil {
				a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: "strict suspend: backend remove failed: " + err.Error()})
			}
			g.suspended = true
		case !stale && g.suspended:
			ttl := g.deadlineMono - a.clk.Monotonic()
			if ttl <= 0 {
				continue // past its deadline: stays off; expireDue ends it
			}
			rule := enforce.Rule{GrantID: id, DeviceKey: g.deviceKey, TunnelIP: g.tunnelIP, ServiceID: g.spec.ServiceID, ServiceAddr: g.spec.ServiceAddr,
				TTL: ttl}
			if err := a.backend.Apply(ctx, rule); err != nil {
				a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: "strict resume: backend apply failed: " + err.Error()})
				continue
			}
			g.suspended = false
		}
	}
}

// takeAway removes a grant's rule for a reason that may be undone soon
// (local expiry, strict suspension): a backend that can park the device's
// session does so, so a re-grant or resume reconnects at once. Revocation
// uses backend.Remove directly. Caller holds a.mu.
func (a *Agent) takeAway(ctx context.Context, id string) error {
	if p, ok := a.backend.(enforce.Parker); ok {
		return p.Park(ctx, id)
	}
	return a.backend.Remove(ctx, id)
}

// Tick runs local expiry without contacting the controller, and lets the
// backend finish deferred clean-up (parked peers past their linger).
func (a *Agent) Tick(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireDue(ctx)
	if s, ok := a.backend.(enforce.Sweeper); ok {
		if err := s.Sweep(); err != nil {
			a.queue(policy.Report{Kind: policy.ReportRejected, Detail: "backend sweep failed: " + err.Error()})
		}
	}
}

// Sync delivers queued reports and applies the controller's snapshot. If the
// controller is unreachable the reports stay queued and local enforcement
// continues unchanged.
func (a *Agent) Sync(ctx context.Context) error {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireDue(ctx)
	if !a.seqAligned {
		// First contact since this process started: learn the controller's
		// last stored sequence number with an empty sync, then renumber the
		// (undelivered) outbox after it. Without this a restarted agent
		// starts again at 1 and the controller drops its reports as
		// duplicates, so revocations and expiries are never confirmed.
		nonce := newNonce()
		a.mu.Unlock()
		hello, err := a.cp.Sync(ctx, a.cfg.ID, nonce, nil)
		a.mu.Lock()
		if err == nil {
			err = a.verifySnapshot(hello, nonce)
		}
		if err != nil {
			a.reachable = false
			return err
		}
		if hello.LastReportSeq > a.seq-int64(len(a.outbox)) {
			base := hello.LastReportSeq
			for i := range a.outbox {
				a.outbox[i].Seq = base + int64(i) + 1
			}
			a.seq = base + int64(len(a.outbox))
		}
		a.seqAligned = true
	}
	// Two rounds: the first applies the snapshot (generating acks), the
	// second delivers those acks so the controller sees them promptly.
	for round := 0; round < 2; round++ {
		batch := append([]policy.Report(nil), a.outbox...)
		// Anchor local deadlines at the moment the request is sent. The
		// controller builds the snapshot after it receives the request, so
		// (expires_at - controller_time) counted from here can only end
		// earlier in true time, never later, whatever the network delay.
		sentMono := a.clk.Monotonic()
		nonce := newNonce()
		a.mu.Unlock() // Tick may run meanwhile; it only appends to the outbox
		snap, err := a.cp.Sync(ctx, a.cfg.ID, nonce, batch)
		a.mu.Lock()
		if err == nil {
			// A snapshot that is unsigned, edited or answers another
			// request is not contact with the controller: nothing in it is
			// applied and strict mode keeps counting.
			err = a.verifySnapshot(snap, nonce)
		}
		if err != nil {
			a.reachable = false
			return err
		}
		a.reachable = true
		a.lastContactMono, a.hasContact = sentMono, true
		a.outbox = a.outbox[len(batch):]
		now := a.clk.Now().UTC()
		a.lastSync = &now
		a.apply(ctx, snap, sentMono)
		a.enforceStrict(ctx)
		if len(a.outbox) == 0 {
			break
		}
	}
	return nil
}

func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// ErrBadSnapshot: the controller's answer did not verify.
var ErrBadSnapshot = policy.ErrBadSnapshot

func (a *Agent) verifySnapshot(snap policy.Snapshot, nonce string) error {
	if err := policy.VerifySnapshot(a.cfg.ControllerKey, snap, a.cfg.ID, nonce); err != nil {
		a.queue(policy.Report{Kind: policy.ReportRejected, Detail: "controller answer refused: " + err.Error()})
		return err
	}
	return nil
}

// startAfterRestore handles a controller that was restored from a backup. It
// may not know grants issued after the backup, and never sends them again, so
// they would stay open here with nobody able to see or revoke them. Every
// grant is therefore removed, and what this process confirmed earlier is
// forgotten: the restored controller asks again, and the data plane is checked
// again. If a removal fails, the next sync retries. Caller holds a.mu.
func (a *Agent) startAfterRestore(ctx context.Context, snap policy.Snapshot) {
	if !a.restoreKnown {
		a.restoreID, a.restoreKnown = snap.RestoreID, true // first contact: nothing held yet
		return
	}
	if snap.RestoreID == a.restoreID {
		return
	}
	for id := range a.grants {
		if err := a.backend.Remove(ctx, id); err != nil {
			a.queue(policy.Report{Kind: policy.ReportRejected, Detail: "controller restored from a backup: could not remove grant " + id + ", will retry: " + err.Error()})
			continue
		}
		delete(a.grants, id)
	}
	if len(a.grants) > 0 {
		return
	}
	a.restoreID = snap.RestoreID
	clear(a.expired)
	clear(a.revAcked)
	clear(a.revUnchecked)
	clear(a.removeFailed)
	clear(a.endDone)
}

func (a *Agent) apply(ctx context.Context, snap policy.Snapshot, anchor time.Duration) {
	a.startAfterRestore(ctx, snap)
	// controller_time is not signed, so it is only trusted to move forward.
	ctrlNow := snap.ControllerTime
	if ctrlNow.Before(a.maxControllerTime) {
		ctrlNow = a.maxControllerTime
	} else {
		a.maxControllerTime = ctrlNow
	}
	if a.cfg.SkewTolerance > 0 {
		skew := a.clk.Now().Sub(snap.ControllerTime).Round(time.Second)
		bad := skew > a.cfg.SkewTolerance || skew < -a.cfg.SkewTolerance
		// Report only when the skew situation changes, not on every sync.
		changed := a.lastSkew == nil || (bad && absDur(skew-*a.lastSkew) > a.cfg.SkewTolerance)
		if bad && changed {
			a.lastSkew = &skew
		} else if !bad {
			a.lastSkew = nil
		}
		if bad && changed {
			a.queue(policy.Report{Kind: policy.ReportClockSkew,
				Detail: fmt.Sprintf("agent wall clock differs from controller by %s; expiry relies on monotonic deadline", skew.Round(time.Second))})
		}
	}
	for _, sg := range snap.Grants {
		id := sg.Spec.GrantID
		if err := policy.Verify(a.cfg.ControllerKey, sg); err != nil {
			a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: err.Error()})
			continue
		}
		key, err := wgtypes.ParseKey(sg.Spec.DevicePubKey)
		if err != nil {
			a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: "bad device key: " + err.Error()})
			continue
		}
		var tip netip.Addr
		if sg.Spec.DeviceTunnelIP != "" {
			if tip, err = netip.ParseAddr(sg.Spec.DeviceTunnelIP); err != nil {
				a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: "bad device tunnel address: " + err.Error()})
				continue
			}
		}
		if sg.Spec.IssuedAt.Sub(ctrlNow) > a.cfg.SkewTolerance {
			a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: "issued in the future: issued_at " +
				sg.Spec.IssuedAt.UTC().Format(time.RFC3339) + " is ahead of controller time " + ctrlNow.UTC().Format(time.RFC3339)})
			continue
		}
		// The signed lifetime (ExpiresAt - IssuedAt) is a hard cap: the
		// unsigned controller_time can only shorten the remaining time, so
		// a lowered one cannot stretch a grant past what the controller signed.
		remaining := sg.Spec.ExpiresAt.Sub(ctrlNow)
		if life := sg.Spec.ExpiresAt.Sub(sg.Spec.IssuedAt); life < remaining {
			remaining = life
		}
		if remaining <= 0 || !a.clk.Now().Before(sg.Spec.ExpiresAt) {
			// Past expiry by the controller's clock or by our own wall clock
			// (a fast wall clock can only shorten access, never extend it).
			continue
		}
		deadline := anchor + remaining
		if g, ok := a.grants[id]; ok {
			if deadline < g.deadlineMono { // deadlines only ever shrink
				g.deadlineMono = deadline
			}
			continue
		}
		if _, gone := a.expired[id]; gone {
			continue // never resurrect a grant we already expired
		}
		// TTL 0 means "no data-plane expiry" to a backend, so a grant whose
		// local deadline has already been reached is never handed over
		// (hard-test bug B5).
		ttl := deadline - a.clk.Monotonic()
		if ttl <= 0 {
			continue
		}
		rule := enforce.Rule{GrantID: id, DeviceKey: key, TunnelIP: tip, ServiceID: sg.Spec.ServiceID, ServiceAddr: sg.Spec.ServiceAddr,
			TTL: ttl}
		if err := a.backend.Apply(ctx, rule); err != nil {
			a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, Detail: "backend apply failed: " + err.Error()})
			continue
		}
		a.specs[id] = sg.Spec
		a.grants[id] = &localGrant{spec: sg.Spec, deviceKey: key, tunnelIP: tip, deadlineMono: deadline}
		a.queue(policy.Report{Kind: policy.ReportInstalled, GrantID: id, DeviceKey: sg.Spec.DevicePubKey, ServiceID: sg.Spec.ServiceID,
			Detail: fmt.Sprintf("signature verified; local deadline in %s on agent monotonic clock", remaining.Round(time.Second))})
	}
	revokedSpecs := make(map[string]policy.SignedGrant, len(snap.RevokedGrants))
	for _, sg := range snap.RevokedGrants {
		revokedSpecs[sg.Spec.GrantID] = sg
	}
	for _, id := range snap.Revoked {
		if a.revAcked[id] {
			continue
		}
		if g, ok := a.grants[id]; ok {
			if err := a.backend.Remove(ctx, id); err != nil {
				// Not removed, so not acknowledged: the controller keeps
				// showing REVOCATION PENDING and the next sync retries.
				if !a.removeFailed[id] {
					a.removeFailed[id] = true
					a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id, DeviceKey: g.spec.DevicePubKey, ServiceID: g.spec.ServiceID,
						Detail: "revocation not applied yet, will retry: backend remove failed: " + err.Error()})
				}
				continue
			}
			delete(a.removeFailed, id)
			delete(a.grants, id)
			a.revAcked[id] = true
			a.expired[id] = expiredGrant{at: a.clk.Now(), why: "revoked by administrator"}
			a.queue(policy.Report{Kind: policy.ReportRemoved, GrantID: id, DeviceKey: g.spec.DevicePubKey, ServiceID: g.spec.ServiceID})
			continue
		}
		if e, ok := a.expired[id]; ok {
			a.revAcked[id] = true
			a.queue(policy.Report{Kind: policy.ReportNotPresent, GrantID: id, Detail: "already removed: " + e.why})
			continue
		}
		// This process does not hold the grant. An earlier process may have
		// installed it, so confirm only what the data plane shows; until
		// then the revocation stays pending and is checked again on every
		// sync. Without the signed spec there is nothing to check, so the
		// revocation also stays pending rather than being confirmed blind.
		sg, ok := revokedSpecs[id]
		if !ok {
			if !a.revUnchecked[id] {
				a.revUnchecked[id] = true
				a.queue(policy.Report{Kind: policy.ReportRejected, GrantID: id,
					Detail: "revocation not confirmed: controller sent no signed spec, so the data plane cannot be checked"})
			}
			continue
		}
		if a.verifyAbsent(sg, "revoked") {
			a.revAcked[id] = true
		}
	}
	a.verifyEnded(snap.Ended)
	// Make the services this agent fronts reachable only through the tunnel.
	// A backend that cannot do this (the simulator) simply does not implement
	// the interface, and the guarantee is documented as WireGuard-only.
	if g, ok := a.backend.(enforce.ServiceGuard); ok {
		if err := g.GuardServices(snap.FrontedServices); err != nil {
			a.queue(policy.Report{Kind: policy.ReportRejected, Detail: "service guard not applied, will retry: " + err.Error()})
		}
	}
}

// verifyEnded answers Snapshot.Ended: grants that expired while this agent
// process did not hold them (it was down, or restarted after they expired).
// Caller holds a.mu.
func (a *Agent) verifyEnded(ended []policy.SignedGrant) {
	for _, sg := range ended {
		id := sg.Spec.GrantID
		if a.endDone[id] || a.grants[id] != nil {
			continue // already answered, or still held (it will expire locally and report that)
		}
		if _, gone := a.expired[id]; gone {
			continue // this process expired or removed it and has reported that
		}
		if a.verifyAbsent(sg, "expired") {
			a.endDone[id] = true
		}
	}
}

// verifyAbsent checks the data plane for a grant that ended (how: "expired"
// or "revoked") and that this process never held. The agent cannot say "I
// removed it", because it never had it. What it can do is confirm that the
// grant's traffic does not pass, and say what the kernel held when the agent
// started. If the data plane still lets the traffic through and no live
// local grant explains it, or it cannot be checked, nothing is reported and
// the result is false. Caller holds a.mu.
func (a *Agent) verifyAbsent(sg policy.SignedGrant, how string) bool {
	prober, ok := a.backend.(enforce.Prober)
	if !ok {
		return false
	}
	if err := policy.Verify(a.cfg.ControllerKey, sg); err != nil {
		return false
	}
	id := sg.Spec.GrantID
	key, err := wgtypes.ParseKey(sg.Spec.DevicePubKey)
	if err != nil {
		return false
	}
	var tip netip.Addr
	if sg.Spec.DeviceTunnelIP != "" {
		if tip, err = netip.ParseAddr(sg.Spec.DeviceTunnelIP); err != nil {
			return false
		}
	}
	rule := enforce.Rule{GrantID: id, DeviceKey: key, TunnelIP: tip, ServiceID: sg.Spec.ServiceID, ServiceAddr: sg.Spec.ServiceAddr}
	permits, err := prober.Permits(rule)
	if err != nil {
		return false
	}
	var detail string
	if permits {
		cover := ""
		for gid, g := range a.grants {
			if g.deviceKey == key && g.spec.ServiceID == rule.ServiceID && g.spec.ServiceAddr == rule.ServiceAddr && g.tunnelIP == tip && !g.suspended {
				cover = gid
				break
			}
		}
		if cover == "" {
			return false // the data plane allows it and nothing explains why: do not confirm
		}
		detail = fmt.Sprintf("this agent process never held the grant; the data plane allows this device to this service only under live grant %s", cover)
	} else {
		detail = fmt.Sprintf("this agent process never held the grant (it was not running or restarted when the grant was %s, or was never sent it); data plane checked now: %s to %s is not allowed", how, tip, rule.ServiceAddr)
	}
	if present, left, known := prober.AtStart(rule); known {
		if present {
			detail += fmt.Sprintf("; when this agent started the kernel still held the rule (timeout %s left) and the restart removed it", left.Round(time.Second))
		} else {
			detail += "; it was already gone from the kernel when this agent started"
		}
	}
	if how == "revoked" {
		// A revocation drops the device's tunnel at once (an expiry only
		// parks it). A peer adopted after a restart is not tied to any
		// rule, so nothing else would remove it before its linger ends.
		if f, ok := a.backend.(enforce.DeviceForgetter); ok {
			held := false
			for _, g := range a.grants {
				if g.deviceKey == key {
					held = true
					break
				}
			}
			if !held {
				if removed, err := f.ForgetDevice(key); err != nil {
					return false // could not drop the peer: keep the revocation pending, retry next sync
				} else if removed {
					detail += "; the device's leftover WireGuard peer was removed"
				}
			}
		}
	}
	a.specs[id] = sg.Spec
	a.queue(policy.Report{Kind: policy.ReportEndVerified, GrantID: id, DeviceKey: sg.Spec.DevicePubKey, ServiceID: sg.Spec.ServiceID, Detail: detail})
	return true
}

// Decision is the result of an access check.
type Decision struct {
	Allowed   bool
	GrantID   string
	Reason    string
	Simulated bool
	AgentTime time.Time
	// LastSyncOK is whether the agent's most recent sync attempt succeeded.
	// The decision itself never depends on it.
	LastSyncOK bool
}

// Check evaluates whether device may reach service right now, using only
// local state. The result is queued as an agent report.
func (a *Agent) Check(ctx context.Context, device wgtypes.Key, serviceID string) Decision {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.expireDue(ctx)
	d := Decision{Simulated: a.backend.Simulated(), AgentTime: a.clk.Now().UTC(), LastSyncOK: a.reachable}
	if gid, ok := a.backend.Allowed(device, serviceID); ok {
		if g, ok := a.grants[gid]; ok {
			d.GrantID = gid
			if stale, since := a.staleFor(g); stale {
				// Strict mode: the grant stays installed (it may resume
				// after a sync) but is not honoured while out of contact.
				d.Reason = fmt.Sprintf("strict mode: no controller contact for %s (limit %s); grant %s suspended", since.Round(time.Second), g.spec.MaxOffline, gid)
			} else {
				d.Allowed = true
				d.Reason = fmt.Sprintf("grant %s valid locally, %s remaining on agent monotonic clock", gid, (g.deadlineMono - a.clk.Monotonic()).Round(time.Second))
			}
		} else {
			d.Reason = "backend has a rule with no local grant; denying (fail closed)"
		}
	} else if gid, since, ok := a.suspendedFor(device, serviceID); ok {
		g := a.grants[gid]
		d.GrantID = gid
		d.Reason = fmt.Sprintf("strict mode: no controller contact for %s (limit %s); grant %s suspended", since.Round(time.Second), g.spec.MaxOffline, gid)
	} else {
		d.Reason = "no installed grant for this device and service"
		// Explain with the most recently ended grant for this pair, if any.
		var latest time.Time
		for id, e := range a.expired {
			if g := a.findSpec(id); g != nil && g.DevicePubKey == device.String() && g.ServiceID == serviceID && !e.at.Before(latest) {
				latest = e.at
				d.GrantID = id
				d.Reason = fmt.Sprintf("grant %s no longer in force: %s", id, e.why)
			}
		}
	}
	allowed := d.Allowed
	a.queue(policy.Report{Kind: policy.ReportDecision, GrantID: d.GrantID, DeviceKey: device.String(), ServiceID: serviceID, Allowed: &allowed, Detail: d.Reason})
	return d
}

// staleFor reports whether a strict-mode grant must be suspended because the
// agent has been out of contact for longer than the grant's MaxOffline.
// Caller holds a.mu.
func (a *Agent) staleFor(g *localGrant) (bool, time.Duration) {
	if g.spec.MaxOffline <= 0 {
		return false, 0
	}
	if !a.hasContact {
		return true, 0
	}
	since := a.clk.Monotonic() - a.lastContactMono
	return since >= g.spec.MaxOffline, since
}

// suspendedFor finds a strict-mode grant for the pair that is currently
// suspended. Caller holds a.mu.
func (a *Agent) suspendedFor(device wgtypes.Key, serviceID string) (string, time.Duration, bool) {
	for id, g := range a.grants {
		if g.suspended && g.deviceKey == device && g.spec.ServiceID == serviceID {
			_, since := a.staleFor(g)
			return id, since, true
		}
	}
	return "", 0, false
}

// specs of expired grants are kept for explaining denials.
func (a *Agent) findSpec(id string) *policy.GrantSpec {
	if s, ok := a.specs[id]; ok {
		return &s
	}
	return nil
}

// Status is a snapshot of agent-local state, for display.
type Status struct {
	Reachable bool
	LastSync  *time.Time
	Queued    int
	Grants    []LocalGrant
	WallClock time.Time
	Simulated bool
	BackendNm string
}

// LocalGrant is one grant as the agent sees it.
type LocalGrant struct {
	GrantID   string
	ServiceID string
	Remaining time.Duration
}

// Status reports the agent's local view.
func (a *Agent) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := Status{Reachable: a.reachable, LastSync: a.lastSync, Queued: len(a.outbox), WallClock: a.clk.Now().UTC(),
		Simulated: a.backend.Simulated(), BackendNm: a.backend.Name()}
	for id, g := range a.grants {
		st.Grants = append(st.Grants, LocalGrant{GrantID: id, ServiceID: g.spec.ServiceID, Remaining: g.deadlineMono - a.clk.Monotonic()})
	}
	sort.Slice(st.Grants, func(i, j int) bool { return st.Grants[i].GrantID < st.Grants[j].GrantID })
	return st
}

// Package controller is the control plane: it records who may reach what,
// signs grants, hands desired state to enforcement agents, and ingests what
// those agents report back.
//
// The controller never claims enforcement happened on its own authority. Its
// status view always shows two columns: what it recorded (issued, revoked,
// sent) and what an agent confirmed (installed, removed, expired locally).
package controller

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/clock"
	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Config holds controller policy knobs.
type Config struct {
	// MaxGrantDuration caps how long a single grant may last.
	MaxGrantDuration time.Duration
	// ExpiryGrace is how long after a grant's expires_at the controller waits
	// before inferring that a disconnected agent has expired it locally. It
	// must cover agent clock drift over one grant lifetime (see CLOCKS.md).
	ExpiryGrace time.Duration
	// AgentStaleAfter: an agent whose last successful sync is older than
	// this is shown as STALE. Liveness is the last completed sync, not an
	// open connection (Headscale showed a frozen peer as "online", F3).
	AgentStaleAfter time.Duration
	// TunnelPrefix is the IPv4 pool device tunnel addresses come from. The
	// first host address is reserved for the gateway.
	TunnelPrefix netip.Prefix
	// DisableAdminToken turns off the shared break-glass admin token, e.g.
	// once admins sign in through OIDC.
	DisableAdminToken bool
	// RequestTTL is how long an access request waits for a decision. After
	// that nobody can approve it: the need may be long over. 0 = no limit.
	RequestTTL time.Duration
	// SigningKeyFile is the file with the signing key. Empty means next to the
	// database: SigningKeyFile(database path).
	SigningKeyFile string
}

// DefaultConfig returns the configuration used by the demo.
func DefaultConfig() Config {
	return Config{MaxGrantDuration: 8 * time.Hour, ExpiryGrace: 2 * time.Minute, AgentStaleAfter: 30 * time.Second, RequestTTL: 24 * time.Hour,
		TunnelPrefix: netip.MustParsePrefix("100.64.0.0/24")}
}

// Controller is the control plane.
type Controller struct {
	st   *store.Store
	clk  clock.Clock
	priv ed25519.PrivateKey
	cfg  Config
	// keySince is when the signing key was last replaced (zero: never).
	keySince time.Time
}

// New loads the controller's signing key from its file, creating one for a new
// database (see signingkey.go).
func New(ctx context.Context, st *store.Store, clk clock.Clock, cfg Config) (*Controller, error) {
	priv, moved, err := loadSigningKey(ctx, st, cfg.SigningKeyFile)
	if err != nil {
		return nil, err
	}
	if !cfg.TunnelPrefix.IsValid() {
		cfg.TunnelPrefix = DefaultConfig().TunnelPrefix
	}
	if !cfg.TunnelPrefix.Addr().Is4() || cfg.TunnelPrefix.Bits() > 30 {
		return nil, fmt.Errorf("controller: tunnel prefix %s must be IPv4 with room for a gateway and devices", cfg.TunnelPrefix)
	}
	cfg.TunnelPrefix = cfg.TunnelPrefix.Masked()
	c := &Controller{st: st, clk: clk, priv: priv, cfg: cfg}
	if c.keySince, err = keyReplacedAt(ctx, st); err != nil {
		return nil, err
	}
	if moved {
		if err := c.audit(ctx, "system", "signing_key_moved", "", "", "the signing key was moved out of the database into its own file; the key itself did not change"); err != nil {
			return nil, err
		}
	}
	adopted, err := st.SetAuditSigner(ctx, func(msg []byte) []byte { return ed25519.Sign(priv, msg) })
	if err != nil {
		return nil, fmt.Errorf("controller: start the audit chain: %w", err)
	}
	if adopted > 0 {
		if err := c.audit(ctx, "system", store.KindChainStarted, "", "", fmt.Sprintf("from now on every entry in this log is signed; the %d older entries are vouched for only from this moment", adopted)); err != nil {
			return nil, err
		}
	}
	if err := c.backfillTunnelIPs(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// GatewayTunnelIP is the address reserved for the gateway (first host).
func (c *Controller) GatewayTunnelIP() netip.Addr { return c.cfg.TunnelPrefix.Addr().Next() }

// ErrTunnelPoolExhausted: every address in TunnelPrefix has been used once.
// Addresses are never reused, so the pool must be widened.
var ErrTunnelPoolExhausted = errors.New("controller: tunnel address pool exhausted (addresses are never reused)")

// nextTunnelIP returns the address after the highest one ever assigned in
// the pool. It never fills holes: a retired device's address stays retired
// (finding A: Headscale v0.29.8 reassigned a deleted node's address to a
// different node after a restart).
func (c *Controller) nextTunnelIP(ctx context.Context, tx *store.Tx) (netip.Addr, error) {
	used, err := tx.AssignedTunnelIPs(ctx)
	if err != nil {
		return netip.Addr{}, err
	}
	high := c.GatewayTunnelIP()
	for _, s := range used {
		a, err := netip.ParseAddr(s)
		if err != nil || !c.cfg.TunnelPrefix.Contains(a) {
			continue // outside the current pool; the unique index still guards it
		}
		if a.Compare(high) > 0 {
			high = a
		}
	}
	next := high.Next()
	last := lastHost(c.cfg.TunnelPrefix)
	if !c.cfg.TunnelPrefix.Contains(next) || next.Compare(last) > 0 {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrTunnelPoolExhausted, c.cfg.TunnelPrefix)
	}
	return next, nil
}

// lastHost is the last usable host address of an IPv4 prefix (before broadcast).
func lastHost(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= (1 << (32 - p.Bits())) - 1
	n-- // skip broadcast
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// backfillTunnelIPs gives an address to devices registered before the
// controller assigned them.
func (c *Controller) backfillTunnelIPs(ctx context.Context) error {
	return c.st.InTx(ctx, func(tx *store.Tx) error {
		ids, err := tx.DevicesWithoutTunnelIP(ctx)
		if err != nil {
			return err
		}
		for _, id := range ids {
			a, err := c.nextTunnelIP(ctx, tx)
			if err != nil {
				return err
			}
			if err := tx.SetTunnelIP(ctx, id, a.String()); err != nil {
				return err
			}
			if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: c.Now(), Source: "controller", Actor: "system", Kind: "tunnel_ip_assigned",
				Message: fmt.Sprintf("device %s assigned tunnel address %s (backfill)", id, a)}); err != nil {
				return err
			}
		}
		return nil
	})
}

// PublicKey is the key agents use to verify grants.
func (c *Controller) PublicKey() ed25519.PublicKey { return c.priv.Public().(ed25519.PublicKey) }

// Store exposes the underlying store (read access for views and the CLI).
func (c *Controller) Store() *store.Store { return c.st }

// Config returns the controller configuration.
func (c *Controller) Config() Config { return c.cfg }

// Now returns the controller's clock reading.
func (c *Controller) Now() time.Time { return c.clk.Now().UTC() }

// RecordAuthEvent appends a sign-in related audit event (login, logout,
// identity linked, sessions revoked).
func (c *Controller) RecordAuthEvent(ctx context.Context, actor, kind, msg string) error {
	return c.audit(ctx, actor, kind, "", "", msg)
}

// audit writes one line of the log that belongs to no other change.
func (c *Controller) audit(ctx context.Context, actor, kind, grantID, agentID, msg string) error {
	return c.st.AppendAudit(ctx, store.AuditEvent{RecordedAt: c.Now(), Source: "controller", Actor: actor, Kind: kind, GrantID: grantID, AgentID: agentID, Message: msg})
}

// ---- directory -------------------------------------------------------------

// CreateUser adds a user. role is "admin" or "engineer".
func (c *Controller) CreateUser(ctx context.Context, email, name, role string) (store.User, error) {
	u := store.User{ID: store.NewID("usr"), Email: email, Name: name, Role: role, CreatedAt: c.Now()}
	if err := c.st.InsertUser(ctx, u); err != nil {
		return u, err
	}
	return u, c.audit(ctx, "system", "user_created", "", "", fmt.Sprintf("user %s <%s> created with role %s", name, email, role))
}

// RegisterDevice binds a WireGuard public key to a user and assigns the
// device its tunnel address, in one transaction. The key is parsed with
// wgtypes so malformed keys are rejected up front.
func (c *Controller) RegisterDevice(ctx context.Context, userID, name string, pub wgtypes.Key) (store.Device, error) {
	return c.registerDevice(ctx, "system", userID, name, pub)
}

// registerDevice stores a new device and gives it an address that no device
// ever had.
func (c *Controller) registerDevice(ctx context.Context, actor, userID, name string, pub wgtypes.Key) (store.Device, error) {
	u, err := c.st.GetUser(ctx, userID)
	if err != nil {
		return store.Device{}, err
	}
	d := store.Device{ID: store.NewID("dev"), UserID: userID, Name: name, WGPublicKey: pub.String(), CreatedAt: c.Now()}
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		a, err := c.nextTunnelIP(ctx, tx)
		if err != nil {
			return err
		}
		d.TunnelIP = a.String()
		if err := tx.InsertDevice(ctx, d); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: d.CreatedAt, Source: "controller", Actor: actor, Kind: "device_registered",
			Message: fmt.Sprintf("device %q (wg key %s…) registered to %s, tunnel address %s", name, d.WGPublicKey[:8], u.Name, d.TunnelIP)})
	})
	return d, err
}

// ErrDeviceRetired: the device was retired and cannot receive grants.
var ErrDeviceRetired = errors.New("controller: device is retired")

// RetireDevice takes a device out of service (lost, stolen, replaced): it
// is marked retired, every grant on it that is still in force is revoked
// (so agents remove it and the usual pending/confirmed states apply), and
// its tunnel address is never handed to another device.
func (c *Controller) RetireDevice(ctx context.Context, actorID, deviceID, reason string) ([]string, error) {
	actor, err := c.st.GetUser(ctx, actorID)
	if err != nil {
		return nil, err
	}
	if actor.Role != "admin" {
		return nil, ErrNotAdmin
	}
	if err := checkReason(reason); err != nil {
		return nil, err
	}
	dev, err := c.st.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if dev.RetiredAt != nil {
		return nil, ErrDeviceRetired
	}
	now := c.Now()
	var revoked []string
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.RetireDevice(ctx, dev.ID, actor.ID, reason, now); err != nil {
			return err
		}
		// Read here and not before: a grant given in between would stay open.
		// One that is written later is refused by insertGrantWithAudit.
		grants, err := tx.GrantsOnDevice(ctx, dev.ID)
		if err != nil {
			return err
		}
		if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "device_retired",
			Message: fmt.Sprintf("%s retired device %q (tunnel address %s, never reused). Reason: %s", actor.Name, dev.Name, dev.TunnelIP, reason)}); err != nil {
			return err
		}
		for _, g := range grants {
			if g.Revocation != nil || !now.Before(g.ExpiresAt) {
				continue
			}
			if err := tx.InsertRevocation(ctx, store.Revocation{GrantID: g.ID, RevokedBy: actor.ID, Reason: "device retired: " + reason, RevokedAt: now}); err != nil {
				return err
			}
			if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "grant_revoked", GrantID: g.ID,
				Message: fmt.Sprintf("grant revoked because device %q was retired. Recorded by controller; enforcement removal not yet confirmed", dev.Name)}); err != nil {
				return err
			}
			revoked = append(revoked, g.ID)
		}
		return nil
	})
	return revoked, err
}

// CreateService registers an internal service by address (host:port).
func (c *Controller) CreateService(ctx context.Context, name, addr string) (store.Service, error) {
	s := store.Service{ID: store.NewID("svc"), Name: name, Address: addr, CreatedAt: c.Now()}
	if err := c.st.InsertService(ctx, s); err != nil {
		return s, err
	}
	return s, c.audit(ctx, "system", "service_created", "", "", fmt.Sprintf("service %q at %s created", name, addr))
}

// SetServiceMaxOffline switches a service between best-effort (0) and
// strict mode (d > 0). It applies to grants issued afterwards, because the
// bound is part of each signed grant.
func (c *Controller) SetServiceMaxOffline(ctx context.Context, actorID, serviceID string, d time.Duration) error {
	actor, err := c.st.GetUser(ctx, actorID)
	if err != nil {
		return err
	}
	if actor.Role != "admin" {
		return ErrNotAdmin
	}
	// A strict bound longer than the longest grant could never trigger, and
	// a huge one overflowed the status arithmetic (hard-test bug B4).
	if d < 0 || d > c.cfg.MaxGrantDuration {
		return fmt.Errorf("%w: max offline must be between 0 (best effort) and %s", ErrBadDuration, c.cfg.MaxGrantDuration)
	}
	svc, err := c.st.GetService(ctx, serviceID)
	if err != nil {
		return err
	}
	mode := "best effort (agents keep enforcing local grants until they expire)"
	if d > 0 {
		mode = fmt.Sprintf("strict: agents deny after %s without controller contact", d)
	}
	return c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.SetServiceMaxOffline(ctx, serviceID, d); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: c.Now(), Source: "controller", Actor: actor.Email, Kind: "service_mode_changed",
			Message: fmt.Sprintf("service %q set to %s; applies to grants issued from now on", svc.Name, mode)})
	})
}

// RegisterAgent records an enforcement agent and the services it fronts.
func (c *Controller) RegisterAgent(ctx context.Context, name, backend string, serviceIDs ...string) (store.Agent, error) {
	a := store.Agent{ID: store.NewID("agt"), Name: name, Backend: backend, CreatedAt: c.Now(), ServiceIDs: serviceIDs}
	if err := c.st.InsertAgent(ctx, a); err != nil {
		return a, err
	}
	return a, c.audit(ctx, "system", "agent_registered", "", a.ID, fmt.Sprintf("enforcement agent %q (backend %s) registered for %d service(s)", name, backend, len(serviceIDs)))
}

// ---- grants ----------------------------------------------------------------

// IssueRequest asks for a time-limited grant.
type IssueRequest struct {
	ActorID   string // administrator issuing the grant
	UserID    string // who receives access
	DeviceID  string // the only device that may use it
	ServiceID string // the only service it reaches
	Duration  time.Duration
	Reason    string
	request   string // the access request this approves, if any
}

// MaxReasonLen bounds every free-text reason or note: they go into the audit
// log, which is append-only and never pruned (hard-test bug B3).
const MaxReasonLen = 1024

// checkReason: every access needs a reason, and not an endless one.
func checkReason(reason string) error {
	if reason == "" {
		return ErrNoReason
	}
	return checkNote(reason)
}

// checkNote is checkReason for a text that may be empty.
func checkNote(s string) error {
	if len(s) > MaxReasonLen {
		return ErrReasonTooLong
	}
	if !utf8.ValidString(s) || strings.ContainsFunc(s, store.Unprintable) {
		return fmt.Errorf("%w: a reason is one line of ordinary text", ErrBadInput)
	}
	return nil
}

// Validation errors.
var (
	ErrNotAdmin       = errors.New("controller: actor is not an administrator")
	ErrDeviceNotOwned = errors.New("controller: device does not belong to user")
	ErrBadDuration    = errors.New("controller: grant duration out of range")
	ErrNoReason       = errors.New("controller: a reason is required")
	ErrReasonTooLong  = fmt.Errorf("controller: a reason is at most %d bytes", MaxReasonLen)
	ErrNoAgent        = errors.New("controller: no enforcement agent fronts this service")
	ErrAlreadyRevoked = errors.New("controller: grant already revoked")
	ErrAlreadyExpired = errors.New("controller: grant already expired")
	// ErrSelfGrant: an administrator cannot grant access to themselves. They
	// file an access request and another administrator approves it, the same
	// separation of duties as ErrSelfApproval, now also on the direct path.
	ErrSelfGrant = errors.New("controller: an administrator cannot grant access to themselves; file an access request for another administrator to approve")
)

// IssueGrant validates, signs and records a grant. The grant is "recorded",
// not "enforced": enforcement is only claimed once an agent acknowledges it.
func (c *Controller) IssueGrant(ctx context.Context, r IssueRequest) (store.Grant, error) {
	g, ev, err := c.prepareGrant(ctx, r)
	if err != nil {
		return g, err
	}
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		return insertGrantWithAudit(ctx, tx, g, ev)
	})
	return g, err
}

// insertGrantWithAudit checks again what may have changed since prepareGrant
// read it: the device may just have been retired as stolen.
func insertGrantWithAudit(ctx context.Context, tx *store.Tx, g store.Grant, ev store.AuditEvent) error {
	deviceOK, serviceOK, adminOK, err := tx.MayGrant(ctx, g.DeviceID, g.ServiceID, g.GrantedBy)
	switch {
	case err != nil:
		return err
	case !deviceOK:
		return ErrDeviceRetired
	case !serviceOK:
		return ErrServiceRemoved
	case !adminOK:
		return ErrNotAdmin
	}
	if err := tx.InsertGrant(ctx, g); err != nil {
		return err
	}
	return tx.AppendAudit(ctx, ev)
}

// prepareGrant does everything IssueGrant does except write: it validates,
// builds and signs the grant and its audit event. Nothing is stored, so a
// caller can write the grant in the same transaction as something else
// (ApproveRequest does) and the signing never happens inside a transaction.
func (c *Controller) prepareGrant(ctx context.Context, r IssueRequest) (store.Grant, store.AuditEvent, error) {
	var none store.AuditEvent
	actor, err := c.st.GetUser(ctx, r.ActorID)
	if err != nil {
		return store.Grant{}, none, err
	}
	if actor.Role != "admin" {
		return store.Grant{}, none, ErrNotAdmin
	}
	user, err := c.st.GetUser(ctx, r.UserID)
	if err != nil {
		return store.Grant{}, none, err
	}
	if samePerson(user, actor) {
		// Recorded so a refused self-grant attempt is visible in the audit log.
		_ = c.st.InTx(ctx, func(tx *store.Tx) error {
			return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: c.Now(), Source: "controller", Actor: actor.Email, Kind: "grant_refused",
				Message: fmt.Sprintf("%s tried to grant themselves access to %s; refused (separation of duties)", actor.Name, r.ServiceID)})
		})
		return store.Grant{}, none, ErrSelfGrant
	}
	dev, err := c.st.GetDevice(ctx, r.DeviceID)
	if err != nil {
		return store.Grant{}, none, err
	}
	if dev.UserID != user.ID {
		return store.Grant{}, none, ErrDeviceNotOwned
	}
	if dev.RetiredAt != nil {
		return store.Grant{}, none, ErrDeviceRetired
	}
	svc, err := c.st.GetService(ctx, r.ServiceID)
	if err != nil {
		return store.Grant{}, none, err
	}
	if svc.RemovedAt != nil {
		return store.Grant{}, none, ErrServiceRemoved
	}
	if _, err := c.st.AgentForService(ctx, svc.ID); err != nil {
		return store.Grant{}, none, ErrNoAgent
	}
	if r.Duration <= 0 || r.Duration > c.cfg.MaxGrantDuration {
		return store.Grant{}, none, fmt.Errorf("%w: %s (max %s)", ErrBadDuration, r.Duration, c.cfg.MaxGrantDuration)
	}
	if err := checkReason(r.Reason); err != nil {
		return store.Grant{}, none, err
	}
	if r.request != "" {
		r.Reason += " (approved request " + r.request + ")"
	}
	now := c.Now()
	g := store.Grant{ID: store.NewID("grt"), UserID: user.ID, DeviceID: dev.ID, ServiceID: svc.ID, GrantedBy: actor.ID,
		Reason: r.Reason, IssuedAt: now, ExpiresAt: now.Add(r.Duration), MaxOffline: svc.MaxOffline}
	signed, err := policy.Sign(c.priv, c.spec(g, dev, svc))
	if err != nil {
		return g, none, err
	}
	g.Signature = signed.Signature
	ev := store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "grant_issued", GrantID: g.ID,
		Message: fmt.Sprintf("%s granted %s device %q access to %q (%s) for %s, expires %s. Reason: %s",
			actor.Name, user.Name, dev.Name, svc.Name, svc.Address, r.Duration, g.ExpiresAt.Format(time.RFC3339), r.Reason)}
	return g, ev, nil
}

// samePerson: databases from before e-mail addresses were compared in any letter
// case may hold one person twice.
func samePerson(a, b store.User) bool { return a.ID == b.ID || strings.EqualFold(a.Email, b.Email) }

// spec is the part of a grant that the agent needs, ready to be signed.
func (c *Controller) spec(g store.Grant, dev store.Device, svc store.Service) policy.GrantSpec {
	return policy.GrantSpec{GrantID: g.ID, DeviceID: dev.ID, DevicePubKey: dev.WGPublicKey, DeviceTunnelIP: dev.TunnelIP, ServiceID: svc.ID, ServiceAddr: svc.Address,
		IssuedAt: g.IssuedAt, ExpiresAt: g.ExpiresAt, MaxOffline: g.MaxOffline}
}

// signedSpec is what an agent gets for a grant. A grant is signed when it is
// given; if the signing key was replaced since, it is signed again with the new
// one. Only ended grants can be in that case: ReplaceSigningKey revokes the rest.
func (c *Controller) signedSpec(g store.Grant, dev store.Device, svc store.Service) (policy.SignedGrant, error) {
	sg := policy.SignedGrant{Spec: c.spec(g, dev, svc), Signature: g.Signature}
	if !g.IssuedAt.After(c.keySince) && (g.Revocation != nil || !c.Now().Before(g.ExpiresAt)) {
		return policy.Sign(c.priv, sg.Spec)
	}
	return sg, nil
}

// RevokeGrant records an administrative revocation. Until the agent that
// enforces the grant acknowledges it (or the grant's local deadline passes),
// the status view reports REVOCATION PENDING.
func (c *Controller) RevokeGrant(ctx context.Context, actorID, grantID, reason string) error {
	actor, err := c.st.GetUser(ctx, actorID)
	if err != nil {
		return err
	}
	if actor.Role != "admin" {
		return ErrNotAdmin
	}
	g, err := c.st.GetGrant(ctx, grantID)
	if err != nil {
		return err
	}
	if g.Revocation != nil {
		return ErrAlreadyRevoked
	}
	now := c.Now()
	if !now.Before(g.ExpiresAt) {
		return ErrAlreadyExpired
	}
	if err := checkReason(reason); err != nil {
		return err
	}
	return c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.InsertRevocation(ctx, store.Revocation{GrantID: g.ID, RevokedBy: actor.ID, Reason: reason, RevokedAt: now}); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "grant_revoked", GrantID: g.ID,
			Message: fmt.Sprintf("%s revoked grant (reason: %s). Recorded by controller; enforcement removal not yet confirmed", actor.Name, reason)})
	})
}

// ---- agent sync -------------------------------------------------------------

// Sync is the single call an agent makes: it delivers queued reports and
// receives the current desired state.
func (c *Controller) Sync(ctx context.Context, agentID, nonce string, reports []policy.Report) (policy.Snapshot, error) {
	agent, err := c.st.GetAgent(ctx, agentID)
	if err != nil {
		return policy.Snapshot{}, err
	}
	last, err := c.st.LastReportSeq(ctx, agentID)
	if err != nil {
		return policy.Snapshot{}, err
	}
	for _, r := range reports {
		// Numbers only go up, and the table is append-only: whoever has a
		// gateway's token must not be able to use them all up.
		if r.Seq < 1 || r.Seq > max(last, 0)+maxSeqGap || r.Seq > math.MaxInt64-maxSeqGap {
			return policy.Snapshot{}, fmt.Errorf("%w: impossible report number %d", ErrBadInput, r.Seq)
		}
		if err := c.ingest(ctx, agent, c.tidy(r)); err != nil {
			return policy.Snapshot{}, fmt.Errorf("ingest report %d: %w", r.Seq, err)
		}
	}
	now := c.Now()
	if err := c.st.TouchAgent(ctx, agentID, now); err != nil {
		return policy.Snapshot{}, err
	}
	snap := policy.Snapshot{AgentID: agentID, ControllerTime: now}
	if snap.LastReportSeq, err = c.st.LastReportSeq(ctx, agentID); err != nil {
		return snap, err
	}
	grants, err := c.st.OpenGrants(ctx, agent.ServiceIDs...)
	if err != nil {
		return snap, err
	}
	names := c.newLookup()
	for _, g := range grants {
		if g.Revocation != nil {
			acked, err := c.revocationAcked(ctx, g.ID)
			if err != nil {
				return snap, err
			}
			if acked {
				err = c.st.CloseGrant(ctx, g.ID)
			}
			if err != nil {
				return snap, err
			}
			if !acked {
				snap.Revoked = append(snap.Revoked, g.ID)
				// Always send the signed spec, even when the delivery log says
				// no agent was ever sent the grant: the agent then checks its
				// data plane before confirming, instead of trusting that log.
				sg, err := names.signed(ctx, g)
				if err != nil {
					return snap, err
				}
				snap.RevokedGrants = append(snap.RevokedGrants, sg)
				if first, err := c.st.RecordDelivery(ctx, g.ID, agentID, "revocation", now); err != nil {
					return snap, err
				} else if first {
					if err := c.audit(ctx, "controller", "revocation_sent", g.ID, agentID,
						fmt.Sprintf("revocation sent to agent %q (sent, not yet confirmed)", agent.Name)); err != nil {
						return snap, err
					}
				}
			}
			continue
		}
		if !now.Before(g.ExpiresAt) {
			sent, err := c.st.FirstDelivery(ctx, g.ID, "grant")
			if err != nil {
				return snap, err
			}
			if sent == nil { // never sent to an agent: nothing to confirm
				if err := c.st.CloseGrant(ctx, g.ID); err != nil {
					return snap, err
				}
				continue
			}
			done, err := c.endConfirmed(ctx, g.ID)
			if err != nil {
				return snap, err
			}
			if done {
				err = c.st.CloseGrant(ctx, g.ID)
			} else {
				var sg policy.SignedGrant
				sg, err = names.signed(ctx, g)
				snap.Ended = append(snap.Ended, sg)
			}
			if err != nil {
				return snap, err
			}
			continue
		}
		sg, err := names.signed(ctx, g)
		if err != nil {
			return snap, err
		}
		snap.Grants = append(snap.Grants, sg)
		if first, err := c.st.RecordDelivery(ctx, g.ID, agentID, "grant", now); err != nil {
			return snap, err
		} else if first {
			if err := c.audit(ctx, "controller", "grant_sent", g.ID, agentID,
				fmt.Sprintf("signed grant sent to agent %q (sent, not yet confirmed)", agent.Name)); err != nil {
				return snap, err
			}
		}
	}
	for _, sid := range agent.ServiceIDs {
		svc, err := c.st.GetService(ctx, sid)
		if err != nil {
			return snap, err
		}
		if svc.RemovedAt == nil {
			snap.FrontedServices = append(snap.FrontedServices, svc.Address)
		}
	}
	if snap.RestoreID, err = c.restoreID(ctx); err != nil {
		return snap, err
	}
	// Signed, and bound to the agent's request by its nonce: the agent
	// refuses anything else, so a replayed or edited snapshot cannot extend
	// a grant, hide a revocation or keep strict mode "in contact".
	snap.Nonce = nonce
	if err := policy.SignSnapshot(c.priv, &snap); err != nil {
		return snap, err
	}
	return snap, nil
}

// maxSeqGap is far more than a gateway reports in its lifetime.
const maxSeqGap = 1 << 32

// tidy bounds what one report can put into the log for good. An agent never
// sends longer texts, and no clock says such times.
func (c *Controller) tidy(r policy.Report) policy.Report {
	r.Detail, r.GrantID, r.DeviceKey, r.ServiceID, r.Kind = clip(r.Detail, 4096), clip(r.GrantID, 128), clip(r.DeviceKey, 128), clip(r.ServiceID, 128), policy.ReportKind(clip(string(r.Kind), 64))
	if y := r.AgentTime.UTC().Year(); y < 1 || y > 9999 {
		r.AgentTime = c.Now()
		r.Detail = strings.TrimSpace(r.Detail + " [the gateway sent an impossible time; this is the server's]")
	}
	return r
}

// clip cuts s after n bytes, and marks the cut.
func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// revocationAcked: has the agent confirmed that a revoked grant is gone?
func (c *Controller) revocationAcked(ctx context.Context, grantID string) (bool, error) {
	return c.endConfirmed(ctx, grantID)
}

// endConfirmed reports whether an agent has confirmed that a grant no
// longer applies (removed, not present, expired locally, or verified absent).
func (c *Controller) endConfirmed(ctx context.Context, grantID string) (bool, error) {
	reps, err := c.st.ReportsForGrant(ctx, grantID)
	if err != nil {
		return false, err
	}
	for _, r := range reps {
		switch policy.ReportKind(r.Kind) {
		case policy.ReportRemoved, policy.ReportNotPresent, policy.ReportExpiredLocally, policy.ReportEndVerified:
			return true, nil
		}
	}
	return false, nil
}

// knownReportKinds are the report kinds an agent may send.
var knownReportKinds = map[policy.ReportKind]bool{
	policy.ReportInstalled: true, policy.ReportRemoved: true, policy.ReportNotPresent: true, policy.ReportExpiredLocally: true,
	policy.ReportRejected: true, policy.ReportProblem: true, policy.ReportDecision: true, policy.ReportClockSkew: true, policy.ReportEndVerified: true,
}

// ReportRefused is the kind stored in place of a report the controller will
// not believe (hard-test bug B1). The row keeps the agent's sequence number,
// so the agent's numbering stays aligned, but it carries no grant ID, so it
// can never count as an acknowledgement.
const ReportRefused = "report_refused"

// reportRefusal says why a report must not be believed, or "" if it is fine.
// An agent may only speak for grants on services it fronts: otherwise any
// agent token could mark another agent's revoked grant as "removed", and the
// controller would stop telling the real agent to remove it.
func (c *Controller) reportRefusal(ctx context.Context, agent store.Agent, r policy.Report) string {
	if !knownReportKinds[r.Kind] {
		return fmt.Sprintf("unknown report kind %q", r.Kind)
	}
	if r.GrantID == "" {
		return ""
	}
	g, err := c.st.GetGrant(ctx, r.GrantID)
	if err != nil {
		return fmt.Sprintf("report about unknown grant %s", r.GrantID)
	}
	owner, err := c.st.AgentForService(ctx, g.ServiceID)
	if err != nil || owner != agent.ID {
		return fmt.Sprintf("%s report about grant %s, which is on a service this agent does not front", r.Kind, r.GrantID)
	}
	return ""
}

// ingest stores one report from an agent. A report the agent had no right
// to send is stored as refused, not dropped.
func (c *Controller) ingest(ctx context.Context, agent store.Agent, r policy.Report) error {
	if why := c.reportRefusal(ctx, agent, r); why != "" {
		at := r.AgentTime.UTC()
		seq := r.Seq
		er := store.EnforcementReport{AgentID: agent.ID, Seq: r.Seq, Kind: ReportRefused, AgentTime: at, AgentMonotonic: r.AgentMonotonic,
			Detail: why, Simulated: r.Simulated, ReceivedAt: c.Now()}
		ev := store.AuditEvent{RecordedAt: er.ReceivedAt, Source: "controller", Actor: "agent:" + agent.Name, Kind: ReportRefused,
			AgentID: agent.ID, AgentTime: &at, AgentSeq: &seq, Simulated: r.Simulated, Message: "refused agent report: " + why}
		_, err := c.st.InsertReport(ctx, er, ev)
		return err
	}
	er := store.EnforcementReport{AgentID: agent.ID, Seq: r.Seq, Kind: string(r.Kind), GrantID: r.GrantID, DeviceKey: r.DeviceKey,
		ServiceID: r.ServiceID, Allowed: r.Allowed, AgentTime: r.AgentTime.UTC(), AgentMonotonic: r.AgentMonotonic, Detail: r.Detail,
		Simulated: r.Simulated, ReceivedAt: c.Now()}
	at := er.AgentTime
	seq := r.Seq
	ev := store.AuditEvent{RecordedAt: er.ReceivedAt, Source: "agent", Actor: "agent:" + agent.Name, Kind: string(r.Kind), GrantID: r.GrantID,
		AgentID: agent.ID, AgentTime: &at, AgentSeq: &seq, Simulated: r.Simulated, Message: c.describe(ctx, r)}
	_, err := c.st.InsertReport(ctx, er, ev)
	return err
}

// describe turns a report into a sentence for the log, with names in place
// of IDs.
func (c *Controller) describe(ctx context.Context, r policy.Report) string {
	devName := "unknown device"
	if r.DeviceKey != "" {
		if d, err := c.st.DeviceByKey(ctx, r.DeviceKey); err == nil {
			devName = fmt.Sprintf("device %q", d.Name)
		} else {
			devName = fmt.Sprintf("unregistered key %s…", r.DeviceKey[:min(8, len(r.DeviceKey))])
		}
	}
	svcName := r.ServiceID
	if r.ServiceID != "" {
		if s, err := c.st.GetService(ctx, r.ServiceID); err == nil {
			svcName = fmt.Sprintf("%q", s.Name)
		}
	}
	var msg string
	switch r.Kind {
	case policy.ReportInstalled:
		msg = fmt.Sprintf("installed grant: %s may reach %s", devName, svcName)
	case policy.ReportRemoved:
		msg = "removed revoked grant from data plane"
	case policy.ReportNotPresent:
		msg = "acknowledged revocation; grant was not installed (nothing to remove)"
	case policy.ReportExpiredLocally:
		msg = "grant reached its local deadline and was removed by the agent without controller contact"
	case policy.ReportEndVerified:
		msg = "confirmed after restart that the ended grant is not in the data plane"
	case policy.ReportRejected:
		msg = "rejected grant"
	case policy.ReportProblem:
		msg = "gateway problem"
	case policy.ReportDecision:
		verdict := "DENY"
		if r.Allowed != nil && *r.Allowed {
			verdict = "ALLOW"
		}
		msg = fmt.Sprintf("access check %s: %s -> %s", verdict, devName, svcName)
	case policy.ReportClockSkew:
		msg = "clock skew warning"
	default:
		msg = string(r.Kind)
	}
	if r.Detail != "" {
		msg += " (" + r.Detail + ")"
	}
	if r.Simulated {
		msg = "[SIMULATED] " + msg
	}
	return msg
}

// AgentHealth classifies an agent from its last successful sync.
func (c *Controller) AgentHealth(a store.Agent) string {
	switch {
	case a.LastSeenAt == nil:
		return "never-synced"
	case c.Now().Sub(*a.LastSeenAt) > c.cfg.AgentStaleAfter:
		return "stale"
	default:
		return "in-contact"
	}
}

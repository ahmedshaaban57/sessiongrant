package controller

// The honest status of a grant: what was decided, what the agent confirmed,
// and what is only concluded.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/policy"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// AdminStatus is the headline an administrator sees for a grant.
type AdminStatus string

const (
	StatusPendingAck            AdminStatus = "PENDING ENFORCEMENT ACK"
	StatusActiveConfirmed       AdminStatus = "ACTIVE (agent confirmed)"
	StatusRejected              AdminStatus = "REJECTED BY AGENT"
	StatusExpiredConfirmed      AdminStatus = "EXPIRED (agent confirmed)"
	StatusExpiredVerified       AdminStatus = "EXPIRED (agent confirmed after restart: not in data plane)"
	StatusExpiredUnconfirmed    AdminStatus = "EXPIRED (controller clock; agent not yet confirmed)"
	StatusRevocationPending     AdminStatus = "REVOCATION PENDING"
	StatusRevokedConfirmed      AdminStatus = "REVOKED (agent confirmed removal)"
	StatusRevokedVerified       AdminStatus = "REVOKED (agent confirmed after restart: not in data plane)"
	StatusRevokedNeverSent      AdminStatus = "REVOKED (never sent to an agent; agent confirmed not in data plane)"
	StatusRevokedExpiredConfirm AdminStatus = "REVOKED; agent confirmed grant expired locally"
	StatusRevokedExpiredInfer   AdminStatus = "REVOKED; past local expiry deadline (inferred, agent unconfirmed)"
	StatusRevokedStaleInfer     AdminStatus = "REVOKED; agent out of contact past strict-mode bound (inferred, agent unconfirmed)"
)

// GrantStatus combines what the controller recorded with what the agent
// confirmed. The two halves are kept in separate fields on purpose.
type GrantStatus struct {
	Grant     store.Grant
	User      store.User
	GrantedBy store.User
	RevokedBy *store.User
	Device    store.Device
	Service   store.Service
	Agent     store.Agent

	// Controller-recorded.
	Recorded         string // "active", "revoked", "expired"
	GrantSentAt      *time.Time
	RevocationSentAt *time.Time

	// Agent-confirmed (nil means the agent has not told us).
	InstalledAck *store.EnforcementReport
	RemovedAck   *store.EnforcementReport // removed or revocation_not_present
	ExpiredAck   *store.EnforcementReport
	VerifiedEnd  *store.EnforcementReport // end_verified: agent did not hold the grant and checked its data plane
	RejectedAck  *store.EnforcementReport
	LastDecision *store.EnforcementReport

	// EnforcedBy is the latest controller time by which, under the clock
	// assumptions, the agent must have stopped honouring a revoked grant
	// even without receiving the revocation. Nil when not revoked or
	// already confirmed.
	EnforcedBy *time.Time

	Status      AdminStatus
	Explanation string
}

// GrantStatus computes the status of one grant at the controller's current time.
func (c *Controller) GrantStatus(ctx context.Context, grantID string) (GrantStatus, error) {
	g, err := c.st.GetGrant(ctx, grantID)
	if err != nil {
		return GrantStatus{}, err
	}
	return c.newLookup().statusOf(ctx, g)
}

// ListGrantStatus returns the status of every grant.
func (c *Controller) ListGrantStatus(ctx context.Context) ([]GrantStatus, error) {
	gs, err := c.st.ListGrants(ctx)
	if err != nil {
		return nil, err
	}
	return c.statuses(ctx, gs)
}

// RecentGrantStatus returns the status of every grant that is still open and of
// the newest n others, and how many grants there are in total.
func (c *Controller) RecentGrantStatus(ctx context.Context, n int) ([]GrantStatus, int, error) {
	gs, total, err := c.st.RecentGrants(ctx, n)
	if err != nil {
		return nil, 0, err
	}
	out, err := c.statuses(ctx, gs)
	return out, total, err
}

// statuses works out the status of several grants, reading each person and
// device only once.
func (c *Controller) statuses(ctx context.Context, gs []store.Grant) ([]GrantStatus, error) {
	names := c.newLookup()
	out := make([]GrantStatus, 0, len(gs))
	for _, g := range gs {
		s, err := names.statusOf(ctx, g)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// lookup remembers the people, devices, services and agents it has read, for
// the length of one request.
type lookup struct {
	*Controller
	users    map[string]store.User
	devices  map[string]store.Device
	services map[string]store.Service
	agents   map[string]store.Agent // by service ID
}

// newLookup starts with nothing remembered.
func (c *Controller) newLookup() *lookup {
	return &lookup{c, map[string]store.User{}, map[string]store.Device{}, map[string]store.Service{}, map[string]store.Agent{}}
}

// cached returns m[id], and asks get for it the first time.
func cached[T any](ctx context.Context, m map[string]T, id string, get func(context.Context, string) (T, error)) (T, error) {
	if v, ok := m[id]; ok {
		return v, nil
	}
	v, err := get(ctx, id)
	if err == nil {
		m[id] = v
	}
	return v, err
}

// user returns a person by ID.
func (l *lookup) user(ctx context.Context, id string) (store.User, error) {
	return cached(ctx, l.users, id, l.st.GetUser)
}

// agentFor returns the zero Agent if no agent fronts the service.
func (l *lookup) agentFor(ctx context.Context, serviceID string) (store.Agent, error) {
	return cached(ctx, l.agents, serviceID, func(ctx context.Context, id string) (store.Agent, error) {
		aid, err := l.st.AgentForService(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return store.Agent{}, nil
		}
		if err != nil {
			return store.Agent{}, err
		}
		return l.st.GetAgent(ctx, aid)
	})
}

// signed returns the signed grant that an agent gets.
func (l *lookup) signed(ctx context.Context, g store.Grant) (policy.SignedGrant, error) {
	dev, err := cached(ctx, l.devices, g.DeviceID, l.st.GetDevice)
	if err != nil {
		return policy.SignedGrant{}, err
	}
	svc, err := cached(ctx, l.services, g.ServiceID, l.st.GetService)
	if err != nil {
		return policy.SignedGrant{}, err
	}
	return l.signedSpec(g, dev, svc)
}

// statusOf puts together what was decided and what the agent confirmed, and
// names the result. The order of the cases matters: a confirmation counts
// first, a conclusion from the clock only without one.
func (c *lookup) statusOf(ctx context.Context, g store.Grant) (GrantStatus, error) {
	s := GrantStatus{Grant: g}
	var err error
	if s.User, err = c.user(ctx, g.UserID); err != nil {
		return s, err
	}
	if s.GrantedBy, err = c.user(ctx, g.GrantedBy); err != nil {
		return s, err
	}
	if g.Revocation != nil {
		u, err := c.user(ctx, g.Revocation.RevokedBy)
		if err != nil {
			return s, err
		}
		s.RevokedBy = &u
	}
	if s.Device, err = cached(ctx, c.devices, g.DeviceID, c.st.GetDevice); err != nil {
		return s, err
	}
	if s.Service, err = cached(ctx, c.services, g.ServiceID, c.st.GetService); err != nil {
		return s, err
	}
	if s.Agent, err = c.agentFor(ctx, g.ServiceID); err != nil {
		return s, err
	}
	if s.GrantSentAt, err = c.st.FirstDelivery(ctx, g.ID, "grant"); err != nil {
		return s, err
	}
	if s.RevocationSentAt, err = c.st.FirstDelivery(ctx, g.ID, "revocation"); err != nil {
		return s, err
	}
	reps, err := c.st.ReportsForGrant(ctx, g.ID)
	if err != nil {
		return s, err
	}
	for i := range reps {
		r := &reps[i]
		switch policy.ReportKind(r.Kind) {
		case policy.ReportInstalled:
			// The latest of the two answers counts: a grant that failed to
			// install at first is open once the retry worked.
			s.InstalledAck, s.RejectedAck = r, nil
		case policy.ReportRemoved, policy.ReportNotPresent:
			s.RemovedAck = r
		case policy.ReportExpiredLocally:
			s.ExpiredAck = r
		case policy.ReportEndVerified:
			s.VerifiedEnd = r
		case policy.ReportRejected:
			s.RejectedAck = r
		case policy.ReportDecision:
			s.LastDecision = r
		}
	}

	now := c.Now()
	expired := !now.Before(g.ExpiresAt)
	pastGrace := !now.Before(g.ExpiresAt.Add(c.cfg.ExpiryGrace))
	switch {
	case g.Revocation != nil:
		s.Recorded = "revoked"
	case expired:
		s.Recorded = "expired"
	default:
		s.Recorded = "active"
	}

	switch {
	case g.Revocation != nil && s.RemovedAck != nil:
		s.Status = StatusRevokedConfirmed
		s.Explanation = "agent reported the revocation applied (" + s.RemovedAck.Kind + ")"
	case g.Revocation != nil && s.VerifiedEnd != nil && s.GrantSentAt == nil:
		s.Status = StatusRevokedNeverSent
		s.Explanation = "the grant was revoked before any agent was sent it; the agent still checked its data plane before confirming: " + s.VerifiedEnd.Detail
	case g.Revocation != nil && s.VerifiedEnd != nil:
		s.Status = StatusRevokedVerified
		s.Explanation = "the agent was not holding the grant when it learned of the revocation (process restarted); it checked the data plane: " + s.VerifiedEnd.Detail
	case g.Revocation != nil && s.ExpiredAck != nil:
		s.Status = StatusRevokedExpiredConfirm
		s.Explanation = "agent never received the revocation but confirmed the grant expired on its own clock"
	case g.Revocation != nil && pastGrace:
		s.Status = StatusRevokedExpiredInfer
		s.Explanation = "agent has not acknowledged the revocation; expires_at + grace has passed, so under the clock assumptions the agent has expired it locally. Not confirmed until the agent reports"
	case g.Revocation != nil:
		bound := g.ExpiresAt.Add(c.cfg.ExpiryGrace)
		strict := false
		// Compare durations rather than adding MaxOffline to a time: a
		// stored MaxOffline near MaxInt64 (from before it was bounded) must
		// not overflow into a bound in the past (hard-test bug B4).
		if g.MaxOffline > 0 && s.Agent.LastSeenAt != nil && g.MaxOffline < g.ExpiresAt.Sub(*s.Agent.LastSeenAt) {
			bound, strict = s.Agent.LastSeenAt.Add(g.MaxOffline+c.cfg.ExpiryGrace), true
		}
		s.EnforcedBy = &bound
		if strict && !now.Before(bound) {
			s.Status = StatusRevokedStaleInfer
			s.Explanation = fmt.Sprintf("agent has not acknowledged the revocation, but it has had no controller contact since %s and this grant is strict (max offline %s), so it has stopped honouring the grant. Not confirmed until the agent reports",
				s.Agent.LastSeenAt.Format(time.RFC3339), g.MaxOffline)
			break
		}
		s.Status = StatusRevocationPending
		why := "the grant's local expiry"
		if strict {
			why = fmt.Sprintf("the strict-mode bound (agent last seen %s + max offline %s)", s.Agent.LastSeenAt.Format(time.RFC3339), g.MaxOffline)
		}
		s.Explanation = fmt.Sprintf("revocation recorded by controller; the agent may still be allowing traffic until it acknowledges. Worst case it stops by %s, from %s", bound.Format(time.RFC3339), why)
	case s.ExpiredAck != nil:
		s.Status = StatusExpiredConfirmed
		s.Explanation = "agent removed the grant at its local deadline"
	case s.VerifiedEnd != nil:
		s.Status = StatusExpiredVerified
		s.Explanation = "the agent was not holding the grant when it expired (process down or restarted); after restart it checked the data plane: " + s.VerifiedEnd.Detail
	case s.RejectedAck != nil:
		s.Status = StatusRejected
		s.Explanation = "agent refused to apply the grant: " + s.RejectedAck.Detail
	case expired:
		s.Status = StatusExpiredUnconfirmed
		s.Explanation = "expiry time passed on controller clock; waiting for the agent to report its local expiry"
	case s.InstalledAck != nil:
		s.Status = StatusActiveConfirmed
		s.Explanation = "agent verified and installed the grant"
	default:
		s.Status = StatusPendingAck
		s.Explanation = "recorded by controller; no enforcement agent has confirmed it yet"
	}
	return s, nil
}

package controller

import (
	"context"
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
	return c.statusOf(ctx, g)
}

// ListGrantStatus returns the status of every grant.
func (c *Controller) ListGrantStatus(ctx context.Context) ([]GrantStatus, error) {
	gs, err := c.st.ListGrants(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]GrantStatus, 0, len(gs))
	for _, g := range gs {
		s, err := c.statusOf(ctx, g)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func (c *Controller) statusOf(ctx context.Context, g store.Grant) (GrantStatus, error) {
	s := GrantStatus{Grant: g}
	var err error
	if s.User, err = c.st.GetUser(ctx, g.UserID); err != nil {
		return s, err
	}
	if s.GrantedBy, err = c.st.GetUser(ctx, g.GrantedBy); err != nil {
		return s, err
	}
	if g.Revocation != nil {
		u, err := c.st.GetUser(ctx, g.Revocation.RevokedBy)
		if err != nil {
			return s, err
		}
		s.RevokedBy = &u
	}
	if s.Device, err = c.st.GetDevice(ctx, g.DeviceID); err != nil {
		return s, err
	}
	if s.Service, err = c.st.GetService(ctx, g.ServiceID); err != nil {
		return s, err
	}
	if aid, err := c.st.AgentForService(ctx, g.ServiceID); err == nil {
		if s.Agent, err = c.st.GetAgent(ctx, aid); err != nil {
			return s, err
		}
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
			s.InstalledAck = r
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

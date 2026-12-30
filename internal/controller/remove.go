package controller

// Taking services and gateways out of use without losing their history.

import (
	"context"
	"errors"
	"fmt"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Taking services and gateways out of use. This is also how a service gets
// another address or another gateway: remove it and add it again. Every grant
// is signed for one address and confirmed by one gateway, so an edit in place
// would leave open access at the old address that nothing shows.

var (
	ErrServiceRemoved   = errors.New("controller: this service was removed")
	ErrGatewayInUse     = errors.New("controller: this gateway still protects services; remove them first, or add them again behind another gateway")
	ErrGatewayNotSilent = errors.New("controller: this gateway has not yet confirmed that access on it was closed; wait for it, or for the access to run out")
)

// RemoveService takes a service out of use: every grant on it is revoked, every
// open request for it refused, and its gateway stops guarding its address.
func (c *Controller) RemoveService(ctx context.Context, actorID, serviceID, reason string) ([]string, error) {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return nil, err
	}
	if err := checkReason(reason); err != nil {
		return nil, err
	}
	svc, err := c.st.GetService(ctx, serviceID)
	if err != nil {
		return nil, err
	}
	if svc.RemovedAt != nil {
		return nil, ErrServiceRemoved
	}
	now := c.Now()
	var revoked []string
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		grants, requests, err := tx.RemoveService(ctx, svc.ID, now)
		if err != nil {
			return err
		}
		revoked = grants
		if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "service_removed",
			Message: fmt.Sprintf("%s removed service %q at %s. Reason: %s", actor.Name, svc.Name, svc.Address, reason)}); err != nil {
			return err
		}
		for _, g := range grants {
			if err := tx.InsertRevocation(ctx, store.Revocation{GrantID: g, RevokedBy: actor.ID, Reason: "service removed: " + reason, RevokedAt: now}); err != nil {
				return err
			}
			if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "grant_revoked", GrantID: g,
				Message: fmt.Sprintf("grant revoked because service %q was removed. Recorded by controller; enforcement removal not yet confirmed", svc.Name)}); err != nil {
				return err
			}
		}
		for _, r := range requests {
			if err := tx.DecideRequest(ctx, r, "denied", actor.ID, "the service was removed", "", now); err != nil {
				return err
			}
			if err := tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "access_request_denied",
				Message: fmt.Sprintf("request %s denied because service %q was removed", r, svc.Name)}); err != nil {
				return err
			}
		}
		return nil
	})
	return revoked, err
}

// RemoveGateway takes a gateway with no services out of use. Its file stops
// working at once. While it still owes an answer about closed access it stays,
// because only it can confirm that.
func (c *Controller) RemoveGateway(ctx context.Context, actorID, agentID, reason string) error {
	actor, err := c.requireAdmin(ctx, actorID)
	if err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return err
	}
	ag, err := c.st.GetAgent(ctx, agentID)
	if err != nil {
		return err
	}
	grants, err := c.st.OpenGrants(ctx, ag.ServiceIDs...)
	if err != nil {
		return err
	}
	open, err := c.statuses(ctx, grants)
	if err != nil {
		return err
	}
	for _, s := range open {
		if s.Status == StatusRevocationPending {
			return ErrGatewayNotSilent
		}
	}
	now := c.Now()
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.RemoveAgent(ctx, ag.ID, agentTokenKey(ag.ID), now); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: actor.Email, Kind: "gateway_removed", AgentID: ag.ID,
			Message: fmt.Sprintf("%s removed gateway %q; its file no longer works. Reason: %s", actor.Name, ag.Name, reason)})
	})
	if errors.Is(err, store.ErrStillInUse) {
		return ErrGatewayInUse
	}
	return err
}

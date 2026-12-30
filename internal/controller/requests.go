package controller

// Asking for access, and a different person who approves or refuses it.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

// Access requests are our own design (not taken from Headscale or
// Tailscale): an engineer asks for time-limited access from one of their
// devices, and a *different* administrator approves or denies it. Approval
// issues an ordinary signed grant, so everything downstream (agent
// enforcement, pending/confirmed status, audit) is unchanged.

// ErrSelfApproval is returned when an administrator decides their own request.
var ErrSelfApproval = errors.New("controller: requester cannot decide their own access request")

// ErrRequestDecided is returned when a request was already approved or denied.
var ErrRequestDecided = store.ErrNotPending

// ErrRequestExpired is returned when a request waited longer than
// Config.RequestTTL.
var ErrRequestExpired = errors.New("controller: this request waited too long for a decision and has expired; ask for a new one")

// MaxWaitingRequests is how many undecided requests one person may have. They
// are kept for good, and every administrator's page shows them.
const MaxWaitingRequests = 20

// ErrTooManyRequests is returned beyond MaxWaitingRequests.
var ErrTooManyRequests = fmt.Errorf("controller: %d of your requests are already waiting; an administrator has to decide some first", MaxWaitingRequests)

// RequestStatus is the request's status now: pending, approved, denied or
// expired. Expiry is worked out here and never stored.
func (c *Controller) RequestStatus(r store.AccessRequest) string {
	if r.Status == "pending" && c.cfg.RequestTTL > 0 && c.Now().Sub(r.CreatedAt) >= c.cfg.RequestTTL {
		return "expired"
	}
	return r.Status
}

// RequestAccess records a pending access request from requesterID.
func (c *Controller) RequestAccess(ctx context.Context, requesterID, deviceID, serviceID string, d time.Duration, reason string) (store.AccessRequest, error) {
	u, err := c.st.GetUser(ctx, requesterID)
	if err != nil {
		return store.AccessRequest{}, err
	}
	dev, err := c.st.GetDevice(ctx, deviceID)
	if err != nil {
		return store.AccessRequest{}, err
	}
	if dev.UserID != u.ID {
		return store.AccessRequest{}, ErrDeviceNotOwned
	}
	if dev.RetiredAt != nil {
		return store.AccessRequest{}, ErrDeviceRetired
	}
	svc, err := c.st.GetService(ctx, serviceID)
	if err != nil {
		return store.AccessRequest{}, err
	}
	if svc.RemovedAt != nil {
		return store.AccessRequest{}, ErrServiceRemoved
	}
	if d <= 0 || d > c.cfg.MaxGrantDuration {
		return store.AccessRequest{}, fmt.Errorf("%w: %s (max %s)", ErrBadDuration, d, c.cfg.MaxGrantDuration)
	}
	if err := checkReason(reason); err != nil {
		return store.AccessRequest{}, err
	}
	now := c.Now()
	r := store.AccessRequest{ID: store.NewID("req"), RequesterID: u.ID, DeviceID: dev.ID, ServiceID: svc.ID, Duration: d, Reason: reason,
		Status: "pending", CreatedAt: now}
	since := time.Time{}
	if c.cfg.RequestTTL > 0 {
		since = now.Add(-c.cfg.RequestTTL)
	}
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		if n, err := tx.WaitingRequests(ctx, u.ID, since); err != nil {
			return err
		} else if n >= MaxWaitingRequests {
			return ErrTooManyRequests
		}
		if err := tx.InsertRequest(ctx, r); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: u.Email, Kind: "access_requested",
			Message: fmt.Sprintf("%s requested %s of access to %q from device %q (request %s). Reason: %s", u.Name, d, svc.Name, dev.Name, r.ID, reason)})
	})
	return r, err
}

// ApproveRequest approves a pending request and issues the grant, in one
// transaction with the decision.
func (c *Controller) ApproveRequest(ctx context.Context, adminID, requestID, note string) (store.Grant, error) {
	if err := checkNote(note); err != nil {
		return store.Grant{}, err
	}
	r, err := c.decidePrecheck(ctx, adminID, requestID)
	if err != nil {
		return store.Grant{}, err
	}
	// The grant is validated and signed first (no writes), then the decision
	// and the grant are written in one transaction. If another admin decided
	// the request meanwhile, the decision fails and the transaction rolls
	// back: no grant row ever exists for a request that was not approved by
	// this call, so nothing has to be withdrawn afterwards.
	g, grantEv, err := c.prepareGrant(ctx, IssueRequest{ActorID: adminID, UserID: r.RequesterID, DeviceID: r.DeviceID, ServiceID: r.ServiceID,
		Duration: r.Duration, Reason: r.Reason, request: r.ID})
	if err != nil {
		return g, err
	}
	admin, _ := c.st.GetUser(ctx, adminID)
	now := c.Now()
	err = c.st.InTx(ctx, func(tx *store.Tx) error {
		// The request row points at the grant (foreign key), so the grant is
		// inserted first. Only one transaction can move the request out of
		// "pending"; every other one fails here and rolls its grant back.
		if err := insertGrantWithAudit(ctx, tx, g, grantEv); err != nil {
			return err
		}
		if err := tx.DecideRequest(ctx, r.ID, "approved", adminID, note, g.ID, now); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: admin.Email, Kind: "access_request_approved",
			GrantID: g.ID, Message: fmt.Sprintf("%s approved request %s; grant %s issued. %s", admin.Name, r.ID, g.ID, note)})
	})
	if err != nil {
		return store.Grant{}, err
	}
	return g, nil
}

// DenyRequest denies a pending request.
func (c *Controller) DenyRequest(ctx context.Context, adminID, requestID, note string) error {
	r, err := c.decidePrecheck(ctx, adminID, requestID)
	if err != nil {
		return err
	}
	if err := checkReason(note); err != nil {
		return err
	}
	admin, _ := c.st.GetUser(ctx, adminID)
	now := c.Now()
	return c.st.InTx(ctx, func(tx *store.Tx) error {
		if err := tx.DecideRequest(ctx, r.ID, "denied", adminID, note, "", now); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, store.AuditEvent{RecordedAt: now, Source: "controller", Actor: admin.Email, Kind: "access_request_denied",
			Message: fmt.Sprintf("%s denied request %s: %s", admin.Name, r.ID, note)})
	})
}

// decidePrecheck: may this administrator decide this request, and is it
// still waiting?
func (c *Controller) decidePrecheck(ctx context.Context, adminID, requestID string) (store.AccessRequest, error) {
	admin, err := c.st.GetUser(ctx, adminID)
	if err != nil {
		return store.AccessRequest{}, err
	}
	if admin.Role != "admin" {
		return store.AccessRequest{}, ErrNotAdmin
	}
	r, err := c.st.GetRequest(ctx, requestID)
	if err != nil {
		return r, err
	}
	requester, err := c.st.GetUser(ctx, r.RequesterID)
	if err != nil {
		return r, err
	}
	if samePerson(requester, admin) {
		return r, ErrSelfApproval
	}
	switch c.RequestStatus(r) {
	case "pending":
		return r, nil
	case "expired":
		return r, ErrRequestExpired
	}
	return r, ErrRequestDecided
}

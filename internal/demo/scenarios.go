package demo

// The four acceptance stories that the project had to pass from the first
// day.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/ahmedshaaban57/sessiongrant/internal/agent"
	"github.com/ahmedshaaban57/sessiongrant/internal/controller"
	"github.com/ahmedshaaban57/sessiongrant/internal/store"
)

const grantTTL = 2 * time.Hour

// verdict is the decision as one word.
func verdict(d agent.Decision) string {
	if d.Allowed {
		return "ALLOW"
	}
	return "DENY"
}

// check asks the agent whether a device may reach a service, and compares
// the answer.
func (e *Env) check(ctx context.Context, scenario, label string, key wgtypes.Key, svcID, want string) agent.Decision {
	d := e.Agent.Check(ctx, key, svcID)
	reach := "agent's last sync succeeded"
	if !d.LastSyncOK {
		reach = "agent's last sync FAILED"
	}
	e.logf("[SIMULATED ENFORCEMENT] %s -> %s (%s; %s)", label, verdict(d), d.Reason, reach)
	e.expect(scenario, "agent decision for "+label, want, verdict(d))
	return d
}

// sync lets the agent talk to the controller. A cut cable is part of the
// story, not an error.
func (e *Env) sync(ctx context.Context) error {
	err := e.Agent.Sync(ctx)
	switch {
	case err == nil:
		st := e.Agent.Status()
		e.logf("agent synced with controller (%d grant(s) installed locally)", len(st.Grants))
	case errors.Is(err, agent.ErrUnreachable):
		e.logf("agent sync FAILED: controller unreachable; %d report(s) queued locally, enforcement continues on local state", e.Agent.Status().Queued)
	default:
		return err
	}
	return nil
}

// status compares the status that an administrator sees.
func (e *Env) status(ctx context.Context, scenario, grantID string, want controller.AdminStatus) error {
	s, err := e.Ctrl.GrantStatus(ctx, grantID)
	if err != nil {
		return err
	}
	e.logf("controller status for %s: %s", grantID, s.Status)
	e.expect(scenario, "controller status", string(want), string(s.Status))
	return nil
}

// issue gives the sample engineer the usual access.
func (e *Env) issue(ctx context.Context, reason string) (store.Grant, error) {
	g, err := e.Ctrl.IssueGrant(ctx, controller.IssueRequest{ActorID: e.Admin.ID, UserID: e.Engineer.ID, DeviceID: e.Laptop.ID,
		ServiceID: e.Historian.ID, Duration: grantTTL, Reason: reason})
	if err != nil {
		return g, err
	}
	e.logf("%s issues grant %s: %s / %s -> %s for %s (expires %s controller clock)", e.Admin.Name, g.ID, e.Engineer.Name,
		e.Laptop.Name, e.Historian.Name, grantTTL, hm(g.ExpiresAt))
	return g, nil
}

// Result describes one scenario run.
type Result struct {
	Name      string
	GrantIDs  []string
	AuditFrom int64
}

// RunAll runs every acceptance scenario in order on one timeline.
func (e *Env) RunAll(ctx context.Context) ([]Result, error) {
	var out []Result
	for _, fn := range []func(context.Context) (Result, error){e.ScenarioExpiryControllerOffline, e.ScenarioRevokeThenReconnect, e.ScenarioRevokeUntilLocalExpiry, e.ScenarioStrictModeBoundsRevocation} {
		r, err := fn(ctx)
		if err != nil {
			return out, fmt.Errorf("%s: %w", r.Name, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// begin starts a story and remembers where the log was.
func (e *Env) begin(name string) (Result, error) {
	e.heading(name)
	from, err := e.Ctrl.Store().LastAuditID(context.Background())
	return Result{Name: name, AuditFrom: from}, err
}

// finish prints what an administrator sees at the end, and the log of this
// story.
func (e *Env) finish(ctx context.Context, r Result) error {
	fmt.Fprintf(e.out, "\n  Final administrator view:\n")
	for _, id := range r.GrantIDs {
		s, err := e.Ctrl.GrantStatus(ctx, id)
		if err != nil {
			return err
		}
		PrintGrantStatus(e.out, s)
	}
	return PrintAudit(ctx, e.out, e.Ctrl.Store(), store.AuditFilter{AfterID: r.AuditFrom})
}

// ScenarioExpiryControllerOffline: a grant is issued, acknowledged, allowed
// for the intended device and service only, and denied after expiry while
// the controller is offline.
func (e *Env) ScenarioExpiryControllerOffline(ctx context.Context) (Result, error) {
	const sc = "S1"
	r, err := e.begin("Scenario 1: two-hour grant expires while the controller is offline")
	if err != nil {
		return r, err
	}
	e.logf("agent host wall clock is %s off true time (deliberately wrong)", AgentWallOffset)
	g, err := e.issue(ctx, "Quarterly calibration of historian collectors (WO-4471)")
	if err != nil {
		return r, err
	}
	r.GrantIDs = []string{g.ID}
	if err := e.status(ctx, sc, g.ID, controller.StatusPendingAck); err != nil {
		return r, err
	}
	e.check(ctx, sc, "laptop -> plant-historian (before agent sync)", e.LaptopKey, e.Historian.ID, "DENY")

	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusActiveConfirmed); err != nil {
		return r, err
	}
	e.check(ctx, sc, "laptop -> plant-historian", e.LaptopKey, e.Historian.ID, "ALLOW")
	e.check(ctx, sc, "phone -> plant-historian (same user, other device)", e.PhoneKey, e.Historian.ID, "DENY")
	e.check(ctx, sc, "laptop -> scada-hmi (same device, other service)", e.LaptopKey, e.SCADA.ID, "DENY")
	if err := e.sync(ctx); err != nil { // deliver decision reports
		return r, err
	}

	e.Advance(30 * time.Minute)
	if err := e.StopController(); err != nil {
		return r, err
	}
	e.logf("CONTROLLER OFFLINE (process stopped; state only in %s)", e.DBPath)
	if err := e.sync(ctx); err != nil {
		return r, err
	}

	e.Advance(grantTTL - 30*time.Minute - time.Second)
	e.check(ctx, sc, "laptop -> plant-historian, 1s before expiry", e.LaptopKey, e.Historian.ID, "ALLOW")

	e.Advance(time.Second)
	e.logf("grant expires_at is %s; agent wall clock reads %s, so a wall-clock-only check would still allow", hm(g.ExpiresAt), hm(e.AgentClock.Now()))
	e.check(ctx, sc, "laptop -> plant-historian, at expiry", e.LaptopKey, e.Historian.ID, "DENY")
	if err := e.sync(ctx); err != nil {
		return r, err
	}

	e.Advance(10 * time.Minute)
	if err := e.StartController(ctx); err != nil {
		return r, err
	}
	e.logf("CONTROLLER BACK ONLINE (reloaded from SQLite)")
	if err := e.status(ctx, sc, g.ID, controller.StatusExpiredUnconfirmed); err != nil {
		return r, err
	}
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusExpiredConfirmed); err != nil {
		return r, err
	}
	return r, e.finish(ctx, r)
}

// ScenarioRevokeThenReconnect: an administrator revokes while the agent is
// disconnected; the controller reports REVOCATION PENDING until the agent
// reconnects and acknowledges.
func (e *Env) ScenarioRevokeThenReconnect(ctx context.Context) (Result, error) {
	const sc = "S2a"
	r, err := e.begin("Scenario 2a: revocation while the agent is disconnected, acknowledged on reconnect")
	if err != nil {
		return r, err
	}
	g, err := e.issue(ctx, "Follow-up on historian collector fault (WO-4480)")
	if err != nil {
		return r, err
	}
	r.GrantIDs = []string{g.ID}
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusActiveConfirmed); err != nil {
		return r, err
	}

	e.Advance(15 * time.Minute)
	e.Link.SetDown(true)
	e.logf("AGENT DISCONNECTED (network partition between agent and controller)")
	if err := e.sync(ctx); err != nil {
		return r, err
	}

	e.Advance(5 * time.Minute)
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "Work order cancelled by plant manager"); err != nil {
		return r, err
	}
	e.logf("%s revokes grant %s", e.Admin.Name, g.ID)
	if err := e.status(ctx, sc, g.ID, controller.StatusRevocationPending); err != nil {
		return r, err
	}
	e.check(ctx, sc, "laptop -> plant-historian (agent has not heard of revocation)", e.LaptopKey, e.Historian.ID, "ALLOW")
	if err := e.sync(ctx); err != nil {
		return r, err
	}

	e.Advance(20 * time.Minute)
	if err := e.status(ctx, sc, g.ID, controller.StatusRevocationPending); err != nil {
		return r, err
	}
	e.Link.SetDown(false)
	e.logf("AGENT RECONNECTED")
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusRevokedConfirmed); err != nil {
		return r, err
	}
	e.check(ctx, sc, "laptop -> plant-historian (after revocation ack)", e.LaptopKey, e.Historian.ID, "DENY")
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	return r, e.finish(ctx, r)
}

// ScenarioRevokeUntilLocalExpiry: the agent stays disconnected past the
// grant's expiry. The controller keeps reporting REVOCATION PENDING until the
// grant's local deadline (plus drift grace) has passed, the agent denies on
// its own, and on reconnect the agent confirms local expiry.
func (e *Env) ScenarioRevokeUntilLocalExpiry(ctx context.Context) (Result, error) {
	const sc = "S2b"
	r, err := e.begin("Scenario 2b: revocation while the agent is disconnected until the grant expires locally")
	if err != nil {
		return r, err
	}
	g, err := e.issue(ctx, "Overnight historian backfill support (WO-4492)")
	if err != nil {
		return r, err
	}
	r.GrantIDs = []string{g.ID}
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusActiveConfirmed); err != nil {
		return r, err
	}

	e.Advance(10 * time.Minute)
	e.Link.SetDown(true)
	e.logf("AGENT DISCONNECTED")
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	e.Advance(5 * time.Minute)
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "Engineer reassigned to another site"); err != nil {
		return r, err
	}
	e.logf("%s revokes grant %s", e.Admin.Name, g.ID)
	if err := e.status(ctx, sc, g.ID, controller.StatusRevocationPending); err != nil {
		return r, err
	}

	e.Advance(grantTTL - 15*time.Minute - time.Second)
	e.check(ctx, sc, "laptop -> plant-historian, 1s before expiry (revocation not yet received)", e.LaptopKey, e.Historian.ID, "ALLOW")
	if err := e.status(ctx, sc, g.ID, controller.StatusRevocationPending); err != nil {
		return r, err
	}

	e.Advance(time.Second)
	e.check(ctx, sc, "laptop -> plant-historian, at expiry", e.LaptopKey, e.Historian.ID, "DENY")
	if err := e.status(ctx, sc, g.ID, controller.StatusRevocationPending); err != nil {
		return r, err
	}
	e.logf("controller keeps REVOCATION PENDING during the %s drift grace after expires_at", e.Ctrl.Config().ExpiryGrace)

	e.Advance(e.Ctrl.Config().ExpiryGrace)
	if err := e.status(ctx, sc, g.ID, controller.StatusRevokedExpiredInfer); err != nil {
		return r, err
	}

	e.Advance(5 * time.Minute)
	e.Link.SetDown(false)
	e.logf("AGENT RECONNECTED")
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusRevokedExpiredConfirm); err != nil {
		return r, err
	}
	return r, e.finish(ctx, r)
}

// ScenarioStrictModeBoundsRevocation: the service is in strict mode (max
// offline 10 minutes). A revocation sent while the agent is partitioned is
// still pending, but the controller states a worst-case stop time far
// earlier than the grant's expiry, and the agent really stops by then.
func (e *Env) ScenarioStrictModeBoundsRevocation(ctx context.Context) (Result, error) {
	const sc = "S3"
	r, err := e.begin("Scenario 3: strict mode bounds a pending revocation to 10 minutes of agent silence")
	if err != nil {
		return r, err
	}
	if err := e.Ctrl.SetServiceMaxOffline(ctx, e.Admin.ID, e.Historian.ID, 10*time.Minute); err != nil {
		return r, err
	}
	e.logf("%s sets plant-historian to strict mode: agents deny after 10m without controller contact", e.Admin.Name)
	g, err := e.issue(ctx, "Emergency historian fix (WO-4501)")
	if err != nil {
		return r, err
	}
	r.GrantIDs = []string{g.ID}
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	lastSeen := e.Ctrl.Now()
	if err := e.status(ctx, sc, g.ID, controller.StatusActiveConfirmed); err != nil {
		return r, err
	}
	e.Advance(time.Minute)
	e.Link.SetDown(true)
	e.logf("AGENT DISCONNECTED")
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	e.Advance(time.Minute)
	if err := e.Ctrl.RevokeGrant(ctx, e.Admin.ID, g.ID, "Fix completed early"); err != nil {
		return r, err
	}
	s, err := e.Ctrl.GrantStatus(ctx, g.ID)
	if err != nil {
		return r, err
	}
	e.logf("%s revokes; controller: %s, worst-case stop %s (grant would otherwise run to %s)", e.Admin.Name, s.Status, hm(*s.EnforcedBy), hm(g.ExpiresAt))
	e.expect(sc, "controller status", string(controller.StatusRevocationPending), string(s.Status))
	e.expect(sc, "worst-case stop = last contact + 10m + 2m grace", hm(lastSeen.Add(12*time.Minute)), hm(*s.EnforcedBy))
	e.Advance(3 * time.Minute)
	e.check(ctx, sc, "laptop -> plant-historian, 5m after last contact", e.LaptopKey, e.Historian.ID, "ALLOW")
	e.Advance(lastSeen.Add(10 * time.Minute).Sub(e.Ctrl.Now()))
	e.check(ctx, sc, "laptop -> plant-historian, 10m after last contact", e.LaptopKey, e.Historian.ID, "DENY")
	e.Advance(2 * time.Minute)
	if err := e.status(ctx, sc, g.ID, controller.StatusRevokedStaleInfer); err != nil {
		return r, err
	}
	e.Link.SetDown(false)
	e.logf("AGENT RECONNECTED")
	if err := e.sync(ctx); err != nil {
		return r, err
	}
	if err := e.status(ctx, sc, g.ID, controller.StatusRevokedConfirmed); err != nil {
		return r, err
	}
	if err := e.Ctrl.SetServiceMaxOffline(ctx, e.Admin.ID, e.Historian.ID, 0); err != nil {
		return r, err
	}
	return r, e.finish(ctx, r)
}

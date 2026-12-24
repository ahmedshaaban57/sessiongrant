# Clock assumptions

The system has two independent clocks: the controller's and the enforcement
agent's. Neither is trusted to agree with the other. These are the
assumptions the design relies on, and what happens when each one fails.

## What each side uses

| Decision | Who | Clock |
|---|---|---|
| `issued_at`, `expires_at` of a grant | controller | controller wall clock (UTC) |
| "Is this grant still valid?" when an access check happens | agent | agent **monotonic** clock, plus agent wall clock as a second, stricter check |
| Admin status ("EXPIRED", "past local expiry deadline (inferred)") | controller | controller wall clock |
| Audit timestamps | both | controller rows: controller time. Agent rows: agent wall time **and** controller receipt time, stored separately |

## How the agent computes its local deadline

On every sync the controller returns `controller_time` with the snapshot.
For each grant the agent stores:

```
deadline_monotonic = monotonic_at_request_sent + (expires_at - controller_time)
```

and denies when `monotonic_now >= deadline_monotonic` **or**
`agent_wall_now >= expires_at`.

## Assumptions

A1. **The agent's monotonic clock does not run slow by more than a small
drift rate (ρ).** Commodity oscillators are within about 100 ppm; over a 2 h
grant that is about 0.7 s. The controller's `ExpiryGrace` (default 2 min) must
be at least ρ × max grant duration. With the defaults (8 h max) the grace
covers about 7,000 ppm.

A2. **The controller stamps `controller_time` after it receives the request.**
This is true for the HTTP and in-process transports. Because the agent anchors
at *request sent*, any network delay (in either direction) makes the local
deadline earlier in true time, never later. `TestNetworkLatencyOnlyShortensLocalDeadline`
proves this, and fails if the anchor is moved to response receipt.

A3. **Wall clocks may be wrong or may jump.** A slow agent wall clock does not
matter (the monotonic deadline still fires); the demo deliberately runs the
agent 7 minutes slow. A fast agent wall clock only makes access end early
(fail closed). A backwards step after the last sync is ignored by the monotonic
deadline (`TestWallClockStepBackwardsWhileOfflineDoesNotExtendAccess`). This is
the case where the observed Tailscale approach would run late (REA finding F2).

A4. **Agent state is in memory.** A monotonic clock does not survive a restart.
An agent that restarts while offline therefore has no grants and denies
everything until it syncs again (fail closed). Persisting agent state across
restarts would need a wall-clock-based deadline and is deliberately not done.

A5. **The controller's own clock is roughly right.** `expires_at` is computed
from it. If it is wrong, grants are issued with the wrong absolute expiry, but
the *duration* the agent enforces is still correct, because the agent uses
`expires_at - controller_time`, which cancels any controller offset.

## What the controller can and cannot claim

- Before an agent acknowledges a revocation, the controller reports
  **REVOCATION PENDING**. It never assumes the agent applied it.
- After `expires_at + ExpiryGrace` with no acknowledgement, the controller
  reports **"past local expiry deadline (inferred, agent unconfirmed)"**. This
  inference is only as good as assumptions A1 and A2, and the UI says so.
- Only an agent report (`removed`, `revocation_not_present`,
  `expired_locally`) moves a grant to an "agent confirmed" status.

## Test clocks

`internal/clock.Fake` separates elapsed (monotonic) time from a wall-clock
offset, so tests can step the wall clock without moving monotonic time.
`clock.Group` advances the controller's and the agent's fake clocks together
to model true time passing on both hosts.

# REA findings on upstream products

All REA calls below were made with **rea-agents 7.1.0** (npm, MIT), run as an MCP stdio server. The raw
results (`docs/evidence/...` below) hold parts of other projects' programs, so they are kept in the private development repository
and are not part of this copy. Nothing in this file is a simulated REA response.

Evidence that did **not** come from REA is labelled **non-REA**.

## Setup verification

| Item | Value |
|---|---|
| Server | `rea` 7.1.0, MCP protocol 2025-06-18, 285 tools |
| Read-only verification call | `search_guidance {"query":"sqlite database snapshot"}` returned `status: matches`, `package: rea-agents@7.1.0`, top sections "SQLite snapshots", "Route the target first" (`docs/evidence/rea/00-search_guidance.json`) |
| Node runtime | Project-local Node v24.24.0 (since removed; sha256 verified against nodejs.org SHASUMS256). Needed because `inspect_sqlite_database` is unavailable on the system Node 22. |
| Not installed | `frida` install script (pulled in by REA) was not run; no Frida tools were used. |

## Upstream artifacts

| ID | Product | Version / commit | License | Artifact | sha256 |
|---|---|---|---|---|---|
| A1 | Headscale (self-hosted Tailscale control server) | v0.29.8, commit 5aeae67c551d | BSD-3-Clause | Official release binary `headscale_0.29.8_linux_amd64` from GitHub releases, checksum matched `checksums.txt` | 4f55dc066924bdc234a4b300c7330df4fbd89d42ba180176b6335d4a3c19759b |
| A2 | Headscale SQLite state captured while running A1 locally | before/after `nodes expire` | (A1 output) | `docs/evidence/upstream/headscale-0.29.8-{before,after}-expire.sqlite` | a0b7ebd8... / 542303ba... (REA-reported) |
| A3 | Tailscale client daemon `tailscaled` | v1.106.5, commit 9427c4b5d01e | BSD-3-Clause | Built from the pinned tag with `go build -trimpath ./cmd/tailscaled` (pkgs.tailscale.com is blocked here) | 26e3b44bde7f1fa688ab16a2a6309eb75673e062508ec0884049df6a9e7bed41 |
| A4 | Nebula overlay network (`nebula`, `nebula-cert`) | v1.12.0 | MIT | Official release `nebula-linux-amd64.tar.gz` from GitHub releases, checksum matched `SHASUM256.txt` | tarball 44bf6ae565cf7e5391ca49e8c5f9e3b825755c385eacf79a1f0d28a0b7d3fe51; `nebula` 52639c7003d6f431ab747e30a234c3810841e1fa8d5d8c571a3b7ae6445e22a0 |

## F1 – Headscale: when an admin expires a disconnected node, what is recorded, and can the admin tell whether enforcement happened?

**Method (non-REA):** ran A1 locally with SQLite, created user `sam`, created a
node via `headscale debug create-node` + `auth register` (no real client ever
connected), snapshotted the DB, ran `headscale nodes expire --identifier 1`,
snapshotted again.

**REA tools and inputs:**
- `inspect_sqlite_database {"path": ".../headscale-0.29.8-after-expire.sqlite"}` → evidence `ev_f1afcea3…` (H2)
- `inspect_sqlite_database {"path": ".../{before,after}-expire.sqlite", "table":"nodes", "columns":[id,given_name,expiry,last_seen,updated_at,user_id]}` → `ev_a135ce40…` (before), `ev_7a120848…` (after) (H3)
- `inspect_go_binary` on A1 → `ev_f1b5bd36…` confirms module `github.com/juanfont/headscale v0.29.8`, go1.27.3 (H1)

**Observed (direct, REA):**
- Before: `expiry = 0001-01-01 00:00:00+00:00` (no expiry), `last_seen = 01:29:55.52`.
- After: `expiry = 2026-12-12 01:30:02.92`, `updated_at = 01:30:02.99`; `last_seen` unchanged (01:29:55.52), so the node had not contacted the server.
- The full table inventory is `database_versions, sqlite_sequence, migrations, users, pre_auth_keys, api_keys, nodes, policies`. No table holds an audit trail, the actor who expired the node, or any client acknowledgement.

**Observed (direct, non-REA):** `headscale nodes list` immediately printed
`Connected: offline, Expired: yes` for that node.

**What it establishes:** In Headscale v0.29.8 an admin expiry is one timestamp
overwrite. The admin view reports "Expired: yes" for a node that is offline and
never received the change, and the database cannot answer "who did this" or
"has enforcement acknowledged it".

**Limits:** One node, SQLite backend, no real Tailscale client. Headscale may
log the action in its process log (we only saw a registration log line). We did
not observe what a client does when it later reconnects.

**Decision D1:** The controller keeps *recorded* state and *agent-confirmed*
state in separate tables (`grants`/`revocations` vs `enforcement_reports`) and
the admin status says **REVOCATION PENDING** until the agent acknowledges or the
local deadline passes. Every audit row records the actor.
**Tests:** `TestRevocationPendingUntilAgentAck`, `TestAuditRecordsActorAndSource`
(controller), scenario S2a/S2b checks in `TestAcceptanceScenarios`.
**Agreement:** our behaviour intentionally differs from Headscale; the tests
pass and assert the opposite of the observed upstream "Expired: yes while
offline" view.

## F2 – Tailscale client: how does it decide a key has expired when its clock disagrees with the server, and does it need the server to do so?

**REA tools and inputs:**
- `inspect_go_binary {"path": "/tmp/up/tailscaled-v1.106.5"}` → `ev_e5f61c6d…` confirms `tailscale.com v1.106.5`, go1.27.4 (T1)
- `inspect_with_objdump {"operation":"disassemble","symbol":"tailscale.com/ipn/ipnlocal.(*expiryManager).onControlTime"}` → `ev_b6c2cd70…` (T2)
- `inspect_with_objdump {"operation":"disassemble","symbol":"tailscale.com/ipn/ipnlocal.(*expiryManager).flagExpiredPeers"}` → `ev_698ee72c…` (T2)

**Observed (direct, REA disassembly):**
- `onControlTime` calls `time.Time.Sub`, compares with the immediate
  `0xdf8475800` (= 60,000,000,000 ns = 1 minute) and stores the result through
  `sync/atomic.(*Value).Store` on two paths (delta or zero).
- `flagExpiredPeers` loads the stored value
  (`syncs.(*AtomicValue[int64]).Load`), calls `time.Time.Add`, then
  `time.Time.Before` / `time.Time.After` on node expiry.

**Explained by source (non-REA, `ipn/ipnlocal/expiry.go` at the same tag):**
`clockDelta = ControlTime - localNow` (zeroed when |delta| ≤ 1 min), and peers
are expired when `KeyExpiry` is not after `localNow + clockDelta`.
`local.go` arms `b.clock.AfterFunc(nextExpiry - now + 10s)` so expiry is
re-evaluated locally without contacting the server.

**What it establishes:** tailscaled enforces expiry locally on a timer, using
the wall clock corrected by the last server-supplied offset. It does not need
the coordination server at the moment of expiry.

**Inference (not observed):** because the correction is a wall-clock offset
captured at the last sync, a wall-clock step on the client *after* that sync
(e.g. NTP step backwards while offline) would delay local expiry by the size of
the step. We did not run tailscaled to observe this.

**Decision D2:** Our agent also enforces expiry locally without the controller
(same as upstream) but counts the remaining lifetime on the **monotonic clock**:
`deadline = receipt_monotonic + (expires_at - controller_time)`. It also denies
if its wall clock passes `expires_at`, so a wrong wall clock can only shorten
access. We match upstream's 1-minute skew threshold for *reporting* skew.
**Tests:** `TestExpiryWhileOfflineUsesMonotonicDeadline`,
`TestWallClockStepBackwardsWhileOfflineDoesNotExtendAccess`,
`TestUpstreamWallDeltaRuleDivergesUnderClockStep` (an explicit model of the
upstream rule from F2, labelled as a model), scenario S1.
**Agreement:** the independent tests agree with the finding: the model of the
upstream rule still reports "not expired" after a −3 h step, and our agent
denies at the deadline.

**Limits:** symbol-level disassembly of a binary we built from the pinned tag,
not an official Tailscale release binary; the behavioural consequence is
inferred, not observed on a running tailscaled.

## F3 – Headscale + real gateway: does the admin view distinguish "recorded" from "applied" for a revocation?

**Setup (non-REA):** Headscale v0.29.8 running locally, two real `tailscaled`
v1.106.5 clients in userspace mode: `sam-maint-laptop` and `gw-plant-1`
(scripts in `docs/evidence/upstream/tailscale-expiry-experiment/`). The gateway was
frozen with SIGSTOP, then `headscale nodes expire --identifier 1` revoked the laptop.

**REA:** `capture_process_scenario {"executable":"/tmp/hs/headscale","arguments":["-c",…,"nodes","list","-o","json"]}`
while frozen (`ev_a6528de1…`) and after resume (`ev_c46dfd27…`).

**Observed:** both captures list `gw-plant-1` with `"online": true` and the
laptop as expired. The script log shows the gateway only learned of the expiry
after SIGCONT (`B sees … Expired True`). The control server's view did not
change between "not received" and "received".

**Limits:** SIGSTOP keeps TCP sockets open, so "online" reflects an open
long-poll rather than a crash. A real crash may be detected differently.

**Decisions:** agent health derived from the last completed sync
(`TestAgentHealthGoesStaleWithoutSync`); pending vs confirmed (D1).

## F4 – Real gateway, control server offline: does the gateway stop honouring an expired peer?

**REA:** `capture_process_scenario` of `tailscale status --json` on the
gateway (`ev_5d363510…`) and the laptop (`ev_06ea178b…`) after the expiry
passed with Headscale stopped.

**Observed:** the gateway shows the peer `"Expired": true,
"KeyExpiry": "2026-12-12T01:52:37Z"`, and the laptop shows `"BackendState":
"NeedsLogin"`. The script log shows `Expired False` at 01:51:16 (before
expiry, Headscale already stopped) and `True` at 01:52:52.

**What it establishes:** upstream does enforce expiry locally on the
enforcing peer without the control server, matching F2's static reading.
pacp keeps this property (S1, L1).

**Limits:** sampled every ~15 s, so the exact flip time was not measured.
Userspace networking, no packet-level test.

## A – Headscale: is a deleted node's tunnel address handed to a different node?

**Why it matters here.** pacp's data plane identifies a device by its tunnel
source address (nftables element `tunnel-ip . service-ip . port`). If an
address moves to another device while state keyed by it survives (a kernel
element with time left, an ACL, a log line), the new device inherits it.

**Artifact.** Official release binary `headscale_0.29.8_linux_amd64`, same
sha256 as F1 (4f55dc06…). Config: upstream example plus our changed keys, see `docs/evidence/upstream/HEADSCALE_CONFIG.md`
(`prefixes.v4: 100.64.0.0/10`, `allocation: sequential`). Script:
`docs/evidence/upstream/headscale-ip-reuse/run-ip-reuse-experiment.sh` (2026-12-12 09:40Z).

**Steps and REA observations** (`inspect_sqlite_database`, table `nodes`, on SQLite snapshots):

| Step | REA evidence | `nodes` rows (id, name, ipv4) |
|---|---|---|
| S1: register laptop-a, phone-b | `docs/evidence/rea/A-s1-two-nodes-nodes.json` | (1 laptop-a 100.64.0.1), (2 phone-b 100.64.0.2) |
| S2: delete node 1, register laptop-c (no restart) | `A-s2-after-delete-register-nodes.json` | (2 phone-b .2), (3 laptop-c **100.64.0.3**) |
| S3: restart Headscale, delete node 2, register laptop-d | `A-s3-after-restart-register-nodes.json` | (3 laptop-c .3), (4 laptop-d **100.64.0.1**) |

`capture_process_scenario` of `headscale nodes list` after S3
(`A-capture-headscale-nodes-list-after-reuse.json`) shows the same: laptop-d
holds 100.64.0.1. The node row is hard-deleted (the `deleted_at` column exists
but the row is gone), so nothing records that .1 belonged to laptop-a.

**Observation.** Without a restart the allocator moves forward; after a
restart it fills the hole, and a different machine gets the deleted node's
address. This matches the config comment ("might fill existing holes").

**Decision D3.** The controller assigns addresses as highest-ever + 1 and never
fills holes, also across restarts; devices are retired, never deleted; SQLite
triggers refuse deleting a device row or changing an assigned address; the
address is signed into each grant; the WireGuard backend refuses a rule whose
key/address pairing contradicts an installed one. Tests:
`TestTunnelAddressesAssignedOnceAndNeverReused` (includes a controller restart,
mutation-checked by removing the delete trigger), `TestTunnelPoolExhaustionDoesNotRecycle`,
`TestWireGuardRefusesKeyAddressContradiction` (mutation-checked).
**Same scenario on pacp:** live-wg W5 retires the laptop; REA
`inspect_sqlite_database` on that database (`A-pacp-devices-after-retire.json`)
shows `sam-maint-laptop 100.64.0.2 retired_at=… "laptop stolen from service van"`,
the row and address kept. **Agrees.** Trade-off: a pool is used up by retired
devices (a /24 gives 253 devices ever); the controller refuses rather than recycle.

## R – wireguard-go: why re-adding a removed peer costs 15 s

**Artifact.** wireguard-go as linked into `bin/pacp` (module version in
`W1-pacp-inspect_go_binary.json`). **REA:** `inspect_with_objdump`, disassemble
`golang.zx2c4.com/wireguard/device.(*Peer).timersDataSent` →
`docs/evidence/rea/R1-wireguard-go-objdump-timersDataSent.json` (`ev_51700df6…`).
**Observation.** After `runtime.fastrandn`, the jitter is multiplied by
`0xf4240` (1 ms) and added to `movabs $0x37e11d600` (15 000 000 000 ns = 15 s).
A client that sent data without getting a reply waits for that timer before
re-handshaking. **Runtime check:** `TestReconnectDelayExperiment` measured
15004/15005/15003 ms after remove + re-add, against 1 ms when the peer is kept.
**Decision D4:** park instead of remove for expiry and strict suspension,
remove at once for revocation (see WIREGUARD.md). **Agrees.**

## N – Nebula: does a live tunnel survive certificate expiry or a blocklist revocation, and who confirms it?

**Artifact.** Official release `nebula-linux-amd64.tar.gz` v1.12.0 (MIT), sha256 `44bf6ae5…fe51`, matching the
release's `SHASUM256.txt`; `nebula` sha256 `52639c70…22a0`. Why Nebula: it is the best-known overlay that does
time-limited access with **certificates** (each node cert has `notAfter`) and revokes with a **blocklist** pushed in
config, so it answers our acceptance criterion from a different design than Headscale/Tailscale.

**REA.** `inspect_go_binary` (N1: module `github.com/slackhq/nebula` v1.12.0, go1.27.3, 27 deps);
`inspect_with_objdump` of `(*connectionManager).isInvalidCertificate` (N2: calls `cert.(*CAPool).VerifyCachedCertificate`
then logs), `VerifyCachedCertificate` (N3: calls `(*CAPool).verify`), `doTrafficCheck` (N4: calls `makeTrafficDecision`,
which calls `isInvalidCertificate`, connection_manager.go:327). So an established tunnel's certificate is re-checked on
the connection manager's periodic traffic check, not only at handshake.

**Runtime experiment** (`docs/evidence/upstream/nebula-expiry-experiment/run.sh`, two network namespaces + veth, node B's
cert valid 40 s, a new TCP connection B→A every 5 s through the overlay; raw logs beside the script):

| Variant | Result |
|---|---|
| expiry, `pki.disconnect_invalid` unset (default) | OK until notAfter, FAIL from the first probe after it (~5–8 s); A logs `certificate is expired` on every re-handshake |
| expiry, `disconnect_invalid: true` | same as default |
| expiry, `disconnect_invalid: false` | **still OK 26 s after expiry** (last probe): the live tunnel keeps passing traffic with an expired cert |
| blocklist B's fingerprint on A + SIGHUP | A logs `Remote certificate is blocked, tearing down the tunnel` 3.4 s after the reload; FAIL from then on |

**Observations.** (1) In 1.12.0 expiry is enforced on live tunnels by default, but one config flag
(`disconnect_invalid: false`) silently turns that off; nothing in the cert or the CA shows it. (2) Revocation is a
config edit + reload on **every** node that must enforce it. Nebula has no control plane that knows whether a node has
applied the blocklist: "revoked" and "enforced" are not distinguishable anywhere, which is exactly our
pending-vs-confirmed gap (same as Headscale F1/F3). (3) Inferred, not tested: the expiry check compares `notAfter`
(wall-clock time from the cert) against the ticker's wall time, so a clock stepped back would extend access; we could
not test it (same blocker as the Tailscale clock-step test: the container's realtime clock cannot be stepped).

**Consequences for pacp (no code change needed, checked):** pacp has no switch that lets established flows outlive a
grant (nftables rule has no established/related bypass; live W2 shows an open connection cut at removal); expiry runs on
the agent's monotonic clock; and revocation is confirmed per agent (REVOCATION PENDING → REVOKED (agent confirmed), and
since this round also after an agent restart). **Agrees** with our design; Nebula's blocklist is a cautionary example.

## Capability map

| Capability | Demonstrated upstream | Our behaviour | Proving test |
|---|---|---|---|
| Time-limited access with an absolute expiry | Headscale `nodes.expiry` (F1) | Grant has `expires_at`, max 8h, signed | `TestIssueGrantValidation` |
| Local expiry without control contact | tailscaled timer (F2) | Agent deadline on monotonic clock | `TestExpiryWhileOfflineUsesMonotonicDeadline`, S1 |
| Skew handling | tailscaled wall-clock delta, 1 min threshold (F2) | Monotonic deadline + wall check; skew warning > 1 min | `TestWallClockStepBackwards…`, S1 skew warning |
| Pending vs acknowledged revocation | **Missing** in Headscale (F1) | Our own design: REVOCATION PENDING → REVOKED (agent confirmed) / inferred expiry | `TestRevocationPendingUntilAgentAck`, S2a, S2b |
| Who granted / who revoked | **Missing** in Headscale DB (F1) | Actor on every grant, revocation and audit row | `TestAuditRecordsActorAndSource` |
| Signed grants an agent can verify | not studied | Ed25519 over canonical spec | `TestTamperedGrantRejected` |
| Silent enforcement point visible | **Missing** (Headscale "online" while frozen, F3) | Health from last completed sync | `TestAgentHealthGoesStaleWithoutSync` |
| Revoke a live session at once | Nebula blocklist + reload: 3.4 s on that node, nobody confirms (N) | Agent removes rule + peer, reports `removed`; restarted agent verifies kernel | `TestRestartedAgentVerifiesGrantRevokedWhileItWasDown`, live W2, W3b |
| Bounded revocation latency | Teleport strict locking (docs, non-REA) | Per-service max_offline + stated worst-case stop | `TestStrictModeBoundsRevocationPending`, S3, L4 |

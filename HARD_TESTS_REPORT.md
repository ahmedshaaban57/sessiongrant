# Hard tests report

First full run: 2026-12-21, 04:10 to 04:40 UTC, on commit `ad40e65` (branch `phase3-hard-tests`, which includes must-haves M1 to M5).
Environment: cloud Linux container, kernel 6.18, root, 4 CPUs. The kernel has no WireGuard module, so the tunnel is real
wireguard-go on a kernel TUN and the filtering is real kernel nftables. Dex v2.46.1 was built from its pinned tag.

Raw output of every run: `tests/hard/results/`.

**Rules.** Each test checks for the correct, safe behaviour. When pacp gets something wrong, the test fails: no test is
weakened, inverted or marked "expected to fail". Wherever possible the verdict comes from an **independent oracle**
rather than from pacp's own state:
- real TCP connections and echo replies through WireGuard
- the kernel ruleset, read with `nft -j list ruleset`
- Dex's own answers
- the SQLite file, read with plain SQL
- wall-clock timing

## Latest run: v0.6.0, 29 December 2026

Same rules, same kind of machine (4 CPUs, no WireGuard kernel module except in the four-machine lab). Every area was run on the new code.

| Area | Checks | Pass | Fail | Skipped |
|---|---|---|---|---|
| Real enforcement | 111 | 110 | 0 | 1 |
| Chaos | 83 | 83 | 0 | 0 |
| Attacks, with Nebula as a second opinion | 105 | 105 | 0 | 0 |
| OIDC with real Dex | 33 | 32 | 0 | 1 |
| Load (17) and a long history (9, new) | 26 | 26 | 0 | 0 |
| **Total** | **358** | **356** | **0** | **2** |

The two skips are the ones explained below.

| Also run | Result |
|---|---|
| `make test` as root, and with `-race` | 185 tests, 0 fail, 0 data races. The ones that need IPv6 skip on a host without it; they ran on a virtual machine that has it |
| `make demo`, `make live`, `make live-wg`, `make live-oidc` | 31, 28, 63 and 16 pass, 0 fail |
| Console in Chrome (`console_check.py`), and the same with the Windows program under Wine 9.0 | 72 of 72, twice |
| Console single sign-on with Dex (`console_sso_check.py`) | 10 of 10 |
| Log chain and encrypted backup judged by Python and `age` v1.4.0 (`tests/hard/files/check.py`) | 9 of 9 |
| Break-out lab: four virtual machines with their own kernels (emulated CPU, kernel WireGuard) | 24 of 24, and 12 of 12 with power cuts |
| The same machines with every kind of service, an attack from a broken-into service, removal, and a spare gateway (`run_services.py`, also in the private repository) | 48 of 48 |
| UDP and IPv6 packets on a virtual machine's own kernel, with 11 disguised shapes (`run_kinds.py`, the same) | all pass |
| Docker smoke test; systemd smoke test; a real gateway as a systemd service | 8 of 8; 13 of 13; 9 of 9 (the last on v0.5.0) |
| Real gateway in Docker on a virtual machine, kernel WireGuard; netem delay, loss, reordering and cuts; clock moved an hour each way (`run_network.py`, kept in the private development repository) | 41 of 41 |
| Windows 11 (build 26300), Chrome 159, real clicks on separate data, simulated blocking, on v0.5.0 | all 8 steps |
| Fuzzing, 14 targets | about 2.3 million inputs, 0 crashes |
| Planted bugs (`tests/hard/mutation/run.py`) | 435: 399 caught, 36 without any effect (`equivalent.txt` says why), 0 missed |
| Data of the released v0.5.0 opened in this version, then the v0.5.0 gateway with the new server (`tests/hard/files/upgrade.py`) | 15 of 15 |
| `govulncheck` | no known vulnerabilities |

Revoke → traffic blocked: 0.83 to 0.98 s, with a sync every second.

With a history of 100,000 finished grants and 100 open ones (`PACP_HISTORY=100000`):

| What | Result |
|---|---|
| A gateway's question answered | 8 ms |
| The Access page's data | 16 ms, 246 KB |
| The Activity page's data | 1 ms |
| A search through the whole log | 0.33 s |
| The whole log as CSV | 1 s, 94 MB |
| Checking all 400,308 log entries (`audit-verify`) | 18 s |
| Database size | 243 MB, about 2.5 KB per grant |
| Memory in use by server and gateway together | 6 MB |

What the review before this version found and fixed is in `docs/how-we-make`, steps 42 to 45. The rest of this page is the history: the first
run with its failures, and the runs after the fixes.

## Results

| Area | How to run | Checks | Pass | Fail | Skipped |
|---|---|---|---|---|---|
| Real enforcement matrix (3 devices × 6 destinations, revoke, expiry, open connections) | `sudo tests/hard/enforcement/run.sh` | 107 | 106 | 0 | 1 |
| Chaos (SIGKILL, partitions, revoke while down, restarts, strict-mode timing) | `sudo tests/hard/chaos/run.sh` | 83 | 80 | **3** | 0 |
| Attacks on grants and on the controller | `go test -tags hard ./tests/hard/attacks` | 102 | 69 | **33** | 0 |
| OIDC with real Dex | `tests/hard/oidc/run.sh` | 33 | 32 | 0 | 1 |
| Load: 600 grants + 300 revokes at once over HTTP | `go test -tags hard ./tests/hard/load` | 17 | 17 | 0 | 0 |
| **Total** | | **342** | **304** | **36** | **2** |

Also run:

| Check | Result |
|---|---|
| `go test -race -count=1 ./...` (whole repo, WireGuard kernel tests included) | 8 packages ok, **0 data races** |
| `go test -race -tags hard ./tests/hard/load` | ok, 0 data races |
| Go fuzzing, 30 s per target, 9 targets (agent snapshot apply, policy.Verify, and the agent sync, issue, request, approve, revoke, service-mode and `/auth/callback` handlers) | **0 crashes, 0 HTTP 500s**. Executions per target ranged from 54 k (approve) to 3.7 M (Verify); see `results/fuzz.txt` |

### Skipped, with the reason
1. `enforcement third-device-other-user`: the WireGuard lab reads every device's config with one engineer's token, so all three
   devices belong to the same user. "Another device of the same user" is covered: the phone and tablet are blocked.
   "A device of another user" is covered in-process by the attacks area (`TestCrossAgentReportForgery`, and the
   device-ownership checks in `TestIssueGrantValidation`).
2. `oidc nonce_mismatch`: cannot be forced against an unmodified Dex. pacp keeps the nonce on the server, per state, and Dex
   echoes back the nonce of the request.

### Measured times (real TCP every ~100 ms through WireGuard; three runs each)

| Scenario | min | median | max | Limit |
|---|---|---|---|---|
| Revoke API call → traffic blocked, healthy link | 840 ms | 868 ms | 878 ms | sync 1 s + 1 s |
| Controller SIGKILLed: first blocked packet after the signed deadline | 153 ms | 170 ms | 179 ms | probe interval |
| Agent SIGKILLed: first blocked packet after the deadline (the kernel nft timeout alone ends access) | 136 ms | 168 ms | 192 ms | probe interval |
| **Strict mode (max_offline 6 s): control path cut → traffic blocked** | **10 928 ms** | **10 940 ms** | **10 984 ms** | **8 000 ms: FAIL** |

## Failures and root causes

There are 36 failing checks, caused by 8 bugs. Each bug gets one fix PR in phase 4.

| Bug | Failing checks | Root cause | Impact |
|---|---|---|---|
| **B1 Cross-agent report forgery** | 8 (`forged-*`) | `internal/controller/controller.go` `ingest` stores a report for any grant ID without checking that the grant belongs to one of the reporting agent's services; `store.ReportsForGrant` is not filtered by agent. | Any agent token can mark another agent's revoked grant "REVOKED (agent confirmed removal)". The controller then stops sending the revocation to the real agent, and access stays open while the console says it is closed. |
| **B2 Engineers can read everything** | 4 (`engineer-*`) | `internal/httpapi/server.go`: `/api/grants`, `/api/grants/{id}`, `/api/audit` and `/api/directory` have no role check. | An engineer sees every user's grants, reasons, devices, WireGuard keys and the full audit log. |
| **B3 No request size limits** | 10 (`oversize-*`, `sync-auth-before-parse`) | The JSON decodes behind `admin()` have no `MaxBytesReader`. Agent sync decodes up to 4 MiB before checking the token. A 1.5 MB revoke reason is stored in the audit log. | Memory and disk exhaustion by any signed-in user; work done for unauthenticated agents. |
| **B4 `max_offline` unbounded, and overflows** | 5 (`max-offline-*`) | `POST /api/services/{id}/mode` and `SetServiceMaxOffline` accept any duration. `status.go` computes `LastSeenAt.Add(MaxOffline + ExpiryGrace)`, which overflows int64. | An agent that has just synced shows "out of contact past strict-mode bound (inferred)" for a freshly revoked grant. The console claims an end that was never confirmed. |
| **B5 TTL ≤ 0 handed to the data plane** | 2 (`ttl-exactly-0`, `ttl-negative`) | `internal/agent/agent.go` installs with `TTL = deadline - now` and does not check for ≤ 0. The WireGuard backend reads TTL 0 as "no kernel expiry". | A grant installed at its exact deadline gets a kernel element that never times out. Only the next agent Tick removes it. |
| **B6 Replayed snapshot after an agent restart** | 2 (`replay-after-revoke-after-restart`, `replay-expired-snapshot-after-restart`) | The snapshot envelope (`controller_time`, the revoked list) is not signed and not bound to the request. The agent's memory of revoked and expired grants is lost on restart, and `apply` does not check the agent's own wall clock. | An on-path attacker on plain HTTP (the default `serve` mode) can replay an old snapshot to a restarted agent and re-open a revoked grant, or install an expired one until the next Tick. |
| **B7 Rolled-back controller time plus a slow agent wall clock** | 2 (`controller-time-rolled-back-slow-wall`, `replayed-snapshot-slow-wall-clock`) | Same root cause as B6: `controller_time` is unsigned and not fresh, so the agent cannot tell that an old snapshot is old. M1 caps the lifetime but cannot fix the anchor time. | Access can outlast the signed expiry by up to the agent's wall-clock error. The test shows 7 minutes in its scenario. |
| **B8 Strict mode late by the sync timeout** | 3 (`ch7.*/strict-stop`) | `cmd/pacp/live.go` runs `Tick` (strict-mode check) and `Sync` in the same loop. When the control path is cut, `Sync` blocks for the HTTP client timeout (10 s, `internal/httpapi/client.go`), so the strict check runs about 11 s after the cut instead of 6 s. | Strict mode closes access about 3 s later than the bound the console promises (max_offline + grace). |

## Phase 4 fixes (one PR each)
- F1 (B1): only accept reports for grants on the reporting agent's services, and filter "confirmed" by the agent that owns the service.
- F2 (B2): engineers see only their own grants. Audit and directory are admin only.
- F3 (B3): limit every JSON body to 64 KiB and agent sync to 1 MiB, check the agent token before decoding, and cap text fields at 1 KiB.
- F4 (B4): `max_offline` from 0 up to the maximum grant duration, plus overflow-safe bound arithmetic.
- F5 (B5): never install with TTL ≤ 0. Treat it as already expired.
- F6 (B6, B7): the agent sends a random nonce with each sync. The controller signs the snapshot (agent ID, nonce, controller time, revoked list). The agent refuses unsigned or stale snapshots, and also checks its own wall clock before installing.
- F7 (B8): run the agent's `Tick` on its own short timer so that strict mode does not wait for a hung sync.

The results after the fixes are in the "Re-run after phase 4" section below.

## Re-run after phase 4

The suite was re-run on 2026-12-21 between 06:00 and 09:10 UTC, on the tip of the phase 4 stack (PR #24, `751c34a`), in the same environment.
Raw output is in `tests/hard/results/rerun/`.

| Area | Checks | Pass | Fail | Skipped | Before the fixes |
|---|---|---|---|---|---|
| Real enforcement matrix | 107 | 106 | 0 | 1 | 106 / 0 / 1 |
| Chaos | 83 | 83 | 0 | 0 | 80 / 3 / 0 |
| Attacks | 101 | 101 | 0 | 0 | 69 / 33 / 0 |
| OIDC with real Dex | 33 | 32 | 0 | 1 | 32 / 0 / 1 |
| Load | 17 | 17 | 0 | 0 | 17 / 0 / 0 |
| **Total** | **341** | **339** | **0** | **2** | 304 / 36 / 2 |

The attacks area has one check fewer than before. `max-offline-overflow-status` needed a `max_offline` of MaxInt64 to be
stored. Since F4 refuses that input, the check can no longer run, and the test stops after confirming the refusal. The
overflow-safe status arithmetic (also F4) is covered by reading the code, not by this test.

Also re-run:

| Check | Result |
|---|---|
| `go test -race` on the whole repo, plus the attacks and load areas | 0 data races |
| 9 fuzz targets, 20 s each | 0 crashes, 0 HTTP 500s |

The fuzz harness for agent snapshots now signs each fuzzed snapshot for its request. Without that, the fuzzer would only
ever exercise the signature check.

Measured times after the fixes (real TCP through WireGuard, three runs each):

| Scenario | min | median | max | Before |
|---|---|---|---|---|
| Revoke → blocked, healthy link | 828 ms | 860 ms | 949 ms | 868 ms median |
| Controller SIGKILLed: blocked after the deadline | 145 ms | 152 ms | 183 ms | 170 ms |
| Agent SIGKILLed: blocked after the deadline | 121 ms | 134 ms | 136 ms | 168 ms |
| **Strict mode (6 s): cut → blocked** | **6 023 ms** | **6 109 ms** | **6 290 ms** | **10 940 ms (FAIL)** |

What the tests still do not cover:
- WSL2 on a real Windows PC.
- A device of a second user in the real WireGuard matrix (see "Skipped").
- An OIDC nonce mismatch (see "Skipped").
- Rewriting history and the probe API: the agent's local probe API (`/status`, `/check`, `/partition`) has no
  authentication. It listens on 127.0.0.1 by default and is meant for demos and tests. This is documented as a
  limitation, not fixed.

## Extra independent oracles (added after phase 7)

The tools that can run locally were added as oracles. All are test-only cloud installs (see docs/DECISIONS.md).

| Oracle | Where | New checks | Result |
|---|---|---|---|
| **wireguard-tools `wg`** 1.0.20210914 (Ubuntu package) reads the gateway's WireGuard peer table over the UAPI socket, without pacp's own wgctrl code | `tests/hard/enforcement` | 4: only the granted device has a peer, with only its own /32; revoke removes the peer; expiry parks it with no allowed IPs | 4/4 pass. Enforcement area is now **110 pass, 0 fail, 1 skip** |
| **Nebula v1.12.0** `nebula-cert` (official release, sha256 checked) as a differential oracle: Nebula also issues signed, time-limited credentials | `tests/hard/attacks/nebula_oracle_test.go` | 4: valid, tampered after signing, other signer, expired. pacp's agent and `nebula-cert verify` must both give the expected verdict | 4/4 pass. Attacks area is now **105 pass, 0 fail** |
| Headscale v0.29.8 | not added | The Headscale server alone gives no data-plane verdict; it needs a Tailscale client, and pkgs.tailscale.com is blocked here, so the client could only be built from source, which is not an official release | not run, written down |

When `wg` or `nebula-cert` is missing, each of those checks prints SKIP with the reason; nothing is skipped silently.

Totals with the extra oracles: **349 checks, 347 pass, 0 fail, 2 skipped** (the same two skips as before). Logs: `tests/hard/results/rerun/enforcement-with-wg-oracle.txt`, `tests/hard/results/rerun/attacks-with-nebula-oracle.txt`.

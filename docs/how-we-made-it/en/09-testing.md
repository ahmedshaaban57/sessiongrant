# 9. How it was tested

## The idea

A security program says "I closed the door". How do you check? **Do not ask it. Go and push the door.** That is an
independent oracle.

## The layers, easy to hard

| Command | Tests | Count | Real or simulated |
|---|---|---|---|
| `make test` | Each part alone, plus kernel tests when root | about 80 tests | mixed |
| `make demo` | The acceptance conditions on fake clocks | 31 | simulated |
| `make live` | Real programs and clocks over HTTP | 28 | enforcement simulated |
| `make live-wg` | Real WireGuard and nftables | 63 | **real** (Linux + root) |
| `make live-oidc` | Sign-in with real Dex | 16 | real |
| `make hard` | Attempts to break it, with independent oracles | 349 | mostly real |
| The 4-machine lab | Breaking out of a session, each machine with its own kernel | 24 | **Real** (4 VMs) |

`make live-wg` runs 63 checks when the `wg-quick` program is installed and 62 when it is not.

## Acceptance scenarios (`make demo`)

- **S1:** a two-hour grant, the controller goes down, the agent's clock is 7 minutes wrong. Allowed at 1:59:59, denied at
  2:00:00.
- **S2a:** a revoke while cut off, then the network returns: pending, then confirmed.
- **S2b:** a revoke while cut off, and the time runs out first.
- **S3:** the same with strict mode.

They also try what is **forbidden**, such as the same person's phone, or another service from the same laptop. Testing that
allowed things work says little unless forbidden things fail.

## Real scenarios (`make live-wg`)

| | What happens |
|---|---|
| W0 | No grant: blocked |
| W1 | The controller is killed and time runs out while it is dead |
| W2 | A revoke while cut off, with a connection open: it lasts until the agent learns, then is cut |
| W3 | The **agent** is killed and the kernel alone closes on time |
| W3b, W3c | A revoke while the agent is dead; on return it checks the kernel before confirming |
| W4 | Strict mode removes the rule |
| W0b | A new device connects with its ready WireGuard file: blocked, then allowed, then blocked again |
| W5 | A lost laptop is retired and its address never reused |
| W6 | The server is lost and restored from a backup while the gateway runs: no door stays open |

## Hard tests (`make hard`)

| Area | Examples | Checks | Pass | Fail | Skipped |
|---|---|---|---|---|---|
| Real blocking | 3 devices × 6 destinations, one allowed | 111 | 110 | 0 | 1 |
| Chaos | Kills, cuts and restarts midway | 83 | 83 | 0 | 0 |
| Attacks | Forged signature, replay, jumping clock, lying agent | 105 | 105 | 0 | 0 |
| OIDC with Dex | Wrong group, no PKCE, altered state | 33 | 32 | 0 | 1 |
| Load | 600 grants and 300 revokes at once | 17 | 17 | 0 | 0 |
| **Total** | | **349** | **347** | **0** | **2** |

**The two skipped:**

1. Another user's device in the WireGuard lab: the lab reads devices with one engineer's token. The attack tests cover this
   case without WireGuard.
2. A wrong nonce from Dex: a healthy Dex cannot be made to misbehave. The fake provider covers it.

Also: `go test -race` found 0 problems, and 9 fuzz targets found no crash.

## Measurements

| Situation | Result |
|---|---|
| Revoke on a healthy network | 0.83 to 0.95 s until blocked (syncing every second) |
| Controller killed | Blocked 0.15 to 0.18 s after the deadline |
| Agent killed | Blocked 0.12 to 0.14 s after the deadline |
| Strict, 6-second limit | Closed 6.02 to 6.29 s after the cut |

Three runs each, in a lab on one machine. The program's default is a sync every 2 seconds, so a revoke may take about a
second longer. These are not promises for a real network.

## Mutation checks

Several times we removed a protection on purpose and confirmed a test failed: the drop rule, the no-delete trigger, counting
from sending, and report numbering after a restart.

## Limits of the testing

- The same author wrote the code and the tests. Independent oracles reduce that problem; they do not remove it.
- The kernel's own WireGuard was used only in the 4-machine lab ([step 37](04-the-story.md)). The other tests use wireguard-go.
- Those 4 machines are virtual, on one computer. Separate computers on a real network have not been tried.
- The 4-machine lab ran again after the fix in step 39 and again after [step 41](04-the-story.md).
- Another 12 checks cover restarts: they cut the gateway machine's power and boot it again with the server unreachable. All passed,
  but not all are "an attack was blocked". One confirms a known limit: the "only through the tunnel" rule is not there before the
  gateway's program starts.
- PR #8 records that one live-wg run had 11 failures, then three runs passed fully. The cause was not found. We mention it
  because it happened.
- Claude ran the break-out test, not an outside specialist. No professional has tried to break in yet.

Full report: [HARD_TESTS_REPORT.md](../../../HARD_TESTS_REPORT.md).

Next: [10. Questions and answers](10-questions.md)

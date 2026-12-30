# 9. How it was tested

## The idea

A security program says "I closed the door". How do you check? **Do not ask it. Go and push the door.** That is an
independent oracle.

## The layers, easy to hard

| Command | Tests | Count | Real or simulated |
|---|---|---|---|
| `make test` | Each part alone, plus kernel tests when root | 191 tests | mixed |
| `make demo` | The acceptance conditions on fake clocks | 31 | simulated |
| `make live` | Real programs and clocks over HTTP | 28 | enforcement simulated |
| `make live-wg` | Real WireGuard and nftables | 63 | **real** (Linux + root) |
| `make live-oidc` | Sign-in with real Dex | 16 | real |
| `make hard` | Attempts to break it, with independent oracles | 358 | mostly real |
| The 4-machine lab | Breaking out of a session, each machine with its own kernel | 24, plus 12 for restarts and 48 for every kind of service | **Real** (4 VMs) |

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
| Load and size | 600 grants and 300 revokes at once; a long history | 26 | 26 | 0 | 0 |
| **Total** | | **358** | **356** | **0** | **2** |

**The two skipped:**

1. Another user's device in the WireGuard lab: the lab reads devices with one engineer's token. The attack tests cover this
   case without WireGuard.
2. A wrong nonce from Dex: a healthy Dex cannot be made to misbehave. The fake provider covers it.

Also: `go test -race` found 0 problems. 14 fuzz targets took about 2.3 million random inputs with no crash.

## Other checks

| Check | Result |
|---|---|
| The page in a real browser (Chrome): every button | 72 of 72 |
| The same with the Windows exe on Wine | 72 of 72 |
| Company sign-in from the page, with a real Dex | 10 of 10 |
| Log chain and encrypted backup judged by Python and `age` | 9 of 9 |
| Data of `v0.6.0` in the new version, and an old gateway with the new server | 15 of 15 |
| Docker | 8 of 8 |
| systemd: server and simulated gateway | 13 of 13 |
| systemd: real gateway on a machine of its own | 9 of 9 |
| Docker: real gateway, bad network, wrong clock ([step 46](04-the-story.md)) | 41 of 41 |
| Real Windows 11, real clicks in Chrome | all 8 steps |
| Known security problems in the libraries (`govulncheck`) | none |

## Measurements

| Situation | Result |
|---|---|
| Revoke on a healthy network | 0.83 to 0.98 s until blocked (syncing every second) |
| Controller killed | Blocked 0.15 to 0.18 s after the deadline |
| Agent killed | Blocked 0.12 to 0.14 s after the deadline |
| Strict, 6-second limit | Closed 6.02 to 6.29 s after the cut |

Three runs each, in a lab on one machine. The program's default is a sync every 2 seconds, so a revoke may take about a
second longer. These are not promises for a real network.

With a history of **100,000 finished grants** and 100 open ones:

| What | Result |
|---|---|
| A gateway's question answered | 10 ms |
| The Access page's data | 23 ms, 181 KB |
| The Activity page's data | 1 ms |
| A search through the whole log | 0.34 s |
| The whole log as CSV | 1.3 s, 94 MB |
| Checking all 400,308 log entries (`audit-verify`) | 21 s |
| Database size | 243 MB, about 2.5 KB per grant |
| Memory in use by server and gateway together | 6 MB |

## Mutation checks

Several times we removed a protection on purpose and confirmed a test failed: the drop rule, the no-delete trigger, counting
from sending, and report numbering after a restart.

Then we made it automatic: `tests/hard/mutation/run.py` puts 435 bugs, one at a time, into the security code. The tests caught 399. The
other 36 change nothing in what the program does, and `equivalent.txt` gives the reason for each.

## Limits of the testing

- The same author wrote the code and the tests. Independent oracles reduce that problem; they do not remove it.
- The kernel's own WireGuard was used only in the virtual machines ([step 37](04-the-story.md)). The other tests use wireguard-go.
- Those 4 machines are virtual, on one computer. Separate computers on a real network have not been tried.
- The 4-machine lab ran again after every fix, the last time on `v0.6.1` (30 December).
- On real Windows we tried the main steps of `v0.5.0` by clicking, not all 72 checks; those ran on Wine. macOS was not tried at all.
- The bad network was made by software (`netem`) between virtual machines. It is not a real router, cable or Wi-Fi.
- Another 12 checks cover restarts: they cut the gateway machine's power and boot it again with the server unreachable. All passed,
  but not all are "an attack was blocked". One confirms a known limit: the "only through the tunnel" rule is not there before the
  gateway's program starts. (For that moment there is now a service of its own, `pacp-guard`.)
- PR #8 records that one live-wg run had 11 failures, then three runs passed fully. The cause was not found. We mention it
  because it happened.
- Claude ran the break-out test and the review as a stranger, not an outside specialist. No professional has tried to break in yet.

Full report: [HARD_TESTS_REPORT.md](../../../HARD_TESTS_REPORT.md).

Next: [10. Questions and answers](10-questions.md)

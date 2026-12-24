# 7. REA: was it used, where, and how

## Short answer

**Yes, really.** Version 7.1.0. There are **23 saved calls** with their raw replies in the private development repository: one is a
connection check and the rest are real analysis. (The folder's 24th file is the list of tools.)

**We used it to understand competitors, not to copy them.** It is not part of the program: you do not need REA to run
the project.

## What REA is

**Reverse Engineer Anything** is an open-source (MIT) tool that puts many analysis tools under one roof and lets an AI use
them over MCP. The server offered 285 tools. We used 5:

| Tool | What it does | Like |
|---|---|---|
| `search_guidance` | Searches the manual | A book's index |
| `inspect_go_binary` | Reads a program file's version and libraries | The label on the back of a box |
| `inspect_sqlite_database` | Reads a database without changing it | Opening a drawer to look |
| `inspect_with_objdump` | Turns a function into processor instructions | Taking a machine apart to see the gears |
| `capture_process_scenario` | Runs a command and keeps its output as evidence | A security camera |

## How we ran it

1. Installed a fixed version inside the project folder, without touching the machine.
2. Wrote a small Python client that speaks MCP to REA and saves replies unmodified.
3. Made one simple call to prove it worked.
4. For each product, asked **one specific** question that mattered to our design, then chose the tool.
5. Wrote each result as: file, version, tool, what we **saw**, what we **inferred**, and the limits.
6. Turned each result into a decision and a test.

The client and the install were removed in the clean-up; the evidence stayed.

## The findings, one by one

### F1: what does Headscale record when access is expired?

- **Experiment:** ran the official Headscale, created a device, and copied the database before and after `nodes expire`.
- **REA:** `inspect_sqlite_database` on both copies.
- **Saw:** the `expiry` column changed. No table holds who did it or whether the device learned of it.
- **Built:** separate tables for recorded and confirmed, and the actor's name on every row.
- **Limits:** a made-up device with no real client; Headscale may write something in its process log.

### F2: how does Tailscale work out expiry?

- **REA:** `inspect_with_objdump` on `onControlTime` and `flagExpiredPeers`.
- **Saw:** the number `0xdf8475800` in the instructions. That is 60,000,000,000 nanoseconds, **one minute**. It measures the
  gap between its clock and the server's, ignores less than a minute, and uses the wall clock plus that gap.
- **Inferred, not seen:** if the clock steps back after the last contact, expiry would be late.
- **Built:** counting on the monotonic clock.
- **Limits:** we built the binary from official source, because the download site was blocked. We **could not** run the
  clock-change test on a live Tailscale.

This matters in a discussion: do not say "Tailscale has a hole". Say "from reading the code we inferred a behaviour we
could not test".

### F3: can a Headscale admin tell that a revoke was applied?

- **Experiment:** froze the gateway (SIGSTOP), then expired the laptop.
- **REA:** `capture_process_scenario` of the device list while frozen and after it resumed.
- **Saw:** exactly the same screen both times, with the frozen machine marked `online: true`.
- **Built:** health based on the last **completed** sync (stale after 30 s).
- **Limits:** freezing leaves the connection open. A real crash may look different.

### F4: does the gateway close while the server is down?

- **Saw:** yes. Tailscale marked the device `Expired: true` by itself.
- **Built:** the same good behaviour. REA also showed us things worth **learning from**.

### A: who gets a deleted device's address?

- **REA:** three database copies and a capture of the device list.
- **Saw:** after a restart, a new device received the deleted one's `100.64.0.1`, with no trace of the old owner.
- **Built:** addresses that never repeat; devices retired, not deleted.

### R: why does reconnecting take 15 seconds?

- **REA:** `inspect_with_objdump` on `timersDataSent` in the wireguard-go **inside our own program**.
- **Saw:** the number `0x37e11d600`, exactly 15 seconds.
- **Confirmed by experiment:** 15004, 15005 and 15003 ms.
- **Built:** parking the peer instead of removing it.

### N: Nebula's certificates on an open connection

- **REA:** 4 calls: the version, and 3 certificate-checking functions.
- **Saw:** the certificate is re-checked while connected, not only at the start. By experiment: one setting turns that off,
  and revoking is done separately on each machine.
- **Built:** nothing new. It supported the design.

### W: what is inside our own program?

- **REA:** `inspect_go_binary` on `pacp`.
- **Saw:** the netlink library is v1.3.0; our notes said v1.3.1. We corrected the notes.

## From finding to test

| Finding | Decision | Test |
|---|---|---|
| F1, F3 | Recorded is not confirmed | `TestRevocationPendingUntilAgentAck` |
| F1 | Actor on every row | `TestAuditRecordsActorAndSource` |
| F2 | Monotonic deadline | `TestWallClockStepBackwardsWhileOfflineDoesNotExtendAccess` |
| F3 | Health from the last sync | `TestAgentHealthGoesStaleWithoutSync` |
| A | Addresses never repeat | `TestTunnelAddressesAssignedOnceAndNeverReused` |
| R | Parking | `TestWireGuardParkKeepsSessionAndRemoveDoesNot` |

## Where REA was not used

- **Closed tools** (Cloudflare WARP, Zscaler, Twingate): their terms forbid reverse engineering, so we read their documents.
- **Other open tools** (Teleport, NetBird and more): we read the source directly.
- **The 20 December study and the hard tests.**
- **Ghidra and Frida**, engines REA can use: not needed.

Optional further questions are listed in the private development repository and have not been done yet.

## "Is this reverse engineering allowed?"

The tools we took apart are open source under BSD and MIT licenses, which allow study. We left alone the ones whose terms
forbid it, and copied no code. This is what we did and why, not legal advice.

Full technical report with evidence IDs: [docs/REA_FINDINGS.md](../../REA_FINDINGS.md).

Next: [8. Decisions and alternatives](08-decisions.md)

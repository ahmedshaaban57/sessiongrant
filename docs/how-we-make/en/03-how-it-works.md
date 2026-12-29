# 3. How it works inside

This chapter follows one click all the way to a blocked packet.

## The big picture

```mermaid
flowchart LR
  Admin["Admin (browser)"] -->|HTTPS| C
  Eng["Engineer (browser)"] -->|HTTPS| C
  IdP["Dex / any OIDC provider"] <-->|sign-in| C
  C["Controller"] --- DB[("SQLite file")]
  A["Agent on the gateway"] -->|"sync every 2 s: reports up, signed snapshot down"| C
  A -->|peers| WG["WireGuard"]
  A -->|"rules with timeout"| NFT["nftables (kernel)"]
  L["Engineer's laptop"] ==>|encrypted tunnel| WG --> NFT -->|only if allowed| S["Internal service"]
```

It is **one program**, `pacp`, that plays different roles by command:

| Command | Role |
|---|---|
| `pacp up` | Controller and agent together, and opens the browser. `START_PACP.bat` runs this |
| `pacp serve` | The controller alone |
| `pacp agent` | The agent alone |
| `pacp guard` | Blocks the protected services as soon as the gateway machine starts, before the agent runs |
| `pacp init`, `pacp add-admin` | An empty start in your name, and a second administrator |
| `pacp add-gateway` | Registers a new gateway and writes a file for it alone |
| `pacp backup`, `pacp restore` | A backup, encrypted if you want, and going back to it |
| `pacp audit-verify`, `pacp audit-export` | Checks that nobody changed the log, and saves it as a CSV file |
| `pacp replace-key` | A new signing key, if the old one leaked |
| `pacp seed` | Creates a database with sample people, devices and services |
| `pacp demo` | Runs the acceptance scenarios on fake clocks |
| `pacp status`, `pacp audit` | Read the database and print status and log |
| `pacp wglab` | WireGuard lab for tests on Linux |

One program means installing is copying one file, and the controller and agent stay on the same version.

## The code

| Folder | Job |
|---|---|
| `cmd/pacp` | The commands above |
| `internal/controller` | The office: who may do what, signing, working out status |
| `internal/store` | The database: tables and triggers |
| `internal/policy` | The shape of grants, snapshots and reports; signing and checking |
| `internal/agent` | The guard: checking, counting down, strict mode |
| `internal/enforce` | Applying decisions: a simulated version and a WireGuard version |
| `internal/httpapi` | The API and the web page (the console) |
| `internal/oidcauth` | OIDC sign-in |
| `internal/tlsutil` | The HTTPS certificate and pinning |
| `internal/clock` | Real and fake clocks |
| `internal/demo`, `internal/sim` | Acceptance scenarios and the fake network between the two sides |
| `internal/wglab` | The WireGuard lab |
| `tests/hard` | The hard tests |

The agent does not know whether it drives the simulator or WireGuard. It talks to an **interface** named `Backend` with
operations such as Apply and Remove. That let us add real WireGuard later without rethinking the agent.

## A grant from start to end

Example: Dana (admin) gives Sam two hours on `plant-historian` from `sam-maint-laptop`, at 8:00.

**1. The click.** The browser sends who, which device, which service, how long, and why.

**2. The controller checks.** It refuses if any of these is true:

- The caller is not an admin.
- The admin is granting to themselves (the attempt is logged).
- The device is not Sam's, or is retired.
- No agent stands in front of that service.
- The duration is zero or more than 8 hours.
- There is no reason, or it is longer than 1024 bytes.

**3. It signs and records.** The grant holds its ID, the device's key and tunnel address, the service address and port,
`issued_at = 8:00`, `expires_at = 10:00`, and the strict-mode limit if any. It is signed with Ed25519 and stored with
an audit row in one transaction. Status: **PENDING ENFORCEMENT ACK**.

**4. The agent asks.** Every 2 seconds it sends its reports and a fresh random nonce. The controller answers with a
signed **snapshot**: its current time, all live grants, revocations not yet confirmed, ended grants nobody confirmed,
and the same nonce.

**5. The agent checks**, in order:

1. Is this my nonce? If not, it is an old answer or someone else's: refuse.
2. Is the snapshot's signature valid?
3. Is each grant's signature valid?
4. Is the grant dated in the future? Refuse.
5. Does my own wall clock say it has already ended? Do not open.

**6. It works out the deadline.** This is the most important formula in the project:

```text
remaining = expires_at - controller_time          (never more than expires_at - issued_at)
deadline  = my stopwatch when I SENT the request + remaining
```

With numbers: the stopwatch read 500 s when the request left. The controller says it is 8:00 and the grant ends at 10:00,
so 7200 s remain. The deadline is 7700 on the stopwatch.

*Why from sending, not receiving?* If the answer takes 5 seconds and we count from receiving, Sam gains 5 seconds.
Counting from sending, delay can only **shorten** access. The code had this bug, and it was fixed on the first night.

*Why subtract two controller times?* If the controller's clock is an hour wrong, the difference is still right.

**7. It opens the door.**

*Windows and macOS (simulated):* the rule goes into a table in memory. That is all.

*Linux (real):*

1. Add Sam's device as a WireGuard peer, allowed one address only, for example `100.64.0.2`.
2. Add `100.64.0.2 . 10.20.0.15 . 443` to the nftables set, with a timeout equal to the time left.

The firewall logic is three rules:

```text
NOT from the tunnel AND going to a protected service            ->  drop
from the tunnel AND (source, destination, port) is in the set  ->  accept
from the tunnel                                                 ->  drop
```

The first rule closes a back door: a machine behind the gateway trying to reach another service without coming through the
tunnel. The gateway learns the list of protected services from the signed snapshot. The rule was added after the break-out test
([chapter 4](04-the-story.md), step 38). It now also covers a service on the gateway machine itself (step 43).

On every sync the agent also looks at the rules in the kernel. If another program removed or changed them, it puts them back and
tells the administrator.

There is deliberately no "let open connections continue" rule (`ct state established accept`). **Every packet** is
checked, so a connection already open is cut when access ends.

**8. It confirms.** The agent reports `installed`. Status: **ACTIVE (agent confirmed)**.

**9. It ends**, in one of two ways:

- *Time is up.* The agent looks every 200 ms. At the deadline it removes the rule and queues `expired_locally`. If the
  controller is down, the report waits. If the agent itself is dead, the kernel timeout removes the entry.
- *An admin revokes.* See below.

## A revoke while the network is cut

```mermaid
sequenceDiagram
  participant Dana as Dana (admin)
  participant C as Controller
  participant A as Agent
  Note over C,A: network is cut
  Dana->>C: Revoke
  C->>C: write the revocation + audit row
  C-->>Dana: REVOCATION PENDING (worst case: stops by 10:02)
  A--xC: sync fails, keeps enforcing locally
  Note over C,A: network is back
  A->>C: sync (nonce)
  C-->>A: signed snapshot, revoked: [grant]
  A->>A: remove rule and WireGuard peer
  A->>C: report "removed"
  C-->>Dana: REVOKED (agent confirmed removal)
```

The **worst case** is the grant's expiry plus the 2-minute grace. For a strict service with, say, a 10-minute limit, it is
the agent's last contact + 10 minutes + grace, if that comes sooner.

## Every status and its meaning

| Status | In plain words |
|---|---|
| `PENDING ENFORCEMENT ACK` | Written down; the guard has not answered yet |
| `ACTIVE (agent confirmed)` | Open, and the guard confirmed it |
| `REJECTED BY AGENT` | The guard refused to apply it; the reason is shown |
| `REVOCATION PENDING` | Cancelled on paper; may still be open |
| `REVOKED (agent confirmed removal)` | Cancelled, and the guard confirmed removing it |
| `REVOKED (agent confirmed after restart: not in data plane)` | The guard was down, came back, looked, and found it closed |
| `REVOKED (never sent to an agent; agent confirmed not in data plane)` | Cancelled before it reached the guard, who still looked |
| `REVOKED; agent confirmed grant expired locally` | The guard never got the revoke, but time ran out and it closed |
| `REVOKED; past local expiry deadline (inferred, agent unconfirmed)` | **Inferred**: it should have ended; nobody confirmed |
| `REVOKED; agent out of contact past strict-mode bound (inferred, agent unconfirmed)` | **Inferred**: strict mode should have closed it |
| `EXPIRED (agent confirmed)` | Ended on time, and the guard confirmed |
| `EXPIRED (agent confirmed after restart: not in data plane)` | Ended while the guard was down; checked on return |
| `EXPIRED (controller clock; agent not yet confirmed)` | Past its time by the office clock; waiting for the guard |

Notice the word **inferred**. The program separates "I know" from "I deduce", and says which.

## The database

One SQLite file. The main tables:

| Table | Holds | Written by |
|---|---|---|
| `users`, `devices`, `services`, `agents` | People, devices, services, guards | controller |
| `grants` | Signed grants | controller |
| `revocations` | Revokes (a new row, never an edit of the grant) | controller |
| `deliveries` | What was **sent** to an agent | controller |
| `enforcement_reports` | What an agent **confirmed** | agent reports only |
| `access_requests` | Requests | controller |
| `audit_events` | The log; each row says `controller` or `agent` | both |
| `audit_chain` | A signed fingerprint for each log entry, each including the one before it | the controller |
| `user_identities`, `sessions`, `oidc_login_states` | Sign-in | controller |

`revocations` and `enforcement_reports` are separate: "recorded is not confirmed" is built into the tables.

## A log that shows changes

Every new entry gets a **fingerprint** (SHA-256) of two things: the entry itself and the fingerprint before it. The fingerprint is then
signed with the signing key. The entries are linked like a chain.

- Change an old entry and its fingerprint changes, so the chain breaks there.
- Remove one from the middle and the next one no longer fits.
- `pacp audit-verify` walks the whole chain and names the first entry with a problem.

**Its limits:** if only the **newest** entries are deleted, what remains is still a good chain. So the command prints a **Head** line (the
last number and fingerprint) to keep somewhere else and compare with. And whoever holds the signing key can build a new chain.

## Signing in

1. **Token**, for trying it and for scripts. `pacp up` opens the browser already signed in by putting the token after the
   `#` in the link. Browsers do not send that part to the server.
2. **OIDC**, for companies. The role comes from the person's groups at every sign-in, and admin actions need a sign-in
   less than 15 minutes old.

`pacp up` uses the first. OIDC needs `pacp serve` with extra settings.

Next: [4. The story, step by step](04-the-story.md)

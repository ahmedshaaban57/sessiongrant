# SessionGrant

**Time-limited private access you can check.** SessionGrant gives a person access to **one internal service, from one
device, for a limited time**, and takes it away again. (`pacp`, for *private access control plane*, is its short name:
the command and the data folder use it.)

An administrator can always answer: **who can reach what right now, and until when?** For every change, SessionGrant
shows two things separately: what the control plane *recorded*, and what the gateway in front of the service has
*confirmed* it did. A revoke is not called done until the gateway confirms that traffic is blocked.

![The Access page: a live map of devices, gates and services, and the access list](docs/screenshots/access.png)

Typical case: a maintenance engineer needs two hours on the historian server from their work laptop. They ask, an
admin approves (nobody can approve their own request or grant themselves access), the gateway opens exactly that
device → service path, and it closes on time even if the controller or the network goes down.

Enforcement is real on Linux: WireGuard for the device tunnel and kernel nftables rules with a timeout for each
grant. On Windows and macOS it runs with a **simulated** gateway (decisions are computed, nothing is blocked), and
the console says so on every page.

| Give access in one form | Every step, recorded or confirmed |
|---|---|
| ![Give access](docs/screenshots/give-access.png) | ![Access details](docs/screenshots/details.png) |
| **Approve or refuse requests** | **Dark colours** |
| ![Requests](docs/screenshots/requests.png) | ![Dark colours](docs/screenshots/access-dark.png) |
| **People, devices, services and gateways** | **Add a device, with its key made in the browser** |
| ![Setup](docs/screenshots/setup.png) | ![Add a device](docs/screenshots/add-device.png) |
| **Add a gateway, with a file for it alone** | **An activity log that shows any change to it** |
| ![Gateway file](docs/screenshots/gateway-file.png) | ![Activity](docs/screenshots/activity.png) |

## Quick start in 3 steps

1. **Get it.**
   - Windows: download `pacp-windows-amd64.zip` from the latest GitHub release. No Go, Docker or database needed.
   - Linux / macOS / WSL: the release has only the Windows zip for now. Clone this repository and build with Go
     (`make up`), or build all the binaries yourself with `make release` (see [docs/INSTALL.md](docs/INSTALL.md)).
2. **Start it.**
   - Windows: unzip, then double-click **`START_PACP.bat`**.
   - Linux / macOS / WSL: `make up` from the clone (or `./pacp-linux-amd64 up` if you built it with `make release`).

   The first run creates `pacp-data/` with sample users, devices and services, starts the controller on
   **https://127.0.0.1:8443** and a demo agent, and opens the console already signed in as the admin. The browser
   warns once about the self-signed certificate; that is expected.
3. **Try it.** Click **Give access** and give Sam Rivera a service for 30 minutes: the gate on the map turns green when
   the gateway confirms. Click **Revoke**: it shows **Revoke pending** until the gateway confirms, then **Revoked and
   confirmed**. **Details** shows each step, **Activity** is the audit log, and **Guide** explains every state.

**Start with your own data instead of the samples.** `init` makes an empty setup with you as the administrator; then add
people, devices and services on the **Setup** page:

```bash
pacp init -dir my-data -admin-email you@example.com -admin-name "Your Name"
pacp up -dir my-data
pacp add-admin -dir my-data -email second@example.com -name "Second Admin"   # someone else must approve your requests
```

**Add a gateway.** In **Setup**, **Add a gateway** gives you one file for that machine. Copy it there and run
`pacp agent -gateway FILE`. The file holds that gateway's token only, so a lost gateway exposes nothing else.

**Connect a device.** In **Setup**, set the gateway's WireGuard address once. After that, adding a device gives you a
ready WireGuard file to import on it. The private key is made in the browser and is never sent to the server
([how it works](docs/WIREGUARD.md#a-ready-wireguard-file-for-each-device)).

Real blocking needs Linux with WireGuard and nftables: see [docs/WIREGUARD.md](docs/WIREGUARD.md) and
[docs/INSTALL.md](docs/INSTALL.md). Single sign-on with any OIDC provider (tested with Dex): [docs/OIDC.md](docs/OIDC.md).

## Learn more

- [How to use it](docs/how-to-use/README.md): every page and button, five things to try, and fixes for common problems.
- [How we made it](docs/how-we-make/README.md): the whole project explained from zero, step by step.
- [Build a small one yourself](docs/how-we-make/en/14-build-a-small-one.md): the idea in about 400 lines of Go, in [`examples/mini`](examples/mini/).

All of it is in Egyptian Arabic (بالعربي المصري) and English.

## Compared with other products

Tailscale, Teleport, Twingate and the others are bigger, older and safer to buy. What SessionGrant does that we did not find in
them: it keeps *decided* and *confirmed by the gateway* apart, and states the latest moment a door can still be open. The honest
comparison, with sources: [docs/COMPETITORS.md](docs/COMPETITORS.md).

## What the hard tests prove

The hard test suite in [`tests/hard/`](tests/hard/) does not trust pacp's own state. It checks with independent
oracles: real TCP connections through a real WireGuard tunnel in Linux network namespaces, the kernel's nftables
ruleset, the WireGuard peer table read with `wg`, the database read with plain SQL, a real Dex identity provider,
Nebula's `nebula-cert` as a second opinion on signed time-limited credentials, and wall-clock timing. Full report, every
failure with its root cause and every skip with its reason: [HARD_TESTS_REPORT.md](HARD_TESTS_REPORT.md).

| Area | What is tried | Checks | Pass | Fail | Skipped |
|---|---|---|---|---|---|
| Real enforcement | 3 devices × 6 destinations; only the allowed device reaches the allowed service and port; revoke, expiry, open connections; WireGuard peer table checked with `wg` | 111 | 110 | 0 | 1 |
| Chaos | kill the controller, kill the agent, cut the network, revoke while the agent is down, restarts; strict mode closes on time | 83 | 83 | 0 | 0 |
| Attacks on grants and the API | unsigned, wrongly signed, tampered, expired, replayed, wrong device key, self-approval, clock jumps, forged agent reports, oversize bodies; Nebula as a second opinion | 105 | 105 | 0 | 0 |
| OIDC with real Dex | wrong group, expired session, missing PKCE, tampered state | 33 | 32 | 0 | 1 |
| Load and size | 600 grants and 300 revokes at once over HTTP; a long history | 26 | 26 | 0 | 0 |
| **Total** | | **358** | **356** | **0** | **2** |

Also checked on this version (30 December 2026; the lines about random input, bad networks and Windows clicks are from the versions before it, in parts that did not change):

- `go test -race`: 0 data races. 14 fuzz targets, about 2.3 million random inputs: 0 crashes. `govulncheck`: 0 known vulnerabilities.
- **435 bugs planted on purpose** in the security code ([`tests/hard/mutation`](tests/hard/mutation/)): the tests caught 399; the other 36 change
  nothing in what the program does, each with its reason written down.
- Every page and button in real Chrome: 72 of 72, and again 72 of 72 with the Windows program running under Wine.
- The log's chain and an encrypted backup judged by Python and the official `age` program: 9 of 9.
- Four virtual machines with their own kernels, kernel WireGuard and a user who tries to break out: 24 of 24, and 12 of 12 with power cuts.
- The same four machines with a service of each kind (TCP and UDP, IPv4 and IPv6), a broken-into service that attacks the laptop, a service that is
  removed and added again, and a spare gateway: 48 of 48.
- The data of v0.6.0 opened in this version, and an older gateway with the new server: 15 of 15.
- A real gateway in Docker on a machine of its own, a bad network (20% loss, cuts), and its clock moved an hour: 41 of 41.
- Windows 11, real clicks in Chrome, on v0.5.0: sign in, give, revoke while cut off, ask, approve, add a gateway, log: all passed.

The first run of the suite found 8 real bugs (36 failing checks); each was fixed and the whole suite re-run.
Measured on Linux: revoke → traffic blocked in 0.83–0.98 s; strict mode (6 s offline limit) closes access 6.0–6.3 s
after the control path is cut.

Run it yourself on Linux as root: `make hard`.

## Honest limitations

- **A service is one address, one port and one protocol**: TCP or UDP, over IPv4 or IPv6. No port ranges, no whole networks. A machine
  that has both an IPv4 and an IPv6 address needs one service for each, or the other address stays unguarded.
- **One gateway per service.** No automatic standby; if the agent is down, access ends at the signed
  expiry (it fails closed), but new grants wait for it. A spare machine can take over with a **New gateway file**
  ([how](docs/how-to-use/en/05-real-use.md#a-spare-gateway)).
- **Real blocking on Linux only.** Windows and macOS run a simulated gateway, clearly labelled.
- **A fronted service is reachable only through the tunnel.** The gateway drops
  traffic to a service it fronts that did not arrive on the WireGuard interface,
  so landing on one host behind the gateway does not let you reach another
  fronted service by routing around it. It does **not** police what you do after
  a permitted login: local privilege escalation on the service host, or a move
  to another host over a path that never crosses the gateway (a direct link, a
  shared switch), is outside what a network-access gateway can see. Put services
  on separate hosts/segments and harden each host as usual. The list of fronted
  services is kept on the gateway's disk. With the systemd units, `pacp-guard`
  puts the block back before the network starts, even if the controller is
  unreachable. Without them it returns when the agent starts, and before the
  agent's first ever sync it is not there.
- **Mostly tested with userspace wireguard-go.** The kernel WireGuard module is used only between
  virtual machines on one computer, also with delay, loss and cuts on the link. No test ran between separate computers on a real network. Re-adding a removed peer can take about 15 s before the client re-handshakes ([docs/WIREGUARD.md](docs/WIREGUARD.md)).
- **SQLite, one controller.** No Postgres, no clustering.
- **The log shows changes, it does not prevent them.** Deleting the newest entries shows only against a saved head line, and
  whoever holds the signing key can write a new log ([docs/SIGNING_KEY.md](docs/SIGNING_KEY.md)).
- **Agents authenticate with a per-agent bearer token**, not mTLS. `pacp up` uses HTTPS with the certificate pinned by
  the agent; `pacp serve` without `-tls-dir` is plain HTTP and should only be used on a trusted network. Grants and
  snapshots are signed either way. The agent's local probe API
  (`/status`, `/check`) is unauthenticated and listens on 127.0.0.1 by default.
- **Scripts use per-user bearer tokens**; only the browser console uses OIDC sign-in. No logout at the provider.
- **Agent state is kept in memory**: after a restart the agent starts closed and rebuilds from the controller.
- **The console manages engineers, not administrators.** New administrators are added on the server with
  `pacp add-admin`, so an admin cannot create a second admin account in the console to approve their own request. An
  admin could still add a made-up engineer and give that account access; the audit log records both steps, but nothing
  blocks it.
- **You install WireGuard on the gateway yourself**, then type its public key and address in Setup.
- **Wine is not Windows, and macOS was not run** on this version.
- **No security review by an outside company yet.** Before v0.6.0 Claude, which also built it, attacked it from a fresh start; what it
  found is fixed, each with a test ([the list](docs/SECURITY_REVIEW.md)). The hard tests are written by the same project.

## Future work

These are planned and **not built yet**:

- A trial on a real network between separate computers.
- More than one agent per service (high availability).
- Postgres as a database option.
- Zero-downtime upgrades.
- An external penetration test.

The plan is to ship **one strong version that anyone can use first**, with the hard tests passing, and only then add
these as a new stage. Each new feature adds ways to fail; building it on a core that the hard tests have already
shaken means new problems show up in the tests, not in someone's network.

## Reference

### Requirements

- To run: nothing (prebuilt binaries). To build: Go 1.22 or newer. The module asks for Go 1.27.5, and with `GOTOOLCHAIN=auto`
  (the default) Go downloads it automatically.
- Linux or macOS shell, `curl` and `python3` for the live demo script. `pacp` also builds natively on Windows and macOS (`GOOS=windows go build ./cmd/pacp` checked); there only the simulated backend is available, and `-backend wireguard` reports that it needs Linux (WSL2 works).
- No cgo and no system SQLite (uses `modernc.org/sqlite`).
- For the WireGuard backend tests and `make live-wg`: Linux, root, `unshare`,
  `/dev/net/tun` and nftables in the kernel. Without them those 3 tests skip
  with a reason. No WireGuard kernel module is needed: the fixture uses
  wireguard-go.

### Fastest way to see it work

```bash
go run ./cmd/pacp demo
```

This runs the four acceptance scenarios (including strict mode) on one simulated timeline with fake
clocks, prints each step, the administrator's view and the audit trail split
into *control plane recorded* and *enforcement agent confirmed*, and exits
non-zero if any of the 31 checks fails. The database is kept at `var/demo.db`.

```bash
go run ./cmd/pacp status -db var/demo.db -at 2026-12-14T12:57:00Z   # admin view at a given time
go run ./cmd/pacp audit  -db var/demo.db -source agent              # only agent-confirmed events
```

### Everything

On Debian or Ubuntu the tests need `sudo apt install golang-go make nftables iproute2 python3` (Go downloads the exact version it needs by itself).
Not root, or no `nft`? The tests that use the real firewall are skipped and say why.

```bash
make test     # go test -count=1 ./...   (191 tests incl. the WireGuard/nftables tests in a netns, ~2 min as root)
make demo     # fake-clock acceptance scenarios (31 checks)
make live     # real processes and real clocks over HTTP, simulated enforcement (28 checks, ~60 s)
make live-wg  # REAL enforcement: WireGuard tunnel + kernel nftables in a throwaway netns (63 checks, a few minutes, root)
make live-oidc # console SSO against a REAL Dex v2.46.1 over HTTPS (16 checks; builds Dex once, see docs/OIDC.md)
make hard     # hard tests with independent oracles, see HARD_TESTS_REPORT.md (root for enforcement and chaos)
python3 tests/hard/mutation/run.py   # plants 435 bugs in a copy and checks that the tests notice (~10 min)
```

### Run it as a service: Docker or systemd

For a server that should keep pacp running (both use the **simulated** agent by default):

```bash
docker compose up -d                       # controller + agent containers, console on https://127.0.0.1:8443
sudo packaging/systemd/install.sh          # or: native Linux services pacp-controller + pacp-agent
```

Details, settings and what was not tested (EN + Egyptian Arabic):
[packaging/docker/README.md](packaging/docker/README.md), [packaging/systemd/README.md](packaging/systemd/README.md).
Each has an end-to-end check: `packaging/docker/smoke-test.sh` (8 checks), `sudo packaging/systemd/smoke-test.sh` (13 checks).

### Backup and restore

```bash
pacp backup  -dir pacp-data -out pacp-backup.zip        # safe while it is running
pacp backup  -dir pacp-data -out-dir backups -keep 14 -passphrase-file pass.txt   # encrypted, keeps the newest 14
pacp restore -from pacp-backup.zip -dir restored-data   # always into a new folder
pacp up -dir restored-data                              # after the old server is stopped
```

A backup shows the past, so a plain copy would give access back to people who lost it since. A restore therefore closes
everything first: open grants are revoked, all tokens and sessions end, and every gateway drops what it holds, even
access given after the backup that the restored server does not know. The restore prints one new administrator token and
what to check before giving access again. Details: [docs/BACKUP.md](docs/BACKUP.md).

### The signing key

The key that signs grants is in `pacp.db.signing-key`, next to the database, or wherever `PACP_SIGNING_KEY_FILE` points.
An older data folder is upgraded on the first start, with the same key, so gateways notice nothing. **Back the file up**:
without it the server does not start. If it may have leaked, `pacp replace-key` makes a new one and closes all access.

The same key signs the activity log: each entry is linked to the one before. `pacp audit-verify -dir pacp-data` checks the whole
chain, and `pacp audit-export` saves it as CSV. Details: [docs/SIGNING_KEY.md](docs/SIGNING_KEY.md).

### Checking the console in a browser

`tests/hard/console_check.py` drives the real page in Chrome and compares what it says with the agent's own answers:
pending stays pending while the gateway is cut off, a revoke is confirmed only after the gateway acts, hostile text is
shown as text. It also takes the screenshots in this README. It needs Playwright for Python (test only):

```bash
bin/pacp up -no-browser -dir /tmp/sg -addr 127.0.0.1:18443 -agent-addr 127.0.0.1:18081 &
python3 tests/hard/console_check.py https://127.0.0.1:18443 http://127.0.0.1:18081 /tmp/sg/seed.json docs/screenshots
```

`tests/hard/console_sso_check.py` does the same for single sign-on with a real Dex: admin, engineer, and a person who is
refused.

### CI (GitHub Actions)

The tests are run locally with the commands above. `.github/workflows/ci.yml` runs only when someone starts it by hand
(Actions tab, CI, *Run workflow*). It repeats the checks on clean Linux, Windows and macOS machines, builds the release
files, and tests the Docker image and the systemd units.

### Live mode (controller + agent + web console)

```bash
go build -o bin/pacp ./cmd/pacp
bin/pacp seed  -db var/pacp.db -out var/seed.json      # demo identities, tokens, WireGuard keys
bin/pacp serve -db var/pacp.db -addr 127.0.0.1:8080    # controller: API + console
bin/pacp agent -seed var/seed.json -listen 127.0.0.1:8081   # simulated enforcement agent
```

Open <http://127.0.0.1:8080/>, sign in as `dana.admin@example.com` with her token
from `user_tokens` in `var/seed.json` (written with mode 0600), and issue a grant.
Sign in as `sam.engineer@example.com` to request access instead; a different admin
(`lee.secops@example.com`) can approve it. The
console shows every step of each grant, labelled as recorded by the control plane
or confirmed by the gateway.

Simulate an access attempt or a network cut through the agent's probe API:

```bash
KEY=$(python3 -c "import json;print(json.load(open('var/seed.json'))['device_pubkeys']['sam-maint-laptop'])")
SVC=$(python3 -c "import json;print(json.load(open('var/seed.json'))['service_ids']['plant-historian'])")
curl -s -X POST 127.0.0.1:8081/check -d "{\"device_key\":\"$KEY\",\"service_id\":\"$SVC\"}"
curl -s -X POST 127.0.0.1:8081/partition -d '{"on":true}'    # cut agent <-> controller
```

`scripts/live-demo.sh` does all of this automatically, including killing and
restarting the controller process.

#### Real enforcement (WireGuard + nftables)

```bash
sudo ./scripts/live-wg-demo.sh
```

It re-runs itself in `unshare -n -m`, then starts the test network from `tests/lab`: a gateway
WireGuard interface, the two services on their real addresses, and one
WireGuard client per seeded device. It also starts `pacp serve` and
`pacp agent -backend wireguard -wg-iface pacpwg0` (device tunnel addresses are assigned by the controller and arrive signed in each grant; never reused).
Each access attempt is a real TCP connection from the device's own WireGuard
client through the tunnel. Scenarios: W0 no grant; W1 controller killed and
the grant expires while it is down; W2 revoke while partitioned, where an open
connection survives until the ack and is then cut; W3 agent killed with
SIGKILL, and the kernel timeout still ends access; W4 strict mode removes the
rule from the data plane while partitioned.

### HTTP API

Calls need `Authorization: Bearer <user token>` and `X-PACP-Actor: <email>`
(the shared `admin_token` also works for admin actors, unless `-disable-admin-token` is set).
When the controller runs with `-oidc-issuer`, the console signs in through OIDC
(Dex in development) and uses a session cookie plus `X-PACP-CSRF`. See [docs/OIDC.md](docs/OIDC.md).

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/grants?recent=N` | grants with `status`, `recorded{}` and `agent_confirmed{}`; `recent` gives everything open and the newest N |
| POST | `/api/grants` | `{user_email, device, service, duration, reason}` |
| GET | `/api/grants/{id}` | one grant |
| POST | `/api/grants/{id}/revoke` | `{reason}` |
| GET | `/api/audit?source=controller\|agent&grant=ID&q=TEXT&limit=N` | audit trail |
| GET | `/api/audit.csv` | the same as a CSV file (admin) |
| POST | `/api/agents` | admin: `{name}` adds a gateway; the answer holds its file, once |
| POST | `/api/agents/{id}/file` | admin: a new file for a gateway; the old one stops working |
| GET | `/api/directory` | users, devices, services, agents with health (`in-contact`/`stale`/`never-synced`) |
| POST | `/api/users` | admin: `{email, name}` adds an engineer; the answer holds their token, once |
| POST | `/api/users/{id}/token` | admin: new token for an engineer; the old one stops working |
| POST | `/api/users/{id}/offboard` | admin: end an engineer's access, devices and token |
| POST | `/api/devices` | admin: `{user_id, name, wg_public_key}` |
| GET | `/api/devices/{id}/wireguard` | owner or admin: the device's WireGuard file, with a placeholder for the private key |
| POST | `/api/agents/{id}/wireguard` | admin: `{public_key, endpoint}`, how devices reach this gateway |
| POST | `/api/services` | admin: `{name, address, agent_id, max_offline}` |
| POST | `/api/services/{id}/mode` | admin: `{max_offline: "10m"}` strict mode, `"0"` best effort |
| GET/POST | `/api/requests` | engineer requests `{device, service, duration, reason}` |
| POST | `/api/requests/{id}/approve` \| `/deny` | a *different* admin decides (`deny` needs a reason) |
| POST | `/api/agent/sync` | agent only, `Bearer <agent_token>` |
| GET | `/api/me` | who the caller is; session callers also get their CSRF value |
| GET | `/auth/login`, `/auth/callback`; POST `/auth/logout` | OIDC console sign-in (only with `-oidc-issuer`) |

### Design in one page

- **Model** (`internal/store`, SQLite): users, devices (WireGuard public key),
  services, agents, grants, revocations, deliveries (what the controller
  *sent*), enforcement_reports (what an agent *confirmed*), audit_events
  (`source = controller | agent`).
- **Grants** are Ed25519-signed by the controller (`crypto/ed25519`); the agent
  verifies before applying. Device identity is a Curve25519 WireGuard key
  (`wgtypes`).
- **Agent** (`internal/agent`) keeps a local deadline per grant on its
  monotonic clock and keeps enforcing when the controller is unreachable.
  Reports are queued and delivered idempotently (agent sequence numbers).
- **Admin status** (`internal/controller/status.go`):
  `PENDING ENFORCEMENT ACK` → `ACTIVE (agent confirmed)` →
  `EXPIRED (agent confirmed)`, or after a revocation
  `REVOCATION PENDING` → `REVOKED (agent confirmed removal)` /
  `REVOKED; agent confirmed grant expired locally`, with an explicitly
  *inferred* state once `expires_at + grace` passes with no acknowledgement.
- **Strict offline mode** (per service, opt-in): `max_offline` is signed into each
  grant; the agent suspends it after that long without a sync. The controller shows
  `worst_case_enforced_by` = min(expiry, last contact + max_offline) + grace.
- **Data plane**: see [docs/WIREGUARD.md](docs/WIREGUARD.md).
- **Clocks**: see [docs/CLOCKS.md](docs/CLOCKS.md).
- **Upstream study with REA**: see [docs/REA_FINDINGS.md](docs/REA_FINDINGS.md).

### REA tooling

REA (Reverse Engineer Anything) was used to study open-source tools before designing this one. What was found is in
[docs/REA_FINDINGS.md](docs/REA_FINDINGS.md). It is not needed to build or run SessionGrant.

## License

SessionGrant is free software under the [MIT License](LICENSE).
The console is plain HTML, CSS and JavaScript written for this project: no framework, no fonts or icons from elsewhere.
Every Go dependency is listed in [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md): all MIT, BSD or Apache-2.0. Their full
license texts are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).
Other tools were studied for ideas only; none of their code was copied.

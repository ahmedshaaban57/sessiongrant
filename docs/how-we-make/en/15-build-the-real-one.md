# 15. Build the real program, file by file

For whoever has made [the small one](14-build-a-small-one.md) and wants to build the whole project again. Nine stages, in an order that
works: each stage uses only what came before. At the end of each, a command says whether it works.

**How to go through it:** open the file from the project next to this text. The first lines of each file, and the lines above each function,
say what it does and why. Type it yourself, run the command, go on. Copy the tests (files that end in `_test.go`) as they are: they tell you
whether you got it right.

## Prepare

```text
git clone https://github.com/ahmedshaaban57/sessiongrant
cd sessiongrant
go build ./...
```

If the last command prints nothing, all is well. To build from zero in another folder, copy `go.mod` and `go.sum` first: they hold the
names and versions of the libraries.

## The picture in one line

`policy` (the words) → `store` (the memory) → `controller` (the decision) → `agent` + `enforce` (the door) → `httpapi` (the page) → `cmd/pacp` (the program)

## Stage 1: Time and the name

Everything here depends on time. Tests cannot wait two hours, so the program never asks the computer for the time directly. It asks a **clock**, and a test hands it a clock it can turn.

| File | What is in it |
|---|---|
| [`internal/clock/clock.go`](../../../internal/clock/clock.go) | `Real` for normal life, `Fake` for tests, and `Monotonic`: a stopwatch that nobody can set back |
| [`internal/brand/brand.go`](../../../internal/brand/brand.go) | The product name, in one place only |

**Check:**

```text
go build ./internal/clock ./internal/brand
```

## Stage 2: The messages between server and gateway

Agree on the words before writing either side. This is step 1 of the small one, grown up: a signed grant, a signed **snapshot** (the whole list), and the kinds of report a gateway may send.

| File | What is in it |
|---|---|
| [`internal/policy/policy.go`](../../../internal/policy/policy.go) | `GrantSpec`, `Snapshot`, `Report`; `Sign`, `Verify`, `SignSnapshot`, `VerifySnapshot` |
| [`internal/svcaddr/svcaddr.go`](../../../internal/svcaddr/svcaddr.go) | Reads a service address such as `10.20.0.15:443` or `[fd00::1]:53/udp`, and refuses anything else |

**The heart of it:**

```go
// Sign signs spec with the controller's private key.
func Sign(priv ed25519.PrivateKey, spec GrantSpec) (SignedGrant, error) {
	msg, err := spec.canonical()
	if err != nil {
		return SignedGrant{}, err
	}
	return SignedGrant{Spec: spec, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}, nil
}
```

The same two moves as `seal` in the small one: turn it into text, sign the text. `canonical` makes sure that both sides get exactly the same text, with times in UTC. One different letter and the signature would not fit.

**Check:**

```text
go test ./internal/policy ./internal/svcaddr
```

## Stage 3: The memory

A database in one file. Two rules live **inside** the database, so even a mistake in our own code cannot break them: history is never edited, and things that must happen together happen together.

| File | What is in it |
|---|---|
| [`internal/store/store.go`](../../../internal/store/store.go) | All the tables, and one small function for each question or change |
| [`internal/store/remove.go`](../../../internal/store/remove.go) | Taking a service or a gateway out without losing its history |
| [`internal/store/auth.go`](../../../internal/store/auth.go) | Sign-ins: identities, sessions, half-finished sign-ins |
| [`internal/store/auditchain.go`](../../../internal/store/auditchain.go) | The signed chain over the log, and checking it |
| [`internal/store/backup.go`](../../../internal/store/backup.go) | A clean copy of the database while it runs |

**The heart of it:**

```sql
CREATE TRIGGER IF NOT EXISTS grants_append_only_delete BEFORE DELETE ON grants
BEGIN SELECT RAISE(ABORT, 'a grant is never edited or deleted: revocation is a separate row'); END;
```

```go
func (s *Store) InTx(ctx context.Context, fn func(tx *Tx) error) error {
	t, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer t.Rollback()
	if err := fn(&Tx{tx: t, s: s}); err != nil {
		return err
	}
	return t.Commit()
}
```

```go
func auditHash(prev, raw []byte) []byte {
	h := sha256.New()
	h.Write([]byte("pacp audit event v1\n"))
	h.Write(prev)
	h.Write(raw)
	return h.Sum(nil)
}
```

The first is an order to SQLite: whoever tries to delete a grant gets an error. The second is a **transaction**. `fn` does several writes. If one fails, `Rollback` undoes them all; only `Commit` makes them real. So a grant can never exist without its line in the log. The third makes the log a **chain**. `prev` is the fingerprint of the entry before. It goes into this one. Change one old entry, and every fingerprint after it is wrong.

**Check:**

```text
go test ./internal/store
```

## Stage 4: The office that decides

The controller, the longest stage without a firewall in it. It asks many questions before it signs, then answers gateways, then works out the honest status. Write the first six files in this order; the others add people, gateways and repairs around them. Go needs all files of one folder before it can build the folder.

| File | What is in it |
|---|---|
| [`internal/controller/signingkey.go`](../../../internal/controller/signingkey.go) | Makes, reads and protects the secret key file |
| [`internal/controller/owner_unix.go`](../../../internal/controller/owner_unix.go) | The key file keeps the owner of the database (Linux, macOS) |
| [`internal/controller/owner_other.go`](../../../internal/controller/owner_other.go) | The same name for Windows, with nothing to do |
| [`internal/controller/tokens.go`](../../../internal/controller/tokens.go) | Personal tokens and gateway tokens; only their fingerprint is stored |
| [`internal/controller/controller.go`](../../../internal/controller/controller.go) | `IssueGrant`, `RevokeGrant`, and `Sync`, which answers a gateway |
| [`internal/controller/status.go`](../../../internal/controller/status.go) | From decided + confirmed to one sentence |
| [`internal/controller/directory.go`](../../../internal/controller/directory.go) | Add a person, a device, a service; someone leaves |
| [`internal/controller/requests.go`](../../../internal/controller/requests.go) | Ask, approve, refuse |
| [`internal/controller/gateways.go`](../../../internal/controller/gateways.go) | A new gateway and its file |
| [`internal/controller/remove.go`](../../../internal/controller/remove.go) | Removing a service or a gateway safely |
| [`internal/controller/wgconfig.go`](../../../internal/controller/wgconfig.go) | Writes the ready WireGuard file for a laptop |
| [`internal/controller/restore.go`](../../../internal/controller/restore.go) | After a restore: every old access is closed |
| [`internal/controller/replacekey.go`](../../../internal/controller/replacekey.go) | A new signing key, step by step, safe if it is interrupted |

**The heart of it:**

```go
	if dev.UserID != user.ID {
		return store.Grant{}, none, ErrDeviceNotOwned
	}
	if dev.RetiredAt != nil {
		return store.Grant{}, none, ErrDeviceRetired
	}
```

```go
	case s.InstalledAck != nil:
		s.Status = StatusActiveConfirmed
		s.Explanation = "agent verified and installed the grant"
	default:
		s.Status = StatusPendingAck
		s.Explanation = "recorded by controller; no enforcement agent has confirmed it yet"
	}
```

```go
		if err := insertGrantWithAudit(ctx, tx, g, grantEv); err != nil {
			return err
		}
		if err := tx.DecideRequest(ctx, r.ID, "approved", adminID, note, g.ID, now); err != nil {
			return err
		}
```

The first is two of about ten refusals in `prepareGrant`: the laptop must belong to that person and must not be retired. The second is the end of the big `switch` in `status.go`. It is `status` from the small one with more cases. "Active" is said only if `InstalledAck` is there, the gateway's own word. The third is an approval: the grant and the decision are written in one transaction. If two administrators approve at once, one `DecideRequest` fails and its grant disappears with it.

**Check:**

```text
go build ./internal/controller
```

## Stage 5: The guard at the door

The agent, first with a pretend door. Then two whole days of access are played on fake clocks, with cut cables, in under a second.

| File | What is in it |
|---|---|
| [`internal/enforce/enforce.go`](../../../internal/enforce/enforce.go) | The list of what a door must be able to do (`Backend`), and the pretend door (`Simulated`) |
| [`internal/agent/agent.go`](../../../internal/agent/agent.go) | Check, count down, close, confirm; strict mode; what to do after a restart |
| [`internal/sim/link.go`](../../../internal/sim/link.go) | A pretend cable that a test can cut |
| [`internal/demo/env.go`](../../../internal/demo/env.go) | A pretend company: people, laptop, services, clocks |
| [`internal/demo/scenarios.go`](../../../internal/demo/scenarios.go) | The four acceptance stories |
| [`internal/demo/report.go`](../../../internal/demo/report.go) | Prints the result as a table |

**The heart of it:**

```go
		sentMono := a.clk.Monotonic()
		nonce := newNonce()
```

```go
		remaining := sg.Spec.ExpiresAt.Sub(ctrlNow)
		if life := sg.Spec.ExpiresAt.Sub(sg.Spec.IssuedAt); life < remaining {
			remaining = life
		}
```

The first is `asked := time.Now()` of the small one: the stopwatch is read **before** the question leaves. The second takes the remaining time from two times of the server's clock, and never lets it be longer than the length that was signed. So a server that lies about its clock cannot stretch a grant.

**Check:**

```text
go test ./internal/agent ./internal/demo
```

## Stage 6: Company sign-in

The person signs in at the company, and the company tells us who it is (OIDC). We never see the password. Everything it says is checked.

| File | What is in it |
|---|---|
| [`internal/oidcauth/oidcauth.go`](../../../internal/oidcauth/oidcauth.go) | Company sign-in (OIDC) |
| [`internal/oidcauth/oidctest/oidctest.go`](../../../internal/oidcauth/oidctest/oidctest.go) | A pretend identity provider that cheats on demand, for tests |

**The heart of it:**

```go
	if idt.Nonce != l.Nonce {
		return Claims{}, ErrNonce
	}
```

The number used once again, `Nonce`, as in the small one: a sign-in answer made for somebody else's attempt is refused.

**Check:**

```text
go test ./internal/oidcauth ./internal/controller
```

## Stage 7: The web address and the page

People and gateways reach the controller over HTTPS. The page is plain HTML, CSS and JavaScript, built into the program: no framework, no build step.

| File | What is in it |
|---|---|
| [`internal/tlsutil/tlsutil.go`](../../../internal/tlsutil/tlsutil.go) | Makes the HTTPS certificate, renews it, and lets a gateway trust exactly that one |
| [`internal/httpapi/server.go`](../../../internal/httpapi/server.go) | The list of addresses, who may use each, and the answers |
| [`internal/httpapi/client.go`](../../../internal/httpapi/client.go) | The gateway's side of the conversation |
| [`internal/httpapi/session.go`](../../../internal/httpapi/session.go) | Staying signed in: cookies and their protection |
| [`internal/httpapi/directory.go`](../../../internal/httpapi/directory.go) | The web addresses for people, devices, services |
| [`internal/httpapi/gateways.go`](../../../internal/httpapi/gateways.go) | The web addresses for gateways, and the log as a table file |
| [`internal/httpapi/console/index.html`](../../../internal/httpapi/console/index.html) | The empty page |
| [`internal/httpapi/console/app.css`](../../../internal/httpapi/console/app.css) | Its colours and layout |
| [`internal/httpapi/console/app.js`](../../../internal/httpapi/console/app.js) | Asks the server every 3 seconds and draws the answer |
| [`internal/httpapi/console/theme.js`](../../../internal/httpapi/console/theme.js) | Light or dark, before the first drawing |
| [`internal/httpapi/console/icon.svg`](../../../internal/httpapi/console/icon.svg) | The icon |
| [`internal/httpapi/console/refused.html`](../../../internal/httpapi/console/refused.html) | What you see if the sign-in is refused |

**The heart of it:**

```go
	got := sha256.Sum256([]byte(tok))
	if subtle.ConstantTimeCompare(want, got[:]) != 1 {
		return ErrBadToken
	}
	return nil
```

```js
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
```

The first (from `tokens.go`) compares fingerprints, not tokens: a stolen database does not hold a usable token. `ConstantTimeCompare` always takes equally long, so nobody can guess letter by letter with a stopwatch. The second is the most used line of the page. Somebody may write `<script>` as a reason for access. `esc` turns the signs into harmless text before anything is drawn.

**Check:**

```text
go test ./internal/tlsutil ./internal/httpapi
```

## Stage 8: The real door (Linux)

The longest part. WireGuard proves which laptop is talking; nftables decides what that laptop may reach. Read `firewall.go` of the small one again first: `write` builds the same table, with more kinds of address, and through a library in place of the `nft` program.

| File | What is in it |
|---|---|
| [`internal/enforce/wireguard_linux.go`](../../../internal/enforce/wireguard_linux.go) | Peers, the firewall table, repairing it if another program changed it, reading it back |
| [`internal/wglab/wglab.go`](../../../internal/wglab/wglab.go) | A test network in one machine: gateway, services, laptops |

**The heart of it:**

```text
from outside the tunnel, to a protected service        drop
from the tunnel, (laptop, service, port) on the list   accept
from the tunnel, anything else                         drop
to the tunnel, not an answer                           drop
```

The four rules that `write` installs, for IPv4 and IPv6, TCP and UDP. The last one was added after an attack test: a service that was broken into could otherwise call the laptop back.

**Check:**

```text
sudo go test ./internal/enforce
```

## Stage 9: One program

Now put the parts together: the first word after `pacp` chooses the role.

| File | What is in it |
|---|---|
| [`cmd/pacp/main.go`](../../../cmd/pacp/main.go) | Reads the first word, runs the command, prints the help |
| [`cmd/pacp/live.go`](../../../cmd/pacp/live.go) | `seed`, `serve`, `agent`: server and gateway as separate programs |
| [`cmd/pacp/up.go`](../../../cmd/pacp/up.go) | `up`: everything at once, and opens the browser |
| [`cmd/pacp/admin.go`](../../../cmd/pacp/admin.go) | `init` and `add-admin`: an empty start in your name |
| [`cmd/pacp/backend_linux.go`](../../../cmd/pacp/backend_linux.go) | Which door: pretend or WireGuard (Linux) |
| [`cmd/pacp/backend_other.go`](../../../cmd/pacp/backend_other.go) | The same on Windows and macOS: only the pretend one |
| [`cmd/pacp/gateway.go`](../../../cmd/pacp/gateway.go) | `add-gateway` and `replace-key` |
| [`cmd/pacp/guard_linux.go`](../../../cmd/pacp/guard_linux.go) | `guard`: blocks at boot, before the gateway program runs |
| [`cmd/pacp/guard_other.go`](../../../cmd/pacp/guard_other.go) | The same name elsewhere: "needs Linux" |
| [`cmd/pacp/backup.go`](../../../cmd/pacp/backup.go) | `backup`, `restore`, `new-token` |
| [`cmd/pacp/audit.go`](../../../cmd/pacp/audit.go) | `audit-verify`, `audit-export` |
| [`tests/lab/main.go`](../../../tests/lab/main.go) | Starts that network for the scripts |

**The heart of it:**

```go
	switch kind {
	case "simulated":
		return enforce.NewSimulated(), nil
	case "wireguard":
		return enforce.NewWireGuard(enforce.WireGuardConfig{Interface: iface, StateFile: stateFile, Services: services})
	}
```

This is the whole choice between simulation and real blocking. Everything above it does not know which one it has, the same as `Door` in the small one.

**Check:**

```text
go run ./cmd/pacp demo
```

At the end you should see `Acceptance checks: 31 passed, 0 failed`.

Stage 8 and its tests need Linux and `sudo`. On Windows those tests are not even built, and everything else works.

`go test` prints `ok` beside each part. `no test files` is not a problem. Stage 4 only builds, because the controller's tests need the two stages after it.

**The last check**, after stage 9 and after copying the `scripts` folder, for everything together. The second one blocks real connections and ends with
`Live WireGuard checks: 63 passed, 0 failed`:

```text
go test ./...
sudo ./scripts/live-wg-demo.sh
```

## Around the program

| Place | What is there |
|---|---|
| `scripts/` | The live demos (`live-demo.sh`, `live-wg-demo.sh`, `live-oidc.sh`) and building a release (`release.sh`) |
| `tests/hard/` | The hard tests: attacks, failures, load, a real browser. Explained in [chapter 9](09-testing.md) |
| `packaging/` | Running on Windows, in Docker and under systemd |
| `Dockerfile`, `docker-compose.yml` | The Docker image and how to start it |
| `.github/workflows/ci.yml` | The same tests on GitHub |
| `examples/mini` | The small one |

## How to understand any function by yourself

1. Read the lines above it.
2. Find who calls it: `git grep -n "RevokeGrant("`.
3. Open its test and find a ready example: `git grep -n "RevokeGrant(" -- "*_test.go"`.
4. Spoil one line and run the tests. The test that fails tells you what the line was for.

Back to: [all chapters](../README.md)

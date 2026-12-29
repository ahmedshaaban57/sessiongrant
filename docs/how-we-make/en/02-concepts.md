# 2. Every concept from zero

This is a glossary, ordered so each idea builds on the ones before it. Read it once from the top, then come back when
you meet a word you forgot. *In the project* says where each idea is used.

## A. Networking basics

**Client and server.** A server is a program waiting for requests. A client is the one asking. A browser is a client; a
website is a server. *In the project:* the controller is a server; the browser and the agent are its clients.

**IP address.** A machine's address on the network, such as `10.20.0.15`. *In the project:* the sample historian lives
at that address.

**Port.** A door number at that address. One machine runs many programs, each waiting on its own port.
`10.20.0.15:443` means that machine, door 443. *In the project:* a grant opens one address **and one port**. Opening 443
leaves 22 closed.

**Packet.** Data travels in small pieces, each labelled with sender and receiver. *In the project:* real enforcement
means every packet is checked and either passed or dropped.

**TCP and UDP.** TCP is like a phone call: the other side must answer first, and everything arrives in order. UDP is
like posting letters: you send and do not wait. *In the project:* a service is one or the other. The gateway checks every packet of both.

**IPv4 and IPv6.** The older short addresses (`10.0.0.1`) and the newer long ones. *In the project:* a service can have either. A device has one of each inside the tunnel.

**localhost, `127.0.0.1`.** "This same machine". Nobody outside can reach a program that listens there. *In the
project:* on your own computer the console is at `https://127.0.0.1:8443`.

**Private network.** An internal network not visible from the internet.

**Firewall.** A guard that looks at packets and passes or drops them by rules. *In the project:* we use the one inside
Linux, nftables.

**Gateway.** The machine all traffic must cross to get inside. *In the project:* the agent runs there; the sample one is
called `gw-plant-1`.

**Tunnel and VPN.** A tunnel is an encrypted pipe between two machines over the ordinary internet. A VPN is a private
network built from tunnels. *In the project:* a WireGuard tunnel joins the engineer's device and the gateway.

**Historian, SCADA, HMI.** Factory terms. A historian stores machine readings over time. SCADA is a control and
monitoring system. An HMI is the operator's screen. *In the project:* `plant-historian` and `scada-hmi` are the two
sample services.

**Spoofing.** Sending a packet with an address that is not yours, like a letter with a false sender.

**Privilege escalation.** Signing in as an ordinary user, then using a mistake on the machine to become root.

**Lateral movement.** Entering a machine you are allowed into and using it as a step to one you are not.

## B. Encryption and keys

**Encryption.** Turning text into something only the key holder can read.

**Public and private key.** Two linked keys. The private one stays with you. The public one can go to anyone. *In the
project:* a device is identified by its public key, not its name. Anyone can name a laptop "sam-laptop"; only the
holder of the private key can prove it is that device.

**Digital signature.** With the private key you stamp a message. Anyone with the public key can check that you wrote it
and that not one letter changed. *In the project:* the controller signs every grant. Change "two hours" to "two years"
on the way and the agent refuses it.

**Ed25519.** A widely used, fast signature method, built into Go. *In the project:* signs grants and snapshots.

**Curve25519.** A related method with a different job: two machines agree on a shared secret without sending it.
WireGuard uses it.

**Hash.** A fixed-size fingerprint of any data. Same data, same fingerprint; going back is practically impossible.
SHA-256 is a famous one. *In the project:* the database keeps only fingerprints of the tokens.

**Token.** A long random password used by programs. A **bearer token** works for whoever holds it, like a cinema ticket.
*In the project:* the agent and scripts use them.

**HTTP, TLS, HTTPS.** HTTP is how browsers and servers talk. TLS is an encryption layer. HTTPS is HTTP inside TLS.

**Certificate.** A file saying "this public key belongs to this site". Browsers trust certificates signed by known
authorities. **Self-signed** means you signed your own. *In the project:* the first run makes a self-signed
certificate, which is why the browser warns you.

**Certificate pinning.** Trusting one exact certificate instead of any known authority. *In the project:* the agent
trusts only the controller's own certificate.

**Man in the middle.** Someone between two parties who reads, changes or repeats their messages.

**Replay attack.** Recording an old valid signed message and sending it again later. *In the project:* we found this
hole in our own code and closed it ([chapter 4](04-the-story.md)).

**Nonce.** A random number used once. You send it with the question and require it inside the signed answer, so an old
answer cannot fit. *In the project:* it stops the replay attack.

**Hash chain.** Each line has a fingerprint, and that includes the previous line's fingerprint. Change an old line and nothing after it fits.
*In the project:* the log. `pacp audit-verify` checks it.

**Passphrase.** A long password. The program turns it into an encryption key slowly on purpose, so that guessing takes very long.
*In the project:* the encrypted backup.

**Key rotation.** Replacing an old key with a new one. *In the project:* `pacp replace-key`.

## C. Identity and permission

**Authentication and authorization.** "Who are you?" and "What may you do?". An ID card proves who you are; it does not
open every room.

**Identity-based access.** Permission follows the person and device, not the place they connect from.

**Zero trust.** Do not trust anyone just for being inside the network; check every time. Tools that do this are called
ZTNA.

**Least privilege.** Give the smallest permission that does the job, for the shortest time. *In the project:* a grant is
exactly this.

**Role.** *In the project* there are two: **admin** (approves, revokes) and **engineer** (asks, sees only their own).

**Separation of duties.** Whoever asks is not the one who approves. *In the project:* even an admin who needs access must
ask, and another admin approves.

**Grant.** The pass: a signed record of who, which device, which service, from when, until when.

**Expiry and revocation.** Expiry: it ends by itself on time. Revocation: an admin ends it early.

**Audit log.** A record of who did what, when and why. **Append-only** means you can add but not edit or erase, like a
book written in ink.

**SSO.** One sign-in for many programs, like "Sign in with Google".

**Identity provider (IdP).** The program that holds the accounts. Google is one. **Dex** is a small open-source one.
*In the project:* Dex was used for development and tests.

**OAuth2 and OIDC.** OAuth2 is a standard way for a program to get permission from a provider. OIDC adds "who is this
person" on top.

**Authorization code flow.** The browser goes to the IdP, signs in, and returns with a short-lived **code**. Our server
swaps the code for the person's details. The browser never sees the real token.

**ID token and claims.** A signed paper from the IdP. Its facts are called claims: a fixed user number (`sub`), email,
`groups`. *In the project:* people are recognised by `sub`, because an email can change or be reassigned.

**PKCE** ("pixy"). Protects a stolen code. Our program makes a random secret, sends its fingerprint first, and the secret
itself at swap time. A thief has the code but not the secret.

**state.** A random value tying the end of a sign-in to its start in the same browser.

**Cookie and session.** After sign-in the server gives the browser a small value (cookie) sent with every request. The
session is the server's record of that sign-in. *In the project:* 8 hours at most, or 1 hour unused.

**CSRF.** A hostile site makes your browser send a request to a site you are signed in to. The cure: every changing
request carries a secret value the hostile site cannot know. *In the project:* `X-PACP-CSRF`.

## D. The shape of the system

**Control plane and data plane.** The control plane decides. The data plane is where traffic flows and the decision is
applied. *In the project:* the controller is the control plane; WireGuard and nftables are the data plane; the agent
joins them.

**Agent.** A small program close to where decisions are applied.

**Sync and polling.** With polling, the agent asks "anything new?" regularly, every 2 seconds here. The gateway then needs
no door open to the outside.

**Snapshot and desired state.** Instead of "add this, remove that", the controller sends the whole picture. If one message
is lost, the next contains everything.

**Acknowledgement (ack).** "I received it and did it."

**Idempotent.** Repeating it changes nothing, like pressing a lift button five times. *In the project:* agent reports are
numbered, so a repeated one is stored once.

**Network partition.** Both machines work but cannot reach each other.

**Fail closed, fail open.** On trouble, does it shut or open? A safe should fail closed; a fire exit should fail open. *In
the project:* fail closed. A restarted agent starts with the door shut.

**Best effort and strict mode.** When the guard loses contact: best effort keeps honouring passes until they end; strict
closes after a set time.

**Simulated.** The decision is computed but not applied to the network.

## E. Time (the most important part)

**Wall clock.** The ordinary clock that says 10:35. It can be wrong, be changed, or jump.

**Monotonic clock.** A stopwatch inside the machine. It does not know the hour, only how much time has passed, and it
never goes backwards. *In the project:* the agent counts access time on it. Setting the computer's clock back three
hours gains nothing.

**Clock skew and drift.** Skew is the difference between two clocks. Drift is one running very slightly fast or slow.

**NTP.** The service that corrects clocks over the internet.

**Deadline.** The point on the stopwatch where access ends.

**Grace.** A small safety margin. *In the project:* 2 minutes. The controller waits that long past expiry before inferring
that an unreachable agent has closed.

## F. Database

**Database, table, SQL.** Organised storage; a table is like a spreadsheet; SQL is the language to talk to it.

**SQLite.** A complete database in **one file**, with no server to install.

**Transaction.** Steps that all happen or none do (**atomic**), like a bank transfer. *In the project:* approving a request
and writing its grant are one transaction.

**Trigger.** A rule inside the database that runs by itself. *In the project:* triggers refuse edits or deletes in the
history tables.

**Foreign key.** A link between tables: no grant for a device that does not exist.

## G. Linux and real enforcement

**Kernel.** The core of the operating system. Every packet passes through it.

**Process, SIGKILL, SIGSTOP.** A process is a running program. SIGKILL ends it instantly with no goodbye. SIGSTOP freezes
it.

**root.** The all-powerful Linux user, needed to change the firewall.

**WireGuard.** A small, fast, open-source VPN. Each machine has a key; the machines it talks to are its **peers**.

**AllowedIPs, cryptokey routing.** Each peer has a list of addresses it may use. A packet with any other source address is
dropped. So inside the tunnel, **address = key = device**. *In the project:* that is why the firewall can recognise a
device by its address.

**Handshake.** The greeting before two machines talk encrypted.

**wireguard-go.** WireGuard written in Go, running as an ordinary program. *In the project:* used for testing, because
the cloud machine's kernel had no WireGuard.

**TUN.** A virtual network card a program can read and write.

**nftables.** Linux's firewall. A **table** holds **chains** of rules; a chain is attached to a **hook** on the packet's
path; a **set** is a list of entries. *In the project:* a set called `grants` holds device address + service address +
port. A match passes; anything else from the tunnel is dropped.

**Kernel timeout.** A set entry can carry a countdown, after which the kernel removes it. *In the project:* this closes the
door even if the agent is killed.

**Virtual machine (VM).** A complete pretend computer inside a real one, with its own kernel, memory and network card. **QEMU** is
the program that runs it, and **KVM** is the part of Linux that makes it fast. *Compared with a namespace:* namespaces share one
kernel, while each VM has its own, so a trial is closer to separate computers.

**Routing and forwarding.** Routing is choosing which way a packet goes. Forwarding is a machine in the middle passing on a packet
that is not for itself. The gateway has to forward, and that is where the hole in step 38 came from.

**Network namespace.** A complete virtual network inside Linux, separate from the machine's own. *In the project:* all
real-enforcement tests run inside one.

## H. Building software

**Source code, compile, binary.** What people write; turning it into something runnable; the runnable file, such as
`pacp.exe`.

**Library, dependency.** Ready code by others; one your project relies on.

**License.** The terms for using someone's code. **MIT**, **BSD** and **Apache-2.0** are permissive. **AGPL** makes you
publish your changes. **BUSL** is not fully open source.

**CLI, terminal.** Using a program by typed commands; the window you type them in.

**API, JSON.** A door for programs to talk to each other; a text format for data.

**Git: commit, branch, PR, merge.** Git keeps the code's history. A **commit** is a snapshot. A **branch** is a side copy
to work in. A **pull request (PR)** asks to merge it. **master** is the main branch. **Stacked PRs** build on each
other so each stays small.

**CI.** A server that runs the tests on every change. GitHub's is called GitHub Actions.

**Docker, container.** A box holding a program and everything it needs.

**systemd.** Linux's manager for background services.

## I. Testing

**Unit test, end-to-end test.** Testing one small part; testing the whole system together.

**Fake clock.** A clock the test moves by hand, so two hours pass in an instant.

**Oracle.** Whatever tells a test the right answer. An **independent oracle** is not part of the program being tested.
Asking a student "did you answer correctly?" is not independent. *In the project:* we try to connect and see, and ask
other tools such as `nft` and `wg`.

**Mutation check.** Remove a protection on purpose and see whether a test fails. If none does, the test is useless.

**Mutation testing.** The same check made automatic: a script plants hundreds of bugs, one at a time.

**Emulator, Wine.** An emulator imitates a whole machine (QEMU). **Wine** runs Windows programs on Linux without Windows.

**Fuzzing.** Throw huge numbers of random inputs at the program.

**Race condition.** A bug that appears when two things happen at once. `go test -race` looks for them.

**Chaos testing.** Break things on purpose while they run.

## J. Reverse engineering

**Reverse engineering.** Learning how a finished program works from its behaviour or its binary.

**Disassembly.** Turning a binary into readable processor instructions.

**REA.** Reverse Engineer Anything, an open-source tool that gathers many analysis tools. It has
[its own chapter](07-rea.md).

**MCP.** A standard way for an AI to use outside tools. REA runs as an MCP server.

**Claude, Claude Code.** An AI model by Anthropic, and the version that writes code and runs commands. *In the project:* it
wrote most of the code under the owner's direction ([chapter 6](06-technologies-and-tools.md)).

Next: [3. How it works inside](03-how-it-works.md)

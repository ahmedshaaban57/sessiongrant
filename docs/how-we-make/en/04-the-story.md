# 4. The story, step by step

> **Note:** PR and commit numbers here belong to the original development repository, which is private. You will not find them
> in the public copy.

Each step says **what** we did, **why**, **with what**, and the **result**. The order comes from the real Git history, and
commit or PR numbers let you look each one up.

Who did what: the owner defined the problem and the acceptance test, required REA, and approved the merges. Claude (an AI)
wrote most of the code and tests. See [chapter 6](06-technologies-and-tools.md).

## Day one: 12 December 2026

### Step 1: write the problem and the pass condition before any code

The request: a maintenance engineer gets two hours on one service, and an admin can see who granted it, which device may
use it, when it ends, and whether enforcement really happened.

The acceptance test aimed at the hardest place: **what happens while the network is cut?**

- Access must end on time with the controller down.
- If an admin revokes while the agent is unreachable, the screen must say "revocation pending" until the agent confirms
  or time runs out there.

*Why start here?* Anyone can build a revoke button. Honesty during failures is the hard part, and the design grew around
it.

### Step 2: the first working version (commit `87d9abb`)

- **Go** and **SQLite** (both in the original request).
- Tables for people, devices, services, grants, revocations and the log.
- A controller that signs, and an agent that checks and counts down alone.
- Enforcement was **simulated** on purpose: prove the logic first, and leave a clear interface for WireGuard.
- A **fake clock**, so two hours pass in an instant. The agent's clock was deliberately set 7 minutes slow, to prove a
  wrong wall clock does not matter.

*Result:* `pacp demo` with 24 passing checks.

### Step 3: set up REA and ask the first two questions

- **F1:** in Headscale, an expiry is one date changed in one column. No record of who did it or whether it was applied.
- **F2:** Tailscale works out expiry locally, but on a corrected wall clock.

*Decisions:* separate tables for recorded and confirmed (D1); count on the monotonic clock (D2). See
[chapter 7](07-rea.md).

### Step 4: from a demo to separate programs

An HTTP API, the agent as its own program, the first web page, and `live-demo.sh`, which runs everything on real clocks
and kills the controller halfway.

*First important bug:* the countdown started when the answer **arrived**, so network delay lengthened access. We moved it
to when the request was **sent**. The wall-clock check had been hiding it. The lesson: two checks on top of each other
can hide that one is wrong.

### Step 5: ask and approve (commit `9e6801e`)

An engineer asks; a **different** admin approves. Each user got their own token, so the log carries real names.

### Step 6: strict mode and agent health (commit `cb9d554`)

*Problem:* the network is cut, a grant has 7 hours left, and an admin revokes. The guard could keep the door open for 7
hours.

*Answer:* each service can have a `max_offline`, say 10 minutes. It is signed into the grant, so nobody can strip it on
the way. The idea comes from Teleport's strict locking. The default stays best effort, so a brief network drop does not
stop people working.

Agent health is `stale` after 30 seconds without a completed sync. We did this because a frozen gateway kept showing as
"online" in Headscale (F3). We also wrote up 11 competing products with versions and licenses.

*Result:* 29 tests, demo 31/31, live 28/28.

### Step 7: real enforcement (commit `13f6473`)

1. `enforce.WireGuard` adds the device to WireGuard and an entry with a timeout to nftables.
2. A **lab** inside a network namespace: a gateway, two services and client devices, all on one machine, without touching
   its network.
3. The cloud machine's kernel had no WireGuard, so we used wireguard-go. After decryption, packets still cross the
   kernel's real nftables.

*How do we know the firewall is what blocks?* We removed the drop rule on purpose, and tests failed. That is a mutation
check.

*Second important bug:* a restarted agent numbered its reports from 1 again. The controller took them for repeats and
dropped them, so revokes stayed "pending" forever. Now the controller tells the agent the last number it has. This only
appeared when we ran real processes and killed them.

### Step 8: addresses that never repeat (commits `0822073`, `82c2b30`)

REA finding A: delete a device in Headscale, restart it, and a **different** device can receive the old address. Our
firewall recognises devices by address, so a new device could inherit an old one's access.

*Decision (D3):* each new device gets the highest address ever used, plus one. Devices are retired, never deleted, and the
database itself refuses a delete or an address change.

*Price:* addresses run out. A `/24` network holds 253 devices over its whole life. Then the program refuses rather than
reuse one.

Also: if a grant ends while the agent is dead, the agent looks in the kernel on return and confirms only after looking.

### Step 9: Windows and macOS (commit `54bbb9e`)

A review found the program did not build on Windows because of Linux-only code. We separated those parts. It now runs
there with simulation, and asking for WireGuard says "needs Linux".

### Step 10: the 15-second mystery (commit `492f48f`)

A device that regained access waited 7 to 15 seconds. Instead of guessing we **measured**:

| Method | Time to reconnect |
|---|---|
| Remove the peer and add it back | 15.0 s, 3 out of 3 |
| Keep the peer and just block it | 1 ms |

REA showed the cause: 15 seconds is written into wireguard-go itself.

*Decision (D4):* when time runs out or strict mode closes, **park** the peer: keep it with no allowed address for 10
minutes, then remove it. A **revoke** still removes it at once.

### Step 11: a full review and beginner guides (commit `f58f80b`)

They are kept in the private development repository and describe the project as it was that day.

## 14 December: something people can run

### Step 12: revoked while the guard was dead (commit `44477bc`)

The agent used to answer "I never had that grant" without looking. Now it checks the kernel, removes any leftover peer,
and only then confirms.

### Step 13: one command, and HTTPS (commit `c27f040`)

- `pacp up` does everything and opens the browser.
- HTTPS with a certificate the program makes, which the agent pins.
- Ready binaries for Linux, Windows and macOS, so nobody needs Go.

### Step 14: studying Nebula with REA (commit `72297f5`)

Nebula uses certificates with an end date. One setting (`disconnect_invalid: false`) lets a connection live on after its
certificate expires, and revoking means editing a file on every machine with nobody confirming. This supported our
choices; no code changed.

## 15 December: CI, Docker, systemd

### Step 15 (PR #1, merged through PR #2)

- **GitHub Actions** ran the tests on real Linux, Windows and macOS.
- **Docker**: one container for the controller, one for the agent.
- **systemd**: two background services with permissions cut to the minimum.

Both run the agent in simulation. Real WireGuard came much later: as a systemd service in step 41, inside Docker in step 46.

## 16 December: signing in with a company account

### Step 16: OIDC in four parts (PRs #4 to #7)

A written plan was approved before the code. Then four small stacked PRs:

1. **#4** tables for identities and sessions.
2. **#5** the OIDC logic, with a fake provider that cheats on purpose (expired token, wrong audience and so on).
3. **#6** wiring to the web page: cookies and CSRF.
4. **#7** a test against **real Dex**: 16 checks.

*Why Dex?* Small, open source, runs on your own machine. The code speaks standard OIDC and should work with others, but
Dex is the only one we tried.

**#3** renamed the module to the repository's real name.

### Step 17: no confirming without looking (PR #8)

One case was left where the agent confirmed blind: a grant revoked before it was ever sent. Since this fix, **every
confirmation of a revoke rests on the agent having removed it itself, or having looked at the data plane.**

## 20 and 21 December: the overnight run

The owner wrote an eight-phase plan (kept in the private development repository), and Claude carried it out overnight. Decisions made on the owner's
behalf are in `docs/DECISIONS.md`.

### Step 18: clean-up (PR #10)

Removed anything not ours or not needed, and listed the 27 libraries with their licenses: all MIT, BSD or Apache.

### Step 19: twelve competitors (PR #11)

We read the source of the open tools. For the closed ones we read only the documentation, because their terms forbid
reverse engineering. **Ideas only; no code was copied.** The study also exposed 5 weaknesses of our own.

### Step 20: fixing those five (PRs #12 to #16)

| PR | Improvement | Why |
|---|---|---|
| #12 (M1) | The agent never allows longer than the signed lifetime | Tampering with the controller's time could stretch it |
| #13 (M2) | Approving and writing the grant are one step | It could half happen |
| #14 (M3) | An admin cannot grant to themselves | A way around approval |
| #15 (M4) | History cannot be edited or deleted | So it can be trusted |
| #16 (M5) | Admin actions need a sign-in under 15 minutes old | Someone removed from the company loses power quickly |

### Step 21: the hard tests (PR #17)

342 checks that try to break the program, with independent oracles. **First run: 304 passed, 36 failed, 2 skipped.** The
36 came from 8 real bugs. That was the most useful part of the night: a suite that is all green the first time has usually
tested little.

### Step 22: fixing the 8 bugs (PRs #18 to #24)

| Bug | The problem simply | The fix |
|---|---|---|
| B1 | Any agent could say "closed" about another agent's door; the admin saw "confirmed" while it was open | Believe an agent only about its own services |
| B2 | An engineer could read everything about everyone | They see only their own |
| B3 | No limit on request size | 64 KiB per request, 1 MiB for agents, token checked first |
| B4 | A huge `max_offline` broke the arithmetic and showed a wrong status | An upper limit and safe arithmetic |
| B5 | A grant arriving exactly at its end got "no end" in the kernel | Never installed |
| B6, B7 | An old recorded answer could reach a just-restarted agent and reopen a revoked door | The whole snapshot is signed and tied to a nonce |
| B8 | Strict mode closed after 11 s instead of 6, waiting on a dead network | The countdown runs by itself every 200 ms |

**B1** was the most dangerous, because it broke the project's main promise: that "confirmed" is true.

### Step 23: run everything again (PR #25)

341 checks: 339 passed, 0 failed, 2 skipped. (One fewer, because the fix now refuses the input that check needed.)

### Step 24: a simple interface (PR #26)

The old page was for specialists. The new one had a simple view ("who can reach what right now, and until when"), a request
page for engineers, and a details page explaining each state.

### Step 25: one click on Windows (PR #27)

Double-click `START_PACP.bat`. It says clearly that blocking on Windows is simulated.

### Step 26: README and a release candidate (PR #28)

`v0.3.0-rc1`. **rc** means release candidate: proposed, not final.

### Step 27: more judges (PR #29)

The official `wg` tool, and `nebula-cert` as a second opinion. Total: **349 checks, 347 passed, 0 failed, 2 skipped**.

### Step 28: merging, and a real Windows machine (PRs #30 and #31)

PRs #3 to #29 were merged in order and all tests run again on the result. The owner ran `START_PACP.bat` on a Windows
laptop: a grant, then a revoke that reached "Revoked and confirmed" (simulated).

An honest note: from PR #25 on, GitHub's automatic tests stopped running because of account limits, so tests were run on a
cloud Linux machine. Changes after #24 were therefore **not automatically tested on Windows and macOS**, apart from that
laptop trial.

## 21 and 22 December: a name and a new interface

### Step 29: the project becomes SessionGrant

**What:** until here it used its working name `pacp`, which is hard to remember. Several lists of names were proposed and the
owner chose **SessionGrant**: a grant for one session of work.

**How:** the name is written in **one** place, `internal/brand/brand.go`. The page, the browser tab and the start-up message read
it from there, so changing it means changing one line.

**Why keep `pacp` elsewhere?** It is the name of the command, folder and repo. Changing it would break whatever relies on it and
give users nothing.

### Step 30: a new interface from scratch

**The problem:** the old one was close to a black-and-white table. Correct, but it needed someone to explain it.

**What:** a **live map** with devices on the left, services on the right and a gate in the middle for each access; five pages
(Access, Requests, Setup, Activity, Guide); a **details panel** telling each step as recorded or confirmed; light and dark
colours, a phone layout, and local times.

**Why a map?** The hard idea in this project is the difference between "recorded" and "confirmed". On the map you can **see** it:
the line after the gate stays dotted until the gateway confirms, then reaches the service.

**One rule:** green is reserved for what the gateway confirmed. A state the page does not know is shown as unconfirmed, never as
confirmed.

**With what?** Plain HTML, CSS and JavaScript, no framework and no new libraries. REA was **not** used here, as there was no
foreign program to understand.

**Safety:** the browser is told not to run any script written inside the page itself, through a **Content Security Policy
(CSP)**: an instruction from the server saying "run scripts only from my files". If someone slipped code into, say, the reason
field, the browser would not run it.

**Tested how?** `tests/hard/console_check.py` opens the page in a real Chrome, presses the buttons, and compares the screen with
what the gateway itself says. Result: 46 of 46.

### Step 31: your own people, devices and services

**The problem:** writing this explanation exposed the project's biggest gap. There was no way to add people, devices or services,
only sample data. Good for a demonstration, useless in practice.

**What:** a **Setup** page for administrators to add a person, a device or a service, stop a person in one go (**Offboard**) and
end a device (**Retire**). `pacp init` starts an empty setup with you as administrator, and `pacp add-admin` adds an
administrator on the server.

**Two choices that matter:**

- **New administrators are not added on the page (D16).** Otherwise any administrator could make a second account and approve
  their own request with it. They can still add an invented **engineer** and give it access; that is recorded, not prevented.
- **The private key is made in the browser** and never sent. The server gets only the public key, so stealing the server does not
  reveal the devices' keys.

### Step 32: testing everything again, and preparing v0.4.0-rc1

**What:** after the interface and the Setup page, every suite ran again on a cloud Linux machine:

| Test | Result |
|---|---|
| Interface in Chrome | 46 of 46 |
| Company sign-in in Chrome | 10 of 10 |
| Demo | 31 of 31 |
| Live run | 28 of 28 |
| Real blocking with WireGuard | 50 of 50 |
| Sign-in with Dex | 16 of 16 |
| Hard tests | 347 passed, 0 failed, 2 skipped |

**Why again?** Any change, even to looks, can break something that worked. That is called a **regression**.

**The version:** files for `v0.4.0-rc1` were built with the new interface. The middle number went from 3 to 4 because there are
new features, and it is still `rc`, a candidate. Building files is one thing and publishing them on the Releases page is
another: the owner publishes, as in [chapter 5](05-github.md).

### Step 33: a ready WireGuard file for each device

**The problem:** connecting a device meant typing WireGuard settings by hand, where one wrong character stops everything.

**What:** an administrator types the gateway's address once, and then every device has a ready `.conf` file.

**The choice that matters (D17):** the server writes the whole file **except the private key**; the browser adds it. A server
holding device keys would let whoever stole it pretend to be any device.

**A detail:** an administrator types the gateway's public key; it is not taken from the agent. Otherwise a stolen agent token
could send every device to a false gateway.

### Step 34: backup and restore, without bringing revoked access back

**The problem:** copying the folder is easy, but restoring hides a trap. A backup is a picture of the past. Made on Monday, with
someone revoked on Tuesday and the backup restored on Wednesday, that person **gets back in** and nobody notices.

**The choice (D18):** after any restore **nobody has access**. Open grants are revoked and every token stops.

**And the gateway?** It may hold access given **after** the backup, which the restored server does not know about. So each restore
gets a new **restore ID**. The gateway sees it change in the signed answer, drops everything it holds and starts again.

**Why the trouble?** Giving access again is easy. Noticing that a former employee is back in is very hard.

### Step 35: the signing key leaves the database

**The problem:** the key that signs everything was inside the database. Databases get copied, for a report or a bug, and any copy
could have **forged access**.

**What (D19):** the key is now in its own file, `pacp.db.signing-key`, readable only by its owner.

**Old folders:** the first start writes the key to the file, checks it, then erases it from the database. The key itself does not
change, so gateways notice nothing.

**If the file is lost?** The server stops and says so. It never makes a new key by itself, because every gateway would refuse it
and the fault would look like a mystery.

**Its limit:** this protects against a leaked **copy** of the database, not against someone who controls the server.

### Step 36: every test on the final shape

The runs in step 32 came before the last three steps, so everything ran again:

| Test | Result |
|---|---|
| Interface in Chrome | 51 of 51 |
| Company sign-in in Chrome | 10 of 10 |
| Demo | 31 of 31 |
| Live run | 28 of 28 |
| Real blocking with WireGuard | 63 of 63 |
| Sign-in with Dex | 16 of 16 |
| Hard tests | 347 passed, 0 failed, 2 skipped |

The `v0.4.0-rc1` files were rebuilt to include all of this.

**Not tried in this round:** the program on Windows and macOS, the Docker image and the systemd services. If asked, say so.

### Step 37: trying to break out of a session, on 4 machines (23 December)

**The question:** an engineer has valid access to one service. If they mean harm, how much more can they do with it?

**Why a new lab?** The old one shares a single kernel. This time there were **4 virtual machines**, each with its own kernel:

| Machine | Role |
|---|---|
| Laptop | The engineer |
| Gateway | SessionGrant with real WireGuard and nftables |
| System 1 | The permitted server: SSH and a web page |
| System 2 | Another server behind the same gateway |

The network is sealed with no way out, so attacks stay in the lab. This was also the first use of the **kernel's own WireGuard**
instead of wireguard-go.

**What was tried, and what happened:**

| Attempt | Result |
|---|---|
| Sign in to system 1 with the grant and read the report | Allowed, as it should be |
| Another port on the same system | Blocked |
| The other system | Blocked |
| Forge their address inside the tunnel | Blocked |
| Push traffic for system 2 into the tunnel by hand | Blocked |
| Use the service after it is revoked | Blocked |
| Wait for the time to run out while the gateway is cut off from the server | Blocked, and the rule was gone from the kernel |
| From system 1, reach system 2 through the gateway | **Was allowed!** See step 38 |
| Become root on system 1 through a mistake in its `sudo` settings | **Worked**; outside the program's role |
| From system 1 to system 2 over a cable directly between them | **Worked**; outside the program's role |

**Why are the last two not bugs?** SessionGrant decides who gets **as far as the door**. After a permitted sign-in, what happens
inside the machine is that machine's responsibility. Traffic on a direct cable never crosses the gateway, so it cannot be seen. The
answer is to harden each server and leave no path between servers except the gateway.

**The result: 24 of 24 checks matched what was expected. Be careful what that number means.** It is not "24 attacks blocked". Some
checks confirm that permitted access works, and two record the limits above. The direct-cable check only records what happened, so
it cannot fail. If asked, say: "every attempt the program is meant to stop was stopped, after the fix".

The lab's code is kept in the private development repository.

### Step 38: the test found a hole, and we closed it

**The hole:** a gateway's job is to pass traffic between networks. The old rules only examined what came **from the tunnel**. Someone
who took over system 1 could therefore reach system 2 through the gateway with no grant at all. That breaks the basic promise: no
access without a grant.

**Why did earlier tests miss it?** They attacked from the engineer's side. Nobody attacked from **behind** the gateway.

**The fix:**

1. The server puts a list of every service the gateway stands in front of into the signed snapshot.
2. The gateway loads the list into a new nftables set called `fronted`.
3. A new first rule drops anything going to one of those services that did not come from the tunnel.

**Checked how?** The whole lab ran again. System 1 to system 2 was now blocked, and everything else stayed as it was.

### Step 39: and a gap in the fix itself

While writing this explanation we read the code line by line and found a case nobody had tried.

**The problem:** when the gateway's program (the agent) restarted, it made the list **empty** and filled it after the server's first
answer. If the server was unreachable at that moment, the back door stayed open until it returned.

**What we did, in order:**

1. Wrote a test that restarts the gateway's program with no server and looks in the kernel. It **failed**, so the problem was real.
2. Fixed it: the new program takes the old list from the kernel, in the same transaction that replaces the rules. There is no
   moment without protection.
3. The test **passed**, and so did the project's other tests.
4. Ran the 4-machine lab again on the fix. The 24 checks gave the same results. With the server unreachable, the gateway's program
   was restarted, and system 1 was still blocked from system 2.

**What was left then?** If the **whole machine** restarts, the kernel forgets everything, and this protection returned only after
the first successful contact with the server. Step 41 closed that.

**The lesson:** a fix needs an attacker too. A test that fails before the fix and passes after it is the proof that it did something.

### Step 40: the new version on a real Windows computer (23 and 24 December)

- **`v0.4.0-rc1`** was installed on a Windows laptop and started from a desktop icon. On a copy of the data, a device was blocked
  before access, allowed with it and blocked after a revoke, and an engineer could not give themselves access.
- **`v0.4.0-rc2`** holds the fix from step 38. It replaced the previous version after a backup, and all the old data appeared.
- **Keep in mind:** blocking on Windows is **simulated**. This showed that the program, the interface and the upgrade work, not real
  blocking. The fixes in steps 38 and 39 take effect on Linux only.

### Step 41: the protection returns even after a power cut (24 December)

**The problem:** the fix in step 39 takes the list from the kernel. If the gateway machine loses power, the kernel's memory is wiped.
If the main server is unreachable at that moment, the back door stays open until it returns.

**The idea:** what is in memory goes with the power, and what is on disk stays. So the gateway now writes the list of protected
services to a file, `pacp-fronted.json`, and reads it as it starts.

**What we did, in order:**

1. The gateway saves the list to the file. When it starts and finds nothing in the kernel, it takes the list from there.
2. The first contact with the server replaces that list with the new one. The server still decides; the file only covers the wait.
3. We reviewed the first version of the fix and found a mistake: as a systemd service the gateway was not allowed to write anywhere,
   so the file was **never saved**. We gave it exactly one place to write.
4. Our test was weak too. It wiped the nftables rules and called that a restart. We replaced it with one that really cuts the
   virtual machine's power and boots it again.
5. We ran it two ways: the gateway started by hand, and as a systemd service. All 12 checks passed.

**Why is an old file not dangerous?** It only says "block whatever does not come from the tunnel". It never lets anyone in. At worst
it blocks a little too much until the server answers.

**What is left?** This protection starts with the gateway's program. It is missing between the machine starting and the program
starting, and before the gateway's first ever contact with the server. The test confirms the first case openly.

**Which download has it?** `v0.4.0-rc4` and later. `v0.4.0-rc3` was built before this fix. It takes effect on Linux only.

**The lesson:** test the real thing, not an imitation. The imitation passed while the systemd service was saving nothing.

## 28 and 29 December: the last review, and `v0.5.0`

### Step 42: we ran everything again and believed no old report

**What we did:** we took the code to a clean machine, ran all the old tests, and then asked another question: **what was never tried?**
The answer showed real problems:

| Problem | What it would have done | Fix |
|---|---|---|
| The HTTPS certificate lasted a year and did not renew | After a year every gateway stops | It renews itself with the same key, so gateways notice nothing |
| A gateway cut off for long, with more than 1 MB of reports | The server refuses them every time, so revokes **never** arrive | Sent in batches |
| A web page open on the gateway machine could reach its local API | A strange site learns who is allowed | Requests from browsers or under foreign names are refused |
| A service **on the gateway machine itself** | Reachable from the ordinary network with no grant | The block now covers the machine's own input |
| Another program wiped the nftables rules | The tunnel stays unfiltered until a restart | The agent checks on every sync and puts them back |
| A grant that failed to install and then worked | The screen says REJECTED while the door is **open** | The status follows the latest report |
| Removing a rule from the kernel failed at its end | It could be shown as confirmed without being closed | No confirmation until it looks and finds it closed |
| Large numbers | Syncs and lists slowed down with every old grant | Indexes, and a sync reads only what it needs |

**The lesson:** all of these were there while every test was green. Green means "what you asked about is fine", not "everything is fine".

### Step 43: the features that were missing

Chosen from our own list of gaps and from the comparison with competitors, most valuable first:

1. **Adding a gateway from the page or with one command.** Before, you copied `seed.json` to the gateway, and it holds **every** secret.
   Now each gateway has a file with its own key only.
2. **A log that shows changes** ([chapter 3](03-how-it-works.md)).
3. **Encrypted, repeated backups:** with a passphrase, keeping the newest number you choose. With systemd it runs every day by itself.
4. **Replacing the signing key** with one command, `replace-key`. It closes all access, and each gateway gets a new file.
5. **Blocking from the moment the machine starts:** the `pacp-guard` service sets the rule before the network. That was the last gap left
   by step 41.
6. **A request nobody answers ends after 24 hours**, so that nobody approves an old one by mistake.
7. **On the page:** search in the log, CSV download, a **Give again** button, and a box that shows gateway problems.

### Step 44: we planted 370 bugs ourselves

**The question:** if somebody makes a mistake in the code tomorrow, will the tests notice?

**What we did:** a script changes one small thing at a time in the security code (`<` to `<=`, `true` to `false`) and runs the tests.
If they still pass, the bug got through.

- First run: 268 caught, **102 got through**.
- We wrote tests for those. Some mattered: nothing checked that a gateway refuses a signed answer meant for another gateway.
- Last run: 338 caught, and 32 that change nothing in what the program does, each with the reason written beside it.

**The lesson:** tests need testing too. The new tests also found a small mistake in key replacement, now fixed.

### Step 45: we tried what had never been tried

- **The Windows program** ran on **Wine** (which runs Windows files on Linux) with the whole browser test: 64 of 64. That is not real
  Windows, but it is the same exe file.
- **Docker:** 8 of 8 on the new version.
- **systemd:** 13 of 13, and a real gateway as a service on a machine of its own, with WireGuard and a restart while the server is
  unreachable: 9 of 9.
- **Upgrade:** data from the real `v0.4.0-rc4` opened in the new version, with access, people and log unchanged.
- **A second opinion:** the official `age` program opened the encrypted backup, and a Python script checked the log's chain without our code.
- **Random input:** 13 fuzz targets, about 2.4 million attempts, no crash.

### Step 46: after publishing, the rest of the "never tried" list

- **Real WireGuard inside Docker.** The gateway in a container, on a virtual machine with its own kernel. It needed a compose file of its
  own (`compose.gateway.yml`), and the test showed a trap: Docker can block forwarded traffic, so given access did not connect. Nothing
  was opened by it, and the Docker README has the two rules that fix it.
- **A bad network.** We gave the link delay, 5% and then 20% loss, packets out of order and repeated, and cut it again and again. The page
  never said "revoked and confirmed" while the gateway still held the access.
- **A laptop that changes its address**, like going from Wi-Fi to a phone. The access goes on.
- **A wrong clock.** We moved the gateway's clock one hour back while it was cut off. The access still ended after its two minutes. One
  hour forward closed it early, which is the safe side.
- **Real Windows.** On a Windows 11 laptop, with real clicks in Chrome: sign in, give, cut, revoke, ask, approve, add a gateway, log. All passed.

The virtual machine test has 41 checks and all pass. Two first failed because of the test itself: it expected too much of a very bad
link, and it did not wait the 15 seconds WireGuard needs after a revoke.

**What is still not proven:** all of this ran on one computer. Real cables, routers and Wi-Fi can surprise.

### Step 47: UDP, IPv6 and removing things

- **Why:** a real network has DNS (UDP) and IPv6 addresses, and until now a wrong service address could never be taken off the list.
- **How it works in the kernel:** four pairs of lists, one for each kind of service, instead of one longer list. The first pair did not change, so
  a gateway that is upgraded can read what the old version left behind.
- **IPv6 inside the tunnel:** each device's address is computed from its old one, so there is nothing new to hand out or mix up.
- **No editing.** Access is signed for one address. If an address could be edited, the door of the old one could stay open while the page shows
  the new one. So you remove and add again, and removing revokes.
- **A trap in the lab:** the first full run failed 8 checks, all IPv6. The same checks also failed without our program. The cloud machine itself
  dropped IPv6 between the virtual machines. We fixed the lab, not the test.

### Step 48: a spare gateway, but not an automatic one

Two gateways that both hold the same door sound better. But then a revoke is only confirmed when **both** answer, and the broken one is the one
that cannot. So the page would often say "pending". We wrote and tested another way: the machine dies, a spare with the same settings starts, and
access that was open comes back by itself.

### Step 49: reviewed as if by a stranger

Claude, which also built the project, made a fresh start: only the public copy, no knowledge of the work. It chose who might attack and from where, and proved each
idea on an isolated copy before calling it a problem. It found real ones, and each fix has a test that fails without it:

- **A service that was broken into could connect back to the engineer's laptop** while access was open, by sending from its own port. The
  gateway took it for an answer. Now only answers to something the device started may go out through the tunnel. For UDP too.
- **Somebody who was offboarded could come back through company sign-in** if their account there still worked. Now they stay out until an
  administrator gives them a new token.
- **One person could be two administrators** by writing the e-mail address in other letter case, and so approve their own request.
- **A device being retired** at the same moment as somebody gave it access could keep that access.
- **A stolen gateway file could break the log** with impossible report numbers, times or huge texts. Strangers could fill it with failed sign-ins.
- **Removing every signature from the log** and starting again looked fine to `audit-verify`. Now it says so.

It then attacked the new UDP and IPv6 rules with 11 disguised shapes of packets, such as tiny fragments in the wrong order. All were stopped.
The whole list, with what was not fixed and why: [SECURITY_REVIEW.md](../../SECURITY_REVIEW.md).

This is not the same as an outside company. It is the same AI that built it, and nobody signs for the result.

### Step 50: smaller, faster, and possible to rebuild

- **Smaller.** The Linux program carried a whole test network inside it, used only by our own tests. It is now a test tool of its own, `tests/lab`, and
  the program went from 17.9 to 14.8 MB.
- **Faster.** The page's files are compressed once, and the browser does not download them again until they change. The answers with data are not
  compressed, on purpose: compressing secrets together with text from outside can give them away.
- **Measured before touching anything.** With 20,000 old grants, a gateway gets its answer in 7 ms and the Access page in 16 ms. What was fast enough stayed as it was.
- **Cleaned.** Old plans and working notes are gone; git still has them.
- **A book you can build from.** [Chapter 14](14-build-a-small-one.md) builds a small working version from an empty folder, and
  [chapter 15](15-build-the-real-one.md) builds the real one. A test fails if the code in the book differs from the project. We followed both chapters
  in an empty folder: every stage compiles and its tests pass.

Next: [5. Everything done on GitHub](05-github.md)

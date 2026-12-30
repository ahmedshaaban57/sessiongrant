# 12. Competitors: where we stand

The full comparison with sources is [COMPETITORS.md](../../COMPETITORS.md), checked on 30 December 2026. This is what to say in a
discussion.

## In one sentence

> "The known products are bigger, older and safer to buy. We do one narrow thing we did not find in them: we show the
> administrator, for each access, what was **decided**, what the gateway **confirmed**, and the last moment the door can still be
> open."

## How we know

| Level | Products |
|---|---|
| **Really ran** | Headscale with Tailscale, `nebula-cert`, Dex |
| **Read the code** | Tailscale, NetBird, OpenZiti, Pomerium, Teleport, Boundary, Firezone, Nebula |
| **Read their pages only** | Cloudflare Access, Twingate, Netmaker, Defguard, Pangolin |

The difference matters. "We did not find it" means **we** did not find it in what we read, not that it does not exist.

## One line each

| Product | Its idea | Closest to us | The difference |
|---|---|---|---|
| **Tailscale / Headscale** | A network joining all your devices | WireGuard, access with a time limit | They are a whole network, we are one door. We ran Headscale: a revoke is written with nobody confirming it was applied. Tailscale takes requests in Slack, and has a new product for sensitive access, still in beta |
| **Teleport** | SSH and database sign-in with full recording | Requests, approval, time limits | It stands inside the connection and sees everything. Time-limited access is in the paid edition |
| **Twingate** | A ready VPN replacement for companies | Temporary access requests | Has phone apps and standby gateways. Also a mode where people approve themselves with a reason |
| **Cloudflare Access** | A gateway on Cloudflare's network | Approval for a time | Cloud-based. They say that a revoke can take a while |
| **Netmaker** | Manages WireGuard networks | Temporary access | That feature is in the paid edition |
| **Firezone** | An open WireGuard gateway | **Closest in design**: a time per service, kept on the gateway | The time is not signed and follows the ordinary clock, as far as we read |
| **Boundary** | Timed sessions to servers | Closes the connection on time | Its license is not open source |
| **OpenZiti, NetBird, Pomerium** | Networks and gateways by identity | Sign-ins expire | The whole sign-in expires, not one person's access to one service |
| **Nebula** | A network built on certificates | Certificates have an end date | No revoking from one place |

## Where we are better

1. Recorded and confirmed are shown apart.
2. The worst case is stated.
3. The time is signed, and counted on a stopwatch that a clock change does not move.
4. Restoring an old backup never brings revoked access back.
5. A log whose changes show.

## Where we are equal

Asking and approving, a reason for every access, company sign-in, encrypted backups, one program to install.

## Where we are behind

A security review by an outside company, apps for devices, an automatic standby gateway, a spare server, and passing any router
without an open port. Above all: **no company has used it yet**.

## Where we do not compete, on purpose

- Recording sessions (that is Teleport).
- Joining all devices together (that is Tailscale).
- Checking the health of devices (needs our program on every laptop).
- A cloud service that we run. Everything stays with you.

**If a company needs something today,** one of the others is the sensible choice. Say so; it earns more trust.

Next: [13. Every bug and its fix](13-bugs.md)

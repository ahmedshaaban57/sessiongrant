# How SessionGrant compares

Checked on 2026-12-30 from the public pages and source code linked below. No code was copied.

**In one line:** the products here are bigger, older and safer to buy. SessionGrant does one narrow thing that we did not find in
them: it shows an administrator, for each access, what was *decided*, what the gateway *confirmed*, and the latest moment the door
can still be open.

## Ran, read the code, or read the pages

| How we know | Products |
|---|---|
| **Ran it** | Headscale v0.29.8 with a Tailscale v1.106.5 client (12 December 2026: expiry, revoking while the gateway is frozen); Nebula's `nebula-cert` v1.12.0 (28 December 2026: 4 signed-credential checks, same answers as ours); Dex v2.46.1 (as the sign-in provider in our tests) |
| **Read the source code** | Tailscale client v1.106.7, NetBird v0.85.2, OpenZiti v2.0.9, Pomerium v0.34.4, Teleport v19.0.2, Boundary v0.21.3, Firezone 1.0.5, Nebula v1.12.0 (20 December 2026); NetBird v0.86.1 and Firezone gateway 1.6.7 searched again for timed access (30 December 2026) |
| **Read public pages only** | Cloudflare Access, Twingate, Netmaker, Defguard 2.0, Pangolin, Tailscale's and Teleport's hosted features (28 December 2026) |

Zscaler is left out: its terms restrict publishing comparisons.

## Side by side

"not found" means that we did not find it on the pages or in the code we read, not that it does not exist. "not checked" means that
we did not look.

| | SessionGrant | Tailscale | Teleport | Twingate | Cloudflare Access | Netmaker |
|---|---|---|---|---|---|---|
| Access for a limited time | Per device and service, up to 8 hours | Yes, through device attributes, its API, its Slack bot or partner products [1]. A separate product for privileged access is in beta [13] | Yes, up to 14 days [2] | Yes, up to 7 days [3] | Yes, up to 24 hours with an approver [4] | Yes, time set by the administrator [5] |
| Ask and approve | Yes; nobody can approve their own | In Slack, with its bot, or through partner products [1] | Yes, with several reviewers if wanted [2] | Yes; an automatic mode lets people approve themselves with a reason [3] | Yes [4] | Yes [5] |
| A request nobody answers | Expires after 24 hours | not found | Expires, 1 hour by default [2] | not found | not found | not found |
| Shows that the gateway *confirmed* a revoke | **Yes** | not found (Headscale: no, we ran it) | not found | not found | not found; a revoke can take a while, and it does not limit how long an open SSH, VNC or RDP session lasts [6] | not found |
| Shows the latest moment access can last if the gateway is cut off | **Yes** | not found | not found | not found | not found | not found |
| Open connections are cut on revoke | **Yes**, tested with real TCP | not tested | Yes (source code) | not found | See above [6] | not found |
| Log that shows tampering | Yes, signed chain | not found | not found | not found | not found | not found |
| Own app for people's devices | No, uses the WireGuard app | Yes | Yes | Yes | Yes | Yes |
| Works behind any router without an open port | No | Yes | not checked | Yes | Yes | not checked |
| Standby gateway | No | Yes [9] | not checked | Yes [10] | not checked | not checked |
| Outside security reviews | **None** | Yes [11] | not checked | Yes [12] | not checked | not checked |
| Price of time-limited access | Free, MIT | not checked | Enterprise [2] | not checked | not checked | Enterprise [5] |

The other open products: **Firezone** is the closest in design (a time limit per service, kept on the gateway), but its limit is not
signed and follows the ordinary clock, as far as we read. **Boundary** ends sessions on time and closes their connections, under a
license that is not open source. **OpenZiti**, **NetBird** and **Pomerium** expire logins, not one person's access to one service.
NetBird can also let a temporary device reach single ports; as far as we read, it is removed after being idle, not at a set time.
**Nebula** has certificates that expire, and no way to call one back from a central place. **Defguard** has standby gateways in its
enterprise plan [7]. **Pangolin** logs every access decision [8].

## Where we stand

**Better:** decided and confirmed shown apart; the worst case stated; the time limit signed and counted on a stopwatch that a clock
change does not move; a restore from backup never brings revoked access back; a log whose changes show.

**Equal:** ask and approve, a reason on every access, sign-in through a company account (OIDC), encrypted backups, one program to install.

**Behind:** real blocking on Linux gateways only, no outside security review, no apps, no standby gateway, one server, never used in a real company.

**Not competing on purpose:**

| Left out | Why |
|---|---|
| Recording SSH or database sessions | That is a tool like Teleport, which stands inside the connection. We stand in front of the service and cannot read it |
| Checking the health of people's devices | Needs our own app on every device |
| Connecting any device to any other | That is a mesh network such as Tailscale. We open one door |
| A cloud service that we run | Everything stays on your own machine |

**If a company needs something today, one of the others is the sensible choice.** SessionGrant suits learning, showing the idea, and a
small Linux setup that somebody is ready to look after.

## Sources

1. Tailscale, [Just-in-time access](https://tailscale.com/docs/features/access-control/just-in-time-access.md)
2. Teleport, [Configure Access Requests](https://goteleport.com/docs/identity-governance/access-requests/access-request-configuration.md)
3. Twingate, [JIT Access Requests](https://www.twingate.com/docs/jit-access-requests)
4. Cloudflare, [Temporary authentication](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/temporary-auth)
5. Netmaker, [Just-in-Time Access](https://learn.netmaker.io/features/conditional-access/just-in-time-access.md)
6. Cloudflare, [Session management](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/index.md)
7. Defguard, [2.0 stable](https://buttondown.com/defguard/archive/defguard-20-stable-high-availability-new-ux-more/)
8. Pangolin, [README](https://github.com/fosrl/pangolin)
9. Tailscale, [Set up high availability](https://tailscale.com/docs/how-to/set-up-high-availability)
10. Twingate, [Gateway High Availability](https://www.twingate.com/docs/gateway-high-availability)
11. Tailscale, [Security](https://tailscale.com/security)
12. Twingate, [SOC 2](https://www.twingate.com/blog/announcing-soc2/)
13. Tailscale, [What is Tailscale PAM?](https://tailscale.com/docs/privileged-access-management/what-is-tailscale-pam)

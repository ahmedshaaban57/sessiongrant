# 11. What is missing, and the options

Stating your limits before anyone asks is part of defending a project. This is the whole list, most important first.
**(Suggested)** marks what we would do.

## A. Needed before real work depends on it

- **Not tried between separate computers on a real network.** The closest was virtual machines on one computer
  ([step 37](04-the-story.md)), also with delay, loss and cuts ([step 46](04-the-story.md)).
  - One Linux machine as the gateway, one laptop, and the ready file from **Setup** **(suggested)**.
- **No security review by an outside company.** Claude, which also built it, attacked it from a fresh start ([step 49](04-the-story.md)) and
  found real holes, now closed. It is still no human specialist.
  - A specialist's penetration test **(suggested)**. `SECURITY.md` says how to report a problem.

## B. Limits of the protection

| Limit | What it means | What to do |
|---|---|---|
| Real blocking on Linux only | The gateway must run Linux. People connect from any system that has WireGuard | This is the normal layout |
| The signing key is a file on the server | Whoever controls the server can open any door | Secure the server. If in doubt: `pacp replace-key`. A KMS or HSM is stronger, and not supported |
| The log shows changes but does not prevent them | Deleting the newest entries shows only against a saved Head | Keep the Head line somewhere else from time to time |
| After a permitted sign-in | Someone becomes root on the service, or moves over a cable that avoids the gateway | Secure each server, each on its own network |
| An admin can add a made-up engineer and give them access | It is logged, not blocked | Review the log. Administrators are added on the server only |
| We check the device, not the person | Whoever holds the unlocked laptop can use live access | Short times; retire a lost device |
| The agent proves itself with a token, not a certificate | Whoever has the gateway's file can speak for it | **New gateway file** stops the old one |
| The gateway's probe API has no password | Any program on the gateway machine can ask it | It listens on that machine only and refuses web pages |
| No sign-out at the identity provider | Leaving SessionGrant does not leave the company account | Close the account there too |

**Why no rate limiting?** Tokens are 256 random bits, so guessing is hopeless. People's passwords are at the identity provider,
which limits attempts.

## C. Features left out, and why

| Not there | Why |
|---|---|
| Automatic standby gateway | With two live gateways, a revoke is confirmed only when both answer, and the broken one is the one that cannot. A spare machine by hand is in [the guide](../../how-to-use/en/05-real-use.md) |
| Several servers, Postgres | First somebody must decide who is right when two of them disagree. That is a project of its own |
| Port ranges and whole networks | One grant opens one door. That is the point |
| E-mail or Slack notices | They need an account and a new secret on the server. Problems and requests are shown on the page |
| Session recording | We stand **in front of** the service and cannot see inside. That is the job of a tool like Teleport |
| Checking the health of devices | Needs our own program on every laptop |
| Two people to approve a new person | Would block a small team with two administrators |
| Arabic interface | The guide is in Arabic. The page is in English, like the names of the commands |

## D. Gaps in the project itself

- **macOS was not run on this version.** The program is only built for it.
- **Tests on GitHub start by hand.** The same tests run on a cloud machine before each version.
- **The files are not code-signed**, so Windows warns the first time. A signing certificate costs money.

## Suggested order for whoever continues

1. A real Linux gateway on a real network.
2. An outside security review.
3. An automatic standby gateway.

The first two answer the main question: does it work **outside the lab**? Features added before that bring more places for
mistakes and help nobody.

Next: [12. Competitors](12-competitors.md)

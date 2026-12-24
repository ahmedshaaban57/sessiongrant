# 11. What is missing, and the options

Ordered by importance. **(Suggested)** marks our recommendation.

## A. Needed before anyone relies on it

- **No trial between separate computers on a real network.** We tried it between 4 virtual machines only, all on one computer
  ([step 37](04-the-story.md)).
  - One Linux machine as the gateway and one laptop, using the ready file from **Setup** **(Suggested)**.
  - Two small servers at a cloud provider.
- **No outside security review.**
  - A specialist review or penetration test **(Suggested)**.
  - At least ask the community to review it. `SECURITY.md` says how to report a problem.

## B. Gaps in protection

- **The signing key is a file on the server**, with no way to change it without starting over.
  - A command that rotates it gradually, with gateways accepting old and new for a while **(Suggested)**.
  - A KMS or HSM, which signs without ever releasing the key.
- **Backups are not encrypted or scheduled.**
  - A password on the file **(Suggested)**.
  - Run the command daily with cron or Task Scheduler. That is possible today.
- **Real enforcement is Linux only.**
  - State that the gateway is Linux while people connect from any system **(Suggested)**; that is the natural shape anyway.
  - Build a Windows version with WFP. A large job.
- **The "only through the tunnel" rule starts with the gateway's program.** Between the machine starting and the program starting, and
  before its first ever contact with the server, a server behind the gateway could reach another service with no grant.
  - Write a fixed rule in the machine's own firewall, loaded before the network **(Suggested)**. That is possible today.
  - Let the machine pass traffic between networks only once the gateway's program is running.
- **What happens after a permitted sign-in is out of our control:** becoming root on the server, or moving over a cable that does not
  cross the gateway.
  - Harden each server, and give each its own network behind the gateway **(Suggested)**.
  - Record sessions, so you at least know what happened.
- **Real WireGuard was not tried inside Docker.** As a systemd service it was tried in the 4-machine lab, on Ubuntu 24.04 only.
  - Run the same lab with the gateway inside Docker **(Suggested)**.
- **The agent proves itself with a token.** mTLS would give it a certificate too.
- **An administrator can add an invented engineer and give it access.** It is recorded, not prevented.
  - Require a second administrator's approval for new people **(Suggested)**.
  - Accept people only from the identity provider (OIDC).
- **Gateways and administrators are added only on the server.** For administrators that is on purpose. Gateways could enrol with a
  one-time code.
- **No limit on attempts** (rate limiting) for sign-in and the API.
- **The log is not tamper-evident.** Whoever holds the file can change it.
  - A hash chain, where each row carries the previous row's fingerprint **(Suggested)**.
  - Sending a copy to another log server.
- **The agent's probe API has no password.** It listens on the local machine only and exists for demos. It should be off in
  real use.
- **No sign-out at the identity provider**, and group changes are seen only at the next sign-in.

## C. Missing features

- **TCP and IPv4 only.** No UDP or IPv6.
- **One agent per service**, with no standby (high availability).
- **One controller on SQLite.** Postgres if you need more than one.
- **Waiting requests never expire.**
- **No extending** a grant; a new one is needed.
- **No notifications** (email, Slack) for a new request or access about to end.
- **No two-person approval** for long or sensitive access.
- **Each sync walks through all old grants.** Fine now, slow with many thousands.

## D. Gaps in the project itself

- **Tests on GitHub now run only by hand**, so recent changes were not tested there on Windows and macOS.
  - Run them once before each release **(Suggested)**.
  - Make them automatic again. Standard machines are free for public repos.
- **The release has only a Windows file.** Linux and macOS users must build from source until ready files are uploaded.
- **Files are not code-signed**, so Windows warns the first time. A signing certificate costs money.
- **The Tailscale clock test** was never run, and the optional REA questions are still open.

## E. Where it could grow

- Conditions on the device (posture): is it updated? Is its disk encrypted?
- Session recording for review.
- Repeating access (every Thursday, 9 to 11).
- Ready reports for auditors (PDF or CSV).
- Metrics with Prometheus and Grafana.
- A link to ticket systems, so a request's work-order number is checked.
- An Arabic interface.

## Suggested order

1. A trial on real machines.
2. An outside security review.
3. Encrypted backups and signing key rotation.
4. Adding gateways from the interface.

The first two answer the most important question: does it work **outside the lab**? Adding features such as UDP before that
creates more places to fail without helping anyone.

[Back to the index](../README.md)

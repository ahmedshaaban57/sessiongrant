# Design decisions

The choices behind the program and why they were made. Missing numbers were about how the work was run.

| # | Phase | Decision | Why it is the safer choice |
|---|---|---|---|
| D6 | 2 | Must-have M3 (no admin self-grant) ships without a break-glass override. | An override is a bypass of separation of duties; it can be added later if needed. |
| D7 | 2 | Must-have M5: admin actions from a browser session need a sign-in no older than 15 minutes (flag to change it). Bearer-token scripts are not affected. | Shorter window is the safer default; Teleport and Pomerium use similar re-auth. |
| D9 | 5 | The simple GUI is plain HTML/JS inside the existing embedded console page. No JS framework or CSS library was added. | The brief said no new dependency tonight; it keeps the single-binary build. |
| D12 | 3 | Headscale was not added as an oracle: the server alone gives no data-plane verdict, and its Tailscale client is only available here by building from source (pkgs.tailscale.com is blocked), which is not an official release. wireguard-tools and Nebula were added instead. | Keeps to official binaries only. |
| D13 | GUI | The product name is SessionGrant (the owner's choice, 2026-12-21). The command is still `pacp`. The name is set in `internal/brand/brand.go`. | The short name is quick to type, and scripts and data folders already use it. |
| D14 | GUI | The GitHub workflow runs only when started by hand. The tests run on the working machine. | The owner asked to skip the GitHub tests. The workflow is kept so clean Windows and macOS checks stay one click away. |
| D15 | GUI | The console is separate HTML, CSS and JS files inside the binary, with no framework and a content security policy that allows no inline code. | Still one offline binary, and injected text cannot run as code. |
| D16 | GUI | The console can add and offboard engineers only. Administrators are added on the server with `pacp add-admin`. | An admin who could create admins in the console could approve their own requests. |
| D17 | improvements | The server writes each device's WireGuard file with a placeholder for the private key. The browser fills it in when it made the key. | A server that holds device keys could impersonate every device. |
| D18 | improvements | Restoring a backup closes all access: open grants are revoked, tokens and sessions end, and gateways drop everything they hold. | A backup does not know what was taken away after it was made. Giving access again is easy; noticing that a former employee is back in is not. |
| D19 | improvements | The signing key moved from the database to its own file. A start without the file stops, and never makes a new key. | A copied database no longer gives away the power to sign grants. A new key would be refused by every gateway, so making one quietly would hide the problem. |
| D20 | publishing | The license is MIT. | The owner's choice, 2026-12-22. Every library built in allows it. |
| D22 | enforcement | A service behind the gateway is reachable only through the tunnel. The gateway takes the list of services from the signed snapshot, and a restarted agent takes over the list already in the kernel, or after a reboot the copy it saved on disk. | Before, a compromised host behind the gateway could reach another service with no grant. Starting with an empty list would reopen that whenever the controller is unreachable. |
| D23 | v0.5.0 | Each gateway gets its own file with its own token. `seed.json` stays for the demo and for the gateway that `init` makes. | A stolen gateway file exposes one gateway, not every secret. |
| D24 | v0.5.0 | The activity log is a chain of hashes signed with the existing signing key, not a second key and not a remote log. | One secret to protect. Its limits (whoever holds the key, a cut tail) are stated in docs/SIGNING_KEY.md. |
| D25 | v0.5.0 | Backups are encrypted with the `age` library. | A known format that other software can open; nothing of our own design. |
| D26 | v0.5.0 | Replacing the signing key closes all access, with no period in which both keys work. | The key is replaced when it may be stolen; a period with both would keep the thief's key useful. |
| D27 | v0.5.0 | A pending request ends after 24 hours. | An old request approved by mistake opens a door nobody needs any more. |
| D28 | v0.5.0 | Left out: UDP and IPv6, a standby gateway, Postgres, notifications, session recording, device health checks, rate limiting, an Arabic interface. | Each belongs to a different product or needs its own round of real tests; the reasons are in docs/how-we-make (chapter 11). |
| D29 | after v0.5.0 | A real gateway in Docker uses the host's network and only `NET_ADMIN`; WireGuard stays on the host. | The rules must be in the kernel that forwards the traffic. A container network of its own would hide it from them. |
| D30 | v0.6.0 | UDP and IPv6 services, which D28 left out. Four pairs of kernel sets instead of one set with the protocol in the key. | A plant or an office has DNS, SNMP and IPv6. The TCP and IPv4 rules stay as they were, so an upgraded gateway can read what the old one left. |
| D31 | v0.6.0 | A device's IPv6 tunnel address is computed from its IPv4 one. | Nothing new to assign, sign or reuse by mistake. |
| D32 | v0.6.0 | Services and gateways are removed, not edited. | A grant is signed for one address and confirmed by one gateway. An edit would leave open access at the old address that no page shows. |
| D33 | v0.6.0 | Still no automatic standby gateway; a spare by hand is documented and tested. | Two live gateways for one service means that a revoke is confirmed only when both answer, and the broken one is the one that cannot. The honest "Revoke pending" would then be the normal state. |
| D34 | v0.6.1 | The WireGuard test network is its own test program (`tests/lab`), not a `pacp` command. | It brought a second network stack into the Linux program: 3.1 MB that no user runs. |
| D35 | v0.6.1 | The console's fixed files are compressed; answers with people's data are not. | The size of a compressed answer can give away a secret in it (the BREACH attack). |
| D36 | v0.6.1 | The server keeps writing each gateway contact to disk, every 2 seconds. | The stated worst case is counted from the last contact. After a restart an older time would state an end that is too early. |


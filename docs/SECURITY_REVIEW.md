# Security review, 29 December 2026

Claude, the AI that also built this project, attacked it from a fresh start: first only the public v0.5.0 code and a running copy,
then a comparison with the earlier security tests, then the new code for v0.6.0. **This is not an independent audit.** No outside person
or company has reviewed SessionGrant.

A problem is listed as found only after an attack on an isolated copy worked. Each fix has a test that fails without it. Everything in
the first table affects v0.5.0 and is fixed in v0.6.0.

## Found and fixed

| # | Serious | Problem | Who could use it | Test |
|---|---|---|---|---|
| 1 | High | A service could open connections to a device, from its own port, while that device had access to it | Somebody who broke into a service | `TestServiceCannotConnectBackToTheDevice`, `TestServiceCannotSendFirstOverUDP` |
| 2 | High | An offboarded person could sign in again through company sign-in | A former employee whose company account still works | `TestOffboardedPersonCannotSignInAgain` |
| 3 | High | A stolen gateway file could stop the activity log from opening for good (impossible times), use up all report numbers, or fill it with huge texts | Somebody who took over a gateway | `TestStolenGatewayFileCannotPoisonTheLog` |
| 4 | Medium | One person could have two accounts by letter case in the e-mail address, and approve their own request | An administrator | `TestOneAdministratorIsNotTwoPeople` |
| 5 | Medium | A grant given at the moment a device was retired stayed open | Chance, or the thief of a device with an administrator's help | `TestRetiringADeviceLeavesNoAccess` |
| 6 | Medium | With every signature deleted, the edited log was signed again and `audit-verify` said nothing | Somebody who can write to the server's disk | `TestWipedAuditChainIsNoticed`, `TestAuditVerifyTellsAboutASecondSigning` |
| 7 | Medium | Failed sign-ins filled the database and the log | Anybody who can reach the server, with company sign-in on | `TestStrangerCannotFillTheDatabase` |
| 8 | Medium | Somebody removed from every allowed group kept their open sessions when the next sign-in was refused | A person who lost their role | `TestRefusedSignInEndsOpenSessions` |
| 9 | Low | Reasons could hold control characters that rewrite an administrator's terminal | Any engineer | `TestReasonsHoldNoControlCharacters` |
| 10 | Low | One person could leave any number of requests waiting (now 20) | Any engineer | `TestRequestsWaitingAreLimited` |

Also changed: a wrong gateway token costs one small query instead of reading every gateway; request headers are limited to 64 KB;
answers are never cached; the program warns when it listens to other computers without HTTPS. One ordinary bug turned up: a request whose
reason was almost at the length limit could not be approved.

## After upgrading

- With company sign-in: offboard people who left **before** the upgrade once more. The mark that keeps them out did not exist then.
- `audit-verify` names the day an older log was signed for the first time. That is expected if it is the day you upgraded to v0.5.0 or newer.

## Tried, and it held

- Forged, replayed and expired grants and snapshots; another gateway's reports; clock changes.
- Script in names and reasons, requests from another site, stolen or fixed sign-in codes, database injection, formulas in the CSV file.
- Packets to a guarded service from the ordinary network in 11 shapes: big and tiny fragments in any order, IPv4 options, IPv6 hop-by-hop and
  destination options, over TCP and UDP (`TestGuardSeesThroughDisguisedPackets`, on a virtual machine with its own kernel).
- Device to device, a borrowed tunnel address, an answer from a service that nobody asked for.
- Every dependency and the Go version against the Go vulnerability database of mid December 2026 (`govulncheck`): nothing known.

## Not fixed: know these before you rely on it

- **Administrators are trusted.** One can add an invented engineer, or make a new token for a real one and act as them. The log shows it.
- **The shared administrator token** of the demo data can act as any administrator, so it defeats two-person approval. `pacp init` does not
  make one; with demo data use `-disable-admin-token`.
- **Whoever controls the server machine** controls everything: it holds the signing key. Only a head of the log saved elsewhere shows what they changed.
- **Whoever controls a gateway machine** can open what is behind it and confirm removals that did not happen.
- **The guard knows addresses, not machines.** If a service also answers on another address, such as an IPv6 one, add that too or close it.
- **`pacp up` hands the sign-in token to the browser** on its command line, where other people signed in to the same computer may see it.
- **Sign-in through the company does not end personal tokens.** Offboarding ends both.
- The Docker demo lets the gateway container read the server's data, and its base images are not pinned by digest.
- Written down but not tried: attacks by timing, and a flood of traffic large enough to stop the server.

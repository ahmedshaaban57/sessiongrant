# 6. Technologies and tools: what, where, why

First what is inside the program, then what helped build it.

## Inside the program

### Go (the language)

- **What:** a language from Google, popular for network software (Docker, Kubernetes and Tailscale use it).
- **Where:** the whole program.
- **Why:** it produces one file that runs with nothing to install, builds for Windows and macOS from Linux, has good
  WireGuard and nftables libraries, and ships cryptography in its standard library.
- **Alternatives:** Rust (safer with memory, harder), Python (easier, but slower and awkward to ship as one file).

### SQLite through `modernc.org/sqlite`

- **Where:** `internal/store`.
- **Why:** no database server to install. This version is written entirely in Go, which keeps Windows and macOS builds easy.
- **Alternative:** PostgreSQL. Better for several controllers, but needs installing and running.

### WireGuard: `wireguard-go` and `wgctrl`

- **What:** `wireguard-go` is WireGuard as an ordinary program. `wgctrl` controls any WireGuard: add a peer, remove one.
- **Where:** `wgctrl` in `internal/enforce`; `wireguard-go` in the lab, `internal/wglab`.
- **Why:** small, well-reviewed code, and devices are identified by a key, which is exactly what we need.
- **Alternatives:** OpenVPN or IPsec. Older, with more to configure.

### nftables through `google/nftables`

- **Where:** `internal/enforce/wireguard_linux.go`.
- **Why:** we needed two specific things: a set of combined entries (device + service + port), and a **timeout on each
  entry**. The timeout closes the door if our program dies.
- **Alternatives:** the older iptables (no per-entry timeout without ipset), or eBPF (stronger, far more complex).

### Ed25519 from Go's standard library

- **Where:** `internal/policy`, signing grants and snapshots.
- **Why:** fast, small keys, and no settings to get wrong. We did not invent any cryptography.
- **Alternatives:** RSA (larger), or HMAC. HMAC uses one shared key, so any agent could forge grants. With signatures an
  agent holds only the public key: it can check but not sign.

### OIDC: `go-oidc` and `golang.org/x/oauth2`

- **Where:** `internal/oidcauth`.
- **Why:** checking an ID token has many details, and a mistake is a security hole.
- **Alternative:** our own accounts and passwords, which means being responsible for storing, resetting and losing them.

### Backup encryption: `filippo.io/age`

- **What:** an open library and program for encrypting files, by a former lead of Go's cryptography.
- **Where:** `cmd/pacp/backup.go`.
- **Why:** we do not invent cryptography. The ordinary `age` program can open the file even without SessionGrant.
- **Alternative:** a zip password. The old kind is weak, and Go's library does not support the strong one.

### netlink and gVisor

- **What:** `vishvananda/netlink` sets up network cards. **gVisor** contains a full TCP/IP stack in a program.
- **Where:** the lab only. Each lab "laptop" has its own network inside one machine.

### Plain HTML and JavaScript for the interface

- **Where:** `internal/httpapi/console`: HTML for structure, CSS for colours and layout, JavaScript for behaviour, and an SVG
  icon. All are embedded in the program.
- **Why:** the program stays one file, with no pile of npm packages.
- **Alternative:** React or Vue. Comfortable for large interfaces, but they add build steps and many libraries.

### Dependencies and licenses

29 libraries end up in the program, mostly ones used by the libraries above. All are MIT, BSD or Apache-2.0; the full
texts are in `THIRD_PARTY_LICENSES.txt`. None forces us to publish our code. The project's own license is **MIT**.

## Running and shipping

| Tool | What | Where |
|---|---|---|
| **Make** | Shortcuts such as `make test` | `Makefile` |
| **Docker, Compose** | The program in containers | `Dockerfile`, `docker-compose.yml` |
| **systemd** | Background services on Linux | `packaging/systemd` |
| **Batch file** | One click on Windows | `START_PACP.bat` |
| **GitHub** | Code, PRs, releases | the repository |
| **GitHub Actions** | Automatic tests | `.github/workflows/ci.yml` |

## For testing only

| Tool | Used for |
|---|---|
| **Dex v2.46.1** | A real identity provider to test sign-in |
| **`nft`** | Reading the kernel's rules from outside our program |
| **`wg`** (wireguard-tools) | Reading the peer table from outside our program |
| **`nebula-cert`** (Nebula v1.12.0) | A second opinion: does it also reject an expired or forged credential? |
| **Playwright + Chrome** | A scripted browser, to test the interface and take screenshots |
| **`go test`, `-race`, fuzzing** | Go's own testing tools |
| **`unshare`** | Creating an isolated network namespace |
| **`age`** | Opening the encrypted backup without our program |
| **Wine** | Running the Windows file on Linux |
| **QEMU** | The four machines of the break-out lab |
| **`govulncheck`** | Looking for known security problems in the libraries. Result: none |

## For understanding competitors

- **REA**, for reverse engineering: [chapter 7](07-rea.md).
- **Headscale v0.29.8**, **Tailscale v1.106.5** and **Nebula v1.12.0**, which we actually ran.
- The **source code** of the other open tools and the **documentation** of the closed ones.

## The part AI played, plainly

If someone asks, the honest answer is the best one, and it is in the Git history anyway: most commits carry
`Co-Authored-By: Claude`.

**Claude did:** most of the code, tests and documentation; running REA and the experiments; the competitor research; and
many detailed decisions (recorded in `docs/DECISIONS.md`).

**The owner did:** defined the problem and the acceptance test; required REA and real evidence; set phases and priorities;
approved plans and merges; set rules such as "copy no code" and "respect closed tools' terms"; and tried the program on
Windows.

**How can AI-written code be trusted?** Not because it was written. That is why there are independent oracles, mutation
checks, and a report that publishes failures. What is still missing is a security review by someone outside the project.

Next: [7. How REA was used](07-rea.md)

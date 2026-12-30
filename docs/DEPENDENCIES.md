# Dependencies and their licenses

Full license texts of everything built into the programs: [THIRD_PARTY_LICENSES.txt](../THIRD_PARTY_LICENSES.txt),
made by `scripts/third_party_licenses.py`. Run it again whenever `go.mod` changes.

Build graph of `./...`: union of `GOOS=linux`, `windows` and `darwin` of
`go list -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{end}}' ./...`, de-duplicated, excluding pacp itself
(29 modules). Adding `-test` changed nothing. Licenses were read from the `LICENSE*` files in the Go
module cache and identified by their text. The Go standard library (BSD-3-Clause, The Go Authors)
is not listed. Every module in the build graph is under a permissive license (MIT, BSD, Apache-2.0).

"Platforms" is where the module is in the build graph; Linux-only modules are compiled out of the
Windows and macOS builds.

| Module | Version | SPDX license | go.mod | Platforms | Used by |
|---|---|---|---|---|---|
| `filippo.io/age` | `v1.4.0` | BSD-3-Clause | direct | linux, windows, darwin | `cmd/pacp`: encrypted backups (age format, scrypt passphrase) |
| `filippo.io/hpke` | `v0.4.0` | BSD-3-Clause | indirect | linux, windows, darwin | via `filippo.io/age` |
| `github.com/coreos/go-oidc/v3` | `v3.22.0` | Apache-2.0 | direct | linux, windows, darwin | `internal/oidcauth`: OIDC discovery and ID-token verification (SSO sign-in). Ships a NOTICE file (CoreOS). |
| `github.com/dustin/go-humanize` | `v1.1.0` | MIT | indirect | linux, windows, darwin | via `modernc.org/sqlite` (byte-size formatting in the driver) |
| `github.com/go-jose/go-jose/v4` | `v4.1.9` | Apache-2.0 | indirect | linux, windows, darwin | via `go-oidc` (JWT/JWS verification) |
| `github.com/google/btree` | `v1.1.3` | Apache-2.0 | indirect | linux | via `gvisor.dev/gvisor` (WireGuard userspace netstack in `internal/wglab`) |
| `github.com/google/nftables` | `v0.3.0` | Apache-2.0 | direct | linux | `internal/enforce`: kernel nftables rules (Linux enforcement backend) |
| `github.com/google/uuid` | `v1.6.0` | BSD-3-Clause | indirect | linux, darwin | via `modernc.org/sqlite` |
| `github.com/mattn/go-isatty` | `v0.0.24` | MIT | indirect | windows, darwin | via `modernc.org/sqlite` |
| `github.com/mdlayher/genetlink` | `v1.4.0` | MIT | indirect | linux | via `github.com/google/nftables` / `wgctrl` (netlink) |
| `github.com/mdlayher/netlink` | `v1.11.2` | MIT | indirect | linux | via `github.com/google/nftables` / `wgctrl` (netlink) |
| `github.com/mdlayher/socket` | `v0.8.0` | MIT | indirect | linux | via `github.com/mdlayher/netlink` |
| `github.com/ncruces/go-strftime` | `v1.3.0` | MIT | indirect | windows, darwin | via `modernc.org/sqlite` |
| `github.com/remyoudompheng/bigfft` | `v0.0.0-20230129092748-24d4a6f8daec` | BSD-3-Clause | indirect | linux, windows, darwin | via `modernc.org/sqlite` (math/big helpers) |
| `github.com/vishvananda/netlink` | `v1.3.1` | Apache-2.0 | direct | linux | `internal/wglab`: interface, address and route setup in the WireGuard lab (`tests/lab`, tests only, Linux only) |
| `github.com/vishvananda/netns` | `v0.0.5` | Apache-2.0 | indirect | linux | via `github.com/vishvananda/netlink` (network namespaces) |
| `golang.org/x/crypto` | `v0.62.0` | BSD-3-Clause | indirect | linux, windows, darwin | via `wireguard-go` (ChaCha20-Poly1305, Curve25519, BLAKE2s) and `wgctrl` |
| `golang.org/x/net` | `v0.65.0` | BSD-3-Clause | indirect | linux | via `wireguard-go` (conn/ipv4/ipv6) and gvisor |
| `golang.org/x/oauth2` | `v0.38.0` | BSD-3-Clause | direct | linux, windows, darwin | `internal/oidcauth`: OAuth2 authorization-code exchange |
| `golang.org/x/sync` | `v0.25.0` | BSD-3-Clause | indirect | linux | via `github.com/google/nftables` and `wireguard-go` |
| `golang.org/x/sys` | `v0.51.0` | BSD-3-Clause | direct | linux, windows, darwin | `internal/enforce` (`unix` syscalls); also pulled in by most other modules |
| `golang.org/x/time` | `v0.16.0` | BSD-3-Clause | indirect | linux | via `wireguard-go` (rate limiter) |
| `golang.zx2c4.com/wireguard` | `v0.0.0-20261024220952-b3bc704ef0ee` | MIT | direct | linux | `internal/wglab`: in-process WireGuard device and netstack for the lab/live-wg demo (tests only, Linux only) |
| `golang.zx2c4.com/wireguard/wgctrl` | `v0.0.0-20241231184526-a9ab2273dd10` | MIT | direct | linux, windows, darwin | `internal/enforce`, `internal/agent`, `internal/controller`, `internal/demo`: WireGuard key/peer types (`wgtypes`) on all platforms; peer configuration on Linux |
| `gvisor.dev/gvisor` | `v0.0.0-20250503011706-39ed1f5ac29c` | Apache-2.0 | indirect | linux | via `wireguard-go` netstack (userspace TCP/IP in `internal/wglab`; tests only) |
| `modernc.org/libc` | `v1.80.1` | BSD-3-Clause | indirect | linux, windows, darwin | via `modernc.org/sqlite` (transpiled C libc; its LICENSE-3RD-PARTY.md also carries musl and other upstream notices) |
| `modernc.org/mathutil` | `v1.7.1` | BSD-3-Clause | indirect | linux, windows, darwin | via `modernc.org/sqlite` |
| `modernc.org/memory` | `v1.12.1` | BSD-3-Clause | indirect | linux, windows, darwin | via `modernc.org/libc` (also ships LICENSE-GO and LICENSE-MMAP-GO, BSD-3/BSD-2 texts for derived code) |
| `modernc.org/sqlite` | `v1.64.0` | BSD-3-Clause | direct | linux, windows, darwin | `internal/store`, `internal/controller`: controller database (pure-Go SQLite). Its LICENSE-SQLITE says SQLite itself is public domain; LICENSE-SQLITE_VEC is MIT (sqlite-vec) |

### In `go.sum` but not in the build graph ("test/tooling only")

These appear in `go.sum` only through the module graph (dependencies of dependencies, mostly the
code generators and test helpers of `modernc.org/sqlite`, `wireguard-go` and `nftables`). No
package of pacp, nor of its tests on any of the three platforms, imports them, so they are not in
any pacp binary. Licenses read from the source archives (downloaded for this check).

| Module | Version | SPDX license |
|---|---|---|
| `github.com/google/go-cmp` | `v0.7.0` | BSD-3-Clause |
| `github.com/google/pprof` | `v0.0.0-20261016150608-1facf8f91b50` | Apache-2.0 |
| `github.com/hashicorp/golang-lru/v2` | `v2.0.7` | MPL-2.0 |
| `github.com/mikioh/ipaddr` | `v0.0.0-20190404000644-d465c8ab6721` | BSD-2-Clause |
| `golang.org/x/mod` | `v0.42.0` | BSD-3-Clause |
| `golang.org/x/tools` | `v0.52.0` | BSD-3-Clause |
| `golang.zx2c4.com/wintun` | `v0.0.0-20230126152724-0fa3db229ce2` | MIT |
| `modernc.org/cc/v4` | `v4.30.6-0.20261101114202-1b9d1a076f6b` | BSD-3-Clause |
| `modernc.org/ccgo/v4` | `v4.38.1` | BSD-3-Clause |
| `modernc.org/fileutil` | `v1.4.0` | BSD-3-Clause |
| `modernc.org/gc/v2` | `v2.6.5` | BSD-3-Clause (plus a copy of the Go BSD-3-Clause text) |
| `modernc.org/gc/v3` | `v3.2.0` | BSD-3-Clause (plus a copy of the Go BSD-3-Clause text) |
| `modernc.org/goabi0` | `v0.2.0` | BSD-3-Clause |
| `modernc.org/opt` | `v0.2.0` | BSD-3-Clause |
| `modernc.org/sortutil` | `v1.2.1` | BSD-3-Clause |
| `modernc.org/strutil` | `v1.2.1` | BSD-3-Clause |
| `modernc.org/token` | `v1.1.0` | BSD-3-Clause |

Note `github.com/hashicorp/golang-lru/v2` is MPL-2.0 (weak copyleft); it is not in the build graph, so it is not linked into pacp.

`github.com/google/go-cmp` and `golang.zx2c4.com/wintun` are also listed in `go.mod` as indirect
requirements even though they are not in the build graph.

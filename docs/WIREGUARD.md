# WireGuard enforcement backend

`enforce.WireGuard` (`internal/enforce/wireguard_linux.go`) is the real data
plane behind the same `enforce.Backend` interface the simulator implements.

## How a grant becomes packets

| Step | Mechanism |
|---|---|
| Device identity | Device's WireGuard public key → tunnel IPv4 **assigned by the controller** and signed into each grant (`device_tunnel_ip`). Never reused (finding A). WireGuard drops any packet from a peer whose source address is outside that peer's AllowedIPs, so a tunnel source address identifies the key. |
| `Apply` | `wgctrl` adds/updates the peer with AllowedIPs = its /32, then adds the element `tunnel-ip . service-ip . service-port` to the nftables set `inet pacp grants`, **with the grant's remaining time as the kernel timeout**. |
| Filtering | Chains on the `input` and `forward` hooks: `iifname <wg> ip saddr . ip daddr . tcp dport @grants accept`, then `iifname <wg> drop`. There is no `ct state established accept`, so every packet, including packets on open connections, must match a live element. |
| `Remove` | Deletes the element; removes the peer when no remaining rule needs it. |
| `Allowed` | Reads the kernel set and the device's peer list back (`Installed()` exposes it on the agent's `/status`). It does not rely on the backend's own bookkeeping. |
| Agent restart | `NewWireGuard` deletes and recreates the table (closed until the next sync reinstalls the snapshot). |
| Agent death | Elements keep their kernel timeouts, so access still ends at the grant's deadline with no agent process running (W3). |

Strict mode is now enforced on the data plane as well: once a strict grant has
gone without controller contact for `max_offline`, the agent removes its rule
(`Remove`), and it applies it again with the remaining TTL after a good sync.
The simulator gets the same calls, so the unit test checks this too.

## A ready WireGuard file for each device

An administrator types the gateway's public key (`wg show wg0 public-key`) and its address (`vpn.example.com:51820`) in
**Setup** once. The console then gives a WireGuard file for every device:

```ini
[Interface]
PrivateKey = ...            # filled in only inside the browser
Address = 100.64.0.4/32     # assigned by the controller, never reused

[Peer]
PublicKey = ...             # the gateway
Endpoint = vpn.example.com:51820
AllowedIPs = 10.20.0.15/32, 10.20.0.30/32   # only the services, so other traffic is not touched
PersistentKeepalive = 25
```

- **The private key never reaches the server.** If the browser made the key pair, the browser also puts the private key
  into the downloaded file. Otherwise the file has a placeholder, and the person replaces it on the device. A server that
  made or kept these keys could impersonate every device, and so could anyone who copied its database.
- **The downloaded file is a secret.** Whoever has it can act as that device. Move it to the device and delete other
  copies. If it leaks, retire the device and add it again.
- **The gateway's key is typed in, not reported by the agent.** Otherwise a stolen agent token could send every device to
  a false gateway.
- **The file opens nothing.** Without a live grant, the gateway drops the traffic. After a new service is added, use a
  new file, because the service's address must be in `AllowedIPs`.

`make live-wg` (W0b) builds a new client from this file and sends real traffic: blocked, then connected after a grant,
then blocked after the revoke.

## Test fixture (`internal/wglab`, `pacp wglab`)

This runs inside a throwaway network and mount namespace (`unshare -n -m`, with
a private tmpfs on `/run` for the WireGuard UAPI socket). Nothing outside the
namespace changes.

- Gateway: wireguard-go on a kernel TUN interface `pacpwg0` (100.64.0.1/24)
  with a UAPI socket, so the agent drives it through wgctrl exactly as it would
  a kernel WireGuard device. The container kernel has no WireGuard module
  (`CONFIG_WIREGUARD is not set`), which is why the gateway is userspace.
  Decrypted packets still go through the kernel's netfilter hooks.
- Services: TCP echo servers on 10.20.0.15:443 (historian) and 10.20.0.30:8443
  (scada), with those addresses on the namespace's loopback.
- Clients: one wireguard-go device per seeded engineer device, each with its
  own gVisor TCP/IP stack. They send encrypted UDP to the gateway.

## Evidence

- `go test ./internal/enforce`: 3 tests run in a namespace. Granted laptop
  connects; scada (same peer, no element) and the phone are blocked; an open
  connection is cut on `Remove`; the kernel timeout ends access with no agent
  action; two grants sharing one element; refusal of non-IP service addresses
  and of devices with no tunnel address.
- **Mutation check:** without the `iifname pacpwg0 drop` rule, the test fails at
  "laptop must not reach scada" and at "kernel timeout must end access". That
  shows the kernel firewall is what blocks, not a missing peer.
- `scripts/live-wg-demo.sh` (`make live-wg`, 63 checks): real controller,
  agent and lab processes. Run it with `make live-wg`; it prints PASS/FAIL per check.
- REA `inspect_go_binary` on the built `bin/pacp`
  (raw output kept in the private development repository) lists the linked versions:
  wireguard-go v0.0.0-20261024220952-b3bc704ef0ee, nftables v0.3.0, gVisor
  v0.0.0-20250503011706-39ed1f5ac29c, netlink v1.3.0 (the go.mod pin; an
  earlier note said v1.3.1), and go1.26.0.

## Observed behaviour worth knowing

- **Reconnect delay, measured and fixed (20:10Z):** after a peer is removed
  and re-added, the client keeps using its old session until wireguard-go's
  new-handshake timer fires: 15.0 s in 3/3 trials.
  REA `inspect_with_objdump` of `(*Peer).timersDataSent` shows the constant
  `0x37e11d600` ns = 15 s plus random jitter. Keeping the peer reconnects in
  1 ms. So local expiry and strict suspension now **park** the peer (kept,
  AllowedIPs cleared, so WireGuard itself drops its packets) for
  `PeerLinger` (10 min), then remove it. Revocation and retirement remove it at
  once. Live W4: resume after the partition connected in 1 ms.
  Trade-off: a parked device can still complete handshakes (no data passes)
  until the linger ends.
- **Agent restart adopts leftover peers** and parks them. Before this, peers
  from a previous agent process kept their AllowedIPs forever (the fresh
  nftables table still dropped their traffic).
- **Bug found and fixed:** a restarted agent numbered its reports from 1 again,
  and the controller dropped them as re-deliveries (primary key
  `(agent_id, seq)`), so revocations after an agent restart stayed
  `REVOCATION PENDING` forever. Snapshots now carry `last_report_seq`, and a
  restarted agent renumbers after it on first contact.
  `TestRestartedAgentReportsAreNotDroppedAsDuplicates` fails if the fix is
  removed.
- **Gap closed (09:58Z):** a grant that expires while the agent process is
  dead is stopped by the kernel. The controller now lists such grants in
  `Snapshot.Ended`; the restarted agent checks the kernel set and what the
  old table held when it started, and reports `end_verified`. Live W3 shows
  `EXPIRED (agent confirmed after restart: not in data plane)` with "it was
  already gone from the kernel when this agent started".

## Not done

- IPv6, UDP services, and service CIDRs (only IPv4 TCP host:port).
- The kernel WireGuard module was used in one test, between four virtual
  machines (2026-12-23). The suites above use wireguard-go; the code path is the
  same wgctrl API.
- The set of fronted services (`fronted`: traffic to them that did not arrive on
  the tunnel is dropped) is carried over when the agent restarts, and saved to
  `pacp-fronted.json` for a reboot. The agent installs it when it starts, so
  there is no guard between boot and agent start, before the first ever sync, or
  after a reboot if that file could not be written (the agent reports that).
- Runtime Tailscale wall-clock-step test: blocked here. Stepping
  CLOCK_REALTIME needs the container's system clock, which is shared and
  outside the project. Linux time namespaces cannot offset CLOCK_REALTIME, and
  libfaketime does not intercept Go binaries.

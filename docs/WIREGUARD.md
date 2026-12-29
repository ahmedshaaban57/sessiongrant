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
| Other kinds of service | Four pairs of sets, one per kind: `grants`/`fronted` (TCP, IPv4), `_udp`, `6` and `6_udp`. Each has its own guard rule and grant rule in every chain. |
| The way back | Packets leaving through the WireGuard interface must be `ct state established,related` (`forward` and `output`). Without it, a service that was broken into could connect to the device from its own port, because the device's answers match the grant. |
| Agent restart | `NewWireGuard` deletes and recreates the table (closed until the next sync reinstalls the snapshot). |
| Agent death | Elements keep their kernel timeouts, so access still ends at the grant's deadline with no agent process running (W3). |

## The guard: fronted services only through the tunnel

The signed snapshot lists the services this gateway stands in front of. Their addresses are in the nftables set `fronted`, and traffic to
them that did not arrive on the WireGuard interface is dropped, on the `forward` hook and on `input` (a service on the gateway machine
itself). The list is taken over when the agent restarts and saved in `pacp-fronted.json` for a reboot. `pacp guard`, run by
`pacp-guard.service` before the network starts, installs the block from that file at boot.

On every sync the agent compares the table with what it should be (`Verify`). If another program flushed or changed it, for example a
firewall manager that reloads its rules, the agent puts it back and reports a problem, which the console shows.

Strict mode is now enforced on the data plane as well: once a strict grant has
gone without controller contact for `max_offline`, the agent removes its rule
(`Remove`), and it applies it again with the remaining TTL after a good sync.
The simulator gets the same calls, so the unit test checks this too.

## UDP and IPv6 services

A service address is `10.20.0.15:443` (TCP), `10.20.0.15:53/udp`, `[fd00:20::15]:443` or `[fd00:20::15]:53/udp`.

- **A device's IPv6 tunnel address follows from its IPv4 one**: the same 32 bits at the end of `fd53:6772:616e:7400::/96`, so 100.64.0.2 is also
  `fd53:6772:616e:7400::6440:2`. The IPv4 address is signed into the grant and never reused, so the same holds for the IPv6 one.
- **The gateway needs three things for IPv6 services**: the address `fd53:6772:616e:7400::6440:1/96` on its WireGuard interface (next to
  `100.64.0.1/24`), `net.ipv6.conf.all.forwarding=1`, and services whose IPv6 route to `fd53:6772:616e:7400::/96` goes through it.
- **Devices need a new WireGuard file** after the first IPv6 service, because their own IPv6 address is in it.
- **UDP has no "open connection"**, but every packet is checked, so a conversation ends with the grant all the same.
- **A guarded UDP service that is also a client** and always sends from its own port (some NTP servers do) gets no answers through the
  gateway, because those answers look like traffic to the service.
- **Update every gateway before adding the first UDP or IPv6 service.** An older gateway refuses such an address and reports a problem.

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

- Port ranges and whole networks as one service.
- The kernel WireGuard module was used between virtual machines: the break-out lab, and a gateway in
  Docker on a bad network (last on 2026-12-29). The suites above use wireguard-go; the code path is the
  same wgctrl API.
- Without the `pacp-guard` service, the block on fronted services starts with the agent, so it is missing between boot and agent start. In
  any setup it is missing before the first ever sync, and after a reboot if `pacp-fronted.json` could not be written (the agent reports
  that).
- Between another program's change to the rules and the next sync (2 s), the change is in force.
- Userspace WireGuard (`wireguard-go`) lets only root use its control socket, so the agent must then run as root. With kernel WireGuard
  the unprivileged service user is enough.
- Runtime Tailscale wall-clock-step test: blocked here. Stepping
  CLOCK_REALTIME needs the container's system clock, which is shared and
  outside the project. Linux time namespaces cannot offset CLOCK_REALTIME, and
  libfaketime does not intercept Go binaries.

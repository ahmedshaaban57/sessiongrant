# 5. Real use on Linux

This page is for people comfortable with a terminal. To learn or to demonstrate, the earlier pages are enough.

**First:** this is a well-tested prototype with no outside security review. Do not put it in front of anything important. What
is missing is in [the list](../../how-we-made-it/en/11-whats-missing.md).

## See real blocking without touching your network

```bash
sudo make live-wg
```

It builds an isolated virtual network (a network namespace) with a gateway, devices and services, and tries real TCP connections
through WireGuard. It takes a few minutes and prints PASS or FAIL for each of 63 checks (62 without `wg-quick`). Then the network
disappears. It needs Linux, root, `/dev/net/tun` and nftables in the kernel.

## Run each part by itself

The last two commands each need their own terminal:

```bash
go build -o bin/pacp ./cmd/pacp
bin/pacp seed
bin/pacp serve
bin/pacp agent
```

`seed` creates the database and sample data once. `serve` is the control plane, on `http://127.0.0.1:8080`. `agent` is the
gateway, simulated. For real blocking, WireGuard must already be set up on the machine:

```bash
sudo bin/pacp agent -backend wireguard -wg-iface wg0
```

Details: [WIREGUARD.md](../../WIREGUARD.md).

### How to connect the servers

- Give each protected server its own network, with the gateway as the only way in.
- The gateway drops anything going to a protected service that did not come from the tunnel. A server that reaches a protected service
  through the gateway today will be cut off.
- The program controls who **reaches** a server. What happens after sign-in, such as someone using a mistake to become root, is up to
  that server, so harden it.
- Have the gateway's program start with the machine. The protection in the second point starts with it, even if the main server is
  unreachable. Only the very first time does it need to reach the server first.
- `v0.4.0-rc3` and earlier: after the whole machine restarts, that protection returns after the first contact with the server, so
  check that it has reached it.

## Keep it running in the background

`docker compose up -d`, or `sudo packaging/systemd/install.sh` for systemd services. Both run the simulated gateway. Real
WireGuard was tested as a systemd service on Ubuntu 24.04; the steps are in the
[systemd README](../../../packaging/systemd/README.md). Inside Docker it is **untested**.

## Company sign-in (SSO)

People can sign in through an OIDC provider instead of tokens. Only Dex has been tested. Steps: [OIDC.md](../../OIDC.md).

## Backup and restore

These also work on Windows, with `pacp.exe` in place of `pacp`. Make a backup while the program runs:

```bash
pacp backup -dir pacp-data -out pacp-backup.zip
```

The file holds every key and is not encrypted. Keep it somewhere safe on another computer. To restore, stop the old server, then:

```bash
pacp restore -from pacp-backup.zip -dir restored-data
pacp up -dir restored-data
```

**After a restore nobody has access and every token stops.** That is on purpose. If the backup is from Monday and someone lost
access on Tuesday, the backup does not know, and would have let them back in. The command prints a new administrator token. Then:

1. In **Setup**, look for people who left or devices that were stolen and are listed again. Offboard or retire them again.
2. Add again whatever was added after the backup.
3. Give each engineer a **New token**.
4. Give access again to those who still need it.

## The signing key file

The folder holds `pacp.db.signing-key`, the seal that signs all access. **Without it the server does not start**, and whoever
takes it can forge access. A backup includes it. A folder from an older version is upgraded on its first start; after that the
older version cannot open it, so copy it first if you may go back.

Next: [6. If something goes wrong](06-problems.md)

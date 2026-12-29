# 5. Real use on Linux

This page is for people comfortable with a terminal. To learn or to demonstrate, the earlier pages are enough.

**First:** this is a well-tested prototype with no outside security review. Do not put it in front of anything important. What
is missing is in [the list](../../how-we-make/en/11-whats-missing.md).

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
- Have the gateway's program start with the machine. `install.sh --gateway FILE --wireguard` does it, and adds a small service that puts
  the protection in the second point up before the network starts.

### Add a gateway on another machine

1. Start the server so that other machines can reach it, and allow port 8443 in its firewall:

```bash
pacp up -dir pacp-data -addr 0.0.0.0:8443
```

2. Open the console at the server's real address, for example `https://192.168.1.50:8443`. In **Setup**, press **Add a gateway** and download
   the file. Or run this on the server, with its real address:

```bash
pacp add-gateway -dir pacp-data -name plant-2 -url https://192.168.1.50:8443
```

3. Move `gateway-plant-2.json` to the gateway machine privately, then run there:

```bash
pacp agent -gateway gateway-plant-2.json
```

4. In **Setup** its card changes to **In contact**. Now add services and choose this gateway for them.

### UDP and IPv6 services

Press **Add a service** and choose **UDP** for things like DNS. An IPv6 address goes in brackets: `[fd00:20::15]:443`. For IPv6 the gateway needs
two more settings, and then each device needs a new WireGuard file:

```bash
sudo ip -6 addr add fd53:6772:616e:7400::6440:1/96 dev wg0
sudo sysctl -w net.ipv6.conf.all.forwarding=1
```

Both are lost at a restart: put the address in `/etc/wireguard/wg0.conf` too. Reasons and limits: [WIREGUARD.md](../../WIREGUARD.md).
If a server has an IPv4 **and** an IPv6 address, add a service for each. The gateway guards only the addresses it knows.

### Change or remove a service

In **Setup** press **Remove** on the service. Open access on it is revoked, and the history stays. To fix a wrong address or move the
service to another gateway, remove it and add it again with the same name.

### A spare gateway

One gateway protects each service. If its machine dies, access through it stops. Nothing opens by mistake. To put a spare in its place:

1. Beforehand, prepare a Linux machine with WireGuard and pacp, and keep a safe copy of the gateway's `/etc/wireguard/wg0.conf`.
2. **Make sure the old machine is off.** The page believes whoever holds the gateway's file. If the old one still runs somewhere, it can hold a
   door open that the page calls closed.
3. Give the spare the old machine's network addresses and `wg0.conf`.
4. In **Setup** press **New gateway file** on that gateway, move the file to the spare and run
   `sudo packaging/systemd/install.sh --gateway FILE --wireguard`.

Access that was open works again by itself, and the laptops need no change.

## Keep it running in the background

`docker compose up -d`, or `sudo packaging/systemd/install.sh` for systemd services. Both run the simulated gateway.
For real blocking, follow the [systemd README](../../../packaging/systemd/README.md) or the
[Docker README](../../../packaging/docker/README.md). Both were tested on Ubuntu 24.04.

## Is the log still as it was written?

Each entry carries a fingerprint of the one before it, signed with the server's key. This checks all of them:

```bash
pacp audit-verify -dir pacp-data
```

It prints `OK`, or the first entry that was changed, added or removed, and a line that starts with `Head:`. Keep that line somewhere else. Next time, add it
with `-head`, and the command also notices if the newest entries were cut off. Save the log as a file for Excel with
`pacp audit-export -dir pacp-data -out activity.csv`.

## Company sign-in (SSO)

People can sign in through an OIDC provider instead of tokens. Only Dex has been tested. Steps: [OIDC.md](../../OIDC.md).

## Install a newer version

1. Make a backup first (below). The older version cannot open the folder afterwards.
2. Stop the server, put the new `pacp` in place of the old one, and start it on the same folder. With systemd, running
   `sudo packaging/systemd/install.sh` again does all of that.
3. Do the same on every gateway. Until then it goes on with what it knows, but it refuses UDP and IPv6 services.

**Coming from v0.5.0 with company sign-in:** press **Offboard** once more for people who left before the upgrade. The mark that keeps
them out did not exist then.

## Backup and restore

These also work on Windows, with `pacp.exe` in place of `pacp`. Make a backup while the program runs:

```bash
pacp backup -dir pacp-data -out pacp-backup.zip
```

The file holds every key. Keep it somewhere safe on another computer. To encrypt it, put a passphrase of at least 12 characters in a text file and
name that file:

```bash
pacp backup -dir pacp-data -out pacp-backup.zip.age -passphrase-file my-passphrase.txt
```

Without the passphrase nobody can open the backup, you included, so keep it somewhere else too. For a series that keeps only the newest 14:

```bash
pacp backup -dir pacp-data -out-dir backups -keep 14
```

On Linux with systemd, `install.sh --backup` runs that every night.

To restore, stop the old server, then (add `-passphrase-file` if the backup is encrypted):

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

**If you think somebody has the key,** stop the server and run:

```bash
pacp replace-key -dir pacp-data -admin-email you@example.com
```

It makes a new key, revokes all open access, and writes a new file for every gateway into `new-gateway-files`. Then start the server and put
each file on its gateway. Until a gateway has its new file, it does not obey the server.

Next: [6. If something goes wrong](06-problems.md)

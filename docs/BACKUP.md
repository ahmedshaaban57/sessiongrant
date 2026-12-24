# Backup and restore

## Make a backup

```bash
pacp backup -dir pacp-data -out pacp-backup.zip
```

It works while the server is running: SQLite writes a consistent copy (`VACUUM INTO`), so no half-finished change gets
in. The zip holds the database, the [signing key](SIGNING_KEY.md), `seed.json`, the HTTPS certificate and key, and a checksum of each file.

**Keep the file as safe as the server.** It holds the keys and tokens that run the system, and it is not encrypted. Put it
on another computer or in encrypted storage.

## Restore it

```bash
pacp restore -from pacp-backup.zip -dir restored-data
pacp up -dir restored-data
```

Stop the old server first. The restore always makes a new folder and never writes over an existing one. It checks the
checksums and the database, and it only creates the folder when everything has worked. The checksums find a damaged file,
not one that someone changed on purpose, so only restore a backup that you made and kept.

## Why a restore closes all access

A backup is a picture of the past. Suppose it was made on Monday, someone lost access on Tuesday, and the server is
restored on Wednesday. A plain copy would let that person back in, and nobody would notice. So the restore starts from
"nobody has access":

| What could come back | What the restore does |
|---|---|
| Access revoked after the backup | Revokes every grant in the backup that has not expired |
| Access that has expired since | Nothing to do: the end time is part of the signed grant |
| Access given after the backup, which the gateway still holds but the restored server does not know | Gives the server a new restore ID. Each gateway sees it in the next signed answer, drops everything it holds, and checks its data plane again before it confirms |
| Tokens replaced after the backup, and people offboarded after it | Ends every personal token, the shared admin token and every session. One administrator gets a new token |

The access closes when the gateway next reaches the restored server. Until then the gateway keeps the access it had, up to
its signed end time, or up to the offline limit of a strict service.

Update the gateways before you restore. A gateway older than this feature does not understand the restore ID and refuses
the restored server's answers, so it keeps its old access until the end times.

## After a restore

1. Check **Setup**: people who left and devices that were lost after the backup are listed again. Offboard and retire them
   before you give access.
2. Add again whatever was added after the backup.
3. Give each engineer a new token with **New token**. For another administrator, run
   `pacp new-token -dir restored-data -email name@example.com` on the server.
4. Give access again to those who still need it.

What this does not cover: gateway tokens are not changed, and the log has no record of what happened between the backup and
the restore. A device added after the backup leaves no trace, so its tunnel address can be given to another device. Its
old access was dropped with the rest, so the new device does not inherit any.

## How it is tested

- `internal/demo/restore_test.go`: a gateway keeps running through a restore. No device gets through afterwards, including
  with access that the restored server never knew.
- `cmd/pacp/backup_test.go`: backs up a running server, refuses damaged files, restores, starts, and gives access again.
- `make live-wg` (W6): the same with real WireGuard traffic.

# The signing key

Every grant, and every answer to a gateway, is signed with one Ed25519 key. Gateways obey whatever this key signs, so it is
the most important secret in the system.

## Where it is

In its own file, `pacp.db.signing-key`, next to the database. Only its owner can read it (mode 0600), and on Linux and
macOS the server refuses to start if others can. The database holds only the public half.

To keep it somewhere else, such as another disk or a mounted secret, move the file and set `PACP_SIGNING_KEY_FILE` to its
path for **every** `pacp` command that opens the database (`up`, `serve`, `status`, `backup`, `add-admin`, `new-token`).

## Why not in the database

Databases get copied: for a report, for a bug, by a mistake in a query. With the key inside, any such copy could sign its
own access. Now a copied database is still private data, but it cannot open anything.

This does not help against someone who controls the server itself, because the server must be able to use the key. For that
the key would have to be in a hardware module or a cloud key service, which SessionGrant does not support.

## Upgrading an existing data folder

There is nothing to do. On the first start with the new version, the server:

1. writes the key from the database into the file, and reads it back to be sure;
2. erases it from the database, including the free space and the write-ahead log;
3. adds `signing_key_moved` to the activity log.

The key itself stays the same, so gateways, open access and the audit log carry on. If the start is cut off, the next one
finishes the job. Two things to know:

- **There is no way back to an older version** with the same folder. The old version stops at start with
  `bad seed length`. That is on purpose: otherwise it would make a new key that every gateway refuses. Make a backup before
  you upgrade if you may want to go back.
- **Copies made before the upgrade still hold the key.** Delete the ones you do not need, and keep the others safe.

## If the file is missing or wrong

The server does not start, and says which file it needs. It never makes a new key for an existing database. Put the file
back from a backup. `pacp backup` includes the key and refuses to make a backup without it.

## Replacing the key

If somebody may have copied the key, stop the server and run:

```bash
pacp replace-key -dir pacp-data -admin-email you@example.com -out-dir new-files
```

It makes a new key, **revokes all open access**, stops every gateway's old file, and writes a new file for each gateway into `new-files`.
Copy each to its gateway and restart the agent there. Then give access again. People's tokens and devices stay as they are.

- The old key opens nothing on a gateway that has its new file. A gateway **without** its new file still obeys the old key, so replace
  the files soon. What it already holds ends at its signed time.
- If the command is cut off, the next start either finishes the change or leaves the old key, never half of each.
- A backup made before the change holds the old key. Make a new backup.

## The activity log is signed too

Every entry of the activity log is linked to the one before it and signed, so a later change to the database shows:

```bash
pacp audit-verify -dir pacp-data
```

It prints `OK` and a **head** (the newest entry's number and hash), or the first entry that was changed. Keep the head line on another
computer and give it next time with `-head`: that is the only way to notice that the newest entries were cut off.

What it cannot do: whoever holds the signing key can write a new log from the start, and entries from before v0.5.0 are vouched for only
from the moment of the upgrade.

### The format, for checking it with another program

`tests/hard/files/check.py` does this in Python, without SessionGrant's code. For event number *n* in `audit_events`:

- *line* is a JSON list, with no spaces and with `<`, `>` and `&` left as they are, then a newline:
  `[id, recorded_at, source, actor, kind, grant_id, agent_id, agent_time, agent_seq, simulated, message]`, each value as it is stored.
- *hash* = SHA-256(`"pacp audit event v1\n"` + the previous event's hash + *line*). The first event has no previous hash.
- *signature* = Ed25519 over `"pacp audit head v1\n"` + *hash*, with the signing key.

`audit_chain` holds `event_id`, `hash` and `signature`. After a key change, the event `signing_key_replaced` is signed by the new key and
names the old public key, which verifies the events before it.

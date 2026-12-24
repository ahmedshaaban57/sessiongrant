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

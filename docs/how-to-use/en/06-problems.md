# 6. If something goes wrong

| What happened | Why | What to do |
|---|---|---|
| "Windows protected your PC" | The file is not code-signed | **More info**, then **Run anyway** |
| The browser says the connection isn't private | The program made its own certificate | **Advanced**, then **Continue** |
| "pacp.exe was not found and Go is not installed" | You have the code, not the program | Download `pacp-windows-amd64.zip` from Releases |
| The black window closes, or says the address is in use | It is already running | Find the other black window and close it |
| The page does not open | The black window is closed | Run `START_PACP.bat` again |
| "No contact with the server" | The server stopped | The same. What you see is old data |
| "That email and token do not match" | Token copied incompletely, or from an old folder | Copy it again from `pacp-data/seed.json`, without quotes |
| Stuck on **Pending** or **Revoke pending** | The gateway isn't answering | Look for **Out of contact** on **Setup** (**Network** for engineers). If you did exercise 4, reconnect it |
| Access was revoked and given again, and does not connect at once | WireGuard on the device takes up to about 15 seconds to notice | Wait, then try again |
| No **Give access** button | You are signed in as an engineer | That is correct; engineers have **Ask for access** |
| No Approve button on a request | It is your own | Another administrator must decide |
| A service opens from a device with no access | On Windows blocking is **simulated** | Real blocking is on Linux only |
| The server will not start and asks for a `signing-key` file | That file was lost or moved | Put it back from a backup. Do not make a new one |
| A new gateway stays **Never connected** | The address in its file is not reachable from there, or its program is not running | Read the program's window on that machine. If the file says `127.0.0.1`, start the server with `-addr 0.0.0.0:8443`, open the console at the server's real address and make a **New gateway file** there |
| A gateway says `401` or "unauthorized" | Its file was replaced by a newer one | Put the newest file on it, or make a **New gateway file** |
| "this request waited too long" | Nobody answered within 24 hours | Ask again |
| "wrong passphrase, or the file is damaged" on a restore | One of the two | Check the first line of the passphrase file. If it is right, use another backup |
| "the audit log was changed outside the program" from `audit-verify` | Somebody changed the database outside the program | Keep a copy as evidence, find out who can write that file, and restore a good backup |
| "No file yet" on **WireGuard file** | The gateway's address is not set | An administrator presses **Set the WireGuard address** on **Setup** |

More: [the whole story](../../how-we-make/README.md) and [questions you may be asked](../../how-we-make/en/10-questions.md).

[Back to the index](../README.md)

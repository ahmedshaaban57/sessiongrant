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
| No **Give access** button | You are signed in as an engineer | That is correct; engineers have **Ask for access** |
| No Approve button on a request | It is your own | Another administrator must decide |
| A service opens from a device with no access | On Windows blocking is **simulated** | Real blocking is on Linux only |
| The server will not start and asks for a `signing-key` file | That file was lost or moved | Put it back from a backup. Do not make a new one |
| "No file yet" on **WireGuard file** | The gateway's address is not set | An administrator presses **Set the WireGuard address** on **Setup** |

More: [the whole story](../../how-we-made-it/README.md) and [questions you may be asked](../../how-we-made-it/en/10-questions.md).

[Back to the index](../README.md)

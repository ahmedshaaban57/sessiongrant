# 2. Starting it

## On Windows

Nothing to install first.

1. Open the project's GitHub page in a browser.
2. On the right, click **Releases**.
3. Download `pacp-windows-amd64.zip`. (Not `Source code`: that is the code, not the program.)
4. In **Downloads**, right-click the file, choose **Extract All**, then **Extract**.
5. Open the extracted folder and double-click **`START_PACP.bat`**.
6. If "Windows protected your PC" appears, click **More info**, then **Run anyway**. The file is not code-signed.
7. If the firewall asks, click **Cancel**. The program listens on this computer only.
8. The browser opens and may warn about the certificate. Click **Advanced**, then **Continue**. The program made its own
   certificate, which the browser does not know.

You are now signed in as **Dana Okafor**, the sample administrator.

**About versions:** the `v0.3.0-rc1` file has the old interface. The pages in this guide are from `v0.4.0`. If
yours looks different, that is why.

## On Linux, macOS or WSL

You need Git and Go 1.24 or newer. Clone the repo (the green **Code** button has the address), then:

```bash
cd pacp
make up
```

## The black window

That is the program. **Leave it open** while you work. Close it, or press Ctrl+C in it, to stop. Your data stays in `pacp-data`.

To start from zero, stop the program, delete the `pacp-data` folder next to `START_PACP.bat`, and start again. This erases all
access and the log.

## The sample people

| Name | Email | Role |
|---|---|---|
| Dana Okafor | `dana.admin@example.com` | Administrator |
| Lee Chen | `lee.secops@example.com` | Second administrator |
| Sam Rivera | `sam.engineer@example.com` | Engineer, with `sam-maint-laptop` and `sam-phone` |

They are invented, and so are the services `plant-historian` and `scada-hmi`.

## Starting with your own data

To start empty, with you as the administrator, open the folder with `pacp.exe`, click the address bar, type `cmd`, press Enter,
and run these with your own email and name:

```bash
pacp.exe init -dir my-data -admin-email you@example.com -admin-name "Your Name"
pacp.exe up -dir my-data
```

Then open **Setup** and add a service, a person and their device. Nobody can approve their own request, so to add a second
administrator:

```bash
pacp.exe add-admin -dir my-data -email second@example.com -name "Second Admin"
```

## Signing in as someone else

Each person has a **token**, a long password the program made.

1. Open the `pacp-data` folder.
2. Right-click `seed.json`, choose **Open with**, then **Notepad**.
3. Press Ctrl+F and look for `user_tokens`.
4. Each email has its token beside it in quotes. Copy it without the quotes.
5. In the browser, press **Sign out** at the bottom left.
6. Type the email, paste the token, press **Sign in**.

That file holds secrets. Do not send it to anyone.

![The sign-in page](../../screenshots/sign-in.png)

Next: [3. Every page and button](03-screens.md)

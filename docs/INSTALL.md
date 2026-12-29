# Installing and running pacp (no Go, Docker or WireGuard needed)

English first, then Egyptian Arabic (🇪🇬).

## Get the files

`make release` (or `scripts/release.sh`) builds everything into `dist/`:

| File | For |
|---|---|
| `pacp-windows-amd64.zip` | Windows 10/11: `pacp.exe`, `START_PACP.bat` (double-click), `README-FIRST.txt` |
| `pacp-linux-amd64` | Linux and **WSL2** (Kali, Ubuntu) on Intel/AMD |
| `pacp-linux-arm64` | Linux on ARM (Raspberry Pi 4/5, ARM servers) |
| `pacp-darwin-arm64` / `pacp-darwin-amd64` | macOS Apple silicon / Intel |
| `SHA256SUMS` | checksums: `sha256sum -c SHA256SUMS` (Linux/WSL) or `Get-FileHash pacp.exe` (PowerShell) |

The binaries are pure Go (no cgo, SQLite built in). They are not code-signed, so Windows SmartScreen and macOS
Gatekeeper warn on first run.

## Windows (simulated enforcement)

1. Unzip `pacp-windows-amd64.zip`, for example to `Desktop\pacp`.
2. Double-click `START_PACP.bat`. SmartScreen: **More info → Run anyway**. Firewall prompt: pacp listens only on
   127.0.0.1, so **Cancel** is fine.
3. The browser opens https://127.0.0.1:8443/. Certificate warning: **Advanced → Continue**. You are signed in as
   `dana.admin@example.com`.
4. Click **Give access**: Sam Rivera, `sam-maint-laptop`, `plant-historian`, 30 min, any reason. The gate on the map says
   *Opening* and turns green when the gateway confirms. Click **Revoke**: it says *Closing* until the gateway confirms.
5. Close the window to stop. Delete `pacp-data` to start from zero.

## Start with your own data

The first start fills in sample people and services. To start empty, with you as the administrator, open a terminal in
the folder that holds the program (Windows: open the folder, type `cmd` in the address bar, press Enter) and run:

```bash
pacp init -dir my-data -admin-email you@example.com -admin-name "Your Name"
pacp up -dir my-data
```

Use the real file name in place of `pacp`: `pacp.exe` on Windows, `./pacp-linux-amd64` on Linux. Then open **Setup** in
the console and add a person, their device and a service. You cannot approve your own requests, so add a second
administrator with `pacp add-admin -dir my-data -email second@example.com -name "Second Admin"`. It prints their token
once.

## Back up and restore

Run `pacp backup -dir my-data -out my-backup.zip` at any time, and keep the file on another computer. It holds every key, so add
`-passphrase-file FILE` to encrypt it if others can reach that place. To go back to it,
stop the program, run `pacp restore -from my-backup.zip -dir my-data-2`, then `pacp up -dir my-data-2`. After a restore
nobody has access until you give it again; [BACKUP.md](BACKUP.md) explains why.

## WSL2 / Linux (simulated, or real WireGuard + nftables)

```bash
chmod +x pacp-linux-amd64
./pacp-linux-amd64 up            # from WSL it opens the Windows browser
```

Real enforcement in a throwaway network namespace (root; needs `unshare`, `/dev/net/tun`, nftables in the kernel,
`curl`, `python3`; no WireGuard install, it uses wireguard-go inside pacp):

```bash
git clone https://github.com/ahmedshaaban57/sessiongrant && cd sessiongrant
mkdir -p bin && cp /path/to/pacp-linux-amd64 bin/pacp && chmod +x bin/pacp
sudo ./scripts/live-wg-demo.sh   # prints PASS/FAIL per check; uses bin/pacp when Go is not installed
```

WSL2 needs hardware virtualization enabled in the BIOS/UEFI ("Intel VT-x" / "AMD-V" / "SVM"). If `wsl` says
*"Please enable the Virtual Machine Platform Windows feature and ensure virtualization is enabled in the BIOS"*,
WSL cannot start and only the Windows (simulated) path works until that is turned on.

## A gateway on another machine

In the console, **Setup → Add a gateway** gives a file for that machine. Copy it there and run `pacp agent -gateway FILE`, or install it as
a service: [packaging/systemd](../packaging/systemd/README.md). Start the server so that the gateway can reach
it (`pacp up -addr 0.0.0.0:8443`), and open the console at that machine's real address when you add the gateway: the file takes the address
from there.

## What runs where

| | Windows | WSL2 / Linux | macOS |
|---|---|---|---|
| `pacp up`, console over HTTPS, demo, status, audit | ✅ | ✅ | ✅ |
| Real WireGuard + nftables enforcement (`-backend wireguard`, `live-wg`) | ❌ (says "needs Linux") | ✅ root | ❌ |

---

## 🇪🇬 التثبيت والتشغيل بالمصري

**مش محتاج Go ولا Docker ولا WireGuard.** الملفات الجاهزة بتتعمل بأمر `make release` وبتنزل في فولدر `dist/`.

### على ويندوز
1. فك ضغط `pacp-windows-amd64.zip` (مثلاً على الـ Desktop).
2. دبل كليك على `START_PACP.bat`. لو ظهر "Windows protected your PC": **More info ← Run anyway**. لو الـ Firewall سأل
   دوس **Cancel** عادي، البرنامج شغال على جهازك بس.
3. المتصفح هيفتح https://127.0.0.1:8443/ . هيحذرك من الشهادة مرة واحدة: **Advanced ← Continue**. هتلاقي نفسك داخل كـ admin.
4. دوس **Give access** واختار Sam Rivera و`sam-maint-laptop` و`plant-historian` لمدة 30 دقيقة واكتب أي سبب. البوابة على الخريطة
   هتقول *Opening* وتبقى خضرا لما الـ gateway يأكّد. دوس **Revoke**: هتقول *Closing* لحد ما الـ gateway يأكّد.
5. علشان تقفله اقفل الشباك. لو عايز تبدأ من الأول امسح فولدر `pacp-data`.

على ويندوز الحماية **محاكاة** (simulated): البرنامج بيحسب "مسموح/ممنوع" بس، مش بيمنع packets بجد.

### ابدأ ببياناتك إنت
أول تشغيل بيحط ناس وخدمات للتجربة. لو عايز تبدأ فاضي وإنت الـ admin:
1. افتح الفولدر اللي فيه البرنامج.
2. دوس على شريط العنوان فوق، اكتب `cmd`، ودوس Enter.
3. اكتب الأمر ده بإيميلك واسمك: `pacp.exe init -dir my-data -admin-email you@example.com -admin-name "Your Name"`
4. اكتب `pacp.exe up -dir my-data`.
5. في الصفحة اللي هتفتح ادخل على **Setup** وضيف شخص، وبعدين جهازه، وبعدين خدمة.

### على WSL2 أو Linux
```bash
chmod +x pacp-linux-amd64
./pacp-linux-amd64 up
```
الحماية الحقيقية (WireGuard + nftables) شغالة على Linux بس وبصلاحية root: `sudo ./scripts/live-wg-demo.sh`.

**مهم:** WSL2 محتاج الـ virtualization تكون شغالة من الـ BIOS (اسمها Intel VT-x أو AMD-V أو SVM). لو WSL مش راضي يفتح
ويقولك enable virtualization، يبقى لازم تفعّلها الأول، ولحد ما تتفعّل استخدم نسخة ويندوز.

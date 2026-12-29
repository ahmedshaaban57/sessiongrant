# pacp as systemd services (Linux)

**English** below, then **بالمصري**.

## English (beginner level)

systemd is the program on most Linux servers that starts services at boot,
restarts them if they crash, and keeps their logs. These files make pacp a
normal Linux service.

| file | what it is |
|------|------------|
| `pacp-controller.service` | the controller (HTTPS API + console). First start seeds `/var/lib/pacp`. |
| `pacp-agent.service` | the enforcement agent, **SIMULATED** backend by default |
| `pacp.env` | settings, installed as `/etc/pacp/pacp.env` |
| `pacp-agent-wireguard.conf` | drop-in for REAL WireGuard + nftables enforcement (`--wireguard` installs it) |
| `pacp-guard.service` | at boot, before the network: the services behind this gateway are reachable only through the tunnel |
| `pacp-backup.service`, `.timer` | a backup every night, the newest 14 kept (`--backup` installs them) |
| `install.sh` | installs everything (needs root) |
| `smoke-test.sh` | checks an installed setup end to end (13 checks) |

Install (on a Linux machine with systemd, from the repository folder):

```bash
go build -o bin/pacp ./cmd/pacp            # or use the prebuilt pacp-linux-amd64
sudo packaging/systemd/install.sh          # add --no-agent for the controller only
sudo packaging/systemd/smoke-test.sh       # optional: prove it works
```

Daily use:

```bash
systemctl status pacp-controller pacp-agent      # running?
journalctl -u pacp-controller -f                  # live logs (Ctrl+C to stop)
sudo systemctl restart pacp-controller            # after editing /etc/pacp/pacp.env
sudo cat /var/lib/pacp/seed.json                  # admin token for the console
```

- Both services run as the unprivileged user `pacp`, with no Linux
  capabilities and a read-only view of the system except `/var/lib/pacp`
  (`systemd-analyze security` rates both 3.0 "OK").
- **Your own data instead of the samples:** before the first start, set `PACP_ADMIN_EMAIL` and `PACP_ADMIN_NAME` in
  `/etc/pacp/pacp.env` (copy `packaging/systemd/pacp.env` there first; `install.sh` keeps it).

### A gateway on another machine, with real blocking

On the **server**, before its first start, set in `/etc/pacp/pacp.env`: `PACP_ADDR=0.0.0.0:8443`, and the server's address in `PACP_URL`
(`https://192.168.1.50:8443`) and `PACP_TLS_HOSTS` (`192.168.1.50`). Then `sudo packaging/systemd/install.sh --no-agent`.

In the console, **Setup → Add a gateway** gives a file for that machine (or on the server:
`sudo -u pacp pacp add-gateway -dir /var/lib/pacp -name plant-2 -out /tmp/plant-2.json`). Treat it like a password.

On the **gateway**, with a WireGuard interface `wg0` that is up and gets up at boot (`systemctl enable wg-quick@wg0`):

```bash
sudo packaging/systemd/install.sh --gateway plant-2.json --wireguard
```

- Then type the gateway's WireGuard public key and address in **Setup**.
- The agent runs unprivileged with `CAP_NET_ADMIN` only. That is enough for kernel WireGuard. Userspace WireGuard (`wireguard-go`) lets
  only root use its control socket.
- To replace a gateway's file, use **New gateway file** in Setup and run the same command again.

### Backups

`sudo packaging/systemd/install.sh --backup` adds a nightly backup in `/var/lib/pacp-backups`. Copy that folder to another computer. To
encrypt, put a passphrase in a file that user `pacp` can read and set `PACP_BACKUP_OPTIONS=-passphrase-file /etc/pacp/backup-pass` in
`/etc/pacp/pacp.env`.

**Tested** (29 December 2026, Ubuntu 24.04, systemd 255, privileged containers): install, both services, restart, crash recovery
(SIGKILL), a grant confirmed by the agent service, revoke, file permissions, no capabilities (13/13); the nightly backup; and a gateway
with `--gateway --wireguard` on a machine of its own with real traffic, a reboot while the server was unreachable, and a revoke (9/9; that
kernel has no WireGuard, so it used `wireguard-go` and ran the agent as root). The unprivileged agent with kernel WireGuard ran in the
four-machine lab. **Not tested:** other distributions.

## بالمصري (للمبتدئين)

systemd هو البرنامج اللي على أغلب سيرفرات Linux، بيشغّل الخدمات أول ما الجهاز يفتح،
ويرجّعها لو وقعت، ويحفظ الـ logs بتاعتها. الملفات دي بتخلّي pacp خدمة Linux عادية.

التسطيب (على جهاز Linux فيه systemd، من فولدر المشروع):

```bash
go build -o bin/pacp ./cmd/pacp            # أو استخدم الملف الجاهز pacp-linux-amd64
sudo packaging/systemd/install.sh          # ضيف --no-agent لو عايز الـ controller بس
sudo packaging/systemd/smoke-test.sh       # اختياري: يتأكد إن كله شغّال
```

الاستخدام اليومي:

```bash
systemctl status pacp-controller pacp-agent      # شغّالين ولا لأ؟
journalctl -u pacp-controller -f                  # الـ logs لايف (Ctrl+C توقف)
sudo systemctl restart pacp-controller            # بعد ما تعدّل /etc/pacp/pacp.env
sudo cat /var/lib/pacp/seed.json                  # الـ admin token للكونسول
```

- الخدمتين شغّالين بيوزر عادي اسمه `pacp` من غير أي صلاحيات زيادة، ومش قادرين
  يكتبوا غير في `/var/lib/pacp`.
- الـ agent افتراضياً **محاكاة (SIMULATED)**.
- `seed.json` فيه كل الأسرار، عامله زي ملف باسوردات.
- **بياناتك إنت بدل بيانات التجربة:** قبل أول تشغيل، حط `PACP_ADMIN_EMAIL` و`PACP_ADMIN_NAME` في `/etc/pacp/pacp.env`.

### بوّاب على جهاز تاني، ومنع حقيقي

1. على **السيرفر** قبل أول تشغيل، في `/etc/pacp/pacp.env`: خلّي `PACP_ADDR=0.0.0.0:8443`، وحط عنوان السيرفر في `PACP_URL` و`PACP_TLS_HOSTS`. وبعدين
   `sudo packaging/systemd/install.sh --no-agent`.
2. من الصفحة: **Setup** وبعدين **Add a gateway**. هينزّل ملف خاص بالبوّاب ده. عامله زي باسورد.
3. انقل الملف لجهاز **البوّاب**. لازم يكون عليه WireGuard شغال باسم `wg0`. وبعدين:

```bash
sudo packaging/systemd/install.sh --gateway plant-2.json --wireguard
```

4. اكتب مفتاح WireGuard وعنوان البوّاب في **Setup**.

**backup كل يوم:** `sudo packaging/systemd/install.sh --backup`. الملفات في `/var/lib/pacp-backups`، وبيفضل آخر 14. انقلهم على جهاز تاني.

**اتجرّب** (29 ديسمبر 2026، Ubuntu 24.04): التسطيب، الخدمتين، الـ restart، رجوع الخدمة لوحدها بعد ما نقتلها، grant وrevoke، والصلاحيات (13/13).
والـ backup اليومي. وبوّاب حقيقي على جهاز لوحده مع restart والسيرفر مقطوع (9/9). **ما اتجرّبش:** توزيعات Linux تانية.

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
| `pacp-agent-wireguard.conf` | optional drop-in for REAL WireGuard + nftables enforcement |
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
- To let agents on other machines connect: set `PACP_ADDR=0.0.0.0:8443`, and
  **before the first start** set `PACP_URL` and `PACP_TLS_HOSTS` to the server's
  IP or name (they go into the certificate). Copy `seed.json` to the agent
  machine as `/etc/pacp/seed.json` (owner `pacp`, mode 600) and set
  `PACP_SEED=/etc/pacp/seed.json` there. Note: `seed.json` is the demo seed and
  holds every demo secret, so treat it like a password file.
- Real enforcement: create the WireGuard interface first, then
  `sudo install -D -m644 packaging/systemd/pacp-agent-wireguard.conf /etc/systemd/system/pacp-agent.service.d/wireguard.conf`
  and `sudo systemctl daemon-reload && sudo systemctl restart pacp-agent`.

**Tested:** install, both services, restart, crash recovery (SIGKILL), grant
confirmed by the agent service, revoke, file permissions, no capabilities: on
Ubuntu 24.04 systemd 255 in a privileged container (13/13), and in CI on the
GitHub Ubuntu runner. The WireGuard drop-in, with the
agent on a machine of its own, was run in the four-machine lab
(a test kept in the private development repository, Ubuntu 24.04). **Not tested:** other
distributions.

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
- الـ agent افتراضياً **محاكاة (SIMULATED)**. للتطبيق الحقيقي بـ WireGuard فيه ملف
  `pacp-agent-wireguard.conf`، بس ده **لسه ما اتجرّبش تحت systemd**.
- `seed.json` فيه كل الأسرار بتاعة الديمو، عامله زي ملف باسوردات.

**اتجرّب:** التسطيب، الخدمتين، الـ restart، رجوع الخدمة لوحدها بعد ما نقتلها، grant
اتأكد من الـ agent، الـ revoke، الصلاحيات. (13/13 على Ubuntu 24.04 جوه container،
وكمان في الـ CI على GitHub). **ما اتجرّبش:** WireGuard تحت systemd، agent على جهاز تاني،
توزيعات Linux تانية.

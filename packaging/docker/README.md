# pacp in Docker

**English** below, then **بالمصري**.

## English (beginner level)

Docker runs pacp inside a "container": a small, isolated Linux box with only the
pacp program in it. You need Docker installed (Linux, or Docker Desktop on
Windows/macOS). Nothing else: Go is not needed, the image builds pacp itself.

```bash
docker compose up -d          # build the image, start the controller and one agent
docker compose ps             # both should say "healthy" / "running"
docker compose exec controller cat /data/seed.json   # admin token and demo identities
```

Open **https://127.0.0.1:8443**. The browser warns once because the certificate
is self-signed (made by pacp on first start). Paste the `admin_token` from
`seed.json` to sign in.

What runs:

| container  | what it is | port (this computer only) |
|------------|------------|---------------------------|
| controller | HTTPS API + web console, SQLite database in the `pacp-data` volume | 127.0.0.1:8443 |
| agent      | enforcement agent, **SIMULATED** backend (no packets are filtered) | 127.0.0.1:8081 (test probe API) |

- Data survives `docker compose restart` and `docker compose down` (it lives in
  the `pacp-data` volume). `docker compose down -v` deletes it and starts fresh.
- The agent trusts only the controller's own certificate (pinned from
  `seed.json`), which is why the certificate includes the name `controller`.
- Single image, two roles: `docker run pacp:local controller` or `... agent`;
  any other word goes straight to the pacp binary (`docker run --rm pacp:local version`).
- To start with your own data instead of the samples, set `PACP_ADMIN_EMAIL` and `PACP_ADMIN_NAME` on the controller before the first start.
- Settings (environment variables): `PACP_ADDR`, `PACP_URL`, `PACP_TLS_HOSTS`
  (controller, first start only for the last two), `PACP_SEED`,
  `PACP_AGENT_LISTEN`, `PACP_BACKEND` (agent). See `entrypoint.sh`.

Check it end to end: `packaging/docker/smoke-test.sh` (builds, starts, issues a
grant, restarts the controller, revokes, cleans up; 8 checks).

**Not done / not tested:** the real WireGuard backend inside a container (it
would need `--cap-add NET_ADMIN`, host networking and a WireGuard interface);
Docker Desktop on Windows/macOS (only tested on Linux); a published image on a
registry (you build it locally).

## بالمصري (للمبتدئين)

Docker بيشغّل pacp جوه "container": صندوق Linux صغير ومعزول فيه برنامج pacp بس.
محتاج Docker متسطّب (على Linux، أو Docker Desktop على Windows/Mac). مش محتاج Go،
الـ image بتبني pacp لوحدها.

```bash
docker compose up -d          # يبني الـ image ويشغّل الـ controller وagent واحد
docker compose ps             # الاتنين لازم يبقوا healthy / running
docker compose exec controller cat /data/seed.json   # فيه الـ admin token وبيانات الديمو
```

افتح **https://127.0.0.1:8443**. المتصفح هيحذّرك مرة واحدة عشان الشهادة
self-signed (pacp بيعملها أول مرة يشتغل). حط الـ `admin_token` اللي في `seed.json` عشان تدخل.

- الـ controller: الـ API والكونسول، وقاعدة البيانات في volume اسمه `pacp-data`.
- الـ agent: بيطبّق الصلاحيات بس **محاكاة (SIMULATED)**، يعني مفيش packets بتتمنع فعلاً.
- البيانات بتفضل موجودة بعد `docker compose restart` و `docker compose down`.
  لو عايز تبدأ من الأول: `docker compose down -v` (ده بيمسح الداتا).
- البورتات مفتوحة على جهازك بس (127.0.0.1)، محدش من برّه يقدر يوصلها.

تجربة كاملة أوتوماتيك: `packaging/docker/smoke-test.sh` (8 اختبارات).

**لسه ما اتعملش / ما اتجرّبش:** الـ WireGuard الحقيقي جوه container، و Docker Desktop
على Windows/Mac (اتجرّب على Linux بس)، ومفيش image منشورة على registry (بتبنيها عندك).

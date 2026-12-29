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

### A real gateway in Docker

For a Linux machine that stands in front of the services, with a WireGuard interface `wg0` that is up (`wg show wg0` prints it) and
forwarding on (`sysctl net.ipv4.ip_forward` says 1). WireGuard itself runs on the machine, the container only controls it.

1. In the console, **Setup → Add a gateway** gives a file. Put it on the machine as `packaging/docker/gateway/gateway.json`:

```bash
sudo install -d -m 700 packaging/docker/gateway
sudo install -m 600 gateway-plant-2.json packaging/docker/gateway/gateway.json
```

2. Start it:

```bash
sudo docker compose -f packaging/docker/compose.gateway.yml up -d --build
```

3. In **Setup** the card changes to **In contact** and **Real**. Type the WireGuard public key and address there.

- The container uses the machine's network and has one privilege, `NET_ADMIN`. Its local API stays on 127.0.0.1.
- **Access is given and confirmed, but nothing connects?** Docker blocks forwarded traffic when it starts on a machine that did not
  forward before. These two rules let the tunnel's traffic past Docker; SessionGrant's own rules still decide what goes through:

```bash
sudo iptables -I DOCKER-USER -i wg0 -j ACCEPT
sudo iptables -I DOCKER-USER -o wg0 -j ACCEPT
```

- If the container stops, access still ends on time: the kernel holds the deadline. After the machine boots, the protection of the
  services returns when Docker starts the container. To have it before the network starts, use the systemd setup instead.

Tested on a virtual machine of its own with kernel WireGuard (Ubuntu 24.04, Docker from Ubuntu's archive).

**Not done / not tested:** Docker Desktop on Windows/macOS (only tested on Linux); a published image on a registry (you build it locally).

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

### بوّاب حقيقي جوه Docker

على جهاز Linux واقف قدام الخدمات، وعليه WireGuard شغال باسم `wg0`، والـ forwarding مفتوح (`sysctl net.ipv4.ip_forward` يطلّع 1).

1. من الصفحة: **Setup** وبعدين **Add a gateway**. حط الملف في مكانه:

```bash
sudo install -d -m 700 packaging/docker/gateway
sudo install -m 600 gateway-plant-2.json packaging/docker/gateway/gateway.json
```

2. شغّله:

```bash
sudo docker compose -f packaging/docker/compose.gateway.yml up -d --build
```

3. الكارت في **Setup** هيبقى **In contact** و**Real**. اكتب هناك مفتاح WireGuard العام والعنوان.

**الصلاحية متأكدة بس مفيش حاجة بتفتح؟** Docker ساعات بيمنع المرور اللي بيعدّي من الجهاز. السطرين دول بيعدّوا الـ tunnel من منع Docker، وقواعد SessionGrant هي اللي بتقرر بعد كده:

```bash
sudo iptables -I DOCKER-USER -i wg0 -j ACCEPT
sudo iptables -I DOCKER-USER -o wg0 -j ACCEPT
```

لو الـ container وقف، الصلاحية بتخلص في ميعادها برضه، لأن الـ kernel هو اللي ماسك الوقت.

**لسه ما اتعملش / ما اتجرّبش:** Docker Desktop على Windows/Mac (اتجرّب على Linux بس)، ومفيش image منشورة على registry (بتبنيها عندك).

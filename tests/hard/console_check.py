"""Browser check of the console, and the README screenshots.

It drives the real page in Chrome against a running `pacp up` with a fresh data
folder, and compares what the page says with the agent's own probe API.

usage: console_check.py CONTROLLER_URL AGENT_URL SEED_JSON SCREENSHOT_DIR
Needs Playwright for Python (test only), Chrome (CHROME, default /usr/bin/google-chrome)
and the pacp program (PACP, default bin/pacp).
"""
import csv, json, os, subprocess, sys, urllib.request

from playwright.sync_api import sync_playwright

BASE, AGENT, SEED, OUT = sys.argv[1:5]
seed = json.load(open(SEED))
TOK, ADMIN, ENG = seed["user_tokens"], seed["admin_email"], "sam.engineer@example.com"
OTHER = "lee.secops@example.com"
PASS = FAIL = 0
errors = []


def check(what, ok, got=""):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(ok), FAIL + (not ok)
    print(f"  {'PASS' if ok else 'FAIL'}  {what}" + (f"  got: {got!r}" if not ok else ""))


def agent(path, body):
    r = urllib.request.Request(AGENT + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r))


def allowed(device, service):
    d = agent("/check", {"device_key": seed["device_pubkeys"][device], "service_id": seed["service_ids"][service]})
    return {"ALLOW": True, "DENY": False}[d["decision"]]


with sync_playwright() as pw:
    browser = pw.chromium.launch(executable_path=os.environ.get("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])

    def page(who=None, w=1360, h=900):
        c = browser.new_context(ignore_https_errors=True, viewport={"width": w, "height": h}, timezone_id="Africa/Cairo", reduced_motion="reduce")
        p = c.new_page()
        p.on("pageerror", lambda e: errors.append(str(e)))
        p.on("console", lambda m: errors.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        p.goto(f"{BASE}/#actor={who}&tok={TOK[who]}" if who else BASE + "/")
        p.wait_for_selector("#tiles .tile" if who else "#tokenForm")
        return p

    def shot(p, name, height=900):
        w = p.viewport_size["width"]
        p.set_viewport_size({"width": w, "height": height})
        p.evaluate("scrollTo(0, 0)")
        p.mouse.move(0, 0)
        p.wait_for_timeout(300)
        p.screenshot(path=f"{OUT}/{name}.png")

    def fill_access(p, device, service, length, reason, button="#newAccess"):
        p.click(button)
        for n, v in (("device", device), ("service", service), ("dur", length)):
            p.check(f"input[name={n}][value='{v}']", force=True)
        p.fill("input[name=reason]", reason)

    def row(p, service, text, ms=12000):
        try:
            p.locator("#list .row", has_text=service).filter(has_text=text).first.wait_for(timeout=ms)
            return True
        except Exception:
            return False

    print("== sign in")
    s = page()
    shot(s, "sign-in")
    s.fill("#actor", ADMIN); s.fill("#tok", "wrong"); s.click("#tokenBtn")
    s.wait_for_selector("#signinErr:not([hidden])")
    check("a wrong token is refused with a clear message", "do not match" in s.inner_text("#signinErr"), s.inner_text("#signinErr"))
    s.fill("#tok", TOK[ADMIN]); s.click("#tokenBtn"); s.wait_for_selector("#tiles .tile")
    check("the right token signs in", "Dana Okafor" in s.inner_text("#me"))
    s.click("[data-act=signout]"); s.wait_for_selector("#tokenForm")
    check("sign out forgets the token", s.evaluate("localStorage.getItem('pacp.tok')") is None)

    print("== give access")
    a = page(ADMIN)
    check("the token is removed from the address bar", "tok=" not in a.url, a.url)
    check("the simulated banner is shown", a.is_visible("#simBanner") and "SIMULATED" in a.inner_text("#simBanner"))
    check("nobody has access at first", "Nobody has access" in a.inner_text("#list"))
    agent("/partition", {"on": True})
    fill_access(a, "sam-maint-laptop", "plant-historian", "2h", "WO-4471 historian calibration")
    shot(a, "give-access")
    a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    a.wait_for_timeout(2500)
    check("gateway cut off: the new access stays Pending", row(a, "plant-historian", "Pending", 500) and not row(a, "plant-historian", "Active", 500))
    check("and the gateway indeed blocks the device", allowed("sam-maint-laptop", "plant-historian") is False)
    agent("/partition", {"on": False})
    check("gateway back: the access turns Active", row(a, "plant-historian", "Active"))
    check("and the gateway indeed lets the device in", allowed("sam-maint-laptop", "plant-historian") is True)
    check("times are local, UTC on hover", "(UTC)" in a.locator("#list time").first.get_attribute("title"))
    a.click(".node[data-device=sam-phone]")
    check("clicking a device on the map preselects it", a.is_checked("input[name=device][value=sam-phone]"))
    a.click("[data-act=closedlg] >> nth=0")
    fill_access(a, "sam-phone", "scada-hmi", "other", "WO-4480 HMI firmware check")
    a.fill("input[name=other]", "25m"); a.click("#dlgOK")
    check("a custom time works", row(a, "scada-hmi", "Active"))

    print("== ask and approve")
    e = page(ENG)
    check("an engineer has no Activity page and no Revoke button", e.locator("#nav a[href='#/activity']").count() == 0 and e.locator("[data-act=revoke]").count() == 0)
    fill_access(e, "sam-maint-laptop", "scada-hmi", "1h", "WO-4502 pump trend export")
    shot(e, "ask-for-access")
    e.click("#dlgOK"); e.wait_for_selector("#reqWaiting .req")
    check("the engineer sees the request waiting", "Waiting for an administrator" in e.inner_text("#reqWaiting"))
    a.wait_for_selector("#nav .n")
    a.click("#nav a[href='#/requests']"); a.wait_for_selector("[data-act=approve]")
    a.wait_for_timeout(5800)  # let the messages go
    shot(a, "requests", 560)
    a.click("[data-act=approve]"); a.click("#dlgOK"); a.wait_for_selector("#reqDone .t-ok")
    fill_access(e, "sam-phone", "plant-historian", "30m", "<img src=x onerror=alert(1)>", "#newRequest")
    e.click("#dlgOK"); a.wait_for_selector("[data-act=deny]")
    check("hostile text in a reason is shown as text", "<img src=x" in a.inner_text("#reqWaiting") and a.locator("#reqWaiting img").count() == 0)
    a.click("[data-act=deny]"); a.click("[data-reason] >> nth=0"); a.click("#dlgOK")
    try:
        e.wait_for_selector("#reqDone .t-bad", timeout=8000); refused = True
    except Exception:
        refused = False
    check("a refused request is shown as Refused to the engineer", refused)
    e.click("#nav a[href='#/access']")
    check("the approved access opens for the engineer", row(e, "scada-hmi", "59m left"))

    print("== revoke")
    a.click("#nav a[href='#/access']")
    agent("/partition", {"on": True})
    a.locator("#list .row", has_text="sam-phone").locator("[data-act=revoke]").click()
    a.click("#dlgOK")
    check("a revoke without a reason is not sent", a.is_visible("#dlgOK"))
    a.click("[data-reason] >> nth=0"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    a.wait_for_timeout(6500)
    check("gateway cut off: it stays Revoke pending", row(a, "sam-phone", "Revoke pending", 500))
    check("with the latest time it must stop", "Stops by" in a.locator("#list .row", has_text="sam-phone").inner_text())
    check("and the gateway indeed still lets the device in", allowed("sam-phone", "scada-hmi") is True)
    shot(a, "access", 1000)
    a.locator("#list .row", has_text="sam-phone").locator("[data-act=details]").click()
    a.wait_for_timeout(300)
    d = a.inner_text("#drawerBody")
    check("details say it is not confirmed and give the worst case", "Not confirmed by the gateway yet" in d and "Worst case" in d, d)
    agent("/partition", {"on": False})
    a.locator("#drawerBody .verdict", has_text="Revoked and confirmed").wait_for(timeout=12000)
    check("gateway back: Revoked and confirmed", True)
    check("and the gateway indeed blocks the device", allowed("sam-phone", "scada-hmi") is False)
    a.wait_for_timeout(5800)
    shot(a, "details")
    a.keyboard.press("Escape"); a.wait_for_timeout(200)
    check("Escape closes the details", not a.is_visible("#drawerBody"))
    a.click("#seg [data-act=f-ended]")
    check("ended access is under Ended", row(a, "sam-phone", "Revoked and confirmed", 1000))
    a.click("#seg [data-act=f-now]")
    a.fill("#q", "nothing-like-this")
    check("search with no match says so", "Nothing matches" in a.inner_text("#list")); a.fill("#q", "")

    print("== other pages, dark colours, small screen")
    for v, name in (("network", "setup"), ("activity", "activity"), ("guide", "guide")):
        a.click(f"#nav a[href='#/{v}']"); a.wait_for_timeout(700); shot(a, name, 1200 if v == "network" else 900)
        check(f"{v} page has content", len(a.inner_text(f"#v-{v}")) > 150)
    a.click("#nav a[href='#/activity']"); a.click("[data-src=agent]"); a.wait_for_selector("#activity .tag")
    check("gateway log entries are labelled simulated", "Simulated" in a.inner_text("#activity"))
    a.click("#nav a[href='#/access']"); a.click("[data-act=theme]"); shot(a, "access-dark", 1000); a.click("[data-act=theme]")
    a.click("#nav a[href='#/guide']")
    sizes = a.evaluate("[...document.querySelectorAll('.jstep')].map((e) => [Math.round(e.getBoundingClientRect().height), getComputedStyle(e).fontSize].join())")
    check("the three steps in the guide look alike", len(sizes) == 3 and len(set(sizes)) == 1, sizes)
    m = page(ADMIN, 390, 844)
    check("no sideways scrolling on a phone", m.evaluate("document.documentElement.scrollWidth") <= 390)
    shot(m, "access-phone")

    print("== setup: people, devices, services")
    a.click("#nav a[href='#/network']")
    a.click("[data-act=add-person]"); a.fill("#dlg [name=name]", "Nour Adel"); a.fill("#dlg [name=email]", "sam.engineer@example.com"); a.click("#dlgOK")
    a.wait_for_selector("#dlgErr:not([hidden])")
    check("an email that is taken is refused in the form", "already exists" in a.inner_text("#dlgErr"), a.inner_text("#dlgErr"))
    a.fill("#dlg [name=email]", "nour@example.com"); a.click("#dlgOK"); a.wait_for_selector("#dlg .secret")
    nour = a.input_value("#dlg .secret input")
    a.keyboard.press("Escape"); a.wait_for_timeout(200)
    check("Escape does not close the one-time token", a.is_visible("#dlg .secret"))
    a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    a.locator("[data-act=wgfile] >> nth=0").click()
    check("no WireGuard file before the gateway has an address, and the page says why", a.locator("#toasts", has_text="first set the gateway").wait_for() is None)
    a.click("[data-act=gateway]"); a.fill("#dlg [name=key]", "0qFVMjRZYYaPCbBWsPfpmL4ZXQm4LhBpyuEYjXVZE1s="); a.fill("#dlg [name=endpoint]", "gw 1"); a.click("#dlgOK")
    a.wait_for_selector("#dlgErr:not([hidden])")
    check("a malformed gateway address is refused", "host name or IP" in a.inner_text("#dlgErr"), a.inner_text("#dlgErr"))
    a.fill("#dlg [name=endpoint]", "vpn.example.com:51820"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    sent = []
    a.on("request", lambda r: sent.append(r.url + (r.post_data or "")))
    a.click("[data-act=add-device]"); a.locator("#dlg .opt", has_text="Nour Adel").click(); a.fill("#dlg [name=name]", "nour-laptop")
    a.click("#genKey"); a.locator("#dlg", has_text="Key pair ready").wait_for()
    pub = a.input_value("#dlg [name=key]")
    shot(a, "add-device"); a.click("#dlgOK"); a.wait_for_selector("#dlg .secret")
    priv = a.locator("#dlg .secret input").nth(0).input_value()
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    import base64
    real = base64.b64encode(X25519PrivateKey.from_private_bytes(base64.b64decode(priv)).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    check("the key pair made in the browser is a real pair", real == pub, (real, pub))
    with a.expect_download() as dl:
        a.click("#wgDownload")
    conf = open(dl.value.path()).read()
    check("the downloaded WireGuard file is complete", f"PrivateKey = {priv}\n" in conf and "Endpoint = vpn.example.com:51820" in conf and "PASTE" not in conf and dl.value.suggested_filename == "nour-laptop.conf", dl.value.suggested_filename)
    check("the private key was never sent to the server", not any(priv in x or priv.rstrip("=") in x for x in sent))
    a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    a.click("[data-act=add-service]"); a.fill("#dlg [name=name]", "wiki"); a.fill("#dlg [name=address]", "10.20.0.40:443"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    a.click("#nav a[href='#/access']"); a.click("#newAccess"); a.locator("#dlg .opt", has_text="Nour Adel").click()
    a.check("#dlg input[value=wiki]", force=True); a.fill("#dlg [name=reason]", "WO-4520 first day"); a.click("#dlgOK")
    check("the new person reaches the new service, confirmed", row(a, "wiki", "Active"))
    sid = a.evaluate("async () => (await api('/api/directory')).services.find((s) => s.Name === 'wiki').ID")
    ask = lambda: agent("/check", {"device_key": pub, "service_id": sid})["decision"]
    check("and the gateway indeed lets the device in", ask() == "ALLOW")
    n = browser.new_context(ignore_https_errors=True).new_page(); n.goto(f"{BASE}/#actor=nour@example.com&tok={nour}")
    n.wait_for_selector("#tiles .tile")
    check("the new person can sign in, and sees no Setup buttons", "Nour Adel" in n.inner_text("#me") and n.locator("[data-act^=add-]").count() == 0)
    n.click("#nav a[href='#/network']"); n.click("[data-act=wgfile]"); n.wait_for_selector("#dlg .conf")
    check("a person can read their own device's file, without the private key", "PASTE_THIS" in n.inner_text("#dlg .conf") and "10.20.0.40/32" in n.inner_text("#dlg .conf"))
    shot(n, "wireguard-file"); n.click("#dlgOK"); n.wait_for_selector("#dlg", state="hidden")
    a.click("#nav a[href='#/network']"); a.locator("#network .card", has_text="nour@example.com").locator("[data-act=offboard]").click()
    check("offboarding says what will be revoked", "1 open access grant" in a.inner_text("#dlg"))
    a.click("[data-reason] >> nth=0"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    n.wait_for_selector("#signin:not([hidden])", timeout=9000)
    check("offboarding signs the person out", "signed out" in n.inner_text("#signinErr"))
    card = a.locator("#network .card", has_text="nour@example.com")
    check("their card says offboarded, without an Offboard button", "offboarded" in card.inner_text() and card.locator("[data-act=offboard]").count() == 0)
    a.click("#nav a[href='#/access']"); a.click("#seg [data-act=f-ended]")
    check("and closes their access, confirmed", row(a, "wiki", "Revoked and confirmed"))
    check("and the gateway indeed blocks the device", ask() == "DENY")

    print("== a second gateway, the log, giving again")
    a.click("#nav a[href='#/network']"); a.click("[data-act=add-gateway]"); a.fill("#dlg [name=name]", "gw-plant-1"); a.click("#dlgOK")
    a.wait_for_selector("#dlgErr:not([hidden])")
    check("a gateway name that is taken is refused", "already exists" in a.inner_text("#dlgErr"), a.inner_text("#dlgErr"))
    a.fill("#dlg [name=name]", "gw-plant-2"); check("typing takes the old message away", a.locator("#dlgErr").is_hidden()); shot(a, "add-gateway"); a.click("#dlgOK"); a.wait_for_selector("#wgDownload")
    check("the page says that this address works only on this computer", "only on this computer" in a.inner_text("#dlg"), a.inner_text("#dlg"))
    with a.expect_download() as dl:
        a.click("#wgDownload")
    gwfile = dl.value.path()
    gw = json.load(open(gwfile))
    check("the gateway file holds nothing about people or devices", sorted(gw) == ["agent_id", "agent_name", "agent_token", "controller_cert_pem", "controller_pubkey", "controller_url", "services"], sorted(gw))
    shot(a, "gateway-file"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
    card = a.locator("#network .card", has_text="gw-plant-2").first
    check("until it runs it is Never connected, and its blocking is not known", "Never connected" in card.inner_text() and "not known yet" in card.inner_text(), card.inner_text())
    second = subprocess.Popen([os.environ.get("PACP", "bin/pacp"), "agent", "-gateway", gwfile, "-listen", "127.0.0.1:18099", "-sync", "1s"], stderr=subprocess.DEVNULL)
    try:
        a.locator("#network .card", has_text="gw-plant-2").filter(has_text="In contact").first.wait_for(timeout=15000)
        check("started with that file it is In contact", True)
        a.click("[data-act=add-service]"); a.fill("#dlg [name=name]", "printer"); a.fill("#dlg [name=address]", "10.30.0.9:631")
        a.locator("#dlg .opt", has_text="gw-plant-2").click(); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        a.click("#nav a[href='#/access']"); a.click("#seg [data-act=f-now]")
        fill_access(a, "sam-maint-laptop", "printer", "1h", "WO-4600 label printer"); a.click("#dlgOK")
        check("a service behind the second gateway opens, confirmed", row(a, "printer", "Active"))
        a.click("#nav a[href='#/network']"); a.locator("#network .card", has_text="gw-plant-2").locator("[data-act=gwfile]").click()
        a.click("#dlgOK"); a.wait_for_selector("#wgDownload"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        try:
            a.locator("#network .card", has_text="gw-plant-2").filter(has_text="Out of contact").first.wait_for(timeout=45000); out = True
        except Exception:
            out = False
        check("a new file stops the old one", out)
        card = lambda name: a.locator("#network .card", has_text=name).first
        def shows(n, *texts):  # the page redraws a moment after a dialog closes
            for _ in range(50):
                if sum(a.locator("#network .card", has_text=t).count() for t in texts) == n:
                    return True
                a.wait_for_timeout(100)
            return False
        check("a gateway with services cannot be removed", card("gw-plant-2").locator("[data-act=rm-gateway]").count() == 0)
        a.click("[data-act=add-service]"); shot(a, "add-service"); a.fill("#dlg [name=name]", "plant-dns"); a.fill("#dlg [name=address]", "[fd00:30::9]:53")
        a.locator("#dlg .opt", has_text="UDP").click(); a.locator("#dlg .opt", has_text="gw-plant-2").click(); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        check("a UDP service with an IPv6 address is added", shows(1, "[fd00:30::9]:53/udp"))
        a.locator("#network .card", has_text="[fd00:30::9]").locator("[data-act=rm-service]").click()
        check("removing says how to change an address", "add it again" in a.inner_text("#dlg")); shot(a, "remove-service")
        a.click("[data-reason] >> nth=0"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        a.locator("#network .card", has_text="10.30.0.9:631").locator("[data-act=rm-service]").click()
        check("removing a service in use says what will be revoked", "1 open access grant" in a.inner_text("#dlg"), a.inner_text("#dlg"))
        a.click("[data-reason] >> nth=2"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        check("both services are gone from Setup", shows(0, "10.30.0.9:631", "[fd00:30::9]"))
        card("gw-plant-2").locator("[data-act=rm-gateway]").click(); a.click("[data-reason] >> nth=0"); a.click("#dlgOK"); a.wait_for_selector("#dlgErr:not([hidden])")
        check("a gateway that has not confirmed the closing stays", "not yet confirmed" in a.inner_text("#dlgErr"), a.inner_text("#dlgErr"))
        a.click("[data-act=closedlg] >> nth=0"); a.wait_for_selector("#dlg", state="hidden")
        a.click("[data-act=add-gateway]"); a.fill("#dlg [name=name]", "gw-spare"); a.click("#dlgOK"); a.wait_for_selector("#wgDownload"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        card("gw-spare").locator("[data-act=rm-gateway]").click(); a.click("[data-reason] >> nth=0"); a.click("#dlgOK"); a.wait_for_selector("#dlg", state="hidden")
        check("an unused gateway is removed", shows(0, "gw-spare"))
    finally:
        second.terminate(); second.wait()
    a.click("#nav a[href='#/activity']"); a.click("[data-src=controller]"); a.fill("#aq", "gw-plant-2"); a.wait_for_timeout(1200)
    text = a.inner_text("#activity")
    check("searching the log finds the entry and only that", "Gateway added" in text and "WO-4471" not in text, text[:300])
    a.fill("#aq", "")
    with a.expect_download() as dl:
        a.click("[data-act=csv]")
    lines = list(csv.reader(open(dl.value.path(), encoding="utf-8-sig", newline="")))
    total = a.evaluate("async () => (await api('/api/audit')).events.length")
    check("the CSV has the whole log", lines[0][0] == "id" and abs(len(lines) - 1 - total) <= 2 and any("WO-4471" in x[-1] for x in lines), (len(lines), total))
    a.click("#nav a[href='#/access']"); a.click("#seg [data-act=f-ended]")
    a.locator("#list .row", has_text="sam-phone").locator("[data-act=new]").first.click()
    check("Give again starts from the same person, device and service", a.is_checked("#dlg input[name=device][value=sam-phone]") and a.is_checked("#dlg input[name=service][value=scada-hmi]"))
    a.click("[data-act=closedlg] >> nth=0")
    check("no Give again for a retired device", a.locator("#list .row", has_text="nour-laptop").locator("[data-act=new]").count() == 0)

    print("== server gone")
    a.route("**/api/**", lambda r: r.abort())
    a.wait_for_selector("#lost:not([hidden])", timeout=9000)
    check("the page says the data may be out of date", "out of date" in a.inner_text("#lost"), a.inner_text("#lost"))
    a.unroute("**/api/**"); a.wait_for_selector("#lost", state="hidden", timeout=9000)
    check("and recovers by itself", True)
    check("no script errors", not errors, errors)
    browser.close()
print(f"\nConsole checks: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)

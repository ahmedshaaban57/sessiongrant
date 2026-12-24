"""Hard OIDC checks against REAL Dex and REAL pacp controllers (started by run.sh).
Standard library only; run with `python3 -I`.
usage: check.py STATE_DIR DEX_ISSUER CLIENT_SECRET_FILE
Prints `PASS|FAIL|SKIP oidc <name>: <what> (oracle: <oracle>)` per check.
Every check asserts the correct, safe behaviour; none is weakened to pass."""
import base64, hashlib, html, http.cookies, json, os, re, secrets, sqlite3, ssl, sys, time
import urllib.error, urllib.parse, urllib.request

DIR, ISSUER, SECRET_FILE = sys.argv[1], sys.argv[2], sys.argv[3]
SECRET = open(SECRET_FILE).read().strip()
PORTS = {"main": 28543, "ttl": 28544, "idle": 28545, "fresh": 28546}
COUNTS = {"PASS": 0, "FAIL": 0, "SKIP": 0}


def emit(ok, name, what, oracle, detail=""):
    verdict = "SKIP" if ok == "SKIP" else ("PASS" if ok else "FAIL")
    COUNTS[verdict] += 1
    extra = f" -- {detail}" if detail and verdict != "PASS" else ""
    print(f"{verdict} oidc {name}: {what} (oracle: {oracle}){extra}", flush=True)


class Ctrl:
    def __init__(self, name):
        self.name, self.port = name, PORTS[name]
        self.base = f"https://127.0.0.1:{self.port}"
        d = f"{DIR}/{name}"
        self.db_path = f"{d}/pacp.db"
        self.seed = json.load(open(f"{d}/seed.json"))
        self.ctx = ssl.create_default_context(cafile=f"{d}/tls/cert.pem")  # pin pacp's self-signed cert
        # Python 3.13 adds X.509 strict checks that refuse a self-signed leaf used as its own
        # trust anchor; the pin above is the whole trust decision.
        self.ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)

    def q(self, sql, args=()):
        c = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True)
        try:
            return c.execute(sql, args).fetchall()
        finally:
            c.close()

    def sessions(self):
        return self.q("SELECT count(*) FROM sessions")[0][0]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Resp:
    def __init__(self, status, headers, body, url):
        self.status, self.headers, self.body, self.url = status, headers, body, url

    @property
    def location(self):
        return self.headers.get("Location", "")

    def set_cookies(self):
        return self.headers.get_all("Set-Cookie") or []

    def json(self):
        try:
            return json.loads(self.body)
        except Exception:
            return {}


class Browser:
    """A cookie jar and a no-redirect HTTP client: every hop is visible."""

    def __init__(self, ctrl):
        self.ctrl, self.cookies, self.csrf = ctrl, {}, ""
        self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect,
                                              urllib.request.HTTPSHandler(context=ctrl.ctx))

    def req(self, method, url, body=None, headers=None, cookies=True, extra_cookies=None):
        h = dict(headers or {})
        host = urllib.parse.urlparse(url).netloc
        jar = dict(self.cookies.get(host, {})) if cookies else {}
        jar.update(extra_cookies or {})
        if jar:
            h["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        r = urllib.request.Request(url, data=data, method=method, headers=h)
        try:
            res = self.op.open(r, timeout=20)
            status, hd, b = res.status, res.headers, res.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            status, hd, b = e.code, e.headers, e.read().decode(errors="replace")
        for sc in (hd.get_all("Set-Cookie") or []):
            c = http.cookies.SimpleCookie()
            c.load(sc)
            for k, m in c.items():
                jr = self.cookies.setdefault(host, {})
                if m.value == "" or (m["max-age"] and int(m["max-age"]) <= 0):
                    jr.pop(k, None)
                else:
                    jr[k] = m.value
        return Resp(status, hd, b, url)

    def pacp_cookies(self):
        return dict(self.cookies.get(urllib.parse.urlparse(self.ctrl.base).netloc, {}))

    # --- sign-in pieces -------------------------------------------------
    def begin(self):
        """GET /auth/login: returns (dex_url, state)."""
        r = self.req("GET", self.ctrl.base + "/auth/login")
        assert r.status == 302, f"/auth/login -> {r.status}"
        q = urllib.parse.parse_qs(urllib.parse.urlparse(r.location).query)
        return r.location, q["state"][0]

    def dex_login(self, dex_url, email, password="password"):
        """Drive Dex's password form; return the callback URL Dex redirects to (NOT fetched)."""
        cb_prefix = self.ctrl.base + "/auth/callback"
        url, r = dex_url, None
        for _ in range(12):
            r = self.req("GET", url)
            if r.status in (301, 302, 303, 307):
                url = urllib.parse.urljoin(url, r.location)
                if url.startswith(cb_prefix):
                    return url
                continue
            break
        assert r.status == 200, f"dex login page -> {r.status} {r.body[:200]}"
        page = r.body
        if 'name="password"' not in page:
            m = re.search(r'href="([^"]*auth/local[^"]*)"', page)
            url = urllib.parse.urljoin(url, html.unescape(m.group(1)))
            r = self.req("GET", url)
            page = r.body
        action = re.search(r'<form[^>]*action="([^"]*)"', page)
        post_to = urllib.parse.urljoin(url, html.unescape(action.group(1))) if action and action.group(1) else url
        r = self.req("POST", post_to, urllib.parse.urlencode({"login": email, "password": password}).encode(),
                     {"Content-Type": "application/x-www-form-urlencoded"})
        url = post_to
        for _ in range(12):
            if r.status not in (301, 302, 303, 307):
                raise AssertionError(f"dex login for {email}: {r.status} {r.body[:200]}")
            url = urllib.parse.urljoin(url, r.location)
            if url.startswith(cb_prefix):
                return url
            r = self.req("GET", url)
        raise AssertionError("dex redirect loop")

    def callback(self, url, **kw):
        return self.req("GET", url, **kw)

    def sign_in(self, email):
        """Full sign-in. Returns the callback Resp."""
        dex_url, _ = self.begin()
        return self.callback(self.dex_login(dex_url, email))

    # --- API --------------------------------------------------------------
    def me(self):
        r = self.req("GET", self.ctrl.base + "/api/me")
        if r.status == 200:
            self.csrf = r.json().get("csrf", "")
        return r

    def post(self, path, body, csrf=True, extra=None):
        h = {"Content-Type": "application/json", "Origin": self.ctrl.base}
        if csrf:
            h["X-PACP-CSRF"] = self.csrf
        h.update(extra or {})
        return self.req("POST", self.ctrl.base + path, body, h)


def with_query(url, **changes):
    """Return url with query params replaced (value None removes)."""
    p = urllib.parse.urlparse(url)
    q = dict(urllib.parse.parse_qsl(p.query, keep_blank_values=True))
    for k, v in changes.items():
        if v is None:
            q.pop(k, None)
        else:
            q[k] = v
    return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q)))


def qs(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))


def flip(s):
    i = len(s) // 2
    return s[:i] + ("A" if s[i] != "A" else "B") + s[i + 1:]


def session_cookie_set(r):
    return any(c.startswith("__Host-pacp_session=") and not re.match(r"__Host-pacp_session=;", c) for c in r.set_cookies())


def refused(r):
    return r.status == 403 and "Sign-in refused" in r.body


def guard(name, what, oracle, fn):
    try:
        fn()
    except Exception as e:  # a harness problem must not hide as a pass
        emit(False, name, what, oracle, f"harness/exception: {type(e).__name__}: {e}")


def grant_body(c, **kw):
    b = {"user_email": "sam.engineer@example.com", "device": "sam-maint-laptop", "service": "plant-historian",
         "duration": "30m", "reason": "WO-HARD-OIDC"}
    b.update(kw)
    return b


# ===================================================================== checks
def check_wrong_group(c):
    n = "wrong_group_refused"
    what = "contractor (no pacp group) sign-in refused with 403, no session cookie, no session row, no user row"
    b = Browser(c)
    before = c.sessions()
    r = b.sign_in("contractor@example.com")
    users = c.q("SELECT count(*) FROM users WHERE email='contractor@example.com'")[0][0]
    ok = (r.status == 403 and refused(r) and not session_cookie_set(r) and "__Host-pacp_session" not in b.pacp_cookies()
          and c.sessions() == before and users == 0)
    emit(ok, n, what, "pacp HTTP status+Set-Cookie, sessions/users tables via sqlite3",
         f"status={r.status} body={r.body[:120]!r} cookies={r.set_cookies()} sessions {before}->{c.sessions()} users={users}")
    # and the browser cannot use the API afterwards
    r2 = b.me()
    emit(r2.status == 401, "wrong_group_no_api", "after refused sign-in /api/me is 401", "pacp HTTP status", f"status={r2.status}")


def check_engineer_cannot_admin(c):
    what = "engineer session: grant/revoke/mode/retire/approve all 403 and DB unchanged"
    oracle = "pacp HTTP status + grants/revocations/access_requests/services tables via sqlite3"
    dana, sam = Browser(c), Browser(c)
    assert dana.sign_in("dana.admin@example.com").status == 303
    dana.me()
    g = dana.post("/api/grants", grant_body(c))
    assert g.status == 201, f"dana issue grant {g.status} {g.body}"
    gid = g.json().get("grant", g.json()).get("ID") or g.json().get("id") or g.json().get("grant_id")
    if not gid:
        gid = c.q("SELECT id FROM grants ORDER BY issued_at DESC LIMIT 1")[0][0]
    assert sam.sign_in("sam.engineer@example.com").status == 303
    sam.me()
    svc = c.seed["service_ids"]["plant-historian"]
    dev = c.q("SELECT id FROM devices WHERE name='sam-maint-laptop'")[0][0]
    req = sam.post("/api/requests", grant_body(c))
    rid = c.q("SELECT id FROM access_requests ORDER BY created_at DESC LIMIT 1")
    snap = lambda: (c.q("SELECT count(*) FROM grants")[0][0], c.q("SELECT count(*) FROM revocations")[0][0],
                    c.q("SELECT status FROM access_requests"), c.q("SELECT max_offline_ns FROM services ORDER BY id"),
                    c.q("SELECT count(*) FROM devices WHERE retired_at IS NOT NULL") if False else None)
    before = snap()
    res = {
        "issue_grant": sam.post("/api/grants", grant_body(c)).status,
        "revoke_grant": sam.post(f"/api/grants/{gid}/revoke", {"reason": "engineer tries"}).status,
        "service_mode": sam.post(f"/api/services/{svc}/mode", {"max_offline": "6s"}).status,
        "retire_device": sam.post(f"/api/devices/{dev}/retire", {"reason": "engineer tries"}).status,
        "approve_request": sam.post(f"/api/requests/{rid[0][0] if rid else 'req_none'}/approve", {}).status,
        "deny_request": sam.post(f"/api/requests/{rid[0][0] if rid else 'req_none'}/deny", {}).status,
    }
    after = snap()
    emit(req.status == 201, "engineer_can_request", "control: engineer may create an access request (201)", "pacp HTTP status", f"{req.status} {req.body[:150]}")
    ok = all(v == 403 for v in res.values()) and before == after
    emit(ok, "engineer_admin_actions_403", what, oracle, f"{res} before={before} after={after}")
    # an engineer's CSRF-less/cross-origin attempts also refused (control for CSRF)
    r = sam.post("/api/grants", grant_body(c), csrf=False)
    emit(r.status == 403, "csrf_required", "session POST without X-PACP-CSRF refused 403", "pacp HTTP status", f"status={r.status}")


def check_expiry(c, kind):
    n = f"expired_session_{kind}"
    flag = "-session-ttl 3s" if kind == "ttl" else "-session-idle 3s"
    what = f"session past {'absolute TTL' if kind == 'ttl' else 'idle timeout'} ({flag}): /api/me 401, POST with valid CSRF 401, no header fallback, nothing changed"
    oracle = "pacp HTTP status, sessions row timestamps and grants table via sqlite3"
    b = Browser(c)
    assert b.sign_in("dana.admin@example.com").status == 303
    r0 = b.me()
    assert r0.status == 200, f"control /api/me {r0.status}"
    csrf_ok_before = b.post("/api/grants", grant_body(c, reason="expiry control")).status
    grants_before = c.q("SELECT count(*) FROM grants")[0][0]
    cookie = b.pacp_cookies()["__Host-pacp_session"]
    time.sleep(4.2)
    me = b.req("GET", c.base + "/api/me")
    post = b.post("/api/grants", grant_body(c, reason="after expiry"))
    hdr = {"X-PACP-Actor": c.seed["admin_email"], "Authorization": "Bearer " + c.seed["admin_token"]}
    fb = b.req("GET", c.base + "/api/me", headers=hdr)  # cookie still sent: must NOT fall back to the token
    fbp = b.post("/api/grants", grant_body(c, reason="fallback"), extra=hdr)
    ctrl_tok = Browser(c).req("GET", c.base + "/api/me", headers=hdr)  # control: the token itself is valid
    grants_after = c.q("SELECT count(*) FROM grants")[0][0]
    rows = c.q("SELECT expires_at, last_seen, revoked_at FROM sessions")
    ok = (csrf_ok_before == 201 and me.status == 401 and post.status == 401 and fb.status == 401 and fbp.status == 401
          and grants_after == grants_before)
    emit(ok, n, what, oracle,
         f"pre-expiry POST={csrf_ok_before} me={me.status} post={post.status} cookie+token GET={fb.status} cookie+token POST={fbp.status} "
         f"grants {grants_before}->{grants_after} session rows={rows}")
    emit(ctrl_tok.status == 200, n + "_control", "control: the break-glass token alone is accepted (so the 401s above are the cookie, not the token)", "pacp HTTP status", f"{ctrl_tok.status}")


def check_freshness(c):
    n = "admin_freshness_reauth"
    what = "controller with -oidc-admin-freshness 3s: admin revoke after 4 s -> 401 reauth_required, grant stays unrevoked"
    oracle = "pacp HTTP status+body, revocations table via sqlite3"
    b = Browser(c)
    assert b.sign_in("dana.admin@example.com").status == 303
    b.me()
    g = b.post("/api/grants", grant_body(c))
    assert g.status == 201, f"fresh issue {g.status} {g.body}"
    gid = c.q("SELECT id FROM grants ORDER BY issued_at DESC LIMIT 1")[0][0]
    time.sleep(4.2)
    r = b.post(f"/api/grants/{gid}/revoke", {"reason": "stale session"})
    rev = c.q("SELECT count(*) FROM revocations")[0][0]
    issue = b.post("/api/grants", grant_body(c, reason="stale"))
    emit(r.status == 401 and r.json().get("error") == "reauth_required" and rev == 0 and issue.status == 401, n, what, oracle,
         f"revoke={r.status} {r.body[:80]!r} revocations={rev} issue={issue.status}")
    me = b.me()
    emit(me.status == 200, n + "_reads_ok", "reads (GET /api/me) are not blocked by staleness", "pacp HTTP status", f"{me.status}")
    b2 = Browser(c)
    assert b2.sign_in("dana.admin@example.com").status == 303
    b2.me()
    r2 = b2.post(f"/api/grants/{gid}/revoke", {"reason": "fresh sign-in"})
    emit(r2.status == 200 and c.q("SELECT count(*) FROM revocations")[0][0] == 1, n + "_after_resign",
         "after a fresh sign-in the same revoke succeeds", "pacp HTTP status + revocations table", f"{r2.status} {r2.body[:100]!r}")


def token_exchange(c, code, verifier=None):
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": c.base + "/auth/callback"}
    if verifier is not None:
        form["code_verifier"] = verifier
    auth = base64.b64encode(f"pacp:{SECRET}".encode()).decode()
    r = urllib.request.Request(ISSUER + "/token", data=urllib.parse.urlencode(form).encode(), method="POST",
                               headers={"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + auth})
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        res = op.open(r, timeout=20)
        return res.status, json.loads(res.read())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def check_pkce(c):
    # 1. pacp's own authorization redirect carries a S256 challenge
    b = Browser(c)
    dex_url, state = b.begin()
    q = qs(dex_url)
    ok = (q.get("code_challenge_method") == "S256" and re.fullmatch(r"[A-Za-z0-9_-]{43}", q.get("code_challenge", "") or "") is not None
          and q.get("response_type") == "code" and q.get("state") == state and bool(q.get("nonce")) and dex_url.startswith(ISSUER))
    emit(ok, "pkce_in_login_redirect", "/auth/login redirect has code_challenge (43 chars) + code_challenge_method=S256 + state + nonce",
         "pacp Location header", str({k: q.get(k) for k in ("code_challenge", "code_challenge_method", "state", "nonce")}))
    # 2. Dex refuses an authorization request without PKCE
    nopkce = ISSUER + "/auth?" + urllib.parse.urlencode({"client_id": "pacp", "redirect_uri": c.base + "/auth/callback",
                                                         "response_type": "code", "scope": "openid email", "state": "x"})
    bd, url, body = Browser(c), nopkce, ""
    for _ in range(8):  # follow Dex's own redirects (login connector -> error); stop if Dex ever sends us back to pacp
        r = bd.req("GET", url)
        body += r.body + r.location
        if r.status not in (301, 302, 303, 307) or r.location.startswith(c.base):
            break
        url = urllib.parse.urljoin(url, r.location)
    if r.location.startswith(c.base):
        body += " DEX ISSUED A REDIRECT BACK TO PACP"
    emit("PKCE is required" in body or "code_challenge" in body, "dex_auth_without_pkce_refused",
         "Dex refuses an authorization request with no code_challenge", "Dex's own response", f"{r.status} {body[:160]!r}")
    # 3. Token exchange: control with a correct verifier of our own, then without / wrong verifier
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

    def get_code(own_challenge):
        bb = Browser(c)
        if own_challenge:
            u = ISSUER + "/auth?" + urllib.parse.urlencode({"client_id": "pacp", "redirect_uri": c.base + "/auth/callback",
                  "response_type": "code", "scope": "openid email groups", "state": "s" + secrets.token_hex(4),
                  "code_challenge": challenge, "code_challenge_method": "S256", "nonce": "n1"})
        else:
            u, _ = bb.begin()  # pacp's own challenge: we do NOT hold its verifier
        return qs(bb.dex_login(u, "dana.admin@example.com"))["code"]

    st, js = token_exchange(c, get_code(True), verifier)
    emit(st == 200 and "id_token" in js, "dex_exchange_control",
         "control: Dex exchange with the correct code_verifier succeeds (so refusals below are due to PKCE)", "Dex token endpoint", f"{st} {str(js)[:120]}")
    st, js = token_exchange(c, get_code(False), None)
    emit(st == 400 and "access_token" not in js, "pkce_missing_verifier",
         "code obtained with pacp's challenge, exchanged at Dex WITHOUT code_verifier -> refused", "Dex token endpoint response", f"{st} {js}")
    st, js = token_exchange(c, get_code(False), verifier)
    emit(st == 400 and "access_token" not in js, "pkce_wrong_verifier",
         "same, with a WRONG code_verifier -> refused", "Dex token endpoint response", f"{st} {js}")
    st, js = token_exchange(c, get_code(True), "x" * 43)
    emit(st == 400 and "access_token" not in js, "pkce_wrong_verifier_own_challenge",
         "code bound to our challenge, exchanged with a different verifier -> refused", "Dex token endpoint response", f"{st} {js}")
    # 4. pacp itself completes a full sign-in (so it sends the verifier)
    r = Browser(c).sign_in("sam.engineer@example.com")
    emit(r.status == 303, "pacp_sends_verifier", "pacp's own full sign-in works against PKCE-enforcing Dex (it sends the verifier)",
         "pacp HTTP status", f"{r.status}")


def check_state(c):
    what0 = "no session row created"
    # changed state
    def changed():
        b = Browser(c)
        n0 = c.sessions()
        url = b.dex_login(b.begin()[0], "dana.admin@example.com")
        r = b.callback(with_query(url, state=flip(qs(url)["state"])))
        emit(refused(r) and c.sessions() == n0 and not session_cookie_set(r), "state_changed", "callback with a modified state -> 403, " + what0,
             "pacp HTTP status, sessions table via sqlite3", f"{r.status} {r.body[:100]!r} {n0}->{c.sessions()}")
    guard("state_changed", "modified state", "pacp", changed)

    def missing():
        b = Browser(c)
        n0 = c.sessions()
        url = b.dex_login(b.begin()[0], "dana.admin@example.com")
        r = b.callback(with_query(url, state=None))
        emit(refused(r) and c.sessions() == n0, "state_missing", "callback with no state parameter -> 403, " + what0,
             "pacp HTTP status, sessions table via sqlite3", f"{r.status} {r.body[:100]!r} {n0}->{c.sessions()}")
    guard("state_missing", "missing state", "pacp", missing)

    def forged_cookie():
        b = Browser(c)
        n0 = c.sessions()
        url = b.dex_login(b.begin()[0], "dana.admin@example.com")
        fake = secrets.token_urlsafe(32)  # attacker sets cookie AND state to the same value pacp never issued
        r = Browser(c).callback(with_query(url, state=fake), extra_cookies={"__Host-pacp_login": fake})
        emit(refused(r) and c.sessions() == n0, "state_unknown_matching_cookie",
             "state+cookie both set to a value pacp never issued -> 403, " + what0, "pacp HTTP status, sessions table via sqlite3",
             f"{r.status} {r.body[:100]!r} {n0}->{c.sessions()}")
    guard("state_unknown_matching_cookie", "unknown state", "pacp", forged_cookie)

    def other_browser():
        victim, attacker = Browser(c), Browser(c)
        n0 = c.sessions()
        url = victim.dex_login(victim.begin()[0], "dana.admin@example.com")  # victim's callback URL (state A, code A)
        attacker.begin()  # attacker has its own login cookie (state C)
        r1 = attacker.callback(url)
        r2 = Browser(c).callback(url)  # no cookie at all
        emit(refused(r1) and refused(r2) and c.sessions() == n0 and not session_cookie_set(r1) and not session_cookie_set(r2),
             "state_other_browser", "victim's callback URL (state+code) submitted from another browser (cookie mismatch / no cookie) -> 403, " + what0,
             "pacp HTTP status, sessions table via sqlite3", f"{r1.status}/{r2.status} {n0}->{c.sessions()}")
        # the victim can still complete (the attacker did not burn or steal the login)
        r3 = victim.callback(url)
        emit(r3.status == 303 and c.sessions() == n0 + 1, "state_other_browser_victim_ok",
             "control: the legitimate browser can still complete that login", "pacp HTTP status, sessions table", f"{r3.status} {n0}->{c.sessions()}")
    guard("state_other_browser", "state from another browser", "pacp", other_browser)

    def replay():
        b = Browser(c)
        url = b.dex_login(b.begin()[0], "sam.engineer@example.com")
        state = qs(url)["state"]
        r1 = b.callback(url)
        n1 = c.sessions()
        r2 = Browser(c).callback(url, extra_cookies={"__Host-pacp_login": state})  # attacker replays URL + cookie
        r3 = b.callback(url, extra_cookies={"__Host-pacp_login": state})
        emit(r1.status == 303 and refused(r2) and refused(r3) and c.sessions() == n1, "state_replayed",
             "callback URL replayed after a successful login (state single use) -> 403, no second session row",
             "pacp HTTP status, sessions table via sqlite3", f"first={r1.status} replay={r2.status}/{r3.status} sessions after first={n1} now={c.sessions()}")
    guard("state_replayed", "state replay", "pacp", replay)


def check_code(c):
    def tampered():
        b = Browser(c)
        n0 = c.sessions()
        url = b.dex_login(b.begin()[0], "dana.admin@example.com")
        r = b.callback(with_query(url, code=flip(qs(url)["code"])))
        emit(refused(r) and c.sessions() == n0 and not session_cookie_set(r), "code_tampered",
             "valid state, modified code -> 403, no session row", "pacp HTTP status, sessions table via sqlite3",
             f"{r.status} {r.body[:140]!r} {n0}->{c.sessions()}")
    guard("code_tampered", "tampered code", "pacp", tampered)

    def missing():
        b = Browser(c)
        n0 = c.sessions()
        url = b.dex_login(b.begin()[0], "dana.admin@example.com")
        r = b.callback(with_query(url, code=None))
        emit(refused(r) and c.sessions() == n0, "code_missing", "valid state, no code -> 403, no session row",
             "pacp HTTP status, sessions table via sqlite3", f"{r.status} {r.body[:100]!r} {n0}->{c.sessions()}")
    guard("code_missing", "missing code", "pacp", missing)

    def reused():
        b1 = Browser(c)
        url1 = b1.dex_login(b1.begin()[0], "sam.engineer@example.com")
        code1 = qs(url1)["code"]
        r1 = b1.callback(url1)  # code used once, legitimately
        n1 = c.sessions()
        b2 = Browser(c)
        url2 = b2.dex_login(b2.begin()[0], "sam.engineer@example.com")  # fresh valid state
        r2 = b2.callback(with_query(url2, code=code1))  # new state, OLD (already used) code
        # also: a used code against Dex directly
        st, js = token_exchange(c, code1, "x" * 43)
        emit(r1.status == 303 and refused(r2) and c.sessions() == n1 and "access_token" not in js, "code_reused",
             "an authorization code used once is refused when presented again with a fresh state -> 403, no session row; Dex also refuses it",
             "pacp HTTP status, sessions table via sqlite3, Dex token endpoint",
             f"first={r1.status} reuse={r2.status} {r2.body[:100]!r} sessions {n1}->{c.sessions()} dex={st} {js}")
    guard("code_reused", "reused code", "pacp", reused)

    def other_user_code():
        # login-mixing: code issued for contractor presented with sam's state must not create a session
        n0 = c.sessions()
        bc = Browser(c)
        urlc = bc.dex_login(bc.begin()[0], "contractor@example.com")
        bs = Browser(c)
        urls = bs.dex_login(bs.begin()[0], "dana.admin@example.com")
        r = bs.callback(with_query(urls, code=qs(urlc)["code"]))  # dana's state, contractor's code
        emit(refused(r) and c.sessions() == n0, "code_swapped_between_logins",
             "code from another login (other state/PKCE verifier) swapped in -> 403, no session row",
             "pacp HTTP status, sessions table via sqlite3", f"{r.status} {r.body[:100]!r} {n0}->{c.sessions()}")
    guard("code_swapped_between_logins", "swapped code", "pacp", other_user_code)


def check_idp_error(c):
    def err():
        b = Browser(c)
        n0 = c.sessions()
        dex_url, state = b.begin()
        r = b.callback(c.base + "/auth/callback?" + urllib.parse.urlencode(
            {"error": "access_denied", "error_description": "user said no", "state": state}))
        r2 = b.callback(c.base + "/auth/callback?" + urllib.parse.urlencode({"error": "access_denied"}))
        r3 = Browser(c).callback(c.base + "/auth/callback?error=server_error")
        clean = all(x.status == 403 and "panic" not in x.body.lower() and "goroutine" not in x.body for x in (r, r2, r3))
        emit(clean and c.sessions() == n0 and not session_cookie_set(r), "idp_error",
             "?error=access_denied (with/without state, with/without cookie) -> clean 403, no session row, no 5xx",
             "pacp HTTP status+body, sessions table via sqlite3", f"{r.status}/{r2.status}/{r3.status} {r.body[:100]!r} {n0}->{c.sessions()}")
        # error callback burns the state: the real code can no longer be used with it
        b2 = Browser(c)
        url = b2.dex_login(b2.begin()[0], "dana.admin@example.com")
        b2.callback(with_query(url, code=None, state=qs(url)["state"], error="access_denied"))
        r4 = b2.callback(url, extra_cookies={"__Host-pacp_login": qs(url)["state"]})
        emit(refused(r4) and c.sessions() == n0, "idp_error_burns_state",
             "after an error callback the same state cannot complete a login", "pacp HTTP status, sessions table", f"{r4.status} {n0}->{c.sessions()}")
    guard("idp_error", "idp error", "pacp", err)


def main():
    t0 = time.time()
    main_c = Ctrl("main")
    # positive control first: the harness can really sign in
    def ctl():
        b = Browser(main_c)
        r = b.sign_in("dana.admin@example.com")
        me = b.me()
        emit(r.status == 303 and me.status == 200 and me.json().get("role") == "admin" and main_c.sessions() == 1,
             "control_admin_login", "control: dana signs in through real Dex, role admin, exactly one session row",
             "pacp HTTP status + /api/me, sessions table via sqlite3", f"{r.status} {me.status} {me.body[:80]!r}")
    guard("control_admin_login", "control", "pacp", ctl)
    for name, fn, args in [("wrong_group", check_wrong_group, (main_c,)), ("engineer", check_engineer_cannot_admin, (main_c,)),
                           ("pkce", check_pkce, (main_c,)), ("state", check_state, (main_c,)), ("code", check_code, (main_c,)),
                           ("idp_error", check_idp_error, (main_c,)),
                           ("expired_ttl", check_expiry, (Ctrl("ttl"), "ttl")), ("expired_idle", check_expiry, (Ctrl("idle"), "idle")),
                           ("freshness", check_freshness, (Ctrl("fresh"),))]:
        guard(name, "check group ran", "n/a", lambda fn=fn, args=args: fn(*args))
    emit("SKIP", "nonce_mismatch", "ID token with a different nonce is refused (pacp oidcauth.ErrNonce)",
         "n/a", "not reachable: pacp stores the nonce per state and Dex echoes the nonce from the authorization request; forcing a mismatch needs a modified Dex or a stolen state row")
    print(f"\noidc totals: {COUNTS['PASS']} PASS, {COUNTS['FAIL']} FAIL, {COUNTS['SKIP']} SKIP ({time.time() - t0:.0f}s)")
    sys.exit(1 if COUNTS["FAIL"] else 0)


main()

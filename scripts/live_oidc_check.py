"""End-to-end OIDC sign-in checks against a running pacp controller and Dex.
Started by scripts/live-oidc.sh. Standard library only.
usage: live_oidc_check.py CONTROLLER_URL CERT_PEM DEX_ISSUER"""
import http.cookiejar, html, json, re, ssl, sys, urllib.error, urllib.parse, urllib.request

BASE, CERT, ISSUER = sys.argv[1], sys.argv[2], sys.argv[3]
ctx = ssl.create_default_context(cafile=CERT)  # trust only pacp's pinned self-signed cert
# Python 3.13+ adds X.509 strict checks that refuse a self-signed leaf used as
# its own trust anchor; the pin above is the whole trust decision here.
ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
PASS = FAIL = 0


def check(desc, want, got):
    global PASS, FAIL
    ok = want == got
    PASS, FAIL = PASS + ok, FAIL + (not ok)
    print(f"    {'PASS' if ok else 'FAIL'}  {desc}: " + (f"{got}" if ok else f"want {want!r} got {got!r}"))


class Browser:
    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
                                              urllib.request.HTTPCookieProcessor(self.jar))
        self.csrf = ""

    def req(self, method, url, body=None, headers=None):
        data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            res = self.op.open(r)
            return res.status, res.read().decode(), res.geturl()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.geturl()

    def sign_in(self, email):
        code, page, url = self.req("GET", BASE + "/auth/login")
        if 'name="password"' not in page:
            m = re.search(r'href="([^"]*auth/local[^"]*)"', page)
            code, page, url = self.req("GET", urllib.parse.urljoin(url, html.unescape(m.group(1))))
        action = re.search(r'<form[^>]*action="([^"]*)"', page)
        post_to = urllib.parse.urljoin(url, html.unescape(action.group(1))) if action and action.group(1) else url
        code, page, url = self.req("POST", post_to, urllib.parse.urlencode({"login": email, "password": "password"}).encode(),
                                   {"Content-Type": "application/x-www-form-urlencoded"})
        return code, url

    def me(self):
        code, body, _ = self.req("GET", BASE + "/api/me")
        d = json.loads(body) if code == 200 else {}
        self.csrf = d.get("csrf", "")
        return code, d

    def post(self, path, body, csrf=True):
        h = {"Content-Type": "application/json", "Origin": BASE}
        if csrf:
            h["X-PACP-CSRF"] = self.csrf
        return self.req("POST", BASE + path, body, h)[0]

    def cookie_names(self):
        return sorted(c.name for c in self.jar)


grant = {"user_email": "sam.engineer@example.com", "device": "sam-maint-laptop", "service": "plant-historian",
         "duration": "30m", "reason": "WO-OIDC live check"}

print("== admin signs in through Dex (code + PKCE)")
dana = Browser()
code, url = dana.sign_in("dana.admin@example.com")
check("lands back on the console", (200, BASE + "/"), (code, url))
check("only the session cookie is left", ["__Host-pacp_session"], dana.cookie_names())
code, d = dana.me()
check("/api/me", (200, "session", "dana.admin@example.com", "admin"), (code, d.get("via"), d.get("email"), d.get("role")))
check("issue grant without CSRF header", 403, dana.post("/api/grants", grant, csrf=False))
check("issue grant with CSRF header", 201, dana.post("/api/grants", grant))

print("== engineer signs in")
sam = Browser()
sam.sign_in("sam.engineer@example.com")
code, d = sam.me()
check("/api/me", (200, "engineer"), (code, d.get("role")))
check("engineer cannot issue a grant", 403, sam.post("/api/grants", grant))

print("== user in no pacp group")
code, _ = Browser().sign_in("contractor@example.com")
check("sign-in refused", 403, code)

print("== logout")
check("logout", 200, dana.post("/auth/logout", {}))
check("/api/me after logout", 401, dana.me()[0])

print("== Dex refuses an authorization request without PKCE")
q = urllib.parse.urlencode({"client_id": "pacp", "redirect_uri": BASE + "/auth/callback", "response_type": "code",
                            "scope": "openid email", "state": "x"})
class StopAtPacp(urllib.request.HTTPRedirectHandler):
    """Follow Dex's own redirects; stop before going back to pacp."""
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        if newurl.startswith(BASE):
            return None
        return super().redirect_request(req, fp, code, msg, hdrs, newurl)


nop = urllib.request.build_opener(urllib.request.ProxyHandler({}), StopAtPacp())
try:
    res = nop.open(ISSUER + "/auth?" + q)
    loc, body = "", res.read().decode()
except urllib.error.HTTPError as e:
    loc, body = e.headers.get("Location", ""), e.read().decode()
err = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
check("no PKCE -> refused", True, "PKCE is required" in body or "code_challenge" in " ".join(err.get("error_description", [])))

print("== audit trail (control plane)")
viewer = Browser()
viewer.sign_in("dana.admin@example.com")
viewer.me()
code, body, _ = viewer.req("GET", BASE + "/api/audit")
kinds = [e["Kind"] for e in json.loads(body)["events"]]
for k in ["identity_linked", "login_succeeded", "login_denied", "logout", "grant_issued"]:
    check(f"audit has {k}", True, k in kinds)

print(f"\nLive OIDC checks: {PASS} passed, {FAIL} failed  (Dex {ISSUER}, controller {BASE})")
sys.exit(1 if FAIL else 0)

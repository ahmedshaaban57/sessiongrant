"""Opens the data of an older release with this version, then runs the older gateway against the new server.

usage: upgrade.py OLD_PACP NEW_PACP      (about 30 seconds; blocking is simulated)
"""
import json, os, ssl, subprocess, sys, tempfile, time, urllib.request

OLD, NEW = map(os.path.abspath, sys.argv[1:3])
D = tempfile.mkdtemp(prefix="upgrade-")
DATA, URL, AGENT = f"{D}/data", "https://127.0.0.1:18443", "http://127.0.0.1:18081"
P = F = 0


def chk(what, want, got):
    global P, F
    P, F = P + (want == got), F + (want != got)
    print("PASS" if want == got else "FAIL", what, "" if want == got else f"| want {want!r} got {got!r}", flush=True)


def call(method, url, body=None, tok=None):
    r = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(),
                               headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}", "X-PACP-Actor": seed["admin_email"]} if tok else {})})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl._create_unverified_context())).open(r, timeout=10) as f:
        return json.load(f)


def api(method, path, body=None):
    return call(method, URL + path, body, seed["user_tokens"][seed["admin_email"]])


def until(f, seconds=20):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if f():
                return True
        except OSError:
            pass
        time.sleep(0.3)
    return False


def start(*cmd):
    p = subprocess.Popen(cmd, stdout=open(f"{D}/log", "a"), stderr=subprocess.STDOUT)
    running.append(p)
    return p


def stop(p):
    p.terminate()
    p.wait(20)
    running.remove(p)


def give(service):
    return api("POST", "/api/grants", {"user_email": "sam.engineer@example.com", "device": "sam-maint-laptop", "service": service, "duration": "30m", "reason": "upgrade test"})["id"]


def status(g):
    return api("GET", f"/api/grants/{g}")["status"]


running = []
up = ["up", "-dir", DATA, "-addr", "127.0.0.1:18443", "-agent-addr", "127.0.0.1:18081", "-no-browser"]
try:
    p = start(OLD, *up)
    chk("the older version starts", True, until(lambda: os.path.exists(f"{DATA}/seed.json") and call("GET", AGENT + "/status")))
    seed = json.load(open(f"{DATA}/seed.json"))
    closed, kept = give("plant-historian"), None
    chk("access given in it is confirmed", True, until(lambda: status(closed).startswith("ACTIVE")))
    api("POST", f"/api/grants/{closed}/revoke", {"reason": "done"})
    chk("and a revoke", True, until(lambda: status(closed) .startswith("REVOKED (")))
    kept = give("plant-historian")
    chk("second access is confirmed", True, until(lambda: status(kept).startswith("ACTIVE")))
    before = api("GET", "/api/directory")
    stop(p)

    p = start(NEW, *up)
    chk("this version starts on the same data", True, until(lambda: call("GET", AGENT + "/status") and api("GET", "/api/directory")))
    after = api("GET", "/api/directory")
    for k in ("users", "devices", "services", "agents"):
        ids = lambda d: [(x.get("ID") or x.get("id")) for x in d[k]]
        chk(f"{k} are unchanged", ids(before), ids(after))
    chk("the revoked access is still revoked", True, status(closed).startswith("REVOKED ("))
    chk("the open access is still open", True, until(lambda: status(kept).startswith("ACTIVE")))
    stop(p)
    v = subprocess.run([NEW, "audit-verify", "-dir", DATA], capture_output=True, text=True)
    chk("the log is whole", (0, True), (v.returncode, "OK:" in v.stdout))

    s = start(NEW, "serve", "-db", f"{DATA}/pacp.db", "-tls-dir", f"{DATA}/tls", "-addr", "127.0.0.1:18443")
    chk("the new server alone starts", True, until(lambda: api("GET", "/api/directory")))
    a = start(OLD, "agent", "-seed", f"{DATA}/seed.json", "-listen", "127.0.0.1:18081", "-controller", URL)
    chk("an older gateway gets on with the new server", True, until(lambda: status(kept).startswith("ACTIVE")))
    api("POST", f"/api/grants/{kept}/revoke", {"reason": "done"})
    chk("and it still closes what it knows", True, until(lambda: status(kept) .startswith("REVOKED (")))
finally:
    if F:
        print("".join(l for l in open(f"{D}/log") if " GET /api" not in l)[-3000:])
    for p in list(running):
        stop(p)
print(f"\nUPGRADE TESTS: {P} passed, {F} failed")
sys.exit(bool(F))

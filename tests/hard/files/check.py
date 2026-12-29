"""Checks the activity log's signature chain and the encrypted backup with other
people's programs: Python's sqlite3, hashlib and cryptography, and the age command.

usage: check.py PACP AGE     (needs: pip install cryptography)
Everything happens in a temporary folder.
"""
import base64, csv, hashlib, io, json, os, pty, sqlite3, subprocess, sys, tempfile, zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PACP, AGE = map(os.path.abspath, sys.argv[1:3])
PASS = FAIL = 0


def check(what, ok, got=""):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(ok), FAIL + (not ok)
    print(f"{'PASS' if ok else 'FAIL'} files {what}" + (f" -- got {got!r}" if not ok else ""))


def pacp(*args, ok=True):
    r = subprocess.run([PACP, *args], capture_output=True, text=True)
    if ok and r.returncode:
        sys.exit(f"pacp {args}: {r.stderr}")
    return r


def age(phrase, *args):
    """Runs age, which reads a passphrase only from a terminal."""
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(AGE, [AGE, *args])
    seen = b""
    while True:
        try:
            b = os.read(fd, 1024)
        except OSError:
            break
        if not b:
            break
        seen += b
        if b"passphrase" in seen and seen.rstrip().endswith(b":"):
            os.write(fd, phrase.encode() + b"\n")
            seen = b""
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


def verify_chain(db, pub):
    """Reads the log as docs/SIGNING_KEY.md describes it; returns (entries, last hash)."""
    key, prev, n = Ed25519PublicKey.from_public_bytes(pub), b"", 0
    c = sqlite3.connect(db)
    for row in c.execute("""SELECT e.id,e.recorded_at,e.source,e.actor,e.kind,e.grant_id,e.agent_id,e.agent_time,e.agent_seq,e.simulated,e.message,
            a.hash,a.signature FROM audit_events e LEFT JOIN audit_chain a ON a.event_id=e.id ORDER BY e.id"""):
        raw = json.dumps(list(row[:11]), ensure_ascii=False, separators=(",", ":")) + "\n"
        prev = hashlib.sha256(b"pacp audit event v1\n" + prev + raw.encode()).digest()
        if prev != row[11]:
            raise ValueError(f"entry {row[0]}: hash")
        key.verify(row[12], b"pacp audit head v1\n" + prev)
        n = row[0]
    c.close()
    return n, prev.hex()


with tempfile.TemporaryDirectory() as t:
    p = lambda n: os.path.join(t, n)
    pacp("init", "-dir", p("d"), "-admin-email", "me@example.com", "-admin-name", 'مدير "التشغيل" <b>&', "-url", "https://127.0.0.1:8443")
    for n in ("plant-2", "plant-3"):
        pacp("add-gateway", "-dir", p("d"), "-name", n, "-out", p(n))
    pub = base64.b64decode(json.load(open(p("d/seed.json")))["controller_pubkey"])
    n, head = verify_chain(p("d/pacp.db"), pub)
    out = pacp("audit-verify", "-dir", p("d")).stdout
    check("Python finds the same head as pacp audit-verify", f"Head: {n}:{head}\n" in out, (n, head, out))
    try:
        verify_chain(p("d/pacp.db"), os.urandom(32)); bad = False
    except (InvalidSignature, ValueError):
        bad = True
    check("Python refuses the log with another public key", bad)

    pacp("audit-export", "-dir", p("d"), "-out", p("a.csv"))
    rows = list(csv.DictReader(open(p("a.csv"), encoding="utf-8-sig", newline="")))
    check("Python's csv reads every entry back", [int(r["id"]) for r in rows] == list(range(1, n + 1)), len(rows))

    phrase = "correct horse battery staple"
    open(p("pass"), "w").write(phrase + "\n")
    pacp("backup", "-dir", p("d"), "-out", p("b.age"), "-passphrase-file", p("pass"))
    check("age opens an encrypted backup", age(phrase, "-d", "-o", p("b.zip"), p("b.age")) == 0)
    z = zipfile.ZipFile(p("b.zip"))
    m = json.loads(z.read("manifest.json"))
    check("and the zip in it is whole", z.testzip() is None and all(hashlib.sha256(z.read(f)).hexdigest() == s for f, s in m["sha256"].items()) and "pacp.db" in m["sha256"])
    check("age refuses a wrong passphrase", age(phrase + "x", "-d", "-o", p("no.zip"), p("b.age")) != 0)
    pacp("backup", "-dir", p("d"), "-out", p("plain.zip"))
    check("age encrypts a backup", age(phrase, "-p", "-o", p("c.age"), p("plain.zip")) == 0)
    r = pacp("restore", "-from", p("c.age"), "-dir", p("r"), "-passphrase-file", p("pass"), ok=False)
    check("and pacp restores from it", r.returncode == 0, r.stderr)

    pacp("replace-key", "-dir", p("d"), "-admin-email", "me@example.com", "-out-dir", p("new"), "-addr", "127.0.0.1:1")
    c = sqlite3.connect(p("d/pacp.db"))
    msg = c.execute("SELECT message FROM audit_events WHERE kind='signing_key_replaced'").fetchone()[0]
    check("the log names the old key when the key is replaced", msg.endswith(base64.b64encode(pub).decode()), msg)

print(f"TOTALS files: PASS={PASS} FAIL={FAIL} SKIP=0")
sys.exit(1 if FAIL else 0)

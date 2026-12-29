"""Mutation test: puts one bug at a time into a copy of the security code and
checks that the ordinary tests notice.

usage: run.py [REPORT]     (about 10 minutes on 4 cores; the repository is not touched)

A mutant that no test notices is listed as SURVIVED. Some are harmless (the
changed program does the same); equivalent.txt lists those with the reason.
"""
import concurrent.futures as cf, os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
FILES = {  # file: packages whose tests must notice
    "internal/policy/policy.go": ["./internal/policy", "./internal/controller", "./internal/agent", "./internal/demo", "./tests/hard/attacks"],
    "internal/agent/agent.go": ["./internal/agent", "./internal/demo", "./internal/httpapi"],
    "internal/controller/controller.go": ["./internal/controller", "./internal/demo", "./internal/httpapi"],
    "internal/controller/status.go": ["./internal/controller", "./internal/demo", "./internal/httpapi"],
    "internal/controller/requests.go": ["./internal/controller", "./internal/httpapi"],
    "internal/controller/tokens.go": ["./internal/controller", "./internal/httpapi"],
    "internal/controller/gateways.go": ["./internal/controller", "./internal/httpapi"],
    "internal/controller/replacekey.go": ["./internal/controller", "./cmd/pacp"],
    "internal/controller/signingkey.go": ["./internal/controller", "./cmd/pacp"],
    "internal/controller/restore.go": ["./internal/controller", "./cmd/pacp"],
    "internal/controller/remove.go": ["./internal/controller", "./internal/httpapi"],
    "internal/svcaddr/svcaddr.go": ["./internal/svcaddr"],
    "internal/store/remove.go": ["./internal/store", "./internal/controller"],
    "internal/oidcauth/oidcauth.go": ["./internal/oidcauth", "./internal/httpapi"],
    "internal/store/auditchain.go": ["./internal/store", "./internal/controller"],
    "internal/httpapi/gateways.go": ["./internal/httpapi"],
    "cmd/pacp/backup.go": ["./cmd/pacp"],
}
RULES = [(r" == ", " != "), (r" != ", " == "), (r" < ", " <= "), (r" > ", " >= "), (r" <= ", " < "), (r" >= ", " > "),
         (r" && ", " || "), (r" \|\| ", " && "), (r"\bif !", "if "), (r"\btrue\b", "false"), (r"\bfalse\b", "true"), (r"\.Before\(", ".After(")]
known = {}
for line in open(os.path.join(os.path.dirname(__file__), "equivalent.txt"), encoding="utf-8"):
    if line.strip() and not line.startswith("#"):
        code, why = line.rstrip("\n").split("  ## ")
        known[code.strip()] = why


def mutants():
    for path, pkgs in FILES.items():
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            sys.exit(f"{path} is gone; update FILES")
        for i, line in enumerate(open(full, encoding="utf-8").read().split("\n")):
            code = line.split(" // ")[0]
            # An error from the database or disk needs a broken disk to happen.
            if code.strip().startswith("//") or re.search(r"err != nil( \{|; err)", code) and not re.search(r"&&|\|\|", code):
                continue
            for pat, new in RULES:
                for m in re.finditer(pat, code):
                    if code[:m.start()].count('"') % 2 or code[:m.start()].count("`") % 2:
                        continue
                    if re.match(r"err [!=]= nil", code[max(0, m.start() - 3):] or "") :
                        continue
                    yield path, i, line, line[:m.start()] + new + line[m.end():], pkgs


def work(jobs):
    out = []
    with tempfile.TemporaryDirectory() as t:
        copy = os.path.join(t, "src")
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "bin", "dist", "var", "docs", "node_modules"))
        for path, i, old, new, pkgs in jobs:
            full = os.path.join(copy, path)
            src = open(full, encoding="utf-8").read()
            lines = src.split("\n")
            lines[i] = new
            open(full, "w", encoding="utf-8").write("\n".join(lines))
            what = f"{path}:{i + 1}: {old.strip()}  =>  {new.strip()}"
            if subprocess.run(["go", "build", os.path.dirname("./" + path)], cwd=copy, capture_output=True).returncode:
                out.append(("INVALID", what))
            else:
                state = "SURVIVED"
                for p in pkgs:
                    r = subprocess.run(["go", "test", "-tags", "hard", "-failfast", "-timeout", "100s", p], cwd=copy, capture_output=True)
                    if r.returncode:
                        state = "CAUGHT"
                        break
                if state == "SURVIVED" and new.strip() in known:
                    state = "HARMLESS"
                out.append((state, what))
            open(full, "w", encoding="utf-8").write(src)
    return out


jobs = list(mutants())
only = os.environ.get("MUTATE")  # a regular expression, to run a part
if only:
    jobs = [j for j in jobs if re.search(only, f"{j[0]}:{j[1] + 1}: {j[3].strip()}")]
n = os.cpu_count() or 1
results = []
with cf.ThreadPoolExecutor(n) as ex:
    for r in ex.map(work, [jobs[k::n * 4] for k in range(n * 4)]):
        results += r
count = {s: sum(1 for x in results if x[0] == s) for s in ("CAUGHT", "SURVIVED", "HARMLESS", "INVALID")}
text = "\n".join(f"{s} {w}" for s, w in sorted(results) if s != "CAUGHT")
text += f"\nTOTALS mutation: {len(results) - count['INVALID']} bugs put in, CAUGHT={count['CAUGHT']} SURVIVED={count['SURVIVED']} HARMLESS={count['HARMLESS']} (does not compile: {count['INVALID']})\n"
print(text)
if len(sys.argv) > 1:
    open(sys.argv[1], "w").write(text)
sys.exit(1 if count["SURVIVED"] else 0)

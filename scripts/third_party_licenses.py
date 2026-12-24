"""Write THIRD_PARTY_LICENSES.txt: the license and notice files of every library
that is built into pacp on Linux, Windows or macOS, plus Go itself.

usage: python3 scripts/third_party_licenses.py
Run it again whenever go.mod changes.
"""
import os
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
PREFIXES = ("license", "licence", "copying", "notice", "patents")


def go(*args, **env):
    out = subprocess.run(["go", *args], cwd=ROOT, env={**os.environ, **env},
                         check=True, capture_output=True, text=True)
    return out.stdout


def notices(folder):
    files = [f for f in sorted(pathlib.Path(folder).iterdir())
             if f.is_file() and f.name.lower().startswith(PREFIXES)]
    if not files:
        raise SystemExit(f"no license file in {folder}")
    return files


main_module = go("list", "-m").strip()
modules = {}
for goos in ("linux", "windows", "darwin"):
    listing = go("list", "-deps", "-f",
                 "{{with .Module}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}",
                 "./cmd/pacp", GOOS=goos, CGO_ENABLED="0")
    for line in filter(None, listing.splitlines()):
        path, version, folder = line.split("\t")
        if path != main_module:
            modules[path] = (version, folder)

goroot = go("env", "GOROOT").strip()
parts = [
    "Third-party licenses\n\n"
    "The pacp programs contain the libraries below. Each one keeps its own license.\n"
    "Made by scripts/third_party_licenses.py.\n"
]
for name, folder in [("Go standard library and runtime", goroot)] + [
    (f"{path} {version}", folder) for path, (version, folder) in sorted(modules.items())
]:
    for f in notices(folder):
        text = f.read_text(encoding="utf-8", errors="replace").strip()
        parts.append(f"{'=' * 78}\n{name}\n{f.name}\n{'=' * 78}\n\n{text}\n")

(ROOT / "THIRD_PARTY_LICENSES.txt").write_text("\n".join(parts), encoding="utf-8")
print(f"{len(modules)} libraries written to THIRD_PARTY_LICENSES.txt")

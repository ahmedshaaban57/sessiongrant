"""Build the Windows zip: pacp.exe + START_PACP.bat + README-FIRST.txt + the licenses (CRLF).

usage: python3 scripts/package_windows.py EXE EXTRAS_DIR OUT_ZIP
"""
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
exe, extras, out = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(exe, "pacp/pacp.exe")
    licenses = [ROOT / "LICENSE", ROOT / "THIRD_PARTY_LICENSES.txt"]
    for f in sorted(extras.iterdir()) + licenses:
        text = f.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\n", "\r\n")
        data = text.encode("utf-8")
        if f.suffix == ".txt":
            data = b"\xef\xbb\xbf" + data  # BOM so Notepad shows the Arabic correctly
        name = "LICENSE.txt" if f.name == "LICENSE" else f.name
        z.writestr("pacp/" + name, data)
print("wrote", out)

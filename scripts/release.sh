#!/usr/bin/env bash
# Build prebuilt pacp binaries into dist/ so nobody needs Go to run pacp:
#   pacp-linux-amd64 (also for WSL2), pacp-linux-arm64, pacp-windows-amd64.exe,
#   pacp-darwin-amd64, pacp-darwin-arm64, the Windows zip (pacp.exe +
#   START_PACP.bat + README-FIRST.txt + licenses), LICENSE, THIRD_PARTY_LICENSES.txt and SHA256SUMS.
# Pure Go (CGO off: SQLite is modernc.org/sqlite), so cross-compiling needs nothing else.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
mkdir -p dist
for target in linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64; do
  os=${target%/*}
  arch=${target#*/}
  ext=""
  if [[ "$os" == windows ]]; then ext=".exe"; fi
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags "-s -w -X main.version=$VERSION" \
    -o "dist/pacp-$os-$arch$ext" ./cmd/pacp
  echo "built dist/pacp-$os-$arch$ext"
done
python3 scripts/package_windows.py dist/pacp-windows-amd64.exe packaging/windows dist/pacp-windows-amd64.zip
cp LICENSE THIRD_PARTY_LICENSES.txt dist/
(cd dist && sha256sum pacp-* LICENSE THIRD_PARTY_LICENSES.txt > SHA256SUMS)
echo "version $VERSION; checksums in dist/SHA256SUMS"

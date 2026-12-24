#!/usr/bin/env bash
# Install pacp as systemd services on this Linux machine (run as root).
#   sudo packaging/systemd/install.sh [path/to/pacp-binary] [--no-agent]
# Default binary: bin/pacp, else dist/pacp-linux-<arch>. Safe to run again
# (upgrades the binary and units, keeps /etc/pacp/pacp.env and /var/lib/pacp).
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(id -u) -eq 0 ]] || { echo "run as root: sudo $0 $*"; exit 2; }
command -v systemctl >/dev/null || { echo "systemctl not found: this machine does not use systemd"; exit 2; }

BIN=""; AGENT=1
for a in "$@"; do
  case "$a" in
    --no-agent) AGENT=0 ;;
    *) BIN=$a ;;
  esac
done
if [[ -z "$BIN" ]]; then
  arch=$(uname -m); case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  for c in bin/pacp "dist/pacp-linux-$arch" "./pacp-linux-$arch"; do [[ -x "$c" ]] && { BIN=$c; break; }; done
fi
[[ -n "$BIN" && -f "$BIN" ]] || { echo "no pacp binary found; build one (go build -o bin/pacp ./cmd/pacp) or pass its path"; exit 2; }

id pacp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/pacp --shell /usr/sbin/nologin pacp
install -m 0755 "$BIN" /usr/local/bin/pacp
install -d -m 0755 /etc/pacp
[[ -f /etc/pacp/pacp.env ]] || install -m 0644 packaging/systemd/pacp.env /etc/pacp/pacp.env
install -m 0644 packaging/systemd/pacp-controller.service packaging/systemd/pacp-agent.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now pacp-controller.service
if [[ $AGENT -eq 1 ]]; then systemctl enable --now pacp-agent.service; fi
echo "installed $(/usr/local/bin/pacp version)"
systemctl --no-pager --lines=0 status pacp-controller.service || true
echo "console: https://127.0.0.1:8443 (admin token: sudo cat /var/lib/pacp/seed.json)"

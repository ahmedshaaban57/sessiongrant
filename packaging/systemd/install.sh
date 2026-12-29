#!/usr/bin/env bash
# Install pacp as systemd services on this Linux machine (run as root).
#   sudo packaging/systemd/install.sh [path/to/pacp-binary] [options]
#   --no-agent        the server only
#   --gateway FILE    a gateway only; FILE comes from the console or pacp add-gateway
#   --wireguard       the gateway really blocks traffic (WireGuard + nftables); the
#                     WireGuard interface must exist. Also adds the boot guard.
#   --backup          a backup every night in /var/lib/pacp-backups, the newest 14 kept
# Default binary: bin/pacp, else dist/pacp-linux-<arch>. Safe to run again
# (upgrades the binary and units, keeps /etc/pacp and /var/lib/pacp).
set -euo pipefail
[[ $(id -u) -eq 0 ]] || { echo "run as root: sudo $0 $*"; exit 2; }
command -v systemctl >/dev/null || { echo "systemctl not found: this machine does not use systemd"; exit 2; }

BIN=""; SERVER=1; AGENT=1; GATEWAY=""; WIREGUARD=0; BACKUP=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-agent) AGENT=0 ;;
    --gateway) [[ -f "${2:-}" ]] || { echo "--gateway needs the gateway's file"; exit 2; }; GATEWAY=$(realpath "$2"); SERVER=0; shift ;;
    --wireguard) WIREGUARD=1 ;;
    --backup) BACKUP=1 ;;
    -*) echo "unknown option $1"; exit 2 ;;
    *) BIN=$(realpath "$1") ;;
  esac
  shift
done
[[ $AGENT -eq 1 || ( -z "$GATEWAY" && $WIREGUARD -eq 0 ) ]] || { echo "--no-agent does not go with --gateway or --wireguard"; exit 2; }
[[ $SERVER -eq 1 || $BACKUP -eq 0 ]] || { echo "--backup is for the server, not for a gateway"; exit 2; }
cd "$(dirname "$0")/../.."
if [[ -z "$BIN" ]]; then
  arch=$(uname -m); case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
  for c in bin/pacp "dist/pacp-linux-$arch" "./pacp-linux-$arch"; do [[ -x "$c" ]] && { BIN=$c; break; }; done
fi
[[ -n "$BIN" && -f "$BIN" ]] || { echo "no pacp binary found; build one (go build -o bin/pacp ./cmd/pacp) or pass its path"; exit 2; }

UNITS=/etc/systemd/system
id pacp >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/pacp --shell /usr/sbin/nologin pacp
install -m 0755 "$BIN" /usr/local/bin/pacp
install -d -m 0755 /etc/pacp
[[ -f /etc/pacp/pacp.env ]] || install -m 0644 packaging/systemd/pacp.env /etc/pacp/pacp.env
if [[ -n "$GATEWAY" ]]; then
  install -m 0600 -o pacp -g pacp "$GATEWAY" /etc/pacp/gateway.json
  if grep -q '^PACP_SEED=' /etc/pacp/pacp.env; then sed -i 's|^PACP_SEED=.*|PACP_SEED=/etc/pacp/gateway.json|' /etc/pacp/pacp.env
  else echo 'PACP_SEED=/etc/pacp/gateway.json' >> /etc/pacp/pacp.env; fi
fi
if [[ $SERVER -eq 1 ]]; then install -m 0644 packaging/systemd/pacp-controller.service "$UNITS/"; fi
if [[ $AGENT -eq 1 ]]; then install -m 0644 packaging/systemd/pacp-agent.service "$UNITS/"; fi
if [[ $WIREGUARD -eq 1 ]]; then
  install -D -m 0644 packaging/systemd/pacp-agent-wireguard.conf "$UNITS/pacp-agent.service.d/wireguard.conf"
  install -m 0644 packaging/systemd/pacp-guard.service "$UNITS/"
  # pacp.env is read after the drop-in, so it has the last word.
  sed -i 's|^PACP_BACKEND=.*|PACP_BACKEND=wireguard|' /etc/pacp/pacp.env
fi
if [[ $BACKUP -eq 1 ]]; then install -m 0644 packaging/systemd/pacp-backup.service packaging/systemd/pacp-backup.timer "$UNITS/"; fi
systemctl daemon-reload
if [[ $SERVER -eq 1 ]]; then systemctl enable pacp-controller.service; systemctl restart pacp-controller.service; fi
if [[ $WIREGUARD -eq 1 ]]; then systemctl enable --now pacp-guard.service; fi
if [[ $AGENT -eq 1 ]]; then systemctl enable pacp-agent.service; systemctl restart pacp-agent.service; fi
if [[ $BACKUP -eq 1 ]]; then systemctl enable --now pacp-backup.timer; fi

echo "installed $(/usr/local/bin/pacp version)"
if [[ $SERVER -eq 1 ]]; then
  systemctl --no-pager --lines=0 status pacp-controller.service || true
  echo "console: https://127.0.0.1:8443 (your email and token: sudo cat /var/lib/pacp/seed.json)"
else
  systemctl --no-pager --lines=0 status pacp-agent.service || true
fi

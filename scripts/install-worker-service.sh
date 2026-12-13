#!/usr/bin/env bash
# Install (or refresh) a systemd user service that keeps the HuntDeck
# subfinder worker running. Clicking a scan button queues a job; with this
# service always online, the queue is picked up within a few seconds, with
# no terminal to keep open.
#
#   scripts/install-worker-service.sh
#
# Environment:
#   HUNTDECK_URL             HuntDeck's address (default http://127.0.0.1:8080)
#   HUNTDECK_WORKER_NAME     the name shown on the Recon page (default wsl)
#   HUNTDECK_SUBDOMAIN_DIR   where results are saved (default the worker's:
#                            ~/huntdeck-subdomains)
#   HUNTDECK_SUBFINDER       subfinder's path (default: whatever is on PATH)
#   HUNTDECK_HTTPX           httpx's path (default: whatever is on PATH;
#                            "off" skips the HTTP probe)
#   HUNTDECK_SERVICE_NAME    the systemd unit's name (default huntdeck-subfinder)
#
# Run `systemctl --user status huntdeck-subfinder` to check it and
# `journalctl --user -u huntdeck-subfinder -f` to follow its log.
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
python=$(command -v python3 || true)
if [ -z "$python" ]; then
  echo "python3 is required but wasn't found on PATH" >&2
  exit 1
fi
if ! command -v systemctl >/dev/null; then
  echo "systemd isn't available in this environment; run the worker by hand" >&2
  echo "  HUNTDECK_URL=http://127.0.0.1:8080 python3 $repo/scripts/subfinder-worker.py" >&2
  exit 1
fi

service_name=${HUNTDECK_SERVICE_NAME:-huntdeck-subfinder}
name=${HUNTDECK_WORKER_NAME:-wsl}
url=${HUNTDECK_URL:-http://127.0.0.1:8080}
# A systemd user service gets a small PATH (/usr/bin, /bin, ...), which usually
# doesn't include where Go installs tools (~/go/bin, ~/.pdtm/go/bin). Record
# the full paths found here instead, so the worker can start them.
subfinder=${HUNTDECK_SUBFINDER:-$(command -v subfinder || true)}
httpx=${HUNTDECK_HTTPX:-$(command -v httpx || true)}
unit_dir=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
unit="$unit_dir/$service_name.service"

mkdir -p "$unit_dir"
[ -n "$subfinder" ] || echo "warning: subfinder isn't on this shell's PATH; set HUNTDECK_SUBFINDER or the queue won't run" >&2
[ -n "$httpx" ] || echo "warning: httpx isn't on this shell's PATH; set HUNTDECK_HTTPX or runs will skip the HTTP probe" >&2
{
  echo "[Unit]"
  echo "Description=HuntDeck subfinder worker"
  echo "After=network-online.target"
  echo "Wants=network-online.target"
  echo
  echo "[Service]"
  echo "Type=simple"
  echo "WorkingDirectory=$(printf '%q' "$repo")"
  echo "Environment=$(printf '%q' "HUNTDECK_URL=$url")"
  echo "Environment=$(printf '%q' "HUNTDECK_WORKER_NAME=$name")"
  [ -n "${HUNTDECK_SUBDOMAIN_DIR:-}" ] && echo "Environment=$(printf '%q' "HUNTDECK_SUBDOMAIN_DIR=$HUNTDECK_SUBDOMAIN_DIR")"
  [ -n "$subfinder" ] && echo "Environment=$(printf '%q' "HUNTDECK_SUBFINDER=$subfinder")"
  [ -n "$httpx" ] && echo "Environment=$(printf '%q' "HUNTDECK_HTTPX=$httpx")"
  echo "ExecStart=$(printf '%q' "$python") $(printf '%q' "$repo/scripts/subfinder-worker.py")"
  echo "Restart=always"
  echo "RestartSec=3"
  echo
  echo "[Install]"
  echo "WantedBy=default.target"
} > "$unit"

systemctl --user daemon-reload
systemctl --user enable --now "$service_name.service"

# Linger lets the user manager (and so the worker) run without an open
# terminal. It needs a privilege we may not have; the service still starts
# with the next login if this is refused.
if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || true)" != "yes" ]; then
  loginctl enable-linger "$USER" 2>/dev/null || \
    echo "note: enable linger for start-at-boot without a login: sudo loginctl enable-linger $USER"
fi

echo
systemctl --user --no-pager status "$service_name.service" | sed -n '1,12p'
echo
echo "Log: journalctl --user -u $service_name -f"
echo "Stop: systemctl --user disable --now $service_name"

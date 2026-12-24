#!/usr/bin/env bash
# Runs Proxmox Backup Server without systemd, for tests only.
set -euo pipefail
lib=/usr/lib/$(uname -m)-linux-gnu/proxmox-backup
install -d -o backup -g backup -m 0755 /run/proxmox-backup /var/log/proxmox-backup /datastore
"$lib/proxmox-backup-api" &
# The proxy exits when a key is missing. The API daemon writes them one after
# the other and listens only when all of them exist.
api_ready() { (: < /dev/tcp/127.0.0.1/82) 2>/dev/null; }
for _ in $(seq 1 300); do api_ready && break; sleep 0.2; done
api_ready || { echo "the Proxmox Backup Server API did not start" >&2; exit 1; }
setpriv --reuid backup --regid backup --init-groups "$lib/proxmox-backup-proxy" &
wait -n

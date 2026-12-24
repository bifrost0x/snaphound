#!/usr/bin/env bash
# Runs Proxmox Backup Server without systemd, for tests only.
set -euo pipefail
lib=/usr/lib/$(uname -m)-linux-gnu/proxmox-backup
install -d -o backup -g backup -m 0755 /run/proxmox-backup /var/log/proxmox-backup /datastore
"$lib/proxmox-backup-api" &
for _ in $(seq 1 50); do [ -s /etc/proxmox-backup/proxy.pem ] && [ -s /etc/proxmox-backup/authkey.key ] && break; sleep 0.2; done
setpriv --reuid backup --regid backup --init-groups "$lib/proxmox-backup-proxy" &
wait -n

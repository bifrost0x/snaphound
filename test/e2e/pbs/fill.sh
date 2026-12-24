#!/usr/bin/env bash
# Creates a datastore, a read-only API token and one backup group per
# archive flavour from the snapshot directories in /fixtures/dir.
# Prints "token-secret fingerprint" on the last line.
set -euo pipefail

# The proxy starts after the API daemon has written its keys, so an open port
# means both are ready.
ready=
for _ in $(seq 1 200); do
  if [ -s /etc/proxmox-backup/authkey.key ] && (: < /dev/tcp/127.0.0.1/8007) 2>/dev/null; then
    ready=1
    break
  fi
  sleep 0.3
done
[ -n "$ready" ] || { echo "Proxmox Backup Server did not start" >&2; exit 1; }
proxmox-backup-manager datastore create main /datastore >&2
secret() { sed -n 's/.*"value": *"\([^"]*\)".*/\1/p'; }
proxmox-backup-manager user create writer@pbs --password writer-test-pw >&2
proxmox-backup-manager acl update /datastore/main DatastoreAdmin --auth-id writer@pbs >&2
proxmox-backup-manager user create snaphound@pbs >&2
token=$(proxmox-backup-manager user generate-token snaphound@pbs scan | secret)
# A token never has more rights than its user, so both need the role.
for id in 'snaphound@pbs' 'snaphound@pbs!scan'; do
  proxmox-backup-manager acl update /datastore/main DatastoreReader --auth-id "$id" >&2
done

fp=$(proxmox-backup-manager cert info | sed -n 's/^Fingerprint (sha256): //p')
export PBS_REPOSITORY='writer@pbs@localhost:main' PBS_PASSWORD=writer-test-pw PBS_FINGERPRINT=$fp
proxmox-backup-client key create /root/enc.key --kdf none >&2

image=/tmp/disk.img
truncate -s 1G "$image"
yes 'ordinary disk content' 2>/dev/null | head -c 800M | dd of="$image" conv=notrunc bs=4M iflag=fullblock status=none || true

step=0
for dir in /fixtures/dir/daily-*; do
  step=$((step + 1))
  t=$(( $(date -d 2026-11-01 +%s) + step * 86400 ))
  run() { proxmox-backup-client backup "$@" --backup-time "$t" >&2; }
  run "data.pxar:$dir" --backup-type host --backup-id classic --change-detection-mode legacy
  run "data.pxar:$dir" --backup-type host --backup-id split --change-detection-mode metadata
  if [ "$step" -eq 9 ]; then
    run "data.pxar:$dir" --backup-type host --backup-id sealed --keyfile /root/enc.key --crypt-mode encrypt
  fi
  # A disk that changes one block a day and is encrypted on day 8.
  if [ "$step" -eq 8 ]; then
    dd if=/dev/urandom of="$image" conv=notrunc bs=4M count=120 status=none
  else
    printf 'day %s' "$step" | dd of="$image" conv=notrunc bs=1 seek=$((900 * 1048576)) status=none
  fi
  run "drive-scsi0.img:$image" --backup-type vm --backup-id 100
done
echo "$token $fp"

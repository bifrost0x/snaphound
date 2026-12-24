#!/usr/bin/env bash
# Builds the disk of a machine from the other sets, changes it on two more days
# and backs it up to a Proxmox Backup Server each time. Runs in the container
# of test/e2e/pbs with --privileged (loop mounts), /lab and a volume at
# /datastore. Prints "token-secret fingerprint" on the last line.
set -euo pipefail
photos=${1:-2400}
for _ in $(seq 1 200); do
  [ -s /etc/proxmox-backup/authkey.key ] && (: < /dev/tcp/127.0.0.1/8007) 2>/dev/null && break
  sleep 0.3
done
command -v rsync >/dev/null || apt-get install -y --no-install-recommends rsync >&2
install -d -o backup -g backup /datastore/main
proxmox-backup-manager datastore create main /datastore/main >&2
proxmox-backup-manager user create writer@pbs --password writer-test-pw >&2
proxmox-backup-manager acl update /datastore/main DatastoreAdmin --auth-id writer@pbs >&2
proxmox-backup-manager user create snaphound@pbs >&2
token=$(proxmox-backup-manager user generate-token snaphound@pbs scan | sed -n 's/.*"value": *"\([^"]*\)".*/\1/p')
for id in 'snaphound@pbs' 'snaphound@pbs!scan'; do
  proxmox-backup-manager acl update /datastore/main DatastoreReader --auth-id "$id" >&2
done
fp=$(proxmox-backup-manager cert info | sed -n 's/^Fingerprint (sha256): //p')
export PBS_REPOSITORY='writer@pbs@localhost:main' PBS_PASSWORD=writer-test-pw PBS_FINGERPRINT=$fp

disk=/datastore/disk.img
truncate -s 40G "$disk"
printf 'label: gpt\nstart=2048, type=linux\n' | sfdisk -q "$disk"
mount_disk() {
  loop=$(losetup --find --show --offset 1048576 --sizelimit $((40 * 1024 ** 3 - 2 * 1048576)) "$disk")
  mkdir -p /mnt/disk; "$@" "$loop"; mount "$loop" /mnt/disk
}
unmount_disk() { umount /mnt/disk; losetup -d "$loop"; }
photo() { { printf '\xff\xd8\xff\xe0'; head -c 5M /dev/urandom; } > "/mnt/disk/srv/photos/img-$1.jpg"; }

nth() { find "/lab/$1" -maxdepth 1 -name 'daily-*' | sort | tail -n "$2" | head -n 1; }
for day in 3 2 1; do
  if [ "$day" = 3 ]; then mount_disk mke2fs -q -t ext4; else mount_disk true; fi
  mkdir -p /mnt/disk/srv/photos
  rsync -aHAX --delete --exclude /srv/photos --exclude /srv/share --exclude /lost+found "$(nth debian "$day")/" /mnt/disk/
  mkdir -p /mnt/disk/srv/share
  for set in docs-a docs-b ubuntu windows; do
    rsync -aH --delete "$(nth "$set" "$day")/" "/mnt/disk/srv/share/$set/"
  done
  if [ "$day" = 3 ]; then
    for i in $(seq 1 "$photos"); do photo "$i"; done
  else
    for i in $(seq 1 20); do photo "$day-$i"; done
  fi
  sync; df -h /mnt/disk >&2; df -i /mnt/disk >&2
  unmount_disk
  proxmox-backup-client backup "drive-scsi0.img:$disk" --backup-type vm --backup-id 300 \
    --backup-time "$(($(date +%s) - day * 86400))" >&2
done
rm -f "$disk"
echo "$token $fp"

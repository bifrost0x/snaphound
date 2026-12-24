#!/usr/bin/env bash
# Creates an unprivileged Debian 13 container on a Proxmox VE host and
# installs Snaphound in it. Run on the host as root, from this directory.
#
#   ./proxmox-lxc.sh --version 1.0.0
#   ./proxmox-lxc.sh --binary ./snaphound --backups /tank/backups
#
# Options:
#   --id N          container ID (default: next free)
#   --hostname S    default: snaphound
#   --storage S     storage for the root disk (default: local-lvm)
#   --template S    storage for container templates (default: local)
#   --bridge S      default: vmbr0
#   --ip S          dhcp or address/prefix,gw=address (default: dhcp)
#   --disk N        root disk in GiB (default: 16)
#   --memory N      MiB (default: 2048)
#   --cores N       default: 2
#   --backups DIR   host directory to mount read-only at /backups
set -euo pipefail

die() { echo "proxmox-lxc: $*" >&2; exit 1; }

id='' hostname=snaphound storage=local-lvm template=local bridge=vmbr0 ip=dhcp
disk=16 memory=2048 cores=2 backups='' binary='' version=''
while [ $# -gt 0 ]; do
  case $1 in
    -h|--help) sed -n '2,/^[^#]/{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
  esac
  [ $# -ge 2 ] || die "$1 needs a value"
  case $1 in
    --id) id=$2 ;; --hostname) hostname=$2 ;; --storage) storage=$2 ;; --template) template=$2 ;;
    --bridge) bridge=$2 ;; --ip) ip=$2 ;; --disk) disk=$2 ;; --memory) memory=$2 ;; --cores) cores=$2 ;;
    --backups) backups=$2 ;; --binary) binary=$2 ;; --version) version=$2 ;;
    *) die "unknown option $1" ;;
  esac
  shift 2
done
[ "$(id -u)" = 0 ] || die "run as root"
command -v pct >/dev/null || die "pct not found; this script runs on a Proxmox VE host"
[ -n "$binary" ] || [ -n "$version" ] || die "pass --binary FILE or --version X.Y.Z"
[ -z "$binary" ] || [ -f "$binary" ] || die "$binary does not exist"
[ -z "$backups" ] || [ -d "$backups" ] || die "$backups is not a directory"
here=$(cd "$(dirname "$0")" && pwd)
for f in install.sh snaphound.service; do [ -f "$here/$f" ] || die "$f must be next to this script"; done

id=${id:-$(pvesh get /cluster/nextid)}
if pct status "$id" >/dev/null 2>&1; then die "container $id already exists"; fi

pveam update >/dev/null
image=$(pveam available --section system | awk '$2 ~ /^debian-13-standard_/ {print $2}' | sort -V | tail -n 1)
[ -n "$image" ] || die "no Debian 13 template is available"
grep -qF "$image" <<< "$(pveam list "$template")" || pveam download "$template" "$image"

args=(--hostname "$hostname" --unprivileged 1 --features nesting=1 --cores "$cores" --memory "$memory"
      --swap 512 --rootfs "$storage:$disk" --net0 "name=eth0,bridge=$bridge,ip=$ip" --onboot 1
      --description "Snaphound backup inspection")
[ -z "$backups" ] || args+=(--mp0 "$backups,mp=/backups,ro=1")
pct create "$id" "$template:vztmpl/$image" "${args[@]}"
pct start "$id"

echo "waiting for the network in container $id"
ready=''
for _ in $(seq 1 60); do
  if pct exec "$id" -- getent hosts deb.debian.org >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
[ -n "$ready" ] || die "container $id has no working network; fix it and run install.sh inside the container"

pct exec "$id" -- mkdir -p /root/snaphound-install
pct push "$id" "$here/install.sh" /root/snaphound-install/install.sh --perms 0755
pct push "$id" "$here/snaphound.service" /root/snaphound-install/snaphound.service
if [ -n "$binary" ]; then
  pct push "$id" "$binary" /root/snaphound-install/snaphound --perms 0755
  pct exec "$id" -- /root/snaphound-install/install.sh --binary /root/snaphound-install/snaphound
else
  pct exec "$id" -- /root/snaphound-install/install.sh --version "$version"
fi
if [ -n "$backups" ]; then
  cat <<NOTE

$backups is mounted read-only at /backups. In an unprivileged container the
service runs as a shifted user ID on the host, so files that are readable by
their owner only stay invisible to it. See docs/install.md for ways to
grant read access.
NOTE
fi

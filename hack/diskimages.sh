#!/usr/bin/env bash
# Builds the disk images in internal/disk/testdata. Needs Docker, because
# file systems are mounted in a privileged container.
#
#   hack/diskimages.sh
set -euo pipefail
cd "$(dirname "$0")/.."
hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
export MSYS_NO_PATHCONV=1
exec docker run --rm -i --privileged -v "$(hostpath "$PWD/internal/disk/testdata"):/out" debian:trixie-slim bash -s <<'IN'
set -euo pipefail
apt-get update -q >/dev/null
apt-get install -qy --no-install-recommends e2fsprogs xfsprogs ntfs-3g dosfstools lvm2 fdisk cryptsetup-bin zstd attr perl-base kmod >/dev/null 2>&1
export LC_ALL=C.UTF-8; mkdir -p /src /m /w; cd /w

# Reproducible content that does not compress away.
noise() { perl -e 'srand($ARGV[0]); print pack("C*", map { int(rand(256)) } 1 .. $ARGV[1])' "$1" "$2"; }
mkdir -p /src/docs/deep/a/b/c/d /src/many
echo 'hello from the guest' > /src/hello.txt
: > /src/empty
noise 1 150000 > /src/docs/noise.bin
for i in $(seq 1 9000); do echo "line $i of a text that compresses well"; done > /src/docs/text.log
noise 2 5000 > '/src/docs/deep/a/b/c/d/Übung mit Leerzeichen.bin'
for i in $(seq 1 400); do echo "$i" > "/src/many/a-file-with-a-longer-name-$i.txt"; done

fill() { # mountpoint
  cp -r /src/. "$1/"
  # Written in turns, so that both files end up in many pieces.
  for i in $(seq 1 30); do
    noise "$i" 5000 >> "$1/frag-a"; sync -f "$1"
    noise "$((i + 100))" 5000 >> "$1/frag-b"; sync -f "$1"
  done
}
links() {
  truncate -s 3M "$1/sparse"; printf end | dd of="$1/sparse" bs=1 seek=3145725 conv=notrunc status=none
  ln "$1/hello.txt" "$1/second-name"; ln -s hello.txt "$1/link"
}
sums() { (cd "$1" && find . -type f ! -name second-name ! -path './lost+found/*' -print0 | sort -z | xargs -0 sha256sum) | sed "s#  \./#  /$2/#"; }
loop() { losetup --find --show --offset "$(( $2 * 512 ))" --sizelimit "$(( $3 * 512 ))" "$1"; }

# Disk one: GPT with FAT32, ext4 and an LVM group with XFS and ext4.
truncate -s 1000M linux.img
sfdisk -q linux.img <<'P'
label: gpt
start=2048, size=80000, type=uefi
start=83968, size=131072, type=linux
start=215040, size=1800000, type=lvm
P
: > linux.sums
l=$(loop linux.img 2048 80000); mkfs.vfat -F 32 "$l" >/dev/null; mount -o utf8 "$l" /m
cp -r /src/docs /src/hello.txt /src/many /m/; sums /m scsi0/p1 >> linux.sums; umount /m; losetup -d "$l"
l=$(loop linux.img 83968 131072); mkfs.ext4 -q "$l"; mount "$l" /m; fill /m; links /m; sums /m scsi0/p2 >> linux.sums; umount /m; losetup -d "$l"
l=$(loop linux.img 215040 1800000)
export DM_DISABLE_UDEV=1 LVM_SUPPRESS_FD_WARNINGS=1
conf='devices{scan=["/dev"] use_devicesfile=0} activation{udev_sync=0 udev_rules=0 verify_udev_operations=0} global{use_lvmpolld=0}'
lvm pvcreate -q --config "$conf" "$l" >/dev/null
lvm vgcreate -q --config "$conf" snapvg "$l" >/dev/null
lvm lvcreate -q --config "$conf" -Zn -Wn -L 40M -n home snapvg >/dev/null
lvm lvcreate -q --config "$conf" -Zn -Wn -L 700M -n root snapvg >/dev/null
lvm lvextend -q --config "$conf" -L 80M snapvg/home >/dev/null # a second segment
lvm lvcreate -q --config "$conf" -Zn -Wn -L 16M -n swap snapvg >/dev/null
lvm vgmknodes --config "$conf" >/dev/null 2>&1 || true
mkfs.xfs -q /dev/mapper/snapvg-root; mount /dev/mapper/snapvg-root /m; fill /m; links /m; sums /m snapvg/root >> linux.sums; umount /m
mkfs.ext4 -q /dev/mapper/snapvg-home; mount /dev/mapper/snapvg-home /m; fill /m; sums /m snapvg/home >> linux.sums; umount /m
mkswap /dev/mapper/snapvg-swap >/dev/null
lvm vgchange -q --config "$conf" -an snapvg >/dev/null; losetup -d "$l"

# Disk two: MBR with NTFS, and LUKS and ext2 as logical partitions.
truncate -s 160M mixed.img
sfdisk -q mixed.img <<'P'
label: dos
start=2048, size=163840, type=7
start=165888, type=5
start=167936, size=40960, type=83
start=210944, size=100000, type=83
P
: > mixed.sums
l=$(loop mixed.img 2048 163840); mkfs.ntfs -q -Q "$l" >/dev/null; ntfs-3g -o compression "$l" /m
fill /m; mkdir /m/packed; setfattr -h -v 0x00000800 -n system.ntfs_attrib_be /m/packed
cp /src/docs/text.log /src/docs/noise.bin /m/packed/; truncate -s 3M /m/sparse; printf end | dd of=/m/sparse bs=1 seek=3145725 conv=notrunc status=none
getfattr -h -e hex -n system.ntfs_attrib_be /m/packed/text.log >&2 || true
sums /m scsi1/p1 >> mixed.sums; umount /m; sleep 1; losetup -d "$l"
l=$(loop mixed.img 167936 40960); echo test | cryptsetup luksFormat -q --type luks1 --iter-time 10 "$l" -; losetup -d "$l"
l=$(loop mixed.img 210944 100000); mkfs.ext2 -q "$l"; mount "$l" /m; fill /m; links /m; sums /m scsi1/p6 >> mixed.sums; umount /m; losetup -d "$l"

for d in linux mixed; do zstd -q -19 -T0 -f "$d.img" -o "/out/$d.img.zst"; cp "$d.sums" "/out/$d.sums"; done
ls -l /out
IN

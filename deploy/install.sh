#!/usr/bin/env bash
# Installs Snaphound as a systemd service on Debian 13 (bare metal, VM or
# LXC container), or updates an existing installation.
#
#   ./install.sh --binary ./snaphound
#   ./install.sh --version 1.0.0
#
# With --version the binary and its checksum file are downloaded from the
# project's GitHub releases.
set -euo pipefail

repo=bifrost0x/snaphound
restic_version=0.20.0
kopia_version=0.23.1
yara_x_version=1.25.0
restic_amd64=0ccd9fa7885074a24603b051e01bf9bd8b5e45d6a1791e9d9887e9e9372107f7
restic_arm64=1188daded239bccb5952a01d2ad33e77a0d3dc34f9d9fc1e7fdda618d44938ef
kopia_amd64=416d0f84a3dbb321a8b2d8f0997b1a0a6e915babe79ee76fa6e4d2bd1e1c5178
kopia_arm64=a4ffbc019e0b0f932e2632054e73ec521dc1e80172a00095369c53ecf4e5a6cb
yara_x_amd64=d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8
yara_x_arm64=06d73202cfccaa842c883083988812fe1e484241f563f41a2c0bfcd2d33a51c4

die() { echo "install: $*" >&2; exit 1; }

binary='' version='' roots=/backups
while [ $# -gt 0 ]; do
  case $1 in
    --binary) binary=${2:?--binary needs a file}; shift 2 ;;
    --version) version=${2:?--version needs a value}; shift 2 ;;
    --roots) roots=${2:?--roots needs a path}; shift 2 ;;
    -h|--help) sed -n '2,/^[^#]/{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done
[ "$(id -u)" = 0 ] || die "run as root"
[ -n "$binary" ] || [ -n "$version" ] || die "pass --binary FILE or --version X.Y.Z"
[ -z "$binary" ] || [ -f "$binary" ] || die "$binary does not exist"
# shellcheck source=/dev/null
. /etc/os-release
[ "${ID:-}" = debian ] && [ "${VERSION_ID:-0}" -ge 13 ] || die "Debian 13 or newer is required"
here=$(cd "$(dirname "$0")" && pwd)
[ -f "$here/snaphound.service" ] || die "snaphound.service must be next to this script"

arch=$(dpkg --print-architecture)
case $arch in
  amd64) rsum=$restic_amd64 ksum=$kopia_amd64 karch=x64 ysum=$yara_x_amd64 yarch=x86_64 ;;
  arm64) rsum=$restic_arm64 ksum=$kopia_arm64 karch=arm64 ysum=$yara_x_arm64 yarch=aarch64 ;;
  *) die "unsupported architecture $arch" ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends ca-certificates curl bzip2 borgbackup openssh-client

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

if ! grep -q "restic $restic_version " <<< "$(/usr/local/bin/restic version 2>/dev/null)"; then
  fetch "https://github.com/restic/restic/releases/download/v$restic_version/restic_${restic_version}_linux_$arch.bz2" "$tmp/restic.bz2"
  echo "$rsum  $tmp/restic.bz2" | sha256sum -c --quiet -
  bunzip2 -c "$tmp/restic.bz2" > "$tmp/restic"
  install -m 0755 "$tmp/restic" /usr/local/bin/restic
fi
if ! grep -q "^$kopia_version " <<< "$(/usr/local/bin/kopia --version 2>/dev/null)"; then
  fetch "https://github.com/kopia/kopia/releases/download/v$kopia_version/kopia-$kopia_version-linux-$karch.tar.gz" "$tmp/kopia.tgz"
  echo "$ksum  $tmp/kopia.tgz" | sha256sum -c --quiet -
  tar -xzf "$tmp/kopia.tgz" --strip-components=1 -C "$tmp" "kopia-$kopia_version-linux-$karch/kopia"
  install -m 0755 "$tmp/kopia" /usr/local/bin/kopia
fi
if ! grep -q " $yara_x_version\$" <<< "$(/usr/local/bin/yr --version 2>/dev/null)"; then
  fetch "https://github.com/VirusTotal/yara-x/releases/download/v$yara_x_version/yara-x-v$yara_x_version-$yarch-unknown-linux-gnu.tar.gz" "$tmp/yara-x.tgz"
  echo "$ysum  $tmp/yara-x.tgz" | sha256sum -c --quiet -
  tar -xzf "$tmp/yara-x.tgz" -C "$tmp" yr
  install -m 0755 "$tmp/yr" /usr/local/bin/yr
fi

if [ -z "$binary" ]; then
  base="https://github.com/$repo/releases/download/v$version"
  fetch "$base/snaphound_${version}_linux_$arch" "$tmp/snaphound_${version}_linux_$arch"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
  (cd "$tmp" && grep " snaphound_${version}_linux_$arch\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch"
  binary="$tmp/snaphound_${version}_linux_$arch"
fi

getent passwd snaphound >/dev/null ||
  useradd --system --user-group --home-dir /var/lib/snaphound --no-create-home --shell /usr/sbin/nologin snaphound
# An existing backup directory keeps its owner and mode.
[ -d "$roots" ] || install -d -m 0755 "$roots"
install -d -m 0750 -o root -g snaphound /etc/snaphound
if [ ! -f /etc/snaphound/snaphound.env ]; then
  cat > "$tmp/env" <<CONF
# See docs/configuration.md for all settings.
SNAPHOUND_LISTEN=:8484
SNAPHOUND_ALLOWED_ROOTS=$roots
#SNAPHOUND_PUBLIC_URL=https://snaphound.example.com
#SNAPHOUND_TRUSTED_PROXIES=192.168.1.10
#SNAPHOUND_CLAMD=/run/clamav/clamd.ctl
CONF
  install -m 0640 -o root -g snaphound "$tmp/env" /etc/snaphound/snaphound.env
fi
# Replace the binary atomically so that a running service is not disturbed.
install -m 0755 "$binary" /usr/local/bin/.snaphound.new
mv -f /usr/local/bin/.snaphound.new /usr/local/bin/snaphound
install -m 0644 "$here/snaphound.service" /etc/systemd/system/snaphound.service
systemctl daemon-reload
systemctl enable snaphound.service
systemctl restart snaphound.service

for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null http://127.0.0.1:8484/healthz 2>/dev/null; then
    echo "Snaphound is running: http://$(hostname -I | awk '{print $1}'):8484"
    if code=$(cat /run/snaphound/work/setup-code 2>/dev/null); then
      echo "Open it to create the administrator account. Setup code: $code"
    fi
    exit 0
  fi
  sleep 1
done
echo "The service did not answer on port 8484. If you changed SNAPHOUND_LISTEN this is expected; otherwise check: journalctl -u snaphound" >&2
exit 1

#!/bin/sh
# Builds the same history in a restic, a Borg and a Kopia repository and as
# plain snapshot directories. Runs inside the Snaphound image, as root, where
# the shell is the one of BusyBox.
#
#   step 1      baseline
#   step 2-3    ordinary edits
#   step 4      a file carrying the EICAR test signature appears
#   step 6      it is removed again
#   step 8      every document is replaced by random data and renamed
#   step 9      the encrypted state is backed up once more
# shellcheck disable=SC3040 # the shell of BusyBox knows pipefail
set -euo pipefail

out=${1:-/fixtures}
data=/tmp/e2e-data
pass=e2e-test-passphrase
export RESTIC_PASSWORD=$pass BORG_PASSPHRASE=$pass KOPIA_PASSWORD=$pass
export HOME=/tmp/e2e-home KOPIA_CHECK_FOR_UPDATES=false
export BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK=yes BORG_RELOCATED_REPO_ACCESS_IS_OK=yes

rm -rf "$data" "$HOME" "${out:?}"/*
mkdir -p "$data/docs" "$data/scans" "$data/photos" "$data/downloads" "$HOME" "$out/dir"

text() { awk -v s="$1" -v n="${2:-300}" 'BEGIN { for (i = 0; i < n; i++) print s " quarterly report with ordinary words in ordinary order" }'; }

for i in $(seq -w 1 120); do text "document $i" > "$data/docs/report-$i.txt"; done
for i in $(seq -w 1 50); do { printf '%%PDF-1.7\n'; text "scan $i" 200; } > "$data/scans/scan-$i.pdf"; done
for i in $(seq -w 1 20); do { printf '\xff\xd8\xff\xe0'; head -c 30000 /dev/urandom; } > "$data/photos/img-$i.jpg"; done

# A second name for one file, and a name that is not valid UTF-8. Snapshots
# with either are expected to be clean, not incomplete.
ln "$data/docs/report-050.txt" "$data/docs/linked.txt"
text "odd name" 5 > "$data/docs/$(printf 'odd\377name.txt')"

restic -q -r "$out/restic" init
borg init --encryption=repokey "$out/borg"
kopia repository create filesystem --path "$out/kopia" --password "$pass" >/dev/null 2>&1

snapshot() {
  restic -q -r "$out/restic" backup --host nas "$data"
  (cd "$data" && borg create "$out/borg::nas-$1" .)
  kopia snapshot create "$data" >/dev/null 2>&1
  cp -a "$data" "$out/dir/daily-2026-11-0$1"
  sleep 2
}

for step in 1 2 3 4 5 6 7 8 9; do
  case $step in
    2|3|5|7)
      for i in 00$step 01$step 02$step; do text "document $i revision $step" > "$data/docs/report-$i.txt"; done
      text "minutes of day $step" 80 > "$data/docs/minutes-$step.txt" ;;
    4)
      # Assembled here so that no file in the source tree carries the signature.
      printf '%s%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-' 'TEST-FILE!$H+H*' > "$data/downloads/eicar.com" ;;
    6)
      rm "$data/downloads/eicar.com" ;;
    8)
      find "$data/docs" "$data/scans" "$data/photos" -type f | while read -r f; do
        head -c "$(stat -c %s "$f")" /dev/urandom > "$f.locked"
        rm "$f"
      done
      echo "Your files have been encrypted." > "$data/docs/HOW_TO_DECRYPT.txt" ;;
    9)
      echo "one more note" > "$data/downloads/note.txt" ;;
  esac
  snapshot "$step"
done

kopia repository disconnect >/dev/null 2>&1 || true
# The scanner runs as an unprivileged user and only ever reads.
chmod -R a+rX "$out"
echo "fixtures ready in $out"

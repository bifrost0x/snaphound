#!/usr/bin/env bash
# Lets a fresh Snaphound with 1 GiB of memory scan sets of snapshots.
#
#   run.sh <name> [docker options for snaphound] -- [--rules] <directory>...
#
# Expects the image snaphound:lab, the sets in a volume named snaphound-lab
# (mounted at /lab) and leaves <name>.json and <name>.mem in ./results. The
# second file holds the peak memory without the file cache. PBS_SERVER,
# PBS_TOKEN and PBS_FINGERPRINT are passed on to measure.py.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
here=$(pwd -W 2>/dev/null || pwd)
mkdir -p results
name=$1; shift
options=()
while [ "$1" != -- ]; do options+=("$1"); shift; done
shift

docker network inspect lab >/dev/null 2>&1 || docker network create lab >/dev/null
docker run -d --rm --name "sh-$name" --network lab --memory 1g --memory-swap 1g \
  -e SNAPHOUND_ALLOWED_ROOTS=/lab -e SNAPHOUND_LISTEN=:8484 -v snaphound-lab:/lab:ro \
  --tmpfs /run/snaphound:size=512m,mode=0700,uid=10001,gid=10001 \
  ${options[@]+"${options[@]}"} "${IMAGE:-snaphound:lab}" serve >/dev/null
trap 'docker stop "sh-$name" >/dev/null' EXIT
sleep 4
code=$(docker exec "sh-$name" snaphound setup-code)

peak=0
while sleep 1; do
  now=$(docker exec "sh-$name" awk '$1 == "anon" || $1 == "shmem" { n += $2 } END { print n }' /sys/fs/cgroup/memory.stat) || break
  if [ "$now" -gt "$peak" ]; then peak=$now; echo "$peak" > "results/$name.mem"; fi
done 2>/dev/null &
sampler=$!

docker run --rm --network lab --name "m-$name" --hostname "m-$name" -e PBS_SERVER -e PBS_TOKEN -e PBS_FINGERPRINT \
  -v snaphound-lab:/lab:ro -v "$here/results:/res" -v "$here:/m:ro" python:3.13-slim \
  sh -c 'pip install -q requests && exec python /m/measure.py "$@"' sh "http://sh-$name:8484" "$code" "/res/$name.json" "$@"
kill "$sampler" 2>/dev/null || true

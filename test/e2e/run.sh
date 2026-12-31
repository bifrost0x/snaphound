#!/usr/bin/env bash
# End-to-end test: real repositories, the real container, the hardened
# runtime settings from compose.yaml.
#
#   IMAGE=snaphound:local test/e2e/run.sh
#
# With REMOTE=1 the repositories are also read over SSH, SFTP, HTTPS and S3.
# With BROWSER=1 every page is opened in Chrome; this needs Node and "npm ci" in
# web/. CHROME names the program if it is not /usr/bin/google-chrome.
# With PBS=1 the run also starts a real Proxmox Backup Server in a second
# container and tests against it. With BINARY set, that file is mounted over
# the image's snaphound binary, which allows testing a fresh build on top of
# the tools image.
set -euo pipefail
cd "$(dirname "$0")/../.."

image=${IMAGE:-snaphound:local}
port=${PORT:-18484}
name=snaphound-e2e
pbs=snaphound-e2e-pbs
remote=snaphound-e2e-remote
network=snaphound-e2e
fixtures=snaphound-e2e-fixtures
export MSYS_NO_PATHCONV=1

hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

cleanup() {
  docker rm -f "$pbs" "$remote" >/dev/null 2>&1 || true
  if [ -n "${LOG:-}" ]; then docker logs "$name" > "$LOG" 2>&1 || true; fi
  docker rm -f "$name" "$name-named" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  [ -n "${KEEP:-}" ] || docker volume rm "$fixtures" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker rm -f "$name" "$pbs" "$remote" >/dev/null 2>&1 || true
docker network inspect "$network" >/dev/null 2>&1 || docker network create "$network" >/dev/null

if ! docker volume inspect "$fixtures" >/dev/null 2>&1; then
  docker volume create "$fixtures" >/dev/null
  if ! docker run --rm --user 0 --entrypoint sh \
    -v "$fixtures:/fixtures" -v "$(hostpath "$PWD/test/e2e"):/e2e:ro" "$image" /e2e/fixtures.sh /fixtures; then
    docker volume rm "$fixtures" >/dev/null
    echo "FAIL: could not build the fixture repositories" >&2
    exit 1
  fi
fi

digest() {
  docker run --rm --user 0 --entrypoint sh -v "$fixtures:/fixtures:ro" "$image" -c \
    'cd /fixtures && find . -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum; find . | wc -l'
}
before=$(digest)

mounts=()
if [ -n "${BINARY:-}" ]; then
  mounts+=(-v "$(hostpath "$BINARY"):/usr/local/bin/snaphound:ro" --entrypoint snaphound)
fi
start() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --network "$network" \
  --read-only --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 \
  --tmpfs /run/snaphound:size=512m,mode=0700,uid=10001,gid=10001 \
  --tmpfs /var/lib/snaphound:size=512m,mode=0700,uid=10001,gid=10001 \
  --tmpfs /tmp:size=64m \
  -e SNAPHOUND_DATA_DIR=/var/lib/snaphound -e SNAPHOUND_RUN_DIR=/run/snaphound \
  -e SNAPHOUND_ALLOWED_ROOTS=/backups -e SNAPHOUND_LISTEN=:8484 -e SNAPHOUND_LOG_LEVEL=debug \
  -v "$fixtures:/backups:ro" -p "127.0.0.1:$port:8484" "${mounts[@]}" "$image" serve >/dev/null
  for _ in $(seq 1 50); do
    if SNAPHOUND_E2E_SETUP_CODE=$(docker exec "$name" snaphound setup-code 2>/dev/null); then break; fi
    sleep 0.2
  done
  export SNAPHOUND_E2E_SETUP_CODE
}

# The service has to come up however its volatile directory is mounted: as in
# compose.yaml, as a tmpfs without options (which then belongs to root), and
# for another user.
plain_start() {
  local what=$1 user=$2 run=$3
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --restart on-failure:3 \
    --read-only --cap-drop ALL --security-opt no-new-privileges --init --user "$user:$user" \
    --tmpfs "$run" --tmpfs "/var/lib/snaphound:mode=0700,uid=$user,gid=$user" --tmpfs /tmp \
    "${mounts[@]}" "$image" serve >/dev/null
  local code=
  for _ in $(seq 1 50); do
    if code=$(docker exec "$name" snaphound setup-code 2>/dev/null); then break; fi
    sleep 0.2
  done
  local mode restarts
  mode=$(docker exec "$name" stat -c '%a %u' /run/snaphound/work 2>/dev/null || true)
  restarts=$(docker inspect -f '{{.RestartCount}}' "$name")
  if [ -z "$code" ] || [ "$restarts" != 0 ] || [ "$mode" != "700 $user" ] || ! docker exec "$name" snaphound healthcheck; then
    echo "FAIL: start with $what: code '${code:+set}', restarts $restarts, work directory '$mode'" >&2
    docker logs --tail 20 "$name" >&2 || true
    exit 1
  fi
}
plain_start "the tmpfs of compose.yaml" 10001 /run/snaphound:size=512m,mode=0700,noexec,nosuid,nodev,uid=10001,gid=10001
plain_start "a tmpfs without options" 10001 /run/snaphound
plain_start "another user" 12345 /run/snaphound:size=512m,mode=0700,noexec,nosuid,nodev,uid=12345,gid=12345

status=0
start
# The page shows a command for the setup code that is built from this answer.
# It has to print the code from any directory, and nothing may be told for a
# container with a host name of its own.
shown=$(curl -fsS "http://127.0.0.1:$port/api/v1/setup" | sed -n 's/.*"container":"\([0-9a-f]*\)".*/\1/p')
if [ -z "$shown" ] || [ "$(cd / && docker exec "$shown" snaphound setup-code)" != "$SNAPHOUND_E2E_SETUP_CODE" ]; then
  echo "FAIL: 'docker exec ${shown:-?} snaphound setup-code' does not print the setup code" >&2
  exit 1
fi
docker run -d --name "$name-named" --hostname backup-host --tmpfs /run/snaphound:mode=0700,uid=10001,gid=10001 \
  --tmpfs /var/lib/snaphound:mode=0700,uid=10001,gid=10001 "${mounts[@]}" "$image" serve >/dev/null
named=
for _ in $(seq 1 50); do
  if named=$(docker exec "$name-named" wget -qO- http://127.0.0.1:8484/api/v1/setup 2>/dev/null); then break; fi
  sleep 0.2
done
docker rm -f "$name-named" >/dev/null
case "$named" in
  *'"container":""'*'"in_container":true'*) ;;
  *) echo "FAIL: setup state with a host name of its own: $named" >&2; exit 1 ;;
esac
SNAPHOUND_E2E_URL="http://127.0.0.1:$port" go test -tags e2e -count=1 -timeout 30m -run TestEndToEnd ./test/e2e/ "$@" || status=$?

if [ -n "${BROWSER:-}" ] && [ "$status" -eq 0 ]; then
  SNAPHOUND_E2E_URL="http://127.0.0.1:$port" node web/test/browser.mjs || status=$?
fi

if [ -n "${REMOTE:-}" ] && [ "$status" -eq 0 ]; then
  docker build -q --build-arg "BASE=$image" -t snaphound-remote:e2e "$(hostpath "$PWD/test/e2e/remote")" >/dev/null
  docker run -d --name "$remote" --network "$network" -v "$fixtures:/fixtures:ro" snaphound-remote:e2e "$remote" >/dev/null
  for _ in $(seq 1 60); do docker exec "$remote" test -e /out/ready 2>/dev/null && break; sleep 1; done
  out=$(mktemp -d)
  docker cp "$remote:/out/." "$(hostpath "$out")" >/dev/null || { docker logs "$remote" >&2; exit 1; }
  start
  SNAPHOUND_E2E_URL="http://127.0.0.1:$port" SNAPHOUND_E2E_REMOTE="$remote" SNAPHOUND_E2E_REMOTE_DIR="$(hostpath "$out")" \
    go test -tags e2e -count=1 -timeout 30m -run TestRemoteRepositories ./test/e2e/ "$@" || status=$?
  if [ -n "${BROWSER:-}" ] && [ "$status" -eq 0 ]; then
    SNAPHOUND_E2E_URL="http://127.0.0.1:$port" SNAPHOUND_E2E_REMOTE="$remote" SNAPHOUND_E2E_REMOTE_DIR="$(hostpath "$out")" \
      node web/test/sftp.mjs || status=$?
  fi
  rm -rf "$out"
fi

if [ -n "${PBS:-}" ] && [ "$status" -eq 0 ]; then
  docker build -q -t snaphound-pbs:e2e "$(hostpath "$PWD/test/e2e/pbs")" >/dev/null
  # The server puts host name and search domain into its certificate, which has
  # room for 64 characters. The domain of some CI machines is too long for that.
  docker run -d --name "$pbs" --network "$network" --dns-search . --tmpfs /run -v "$fixtures:/fixtures:ro" snaphound-pbs:e2e >/dev/null
  if ! filled=$(docker exec "$pbs" fill.sh 2>/tmp/snaphound-pbs-fill.log); then
    echo "FAIL: could not fill the Proxmox Backup Server" >&2
    tail -20 /tmp/snaphound-pbs-fill.log >&2
    docker logs --tail 40 "$pbs" >&2 || true
    exit 1
  fi
  read -r token fingerprint key <<< "$(tail -n 1 <<< "$filled")"
  start
  SNAPHOUND_E2E_URL="http://127.0.0.1:$port" SNAPHOUND_E2E_PBS="$pbs:8007" \
    SNAPHOUND_E2E_PBS_TOKEN_ID='snaphound@pbs!scan' SNAPHOUND_E2E_PBS_TOKEN="$token" \
    SNAPHOUND_E2E_PBS_FINGERPRINT="$fingerprint" SNAPHOUND_E2E_PBS_KEY="$key" \
    go test -tags e2e -count=1 -timeout 30m -run TestProxmoxBackupServer ./test/e2e/ "$@" || status=$?
  if [ -n "${BROWSER:-}" ] && [ "$status" -eq 0 ]; then
    # A second datastore, and a token that may read nothing yet.
    bare=$(docker exec "$pbs" sh -c 'mkdir /second && proxmox-backup-manager datastore create second /second >/dev/null 2>&1 &&
      proxmox-backup-manager user create bare@pbs && proxmox-backup-manager user generate-token bare@pbs t' |
      sed -n 's/.*"value": *"\([^"]*\)".*/\1/p')
    SNAPHOUND_E2E_URL="http://127.0.0.1:$port" SNAPHOUND_E2E_PBS="$pbs:8007" SNAPHOUND_E2E_PBS_CONTAINER="$pbs" \
      SNAPHOUND_E2E_PBS_BARE="bare@pbs!t $bare" node web/test/pbs.mjs || status=$?
  fi
fi

after=$(digest)
if [ "$before" != "$after" ]; then
  echo "FAIL: the repositories changed while they were scanned" >&2
  status=1
else
  echo "repositories unchanged: $(echo "$after" | head -1 | cut -c1-16)…"
fi
if [ "$status" -ne 0 ]; then
  echo "---- container log ----" >&2
  docker logs --tail 80 "$name" >&2 || true
fi
exit "$status"

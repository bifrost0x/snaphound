#!/usr/bin/env bash
# Collects the license texts of everything compiled into the binary and
# writes them to web/public, from where they ship with the web interface.
# Run after changing dependencies; needs web/node_modules.
set -euo pipefail
cd "$(dirname "$0")/.."
out=web/public/third-party-licenses.txt

emit() { # name directory
  local file
  file=$(find "$2" -maxdepth 1 -type f -iname 'licen[sc]e*' | sort | head -n 1)
  [ -n "$file" ] || { echo "no license file for $1" >&2; return 1; }
  printf '%s\n\n' "==== $1"
  tr -d '\r' < "$file"
  printf '\n\n'
}

{
  echo "Snaphound contains the following third-party software."
  echo
  emit "Go standard library" "$(go env GOROOT)"
  GOOS=linux go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}|{{.Dir}}{{end}}{{end}}' ./cmd/snaphound |
    sort -u | while IFS='|' read -r name dir; do emit "$name" "$dir"; done
  # react-router bundles cookie and set-cookie-parser.
  for p in @fontsource-variable/mona-sans @fontsource/ibm-plex-mono cookie react react-dom react-router react-router-dom scheduler set-cookie-parser; do
    emit "$p $(node -p "require('./web/node_modules/$p/package.json').version")" "web/node_modules/$p"
  done
} > "$out"
grep '^====' "$out"

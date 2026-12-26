#!/bin/sh
# Runs checked-tree.sh against a stand-in for gh that answers from files.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

main=1111111111111111111111111111111111111111
head=2222222222222222222222222222222222222222
tree=3333333333333333333333333333333333333333
other=4444444444444444444444444444444444444444

mkdir "$work/bin"
cat > "$work/bin/gh" <<'STUB'
#!/bin/sh
# gh api <path> --jq <filter>
[ "$1" = api ] && [ "$3" = --jq ] || exit 2
file="$ANSWERS/$(printf %s "$2" | tr '/?&=' '____')"
[ -f "$file" ] || exit 1
jq -r "$4" "$file"
STUB
chmod +x "$work/bin/gh"

answer() {
  printf '%s' "$2" > "$work/answers/$(printf %s "$1" | tr '/?&=' '____')"
}

setup() {
  rm -rf "$work/answers"
  mkdir "$work/answers"
  answer "repos/o/r/commits/$main/pulls" \
    "[{\"merged_at\":\"2026-01-01T00:00:00Z\",\"base\":{\"ref\":\"main\"},\"merge_commit_sha\":\"$main\",\"head\":{\"sha\":\"$head\"}}]"
  answer "repos/o/r/git/commits/$main" "{\"tree\":{\"sha\":\"$tree\"}}"
  answer "repos/o/r/git/commits/$head" "{\"tree\":{\"sha\":\"$tree\"}}"
  answer "repos/o/r/commits/$head/check-runs?check_name=all-tests&filter=latest" \
    '{"check_runs":[{"app":{"slug":"github-actions"},"conclusion":"success"}]}'
}

failed=0
expect() {
  got=$(PATH="$work/bin:$PATH" ANSWERS="$work/answers" REPO=o/r SHA="${3:-$main}" sh "$here/checked-tree.sh")
  if [ "$got" != "full=$2" ]; then
    echo "FAIL $1: got $got, want full=$2"
    failed=1
  fi
}

setup
expect "same tree, checks passed" false

setup
answer "repos/o/r/commits/$main/pulls" '[]'
expect "no pull request" true

setup
answer "repos/o/r/commits/$main/pulls" \
  "[{\"merged_at\":\"2026-01-01T00:00:00Z\",\"base\":{\"ref\":\"main\"},\"merge_commit_sha\":\"$other\",\"head\":{\"sha\":\"$head\"}}]"
expect "pull request merged as another commit" true

setup
answer "repos/o/r/git/commits/$head" "{\"tree\":{\"sha\":\"$other\"}}"
expect "different tree" true

setup
answer "repos/o/r/commits/$head/check-runs?check_name=all-tests&filter=latest" \
  '{"check_runs":[{"app":{"slug":"github-actions"},"conclusion":"failure"}]}'
expect "checks failed" true

setup
answer "repos/o/r/commits/$head/check-runs?check_name=all-tests&filter=latest" \
  '{"check_runs":[{"app":{"slug":"github-actions"},"conclusion":"success"},{"app":{"slug":"github-actions"},"conclusion":"skipped"}]}'
expect "one run skipped" true

setup
answer "repos/o/r/commits/$head/check-runs?check_name=all-tests&filter=latest" \
  '{"check_runs":[{"app":{"slug":"somebody-else"},"conclusion":"success"}]}'
expect "check from another app" true

setup
rm "$work/answers/"*check-runs*
expect "request failed" true

setup
expect "commit is not a hash" true 'main; echo full=false'

[ "$failed" -eq 0 ] && echo ok
exit "$failed"

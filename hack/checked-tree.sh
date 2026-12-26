#!/bin/sh
# Says whether a commit on main still needs the full checks.
#
# A squash merge of an up-to-date branch leaves main with exactly the files the
# pull request was tested with. Then, and only then, this prints "full=false".
# Every doubt and every failed request prints "full=true".
#
# Needs REPO (owner/name), SHA (the commit on main) and gh with a read token.
set -u

hex() {
  case "$1" in
    *[!0-9a-f]* | "") return 1 ;;
  esac
  [ "${#1}" -eq 40 ]
}

tree_of() {
  gh api "repos/$REPO/git/commits/$1" --jq .tree.sha
}

same_as_checked() {
  hex "$SHA" || return 1

  head=$(gh api "repos/$REPO/commits/$SHA/pulls" --jq \
    "[.[] | select(.merged_at != null and .base.ref == \"main\" and .merge_commit_sha == \"$SHA\")][0].head.sha // empty") || return 1
  hex "$head" || return 1

  tree=$(tree_of "$SHA") || return 1
  checked=$(tree_of "$head") || return 1
  hex "$tree" && [ "$tree" = "$checked" ] || return 1

  # The newest all-tests run of GitHub Actions on the last commit of the pull request.
  result=$(gh api "repos/$REPO/commits/$head/check-runs?check_name=all-tests&filter=latest" --jq \
    '[.check_runs[] | select(.app.slug == "github-actions") | .conclusion] | if length == 0 then "none" else unique | join(",") end') || return 1
  [ "$result" = success ]
}

if same_as_checked; then
  echo "full=false"
else
  echo "full=true"
fi

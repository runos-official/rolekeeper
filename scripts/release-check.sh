#!/usr/bin/env bash
#
# rolekeeper release gates. They run every check that a release needs and have
# no side effect: no tag, no push, no network write.
#
#   scripts/release-check.sh v1.2.3-rc.1    a release candidate
#   scripts/release-check.sh v1.2.3         the final release
#   scripts/release-check.sh ""             the code gates only, on the current
#                                           checkout. It checks no release.
#
# Settings (environment):
#   RELEASE_BRANCH         the branch that is released (default: dev)
#   RELEASE_RECORD_BRANCH  the branch that records what has shipped (default: deployed).
#                          A prod target passes main here. main is the prod record,
#                          not the record of candidates, so previous_commit then still
#                          reads deployed.
#
# It reports to Foreman (see foreman-observe.sh): the facts version,
# previous_commit (deployed on origin before this release) and new_commit (the
# commit that is released), and one summary line.
#
# A final also fast-forwards main (scripts/record-release.sh), so main must already
# be an ancestor of the commit that is released. The gate refuses a final here,
# before any tag exists, when it is not.
#
# A tag is v<base> for a final or v<base>-rc.<n> for a candidate. VERSION holds
# the base, so a candidate and its final come from one commit.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=foreman-observe.sh
source "$HERE/foreman-observe.sh"
# shellcheck source=foreman-observe-facts.sh
source "$HERE/foreman-observe-facts.sh"

BRANCH="${RELEASE_BRANCH:-dev}"
RECORD="${RELEASE_RECORD_BRANCH:-deployed}"
PROD_RECORD="main"
# previous_commit reads the record of candidates, which is deployed, also for a prod target.
[[ "$RECORD" == "$PROD_RECORD" ]] && RECORD="deployed"
TAG="${1:-}"

step() { printf '==> %s\n' "$1"; }
ok()   { printf ' ok %s\n' "$1"; }
die()  { printf 'FAIL %s\n' "$1" >&2; fm_summary "release gates failed for ${TAG:-the checked-out code}: $1"; exit 1; }

[[ $# -ge 1 ]] || die "usage: scripts/release-check.sh vX.Y.Z[-rc.N], or an empty version for the code gates only"
[[ -z "$TAG" || "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || die "tag must look like v1.2.3 or v1.2.3-rc.1 (got '$TAG')"
BASE="${TAG#v}"
BASE="${BASE%%-*}"

cd "$HERE/.."

# The checks of the code itself. They read the checked-out tree and no release.
code_gates() {
  step "Leak gates"
  python3 scripts/leakcheck.py || die "leakcheck failed"
  python3 scripts/unscannable_check.py || die "unscannable_check failed"
  python3 scripts/denycheck.py || die "denycheck failed"

  step "Build, vet, test"
  [[ -z "$(gofmt -l .)" ]] || die "gofmt -l lists files: run gofmt"
  ok "gofmt"
  CGO_ENABLED=0 go build ./... || die "go build failed"
  ok "go build"
  go vet ./... || die "go vet failed"
  ok "go vet"
  test_output="$(mktemp)"
  trap 'rm -f "$test_output"' EXIT
  rc=0
  CGO_ENABLED=1 go test -count=1 -race -cover ./... > "$test_output" 2>&1 || rc=$?
  cat "$test_output"
  [[ "$rc" -eq 0 ]] || die "go test failed"
  ok "go test"
  scripts/coverage-floors --from "$test_output" || die "a package is below its coverage floor"
  ok "coverage floors"
}

if [[ -z "$TAG" ]]; then
  code_gates
  CHECKED="$(git rev-parse --short=12 HEAD)"
  [[ -z "$(git status --porcelain)" ]] || CHECKED="$CHECKED with local changes"
  printf 'Code gates passed on %s. No release was checked.\n' "$CHECKED"
  fm_summary "the code gates passed on $CHECKED; no release was checked"
  exit 0
fi

step "Preflight ($TAG)"
for tool in git go gofmt python3; do
  command -v "$tool" >/dev/null 2>&1 || die "required tool not found: $tool"
done
git rev-parse --git-dir >/dev/null 2>&1 || die "not inside a git repository"

fm_fact version "$TAG"
fm_fact new_commit "$(git rev-parse --short=12 HEAD)"
# Read only: the record branch on origin, or "none" before the first release.
previous="$(git ls-remote origin "refs/heads/$RECORD" 2>/dev/null | cut -c1-12)" || previous=""
fm_fact previous_commit "${previous:-none}"

[[ "$(tr -d '[:space:]' < VERSION)" == "$BASE" ]] || die "VERSION is '$(tr -d '[:space:]' < VERSION)' but $TAG has base version $BASE"
ok "VERSION is $BASE"

# The workflow cuts the release notes from this section and the section must
# say something, so an empty heading fails here and not after the tag is pushed.
body="$(awk -v h="## v${BASE}" '$0 == h { f = 1; next } f && /^## / { exit } f && NF { print }' CHANGELOG.md)"
[[ -n "$body" ]] || die "CHANGELOG.md has no section '## v${BASE}', or the section is empty"
ok "CHANGELOG has a section for v${BASE}"

if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  die "tag $TAG already exists locally"
fi
git fetch --quiet --tags origin "$BRANCH"
if git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null 2>&1; then
  die "tag $TAG already exists on origin"
fi
ok "tag $TAG is free"

[[ -z "$(git status --porcelain)" ]] || die "working tree is not clean"
[[ "$(git rev-parse HEAD)" == "$(git rev-parse "origin/$BRANCH")" ]] || die "HEAD is not the tip of origin/$BRANCH"
ok "clean tree at the tip of origin/$BRANCH"

if [[ "$TAG" != *-* ]]; then
  git fetch --quiet origin "+refs/heads/$PROD_RECORD:refs/remotes/origin/$PROD_RECORD" || die "cannot fetch $PROD_RECORD from origin; a final fast-forwards it"
  git merge-base --is-ancestor "origin/$PROD_RECORD" HEAD \
    || die "origin/$PROD_RECORD is not an ancestor of $BRANCH, so $TAG could not fast-forward it: merge $PROD_RECORD into $BRANCH first"
  ok "$PROD_RECORD is an ancestor of $BRANCH: $TAG can fast-forward it"
fi

# Every commit since the last tag: the messages and file names go public with the tag.
last_tag="$(git describe --tags --abbrev=0 --match 'v*' 2>/dev/null || true)"
python3 scripts/msgcheck.py --range "${last_tag:+$last_tag..}HEAD" || die "msgcheck failed: a commit message or file name holds text that does not belong in a public repo"

code_gates

printf 'All gates passed for %s. Nothing was tagged or pushed.\n' "$TAG"
fm_summary "all release gates passed for $TAG at $(git rev-parse --short=12 HEAD); nothing was tagged or pushed"

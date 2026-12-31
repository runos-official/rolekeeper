#!/usr/bin/env bash
# Tests the code-gates-only mode of release-check.sh: with an empty version it runs the
# code gates on the current checkout and touches no release. The build tools are
# stand-ins, so this takes seconds and needs no network.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
REAL_GIT="$(command -v git)"; export REAL_GIT CALLS="$TMP/calls"

TOOLS="go gofmt"
for tool in $TOOLS; do
  cat > "$TMP/$tool" <<'STUB'
#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$CALLS"
[ "$(basename "$0") $1" != "${BROKEN:-}" ] || exit 1
[ "$1" != test ] || cat "$TEST_OUTPUT"
STUB
done
# Anything that belongs to a release is written down as a release call and fails.
printf '#!/usr/bin/env bash\necho "RELEASE gh $*" >> "$CALLS"; exit 1\n' > "$TMP/gh"
cat > "$TMP/git" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  fetch|push|tag|checkout|ls-remote|merge) echo "RELEASE git $*" >> "$CALLS"; exit 1 ;;
  status) echo "${CHANGED:-}"; exit 0 ;;
esac
exec "$REAL_GIT" "$@"
STUB
chmod +x "$TMP"/*

# What `go test -cover` prints when every package is above its floor.
export TEST_OUTPUT="$TMP/test-output"
module="$(sed -n 's/^module //p' "$HERE/../go.mod")"
sed 's/#.*//' "$HERE/coverage-floors.txt" | awk -v m="$module" \
  'NF == 2 { print "ok  \t" ($1 == "." ? m : m "/" $1) "\t0.1s\tcoverage: 100.0% of statements" }' > "$TEST_OUTPUT"

failed=0
# expect <name> <exit code> <text in the output> <argument>...
expect() {
  local name="$1" want="$2" text="$3" out rc=0
  shift 3
  : > "$CALLS"
  out="$(PATH="$TMP:$PATH" bash "$HERE/release-check.sh" "$@" 2>&1)" || rc=$?
  if [ "$rc" = "$want" ] && [[ "$out" == *"$text"* ]] && ! grep -q '^RELEASE' "$CALLS"; then
    echo "ok   $name"
  else
    echo "FAIL $name: exit $rc, want $want; output: $out; calls: $(cat "$CALLS")"; failed=1
  fi
}

expect "no argument at all is refused" 1 "usage:"
BROKEN="go test" expect "an empty version runs the code gates, and a failing test fails them" 1 "go test failed" ""
expect "an empty version passes the code gates, and says what it did not check" 0 "No release was checked" ""
CHANGED=" M file" expect "local changes are named" 0 "with local changes. No release was checked" ""
: > "$TEST_OUTPUT"
expect "the coverage floors are a code gate too" 1 "below its coverage floor" ""

exit "$failed"

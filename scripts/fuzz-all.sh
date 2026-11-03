#!/usr/bin/env bash
# Fuzz every target in the tree, not a hand-kept list of them.
#
# ci.yml's pull-request job names five targets. The tree holds many more, and
# until this script the others (OAuth state and redirect parsing, PKCE, the JWT
# header and claim parsers, the outbound SSRF guard, the email template guard)
# only ever ran over their seed corpus: `go test` executes the seeds and stops,
# reporting the same `ok` as a target that had been fuzzed for a week. Discovery
# is what keeps a new target from joining them unnoticed.
#
#   scripts/fuzz-all.sh                    every target for 90s each
#   scripts/fuzz-all.sh --fuzztime 10s     every target for 10s each
#   scripts/fuzz-all.sh --parallel 4       cap the workers per target
#   scripts/fuzz-all.sh --list             print dir<TAB>target, compile nothing
#
# A crasher is written to the package's testdata/fuzz/ by go itself, which is
# what the nightly job uploads. Exit status: 0 every target fuzzed cleanly, 1 at
# least one failed or never fuzzed, 2 usage or no targets found at all.

set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2

GO=${GO:-go}
FUZZTIME=90s
PARALLEL=
LIST=0
while [ $# -gt 0 ]; do
  case "$1" in
    --fuzztime) FUZZTIME=${2:?--fuzztime needs a value}; shift 2 ;;
    --parallel) PARALLEL=${2:?--parallel needs a value}; shift 2 ;;
    --list) LIST=1; shift ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

# Reads the source rather than asking `go test -list`, so --list costs no compile
# and a package that fails to build shows up below as a failure, not as absence.
list_targets() {
  git ls-files '*_test.go' | while IFS= read -r file; do
    sed -nE 's/^func (Fuzz[A-Za-z0-9_]*)\(.*\*testing\.F\).*/\1/p' "$file" |
      while IFS= read -r target; do
        printf '%s\t%s\n' "$(dirname "$file")" "$target"
      done
  done | sort
}

mapfile -t targets < <(list_targets)
if [ "${#targets[@]}" -eq 0 ]; then
  echo "no fuzz targets found; this script has stopped seeing what it guards" >&2
  exit 2
fi

if [ "$LIST" -eq 1 ]; then
  printf '%s\n' "${targets[@]}"
  exit 0
fi

failed=()
output=$(mktemp)
trap 'rm -f "$output"' EXIT
args=(-run='^$' "-fuzztime=$FUZZTIME")
[ -n "$PARALLEL" ] && args+=("-parallel=$PARALLEL")

for entry in "${targets[@]}"; do
  dir=${entry%%$'\t'*}
  target=${entry##*$'\t'}
  echo "==> $target ($dir)"
  "$GO" test "${args[@]}" -fuzz="^${target}\$" "./$dir" >"$output" 2>&1
  status=$?
  tail -2 "$output"
  if [ "$status" -ne 0 ]; then
    cat "$output"
    failed+=("$target ($dir): exit $status")
  elif ! grep -q 'fuzz: elapsed' "$output"; then
    # `go test -fuzz` exits 0 when the pattern matches nothing, for instance a
    # target behind a build tag. Green and unfuzzed is what this script replaces.
    cat "$output"
    failed+=("$target ($dir): exited 0 without fuzzing")
  fi
done

echo
echo "${#targets[@]} targets at $FUZZTIME each, ${#failed[@]} failed"
if [ "${#failed[@]}" -gt 0 ]; then
  printf '  %s\n' "${failed[@]}" >&2
  exit 1
fi

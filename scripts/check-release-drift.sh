#!/usr/bin/env bash
# A cut version with no tag ships nothing.
#
# Releases are tag-driven, and pushing the tag is a manual step after the cut
# merges. 1.1.3 was cut on 2026-10-27 to carry the Go 1.27.3 crypto/x509 fix and
# the tag was never pushed, so a week later the published images were still built
# on the toolchain the changelog said was fixed, the chart on main named an image
# tag that did not exist, and every check was green: nothing in CI looks at what
# was actually released. The nightly runs this so that gap has a clock on it.
#
#   scripts/check-release-drift.sh               fail if overdue (72 hours)
#   RELEASE_DRIFT_GRACE_HOURS=24 scripts/...     a different allowance
#
# Needs full history and tags. A missing history is an error rather than a pass.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

GRACE_HOURS=${RELEASE_DRIFT_GRACE_HOURS:-72}
version=$(tr -d '[:space:]' < VERSION)
tag="v$version"

if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  echo "$tag is tagged"
  exit 0
fi

cut_at=$(git log -1 --format=%ct -- VERSION)
if [ -z "$cut_at" ]; then
  echo "::error::no commit touches VERSION; this checkout has no history to judge from" >&2
  exit 2
fi

age_hours=$(( ( $(date +%s) - cut_at ) / 3600 ))
if [ "$age_hours" -lt "$GRACE_HOURS" ]; then
  echo "$tag is not tagged yet; cut ${age_hours}h ago, allowance ${GRACE_HOURS}h"
  exit 0
fi

echo "::error::VERSION has said $version for ${age_hours}h and $tag does not exist, so that release has not shipped. Push the tag, or cut again." >&2
exit 1

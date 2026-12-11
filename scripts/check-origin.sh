#!/usr/bin/env bash
# Who made a pull request: the branch name says it, the commits have to agree.
#
# Everything reaches this repository through the one GitHub account, 42-v: the
# maintainer by hand, Claude sessions on the maintainer's machine, the tend loop,
# Claude sessions in the cloud and the grok fleet. GitHub shows every one of them
# as 42-v, so a pull request cannot say who wrote it unless the branch declares
# it. The prefix is that declaration and the Co-Authored-By trailers are the
# evidence; this fails when they disagree and prints the PR's label when they do
# not. CLAUDE.md, "Who works here", is the table this enforces.
#
#   scripts/check-origin.sh <branch> <opened-by> <same-repo> <base> <head>
#
# <opened-by> is the login that opened the pull request and <same-repo> is true
# when its branch lives in this repository, false when it comes from a fork.
#
#   v/           the maintainer by hand    no commit names Claude as co-author
#   local/       Claude on the maintainer's machine    every commit names Claude
#   tend/        the tend loop (local Claude)          every commit names Claude
#   claude/      Claude in the cloud                   every commit names Claude
#   grok/        the grok fleet            no commit names Claude
#   dependabot/  Dependabot, and only when Dependabot opened the PR; its commits
#                are not checked, because fixups from everyone land on its branches
#   (a fork)     an outside contributor: by:external, whatever the branch is named
#
# A commit GitHub made (committer noreply@github.com: a review suggestion
# applied, an edit in the web editor) is the maintainer's fixup and may sit on a
# Claude branch without a Claude trailer. It is still refused on v/ and grok/
# when it names Claude.
#
# Exit 0 with the label on stdout; 1 when the branch and its commits disagree,
# the prefix is unknown, or dependabot/ was opened by someone else; 2 on a usage
# error, a range git cannot list, or a range with no commits but merges.

set -euo pipefail

usage() {
  echo "usage: scripts/check-origin.sh <branch> <opened-by> <same-repo: true|false> <base> <head>" >&2
  exit 2
}

[ "$#" -eq 5 ] || usage
branch=$1
opened_by=$2
same_repo=$3
base=$4
head=$5

case $same_repo in
  true) ;;
  # The table describes who pushes to this repository as 42-v. A fork's branch
  # is named by someone outside it, so v/ there would claim the maintainer.
  false)
    echo "by:external"
    exit 0
    ;;
  *) usage ;;
esac

case $branch in
  v/*) label=by:v claude=forbidden ;;
  local/*) label=by:local claude=required ;;
  tend/*) label=by:tend claude=required ;;
  claude/*) label=by:cloud claude=required ;;
  grok/*) label=by:grok claude=forbidden ;;
  dependabot/*)
    # Unchecked only because Dependabot opened it; anyone else using the prefix
    # would get a pass on no evidence.
    if [ "$opened_by" != "dependabot[bot]" ]; then
      echo "::error::dependabot/ is Dependabot's own prefix and this pull request was opened by $opened_by. Name the branch v/, local/, tend/, claude/ or grok/ (CLAUDE.md, \"Who works here\")." >&2
      exit 1
    fi
    echo "by:dependabot"
    exit 0
    ;;
  *)
    echo "::error::branch '$branch' does not say who made it. Name it v/, local/, tend/, claude/ or grok/ (CLAUDE.md, \"Who works here\")." >&2
    exit 1
    ;;
esac

if ! commits=$(git rev-list --no-merges "$base..$head"); then
  echo "::error::cannot list $base..$head; the checkout needs both ends of the range" >&2
  exit 2
fi
# A pull request always has a commit of its own. An empty range means the ends
# were passed the wrong way round, the head is already merged, or the PR holds
# only merges, and passing it would label a PR from no evidence at all.
if [ -z "$commits" ]; then
  echo "::error::$base..$head holds no commits to check (merge commits are not checked)" >&2
  exit 2
fi

mismatches=()
while read -r sha; do
  # The trailer key is matched case-insensitively by git, so Co-authored-by and
  # Co-Authored-By are the same trailer, and only the message's last paragraph
  # can hold trailers: a body line that mentions Claude is prose, not a claim of
  # authorship. The address, not the name, is what makes a co-author Claude.
  coauthors=$(git log -1 --format='%(trailers:key=Co-authored-by,valueonly)' "$sha") || exit 2
  committer=$(git log -1 --format='%ce' "$sha") || exit 2
  if grep -q '^Claude[^<]*<noreply@anthropic\.com>$' <<<"$coauthors"; then
    names_claude=yes
  else
    names_claude=no
  fi
  case $claude/$names_claude in
    required/no)
      if [ "$committer" != "noreply@github.com" ]; then
        mismatches+=("$(git log -1 --format='%h %s' "$sha") -- no Co-Authored-By: Claude trailer")
      fi
      ;;
    forbidden/yes) mismatches+=("$(git log -1 --format='%h %s' "$sha") -- names Claude as co-author") ;;
  esac
done <<<"$commits"

if [ "${#mismatches[@]}" -gt 0 ]; then
  echo "::error::branch '$branch' declares $label and ${#mismatches[@]} commit(s) disagree:" >&2
  printf '  %s\n' "${mismatches[@]}" >&2
  exit 1
fi
echo "$label"

#!/usr/bin/env bash
# Reads all supported Moodle branches again and writes data/core. New branches are found by themselves.
# Usage: update-core-data.sh <directory for the checkouts> [file for the summary]
set -euo pipefail

oldest=405
work=${1:?Directory for the checkouts is missing}
summary=${2:-/dev/null}
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$work"

branches=$(git ls-remote --heads https://github.com/moodle/moodle.git 'MOODLE_*_STABLE' \
  | sed -n 's~.*refs/heads/MOODLE_\([0-9]*\)_STABLE$~\1~p' | sort -n | awk -v oldest="$oldest" '$1 >= oldest && $1 < 2000')
[ -n "$branches" ] || { echo "No branches of Moodle found" >&2; exit 1; }

for branch in $branches; do
  rm -rf "${work:?}/$branch"
  git clone --quiet --depth 1 --single-branch --branch "MOODLE_${branch}_STABLE" \
    https://github.com/moodle/moodle.git "$work/$branch"
  php "$root/bin/pluginproof" core-data "$work/$branch"
  rm -rf "${work:?}/$branch"
done

{
  echo "Moodle versions in this update:"
  echo
  for about in "$root"/data/core/*/about.json; do
    echo "- $(sed -n 's/.*"release": "\(.*\)".*/\1/p' "$about")"
  done
  echo
  for name in functions classes capabilities; do
    changes=$(git -C "$root" diff --unified=0 -- "data/core/*/$name.txt" | grep -E '^[-+][^-+]' | head -40 || true)
    if [ -n "$changes" ]; then
      printf 'Changed %s (first 40):\n\n```diff\n%s\n```\n\n' "$name" "$changes"
    fi
  done
} > "$summary"

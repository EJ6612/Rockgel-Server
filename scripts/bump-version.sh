#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Sets the server version before a pull request: the version on the base branch, plus 0.0.1 for each
# commit on this branch (merge commits and earlier "Set version to" commits not counted).
# Example: main at 0.4.0 and 11 commits gives 0.4.11.
#   scripts/bump-version.sh            base branch origin/main
#   scripts/bump-version.sh <base>     another base branch
# Then commit with the message it prints.
set -euo pipefail
cd "$(dirname "$0")/.."
BASE=${1:-origin/main}
FILE=internal/server/limits.go
pattern='^[[:space:]]*Version[[:space:]]*=[[:space:]]*"([0-9]+)\.([0-9]+)\.([0-9]+)"'

git fetch -q origin "${BASE#origin/}" 2>/dev/null || true
if base_src=$(git show "$BASE:$FILE" 2>/dev/null) && [[ $(grep -E "$pattern" <<<"$base_src") =~ $pattern ]]; then
  :
elif [[ $(grep -E "$pattern" "$FILE") =~ $pattern ]]; then
  # The base branch has no version yet: start from this branch's major.minor at patch 0.
  BASH_REMATCH[3]=0
else
  echo "No Version line found in $FILE" >&2; exit 1
fi
major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}

count=$(git log --no-merges --format=%s "$BASE..HEAD" | grep -cv '^Set version to ' || true)
new="$major.$minor.$((patch + count))"

sed -i -E "s/^([[:space:]]*Version[[:space:]]*=[[:space:]]*)\"[0-9.]+\"/\1\"$new\"/" "$FILE"
sed -i -E "s/(\"serverVersion\": )\"[0-9.]+\"/\1\"$new\"/" docs/cloud-api.md
echo "$major.$minor.$patch + $count commits = $new"
echo "Commit with: git commit -am \"Set version to $new\""

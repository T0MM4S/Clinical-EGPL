#!/usr/bin/env bash
# Fail if any forbidden name appears in tracked file names, tracked file contents, or in any
# commit's message, author or committer (all branches and tags).
#
# The names are NOT in this repository. They arrive in $FORBIDDEN_NAMES (comma or newline
# separated), which CI fills from a repository secret or variable. Output never prints a name:
# only file paths, line numbers and short commit hashes.
#
# Exit codes: 0 clean, 1 found, 2 no names supplied (fail closed).
set -uo pipefail

list="$(mktemp)"
trap 'rm -f "$list"' EXIT
printf '%s' "${FORBIDDEN_NAMES:-}" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' > "$list"
if [ ! -s "$list" ]; then
  echo "scan_forbidden: FORBIDDEN_NAMES is empty; refusing to pass without a list" >&2
  exit 2
fi

found=0

hits="$(git grep -n -i -I -F -f "$list" -- . | cut -d: -f1,2)"
if [ -n "$hits" ]; then
  echo "forbidden name in tracked file content at:"; echo "$hits"; found=1
fi

hits="$(git ls-files | grep -i -F -f "$list")"
if [ -n "$hits" ]; then
  echo "forbidden name in tracked file path:"; echo "$hits"; found=1
fi

while IFS= read -r name; do
  for opt in --grep --author --committer; do
    hashes="$(git log --all -i -F "$opt=$name" --format=%h)"
    if [ -n "$hashes" ]; then
      echo "forbidden name in commit (${opt#--}) at:"; echo "$hashes"; found=1
    fi
  done
done < "$list"

if [ "$found" -eq 0 ]; then echo "scan_forbidden: clean"; fi
exit "$found"

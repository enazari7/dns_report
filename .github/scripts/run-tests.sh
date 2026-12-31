#!/usr/bin/env bash
# The whole suite, on one Python: plain pytest, exactly as a contributor runs
# it, one process for each file and six of them at a time: many of them wait
# more than they work. The largest files begin, so that none of them is left
# alone at the end. Fails if any of them does.
#
#   .github/scripts/run-tests.sh [python]
set -euo pipefail
export PYTHON="${1:-python}"
one() {
  local out rc=0
  out="$("$PYTHON" -m pytest -q --tb=short "$1" 2>&1)" || rc=$?
  # In one piece: the output of six at a time would be mixed up.
  printf '%s\n%s\n' "== $1 (exit $rc)" "$out"
  return "$rc"
}
export -f one
mapfile -t files < <(find tests -name 'test_*.py' -printf '%s %p\n' | sort -rn | cut -d' ' -f2-)
echo "${#files[@]} files"
((${#files[@]} > 0))
printf '%s\0' "${files[@]}" | xargs -0 -P 6 -I{} bash -c 'one "$1"' _ {}

#!/usr/bin/env bash
# Trace every collected test module in bounded, deterministic batches.
set -euo pipefail
mapfile -t tests < <(find tests -maxdepth 1 -type f -name 'test_*.py' | LC_ALL=C sort)
if (( ${#tests[@]} == 0 )); then
  echo "No test modules found" >&2
  exit 1
fi
python -m coverage erase
for ((offset=0; offset<${#tests[@]}; offset+=8)); do
  python -m pytest -q "${tests[@]:offset:8}" --cov=app --cov-append --cov-report=
done
python -m coverage xml
python -m coverage report -m --fail-under=90

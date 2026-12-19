#!/bin/bash
# Break-it challenge: tests, then a practice run into a temporary folder. Uses the repo's .venv.
set -euo pipefail
cd "$(dirname "$0")"
[ -d ../.venv ] || python3 -m venv ../.venv
../.venv/bin/pip install -q -r ../requirements.txt
../.venv/bin/python -m unittest -v test_challenge
TMP="$(mktemp -d)"
time ../.venv/bin/python make_challenge.py "$TMP/challenge" "$TMP/answers.txt"
du -sh "$TMP/challenge"
rm -rf "$TMP"

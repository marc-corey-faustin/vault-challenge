#!/bin/bash
# Vault: tests, times for each step, then the snapshot test. Uses the repo's .venv (made by the top-level run.sh).
set -euo pipefail
cd "$(dirname "$0")"
[ -d ../.venv ] || python3 -m venv ../.venv
../.venv/bin/pip install -q "cryptography==51.0.1" "shamir-mnemonic==0.3.0"
../.venv/bin/python -m unittest -v test_vault test_fuzz
../.venv/bin/python vault.py bench
../.venv/bin/python snapshot_test.py

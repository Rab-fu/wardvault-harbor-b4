#!/usr/bin/env bash
set -uo pipefail

mkdir -p /logs/verifier
REWARD=0

echo "=== [1/2] Baseline Smoke Tests ==="
pytest -q -p no:cacheprovider /app/tests_smoke/test_baseline_smoke.py
SMOKE_RC=$?

echo "=== [2/2] Security Hardening Verifier Tests ==="
pytest -q -p no:cacheprovider /tests/test_outputs.py
VERIFY_RC=$?

if [ "$SMOKE_RC" -eq 0 ] && [ "$VERIFY_RC" -eq 0 ]; then
  REWARD=1
fi

echo "$REWARD" > /logs/verifier/reward.txt
echo "REWARD=$REWARD (SMOKE_RC=$SMOKE_RC VERIFY_RC=$VERIFY_RC)"
exit $(( REWARD == 1 ? 0 : 1 ))

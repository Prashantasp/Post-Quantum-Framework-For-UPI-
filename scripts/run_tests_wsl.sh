#!/usr/bin/env bash
# Run the correctness suite inside the WSL native environment, exercising BOTH
# real providers: the default pass uses pure-Python (and runs the cross-provider
# pure<->liboqs interop tests, which need both); the second pass re-runs the
# real-provider integration tests under liboqs.
#
#   wsl -d Ubuntu-26.04 -- bash scripts/run_tests_wsl.sh
set -euo pipefail
cd "$(dirname "$0")/.."

export LD_LIBRARY_PATH="${LIBOQS_PREFIX:-$HOME/liboqs-install}/lib:${LD_LIBRARY_PATH:-}"
VENV="${PQ_WSL_VENV:-$HOME/pqvenv}"
"$VENV/bin/pip" -q install pytest >/dev/null 2>&1 || true

echo "=== full suite: simulated protocol tests + pure real-provider + cross-provider interop + reused lifespan ==="
"$VENV/bin/python" -m pytest -q

echo ""
echo "=== real-provider correctness under liboqs (native) ==="
PQ_TEST_REAL_PROVIDER=liboqs "$VENV/bin/python" -m pytest backend/tests/integration/test_real_provider.py -q

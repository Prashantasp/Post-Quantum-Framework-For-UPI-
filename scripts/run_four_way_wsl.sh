#!/usr/bin/env bash
# Run the four-way matrix inside WSL with the native liboqs provider available,
# so A (pure/fresh), B (pure/reused), C (liboqs/fresh) and D (liboqs/reused) all
# run in the SAME environment. Writes to research/results/four_way_native/.
#
#   wsl -d Ubuntu-26.04 -- bash scripts/run_four_way_wsl.sh            # full
#   wsl -d Ubuntu-26.04 -- bash scripts/run_four_way_wsl.sh --quick    # fast validation
#
# Requires scripts/build_liboqs_wsl.sh + scripts/setup_native_wsl.sh to have run.
set -euo pipefail
cd "$(dirname "$0")/.."

LIBO="${LIBOQS_PREFIX:-$HOME/liboqs-install}"
VENV="${PQ_WSL_VENV:-$HOME/pqvenv}"
export LD_LIBRARY_PATH="$LIBO/lib:${LD_LIBRARY_PATH:-}"

if [ ! -x "$VENV/bin/python" ]; then
  echo "WSL venv missing at $VENV; run scripts/setup_native_wsl.sh first" >&2
  exit 1
fi

echo "python: $($VENV/bin/python --version)"
echo "liboqs: $(LD_LIBRARY_PATH=$LIBO/lib $VENV/bin/python -c 'import oqs; print(oqs.oqs_version())' 2>/dev/null || echo UNAVAILABLE)"
exec "$VENV/bin/python" scripts/run_four_way.py --outdir four_way_native "$@"

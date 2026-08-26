#!/usr/bin/env bash
#
# Bring up the whole PQ-UPI network locally: switch, both banks, and (unless
# --no-ui) the Next.js console.
#
#   scripts/run_local.sh                  # real post-quantum crypto (needs liboqs)
#   scripts/run_local.sh --simulated      # no liboqs; NOT post-quantum
#   scripts/run_local.sh --no-ui          # backend only
#
set -euo pipefail
cd "$(dirname "$0")/.."

ROOT="$PWD"
SIMULATED=0
START_UI=1

for arg in "$@"; do
  case "$arg" in
    --simulated) SIMULATED=1 ;;
    --no-ui)     START_UI=0 ;;
    -h|--help)   sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

# Prefer an activated venv, then a local one, then whatever python is on PATH.
if [[ -n "${VIRTUAL_ENV:-}" ]]; then
  PY="$VIRTUAL_ENV/bin/python"
  [[ -x "$PY" ]] || PY="$VIRTUAL_ENV/Scripts/python.exe"
elif [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
elif [[ -x "$ROOT/.winvenv/Scripts/python.exe" ]]; then
  PY="$ROOT/.winvenv/Scripts/python.exe"
else
  PY="$(command -v python3 || command -v python)"
fi

if [[ "$SIMULATED" -eq 1 ]]; then
  export PROVIDER_MODE=simulated
  export PQ_UPI_ALLOW_SIMULATED=1
  echo "!! SIMULATED provider: X25519/Ed25519 stand in for ML-KEM/ML-DSA."
  echo "!! The protocol is real; the quantum resistance is NOT."
else
  export PROVIDER_MODE=liboqs
fi

# Under `set -u` an empty array expands to an unbound variable on older bash,
# so guard the expansion rather than assuming a non-empty list.
pids=()
cleanup() {
  if [[ ${#pids[@]} -gt 0 ]]; then
    kill "${pids[@]}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

wait_for() {
  local url="$1" name="$2"
  for _ in $(seq 1 60); do
    if "$PY" -c "import sys,urllib.request;urllib.request.urlopen('$url',timeout=1)" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "!! $name did not come up at $url" >&2
  return 1
}

cd "$ROOT/backend"

echo "starting switch on :8100"
"$PY" -m uvicorn switch:app --port 8100 --log-level warning & pids+=($!)
wait_for http://127.0.0.1:8100/switch/health switch

echo "starting remitter bank on :8101"
ROLE=remitter SWITCH_URL=http://127.0.0.1:8100 \
  "$PY" -m uvicorn bank:app --port 8101 --log-level warning & pids+=($!)

echo "starting beneficiary bank on :8102"
ROLE=beneficiary SWITCH_URL=http://127.0.0.1:8100 \
  "$PY" -m uvicorn bank:app --port 8102 --log-level warning & pids+=($!)

wait_for http://127.0.0.1:8101/bank/health "remitter bank"
wait_for http://127.0.0.1:8102/bank/health "beneficiary bank"

if [[ "$START_UI" -eq 1 && -d "$ROOT/frontend/node_modules" ]]; then
  echo "starting console on :3000"
  (cd "$ROOT/frontend" && npm run dev -- --port 3000 >/dev/null 2>&1) & pids+=($!)
  echo
  echo "  console      http://localhost:3000"
elif [[ "$START_UI" -eq 1 ]]; then
  echo
  echo "  (frontend/node_modules missing -- run 'npm install' in frontend/ for the console)"
else
  echo
fi

echo "  switch       http://127.0.0.1:8100/switch/health"
echo "  event stream http://127.0.0.1:8100/events/stream"
echo
echo "  CLI walkthrough:  $PY backend/client_sim.py"
echo "  Ctrl-C to stop."
wait

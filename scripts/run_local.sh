set -euo pipefail
cd "$(dirname "$0")/../backend"

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

echo "starting switch on :8100"
uvicorn switch:app --port 8100 --log-level warning & pids+=($!)
sleep 1

echo "starting remitter bank on :8101"
ROLE=remitter SWITCH_URL=http://127.0.0.1:8100 uvicorn bank:app --port 8101 --log-level warning & pids+=($!)

echo "starting beneficiary bank on :8102"
ROLE=beneficiary SWITCH_URL=http://127.0.0.1:8100 uvicorn bank:app --port 8102 --log-level warning & pids+=($!)

echo "all services up. run 'python client_sim.py' (or start the frontend) in another shell."
wait

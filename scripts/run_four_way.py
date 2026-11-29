"""Orchestrate the four-way baseline matrix: provider x connection-mode x suite.

| Experiment | PQC provider | switch->bank connections |
|---|---|---|
| A | pure-Python | fresh  |
| B | pure-Python | reused |
| C | liboqs      | fresh  |
| D | liboqs      | reused |

Across all five comparison suites. Only the two experimental factors change;
workload, warm-up, concurrency, drain, accounts and key lifecycle are held
constant. liboqs (C, D) runs only if the native provider is actually available;
otherwise those cells are recorded as blocked with the precise reason — never
fabricated. Results and a manifest go under research/results/four_way_baseline/.

Each cell shells out to benchmark_http.py --spawn, so process lifecycle, ports
and cleanup are owned per cell. Only processes this runner starts are managed.

Usage: python scripts/run_four_way.py [--quick]
"""

from __future__ import annotations

import argparse
import json
import platform
import random
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "backend"))
import pqcrypto as pq  # noqa: E402

OUT = REPO / "research" / "results" / "four_way_baseline"
RUNS = OUT / "runs"


def _set_outdir(name: str) -> None:
    global OUT, RUNS
    OUT = REPO / "research" / "results" / name
    RUNS = OUT / "runs"

EXPERIMENT = {("pure", "fresh"): "A", ("pure", "reused"): "B",
              ("liboqs", "fresh"): "C", ("liboqs", "reused"): "D"}


def probe_liboqs() -> dict:
    """Try to import the native provider. Never fabricate; record the outcome."""
    try:
        proc = subprocess.run(
            [sys.executable, "-c",
             "import oqs; print(oqs.oqs_version()); print(oqs.oqs_python_version())"],
            capture_output=True, text=True, timeout=120,
        )
        if proc.returncode == 0:
            # liboqs-python prints a "faulthandler is disabled" banner on import;
            # keep only the real version lines.
            lines = [ln for ln in proc.stdout.strip().splitlines() if "faulthandler" not in ln]
            return {"available": True, "liboqs_version": lines[0] if lines else None,
                    "wrapper_version": lines[1] if len(lines) > 1 else None}
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-4:]
        return {"available": False, "reason": " | ".join(tail)}
    except subprocess.TimeoutExpired:
        return {"available": False, "reason": "import oqs timed out (native build attempt)"}
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": f"{type(exc).__name__}: {exc}"}


def deps() -> dict:
    out = {}
    for n in ("kyber-py", "dilithium-py", "cryptography", "httpx", "fastapi", "uvicorn", "psutil", "liboqs-python"):
        try:
            out[n] = version(n)
        except PackageNotFoundError:
            out[n] = None
    return out


def source_rev() -> dict:
    def git(*a):
        return subprocess.run(["git", "-C", str(REPO), *a], capture_output=True, text=True, timeout=5)
    rev = git("rev-parse", "--short", "HEAD")
    dirty = git("status", "--porcelain")
    return {"revision": rev.stdout.strip() if rev.returncode == 0 else None,
            "dirty": bool(dirty.stdout.strip())}


def run_cell(suite, provider, conn, load, rep, ports) -> dict:
    sw, rem, ben = ports
    name = f"{suite}__{provider}__{conn}__{load['label']}__rep{rep}"
    out_file = RUNS / f"{name}.json"
    cmd = [
        sys.executable, str(REPO / "scripts" / "benchmark_http.py"),
        "--spawn", "--suite", suite, "--provider", provider, "--conn-mode", conn,
        "--switch-port", str(sw), "--remitter-port", str(rem), "--beneficiary-port", str(ben),
        "--load-model", "closed", "--count", str(load["count"]),
        "--concurrency", str(load["concurrency"]), "--warmup", str(load["warmup"]),
        "--deadline-ms", "1000", "--out", str(out_file),
    ]
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    dt = round(time.monotonic() - t0, 1)
    status = "ok" if (proc.returncode == 0 and out_file.exists()) else "failed"
    return {"name": name, "experiment": EXPERIMENT[(provider, conn)], "suite": suite,
            "provider": provider, "conn_mode": conn, "load": load["label"], "rep": rep,
            "status": status, "seconds": dt,
            "error": None if status == "ok" else (proc.stderr or proc.stdout)[-500:]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="smaller workload for a fast pass")
    ap.add_argument("--seed", type=int, default=20251127)
    ap.add_argument("--outdir", default="four_way_baseline",
                    help="results subdirectory under research/results/ (preserves other campaigns)")
    ap.add_argument("--reps", type=int, default=None, help="override low-load repetitions")
    args = ap.parse_args()
    _set_outdir(args.outdir)

    RUNS.mkdir(parents=True, exist_ok=True)
    suites = list(pq.COMPARISON_SUITE_IDS)
    native = probe_liboqs()
    providers = ["pure"] + (["liboqs"] if native["available"] else [])

    if args.quick:
        loads = [{"label": "lowload", "concurrency": 1, "count": 12, "warmup": 3}]
        reps = args.reps or 1
    else:
        loads = [
            {"label": "lowload", "concurrency": 1, "count": 20, "warmup": 5},   # service cost, minimal queueing
            {"label": "ladder",  "concurrency": 8, "count": 40, "warmup": 5},   # throughput / queueing
        ]
        reps = args.reps or 3   # >=3 independent repetitions for the primary comparison

    # Build the executable cell list (pure now; liboqs iff available).
    cells = []
    for suite in suites:
        for provider in providers:
            for conn in ("fresh", "reused"):
                for load in loads:
                    for rep in range(1, (reps if load["label"] == "lowload" else 1) + 1):
                        cells.append((suite, provider, conn, load, rep))

    rng = random.Random(args.seed)
    rng.shuffle(cells)  # randomise order to reduce warm-up / thermal / background bias

    # Blocked design cells (for the manifest only): liboqs C/D when unavailable.
    blocked = []
    if not native["available"]:
        for suite in suites:
            for conn in ("fresh", "reused"):
                blocked.append({"experiment": EXPERIMENT[("liboqs", conn)], "suite": suite,
                                "provider": "liboqs", "conn_mode": conn, "status": "blocked",
                                "reason": native.get("reason", "liboqs unavailable")})

    port_pool = [(8600 + i * 10, 8601 + i * 10, 8602 + i * 10) for i in range(6)]
    results = []
    print(f"running {len(cells)} executable cells (providers={providers}); "
          f"liboqs available={native['available']}", file=sys.stderr)
    for i, (suite, provider, conn, load, rep) in enumerate(cells):
        ports = port_pool[i % len(port_pool)]
        try:
            res = run_cell(suite, provider, conn, load, rep, ports)
        except subprocess.TimeoutExpired:
            res = {"name": f"{suite}__{provider}__{conn}__{load['label']}__rep{rep}",
                   "experiment": EXPERIMENT[(provider, conn)], "suite": suite, "provider": provider,
                   "conn_mode": conn, "load": load["label"], "rep": rep,
                   "status": "timeout", "seconds": 300, "error": "cell exceeded 300s"}
        results.append(res)
        print(f"[{i+1}/{len(cells)}] {res['experiment']} {res['name']} -> {res['status']} ({res['seconds']}s)",
              file=sys.stderr)
        time.sleep(2)  # let ports drain between cells

    manifest = {
        "experiment": "four_way_baseline (provider x switch-bank-connection-mode)",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "design": {"A": "pure/fresh", "B": "pure/reused", "C": "liboqs/fresh", "D": "liboqs/reused"},
        "suites": suites,
        "order_seed": args.seed,
        "loads": loads,
        "native_provider_probe": native,
        "environment": {
            "python": platform.python_version(), "platform": platform.platform(),
            "processor": platform.processor(), "source": source_rev(), "dependencies": deps(),
        },
        "executed_cells": results,
        "blocked_cells": blocked,
        "note": "Colocated laptop; services + load generator share CPU. Workload, warm-up, "
                "concurrency, drain, accounts and key lifecycle held constant; only provider "
                "and switch->bank connection mode vary.",
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    ok = sum(1 for r in results if r["status"] == "ok")
    print(f"\ndone: {ok}/{len(results)} cells ok; manifest -> {OUT / 'manifest.json'}", file=sys.stderr)


if __name__ == "__main__":
    main()

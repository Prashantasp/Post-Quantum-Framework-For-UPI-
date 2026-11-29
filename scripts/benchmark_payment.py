"""In-process payment benchmark: switch + two banks, no sockets.

This is the **in-process integration** measurement (see research/METHODOLOGY.md
for how it differs from the crypto-operation microbenchmark in
``backend/benchmark.py`` and the over-HTTP benchmark in
``scripts/benchmark_http.py``).

Each run boots a fresh, isolated switch and two banks, enrols one device in a
*setup* phase that is timed separately, warms up, then measures a configurable
number of one-paise transfers. JSON requests are dispatched straight to the
FastAPI handlers; the async ``/pay`` coroutine is stepped synchronously, so no
event loop, socket, TLS or ASGI middleware is involved. These numbers therefore
include model validation and the full crypto + settlement path but **exclude**
all network cost -- do not report them as end-to-end latency.

The real (``pure`` / ``liboqs``) provider is required by default. There is no
silent fallback to the non-post-quantum simulated provider.
"""

from __future__ import annotations

import argparse
import inspect
import json
import math
import os
import platform
import statistics
import subprocess
import sys
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from json import dumps
from pathlib import Path
from time import perf_counter_ns

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]

# The five fair-comparison configurations are the single source of truth in
# pqcrypto; import it after enabling the research suites so all five resolve.
os.environ.setdefault("PQ_UPI_RESEARCH_SUITES", "1")
sys.path.insert(0, str(REPO_ROOT / "backend"))
import pqcrypto as _pq  # noqa: E402


class HandlerClient:
    """Dispatch benchmark messages to the existing validated payment handlers."""

    def __init__(self, app):
        self.routes = {route.path: route for route in app.routes}

    def get(self, path):
        return self._call(path)

    def post(self, path, *, json=None, content=None, headers=None):
        payload = content if content is not None else dumps(json)
        return self._call(path, payload)

    def _call(self, path, payload=None):
        route = self.routes[path]
        args = [] if payload is None else [route.body_field.field_info.annotation.model_validate_json(payload)]
        result = route.endpoint(*args)
        if inspect.iscoroutine(result):
            # Every awaited bank call is synchronous in-memory dispatch, so the
            # coroutine runs to completion on a single send() with nothing left
            # suspended on real I/O.
            try:
                result.send(None)
            except StopIteration as completed:
                result = completed.value
            else:
                result.close()
                raise RuntimeError("Handler suspended on external I/O")
        return httpx.Response(200, content=result.model_dump_json(),
                              request=httpx.Request("POST", "http://benchmark" + path))


@dataclass
class Percentiles:
    median: float
    p95: float
    p99: float
    maximum: float
    mean: float


def _summarize(values: list[float]) -> dict:
    ordered = sorted(values)

    def nearest_rank(q: float) -> float:
        return ordered[math.ceil(q * len(ordered)) - 1]

    return {
        "median": statistics.median(ordered),
        "p95": nearest_rank(0.95),
        "p99": nearest_rank(0.99),
        "max": ordered[-1],
        "mean": statistics.fmean(ordered),
    }


def _dep_versions() -> dict:
    out = {}
    for name in ("kyber-py", "dilithium-py", "cryptography", "httpx", "fastapi"):
        try:
            out[name] = version(name)
        except PackageNotFoundError:
            out[name] = None
    return out


def _source_revision() -> str | None:
    try:
        rev = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        dirty = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
            capture_output=True, text=True, timeout=5,
        )
        if rev.returncode == 0:
            tag = rev.stdout.strip()
            if dirty.returncode == 0 and dirty.stdout.strip():
                tag += "-dirty"
            return tag
    except Exception:
        return None
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=list(_pq.COMPARISON_SUITE_IDS),
                        default="PQ-UPI-HYBRID-01",
                        help="which fair-comparison configuration to run")
    parser.add_argument("--provider", choices=["pure", "liboqs", "simulated"],
                        default="pure",
                        help="cryptographic provider; simulated is NOT post-quantum")
    parser.add_argument("--iterations", type=int, default=30,
                        help="measured payments after warm-up")
    parser.add_argument("--warmup", type=int, default=1,
                        help="unmeasured warm-up payments")
    parser.add_argument("--amount", type=int, default=1, help="transfer amount in paise")
    parser.add_argument("--out", type=Path, default=None,
                        help="write the JSON report here instead of stdout")
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")
    if args.warmup < 0:
        parser.error("--warmup must be non-negative")

    # Service modules read their configuration at import time. The research
    # suites are already enabled at module import above.
    os.environ.update(PROVIDER_MODE=args.provider,
                      SWITCH_SUITE=args.suite, BANK_SUITE=args.suite)
    if args.provider == "simulated":
        os.environ["PQ_UPI_ALLOW_SIMULATED"] = "1"

    sys.path.insert(0, str(REPO_ROOT / "backend" / "tests"))
    from harness import Network

    total_payments = args.warmup + args.iterations
    # Opening balance must cover every debit the payer makes in this run.
    net = Network(opening_balance=total_payments + 2, client_factory=HandlerClient)

    if args.provider == "simulated" and not net.provider.is_post_quantum:
        print("WARNING: simulated provider is NOT post-quantum; timings are not "
              "representative of ML-KEM/ML-DSA.", file=sys.stderr)

    payer, payee = "alice@psp", "bob@psp"

    # ---- setup phase: device enrolment, timed separately from steady state -- #
    setup_start = perf_counter_ns()
    device, device_id = net.enrolled_device(payer)
    setup_ms = (perf_counter_ns() - setup_start) / 1e6

    alice = net.balance(net.remitter, payer)
    bob = net.balance(net.beneficiary, payee)

    samples: list[dict] = []
    for index in range(total_payments):
        start = perf_counter_ns()
        request = net.pay_request(device, device_id, payer, payee, args.amount)
        body = request.model_dump_json().encode("utf-8")
        prepared = perf_counter_ns()
        response = net.client.post("/pay", content=body, headers={"Content-Type": "application/json"})
        finished = perf_counter_ns()
        response.raise_for_status()
        result = response.json()
        if (result["status"] != "SUCCESS" or result["suite_id"] != args.suite
                or result["remitter_ack"]["status"] != "OK"
                or result["beneficiary_ack"]["status"] != "OK"):
            raise RuntimeError(f"payment did not settle under {args.suite}: {result}")
        if index >= args.warmup:
            samples.append(dict(
                device_ms=(prepared - start) / 1e6,
                settlement_ms=(finished - prepared) / 1e6,
                total_ms=(finished - start) / 1e6,
                request_bytes=len(body),
                response_bytes=len(response.content),
            ))

    # Ledger invariant: exactly one debit and one credit per payment settled.
    if (net.balance(net.remitter, payer) != alice - total_payments * args.amount
            or net.balance(net.beneficiary, payee) != bob + total_payments * args.amount):
        raise RuntimeError("final balances do not reconcile with measured transfers")

    summary = {field: _summarize([s[field] for s in samples]) for field in samples[0]}

    report = dict(
        suite=args.suite,
        provider=net.provider.name,
        post_quantum=bool(net.provider.is_post_quantum and net.suite.pq),
        crypto_runtime=f"python/{net.provider.name}",
        crypto_location="laptop (in-process, colocated switch+banks+client)",
        transport="in-process handler dispatch",
        measurement="closed-loop sequential, single client",
        warmup_payments=args.warmup,
        iterations=args.iterations,
        amount_paise=args.amount,
        setup_ms=round(setup_ms, 4),
        python=platform.python_version(),
        platform=platform.platform(),
        source_revision=_source_revision(),
        dependencies=_dep_versions(),
        summary=summary,
        samples=samples,
    )

    text = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
        print(f"wrote {args.out}  (suite={args.suite} provider={net.provider.name} "
              f"iterations={args.iterations})", file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()

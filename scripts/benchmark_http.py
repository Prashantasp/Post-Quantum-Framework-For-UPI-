"""Over-HTTP payment benchmark against running services.

This is the **HTTP, across-running-services** measurement: a headless load
generator that performs the device-side cryptography locally (the operation a
phone will later perform) and submits payments to a real switch over TCP/HTTP.
Unlike ``scripts/benchmark_payment.py`` (in-process, no sockets) the numbers
here include connection setup, serialisation, the ASGI stack and loopback
networking. See research/METHODOLOGY.md.

It can either connect to an already-running stack (``--switch-url ...``) or spin
up a colocated switch + two banks itself (``--spawn``) and tear them down after.

What it measures and does NOT do:
  * Local durations use a monotonic clock. It never subtracts clocks from two
    machines.
  * Every payment is classified: successful / failed / timed-out / unresolved.
  * Timeouts and unresolved requests are never counted as successful TPS.
  * A missing real provider is a hard error, never a silent simulated fallback.
  * Colocated runs share one laptop's CPU; that is recorded, not hidden.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import secrets
import signal
import statistics
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from urllib.request import urlopen

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("PQ_UPI_RESEARCH_SUITES", "1")
sys.path.insert(0, str(REPO_ROOT / "backend"))

import canon  # noqa: E402
import config  # noqa: E402
import pqcrypto as pq  # noqa: E402
from crypto_provider import build_provider  # noqa: E402
from messages import (  # noqa: E402
    BindRequest,
    CapabilityFlags,
    PayRequest,
    RegTokenRequest,
    SwitchKeys,
    b64d,
    b64e,
)

try:
    import psutil  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    psutil = None


# --------------------------------------------------------------------------- #
# Outcome classification
# --------------------------------------------------------------------------- #

SUCCESS = "successful"
FAILED = "failed"
TIMED_OUT = "timed_out"
UNRESOLVED = "unresolved"


@dataclass
class Attempt:
    outcome: str
    latency_ms: float | None = None
    request_bytes: int = 0
    response_bytes: int = 0
    reason: str = ""


# --------------------------------------------------------------------------- #
# Device: the customer-side crypto a phone will later perform
# --------------------------------------------------------------------------- #


@dataclass
class Device:
    keypair: pq.CompositeKeyPair
    device_id: str
    suite: pq.CryptoSuite
    switch_kem: pq.HybridKEMPublicKey
    payer: str


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def enrol_device(client: httpx.Client, provider, payer: str) -> tuple[Device, dict]:
    """Register + bind one device. Timed by the caller as the *setup* phase."""
    keys = SwitchKeys(**client.get("/switch/keys").json())
    suite = pq.get_suite(keys.suite_id)
    switch_kem = pq.HybridKEMPublicKey.from_bytes(b64d(keys.kem_public))
    switch_verify = pq.CompositePublicKey.from_bytes(b64d(keys.verify_public))

    device = pq.CompositeKeyPair(provider, suite)      # long-lived device key: made ONCE
    device_id = "dev-" + uuid.uuid4().hex[:8]
    caps = CapabilityFlags()

    tok = client.post("/register/token", json=RegTokenRequest(vpa=payer).model_dump()).json()
    statement = canon.bind_statement(suite.suite_id, device_id, payer,
                                     device.public_key.to_bytes(), caps)
    wrapped = pq.wrap_credential(provider, switch_kem, suite, config.DOMAIN_KEY_ESTABLISHMENT,
                                 b64d(tok["token"]), aad=statement, transcript=statement)
    bind_req = BindRequest(
        suite_id=suite.suite_id, device_id=device_id, vpa=payer,
        device_verify_public=b64e(device.public_key.to_bytes()),
        wrapped_token=b64e(wrapped),
        device_signature=b64e(device.sign(suite, config.DOMAIN_BIND, statement)),
        caps=caps,
    )
    r = client.post("/bind", json=bind_req.model_dump())
    r.raise_for_status()
    cert = r.json()["binding_cert"]
    if not pq.composite_verify(provider, switch_verify, suite, config.DOMAIN_BIND,
                               statement, b64d(cert)):
        raise RuntimeError("switch binding certificate failed to verify")

    meta = {
        "suite_id": keys.suite_id,
        "service_provider": keys.provider,
        "service_post_quantum": keys.post_quantum,
        "client_provider": provider.name,
        "client_post_quantum": bool(provider.is_post_quantum and suite.pq),
    }
    return Device(device, device_id, suite, switch_kem, payer), meta


def build_payment(dev: Device, provider, payee: str, amount: int, pad: int) -> tuple[dict, int]:
    """Construct a fresh, uniquely-identified, signed payment."""
    # Unique id from a CSPRNG -- a workload seed must never replace this.
    txn_id = "txn-" + secrets.token_hex(9)
    ts = _now_iso()
    transcript = canon.pay_canonical(dev.suite.suite_id, txn_id, dev.device_id,
                                     dev.payer, payee, amount, ts, CapabilityFlags(),
                                     is_legacy=dev.suite.is_legacy)
    credential = b"MPIN:1234" + (b"\x00" * pad if pad else b"")
    wrapped = pq.wrap_credential(provider, dev.switch_kem, dev.suite,
                                 config.DOMAIN_KEY_ESTABLISHMENT, credential,
                                 aad=transcript, transcript=transcript)
    req = PayRequest(
        suite_id=dev.suite.suite_id, txn_id=txn_id, device_id=dev.device_id,
        payer_vpa=dev.payer, payee_vpa=payee, amount_paise=amount, ts=ts,
        wrapped_credential=b64e(wrapped),
        device_signature=b64e(dev.keypair.sign(dev.suite, config.DOMAIN_PAY, transcript)),
    )
    payload = req.model_dump()
    body = json.dumps(payload).encode("utf-8")
    return payload, len(body)


class PaymentPool:
    """Thread-safe hand-out of pre-built, uniquely-identified payments.

    Payments are signed single-threaded during setup (the device-side crypto a
    phone performs is measured separately, in-process and at the operation
    level). Submitting pre-built payloads keeps the measured phase focused on
    network + server throughput and avoids signing one device key from many
    threads at once, which corrupts signatures under the pure-Python signer.
    """

    def __init__(self, items: list[tuple[dict, int]], build_fn=None):
        self._items = items
        self._i = 0
        self._take_lock = threading.Lock()
        self._build_lock = threading.Lock()
        self._build_fn = build_fn

    def take(self):
        with self._take_lock:
            if self._i < len(self._items):
                item = self._items[self._i]
                self._i += 1
                return item
        if self._build_fn is not None:
            with self._build_lock:         # serialise fallback signing
                return self._build_fn()
        return None

    def __len__(self):
        return len(self._items)


def prebuild_payments(dev: Device, provider, payee: str, amount: int, pad: int,
                      n: int) -> list[tuple[dict, int]]:
    return [build_payment(dev, provider, payee, amount, pad) for _ in range(n)]


def submit_payment(client: httpx.Client, payload: dict, req_bytes: int) -> Attempt:
    """Submit one payment and classify the client-observed outcome."""
    start = time.monotonic()
    try:
        r = client.post("/pay", json=payload)
    except httpx.TimeoutException:
        return Attempt(TIMED_OUT, latency_ms=(time.monotonic() - start) * 1e3,
                       request_bytes=req_bytes, reason="client timeout")
    except httpx.HTTPError as exc:
        return Attempt(UNRESOLVED, latency_ms=(time.monotonic() - start) * 1e3,
                       request_bytes=req_bytes, reason=f"transport error: {type(exc).__name__}")
    latency_ms = (time.monotonic() - start) * 1e3
    resp_bytes = len(r.content)
    if r.status_code != 200:
        # 409 (replay) or 4xx/5xx: a definitive, non-successful HTTP answer.
        return Attempt(FAILED, latency_ms=latency_ms, request_bytes=req_bytes,
                       response_bytes=resp_bytes, reason=f"http {r.status_code}")
    body = r.json()
    ok = (body.get("status") == "SUCCESS"
          and (body.get("remitter_ack") or {}).get("status") == "OK"
          and (body.get("beneficiary_ack") or {}).get("status") == "OK")
    return Attempt(SUCCESS if ok else FAILED, latency_ms=latency_ms,
                   request_bytes=req_bytes, response_bytes=resp_bytes,
                   reason="" if ok else body.get("reason", "declined"))


# --------------------------------------------------------------------------- #
# Load models
# --------------------------------------------------------------------------- #


def run_closed_loop(make_client, pool: PaymentPool, concurrency: int) -> list[Attempt]:
    """`concurrency` workers each loop request->response until the pool is empty."""
    attempts: list[Attempt] = []
    lock = threading.Lock()

    def worker():
        client = make_client()
        try:
            while True:
                item = pool.take()
                if item is None:
                    return
                payload, rb = item
                a = submit_payment(client, payload, rb)
                with lock:
                    attempts.append(a)
        finally:
            client.close()

    threads = [threading.Thread(target=worker) for _ in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return attempts


def run_open_loop(make_client, pool: PaymentPool, duration_s,
                  rate, max_inflight) -> tuple[list[Attempt], dict]:
    """Submit arrivals at ~`rate`/s regardless of completion (Poisson spacing)."""
    attempts: list[Attempt] = []
    lock = threading.Lock()
    scheduling_delays_ms: list[float] = []
    workers = ThreadPoolExecutor(max_workers=max_inflight)
    local = threading.local()

    def get_client():
        c = getattr(local, "client", None)
        if c is None:
            c = make_client()
            local.client = c
        return c

    def task(scheduled_at: float):
        began = time.monotonic()
        with lock:
            scheduling_delays_ms.append((began - scheduled_at) * 1e3)
        item = pool.take()
        if item is None:
            with lock:
                attempts.append(Attempt(UNRESOLVED, reason="payload pool exhausted"))
            return
        payload, rb = item
        a = submit_payment(get_client(), payload, rb)
        with lock:
            attempts.append(a)

    rng = secrets.SystemRandom()
    start = time.monotonic()
    next_at = start
    submitted = 0
    while time.monotonic() - start < duration_s:
        now = time.monotonic()
        if now >= next_at:
            workers.submit(task, next_at)
            submitted += 1
            next_at += rng.expovariate(rate)  # Poisson inter-arrival at `rate`
        else:
            time.sleep(min(next_at - now, 0.002))

    workers.shutdown(wait=True, cancel_futures=False)  # bounded drain
    drain_meta = {
        "submitted": submitted,
        "completed": len(attempts),
        "mean_scheduling_delay_ms": round(statistics.fmean(scheduling_delays_ms), 3)
        if scheduling_delays_ms else 0.0,
        "max_scheduling_delay_ms": round(max(scheduling_delays_ms), 3)
        if scheduling_delays_ms else 0.0,
    }
    for _ in range(submitted - len(attempts)):
        attempts.append(Attempt(UNRESOLVED, reason="not completed within drain window"))
    return attempts, drain_meta


# --------------------------------------------------------------------------- #
# Service spawning (colocated laptop stack)
# --------------------------------------------------------------------------- #


def _wait_health(url: str, timeout_s: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urlopen(url, timeout=1.0) as r:  # noqa: S310 - fixed localhost url
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def spawn_stack(python: str, suite: str, provider_mode: str,
                switch_port: int, rem_port: int, ben_port: int,
                bank_conn_mode: str = "fresh") -> list[subprocess.Popen]:
    backend = REPO_ROOT / "backend"
    switch_url = f"http://127.0.0.1:{switch_port}"
    rem_url = f"http://127.0.0.1:{rem_port}"
    ben_url = f"http://127.0.0.1:{ben_port}"
    base = dict(os.environ, PROVIDER_MODE=provider_mode, PQ_UPI_RESEARCH_SUITES="1",
                SWITCH_SUITE=suite, BANK_SUITE=suite,
                REMITTER_URL=rem_url, BENEFICIARY_URL=ben_url, SWITCH_URL=switch_url)
    if provider_mode == "simulated":
        base["PQ_UPI_ALLOW_SIMULATED"] = "1"

    def uvicorn(app: str, port: int, extra: dict) -> subprocess.Popen:
        return subprocess.Popen(
            [python, "-m", "uvicorn", app, "--port", str(port), "--log-level", "warning"],
            cwd=str(backend), env={**base, **extra},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

    # The connection policy applies only to the switch's outbound bank calls.
    procs = [uvicorn("switch:app", switch_port, {"SWITCH_BANK_CONN_MODE": bank_conn_mode})]
    if not _wait_health(f"{switch_url}/switch/health"):
        raise RuntimeError(f"switch did not become healthy on :{switch_port}")
    # Guard against a stale server answering on this port: the process we
    # started must still be alive and must actually be serving the suite we
    # asked for, or the measurement would silently describe the wrong config.
    if procs[0].poll() is not None:
        raise RuntimeError(f"switch process exited early (port :{switch_port} in use?); "
                           "a different server may be answering -- pick free ports")
    with httpx.Client(timeout=5) as c:
        served = c.get(f"{switch_url}/switch/health").json().get("suite")
    if served != suite:
        raise RuntimeError(f"switch on :{switch_port} is serving {served!r}, not {suite!r} "
                           "(stale server?); pick free ports")
    procs.append(uvicorn("bank:app", rem_port, {"ROLE": "remitter"}))
    procs.append(uvicorn("bank:app", ben_port, {"ROLE": "beneficiary"}))
    if not (_wait_health(f"{rem_url}/bank/health") and _wait_health(f"{ben_url}/bank/health")):
        raise RuntimeError("a bank did not become healthy")
    for proc, port in ((procs[1], rem_port), (procs[2], ben_port)):
        if proc.poll() is not None:
            raise RuntimeError(f"bank process exited early (port :{port} in use?); pick free ports")
    return procs


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #


def percentiles(values: list[float]) -> dict:
    if not values:
        return {"p50": None, "p95": None, "p99": None, "max": None, "mean": None}
    ordered = sorted(values)

    def nr(q):
        return ordered[math.ceil(q * len(ordered)) - 1]

    return {"p50": statistics.median(ordered), "p95": nr(0.95), "p99": nr(0.99),
            "max": ordered[-1], "mean": statistics.fmean(ordered)}


def _dep_versions() -> dict:
    out = {}
    for name in ("kyber-py", "dilithium-py", "cryptography", "httpx", "fastapi", "uvicorn", "psutil"):
        try:
            out[name] = version(name)
        except PackageNotFoundError:
            out[name] = None
    return out


def _source_revision() -> str | None:
    try:
        rev = subprocess.run(["git", "-C", str(REPO_ROOT), "rev-parse", "--short", "HEAD"],
                             capture_output=True, text=True, timeout=5)
        dirty = subprocess.run(["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
                               capture_output=True, text=True, timeout=5)
        if rev.returncode == 0:
            return rev.stdout.strip() + ("-dirty" if dirty.stdout.strip() else "")
    except Exception:
        return None
    return None


class _ServiceSampler:
    """Best-effort CPU%/RSS sampling of the spawned service process tree."""

    def __init__(self, procs):
        self._roots = []
        for p in procs:
            try:
                self._roots.append(psutil.Process(p.pid))
            except Exception:
                pass  # process already gone (e.g. port conflict); don't abort
        # Persistent pid -> Process so cpu_percent keeps a baseline across samples
        # (uvicorn runs the real server in a child of the launched process).
        self._by_pid: dict[int, object] = {}
        self._cpu_samples: list[float] = []
        self._rss_peak = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self):
        self._thread.start()

    def _refresh(self):
        for root in self._roots:
            try:
                tree = [root] + root.children(recursive=True)
            except Exception:
                tree = []
            for pr in tree:
                if pr.pid not in self._by_pid:
                    try:
                        pr.cpu_percent(None)  # prime the new process's counter
                        self._by_pid[pr.pid] = pr
                    except Exception:
                        pass

    def _loop(self):
        while not self._stop.wait(0.25):
            self._refresh()
            rss = 0
            cpu = 0.0
            dead = []
            for pid, pr in self._by_pid.items():
                try:
                    cpu += pr.cpu_percent(None)
                    rss += pr.memory_info().rss
                except Exception:
                    dead.append(pid)
            for pid in dead:
                self._by_pid.pop(pid, None)
            self._rss_peak = max(self._rss_peak, rss)
            self._cpu_samples.append(cpu)

    def stop(self) -> dict:
        self._stop.set()
        self._thread.join(timeout=2)
        # Drop the first interval (counters warming up), then average the rest.
        usable = self._cpu_samples[1:] or self._cpu_samples
        mean_cpu = statistics.fmean(usable) if usable else 0.0
        peak_cpu = max(self._cpu_samples) if self._cpu_samples else 0.0
        return {"service_cpu_percent_mean": round(mean_cpu, 1),
                "service_cpu_percent_peak": round(peak_cpu, 1),
                "service_rss_peak_mb": round(self._rss_peak / 1e6, 1),
                "note": "CPU% summed across the uvicorn service tree (parent + children, "
                        "can exceed 100% across cores); RSS is Python-process working set, "
                        "NOT native-library or Cortex-M memory. Services share the laptop "
                        "with the load generator and compete for CPU."}


def _summarize_rep(attempts: list[Attempt], wall_s: float, args, open_meta, cpu_mem) -> dict:
    counts = {SUCCESS: 0, FAILED: 0, TIMED_OUT: 0, UNRESOLVED: 0}
    reasons: dict[str, int] = {}
    for a in attempts:
        counts[a.outcome] = counts.get(a.outcome, 0) + 1
        if a.outcome != SUCCESS:
            key = f"{a.outcome}: {a.reason or 'unspecified'}"
            reasons[key] = reasons.get(key, 0) + 1
    offered = len(attempts)
    admitted = counts[SUCCESS] + counts[FAILED]
    succ_latencies = [a.latency_ms for a in attempts if a.outcome == SUCCESS and a.latency_ms is not None]
    all_latencies = [a.latency_ms for a in attempts if a.latency_ms is not None]
    req_sizes = [a.request_bytes for a in attempts if a.request_bytes]
    resp_sizes = [a.response_bytes for a in attempts if a.response_bytes]

    deadline_misses = None
    if args.deadline_ms is not None:
        deadline_misses = sum(1 for latency in succ_latencies if latency > args.deadline_ms)

    rep = {
        "offered": offered,
        "admitted": admitted,
        "successful": counts[SUCCESS],
        "failed": counts[FAILED],
        "timed_out": counts[TIMED_OUT],
        "unresolved": counts[UNRESOLVED],
        "retries": 0,          # unique txn ids per attempt; no retries injected
        "duplicates": 0,
        "wall_seconds": round(wall_s, 4),
        "throughput_success_tps": round(counts[SUCCESS] / wall_s, 2) if wall_s else None,
        "latency_ms_successful": {k: (round(v, 3) if v is not None else None)
                                  for k, v in percentiles(succ_latencies).items()},
        "latency_ms_all_responded": {k: (round(v, 3) if v is not None else None)
                                     for k, v in percentiles(all_latencies).items()},
        "non_success_reasons": reasons or None,
        "deadline_misses": deadline_misses,
        "deadline_denominator_successful": len(succ_latencies),
        "request_bytes_median": statistics.median(req_sizes) if req_sizes else None,
        "response_bytes_median": statistics.median(resp_sizes) if resp_sizes else None,
        "bytes_definition": "length of the JSON request/response body the client sent/received, "
                            "excluding HTTP headers and TCP/TLS framing",
    }
    if open_meta:
        rep["open_loop"] = open_meta
    if cpu_mem:
        rep["resources"] = cpu_mem
    return rep


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--suite", default=None,
                    help="suite to spawn services under (ignored when connecting to a running stack)")
    ap.add_argument("--provider", choices=["pure", "liboqs", "simulated"], default="pure",
                    help="crypto provider for the client and any spawned services")
    ap.add_argument("--switch-url", default=None,
                    help="connect to an already-running switch instead of spawning one")
    ap.add_argument("--spawn", action="store_true", help="spawn a colocated switch + two banks")
    ap.add_argument("--switch-port", type=int, default=8100)
    ap.add_argument("--remitter-port", type=int, default=8101)
    ap.add_argument("--beneficiary-port", type=int, default=8102)
    ap.add_argument("--conn-mode", choices=["fresh", "reused"], default="fresh",
                    help="switch->bank connection policy for a spawned switch")

    ap.add_argument("--load-model", choices=["closed", "open"], default="closed")
    ap.add_argument("--count", type=int, default=200, help="measured payments (closed loop)")
    ap.add_argument("--concurrency", type=int, default=1, help="closed-loop workers")
    ap.add_argument("--rate", type=float, default=50.0, help="open-loop arrivals per second")
    ap.add_argument("--duration", type=float, default=10.0, help="open-loop measured seconds")
    ap.add_argument("--max-inflight", type=int, default=64, help="open-loop worker cap")

    ap.add_argument("--warmup", type=int, default=10, help="unmeasured warm-up payments")
    ap.add_argument("--repetitions", type=int, default=1, help="repeat the measured phase N times")
    ap.add_argument("--amount", type=int, default=1, help="transfer amount in paise")
    ap.add_argument("--payee", default="bob@psp")
    ap.add_argument("--payer", default="alice@psp")
    ap.add_argument("--payload-pad", type=int, default=0, help="extra credential bytes")
    ap.add_argument("--timeout", type=float, default=10.0, help="per-request timeout seconds")
    ap.add_argument("--deadline-ms", type=float, default=None, help="SLA for deadline-miss accounting")
    ap.add_argument("--no-connection-reuse", action="store_true",
                    help="open a fresh connection per request instead of keep-alive")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()

    if not args.switch_url and not args.spawn:
        ap.error("provide --switch-url to use a running stack, or --spawn to start one")
    if args.spawn and not args.suite:
        ap.error("--spawn requires --suite")

    # Fail loudly rather than silently downgrade if the real provider is missing.
    provider = build_provider(args.provider, allow_simulated=(args.provider == "simulated"))
    if args.provider != "simulated" and not provider.is_post_quantum:
        raise SystemExit("refusing to run: requested provider is not post-quantum")

    procs: list[subprocess.Popen] = []
    switch_url = args.switch_url
    try:
        if args.spawn:
            procs = spawn_stack(sys.executable, args.suite, args.provider,
                                args.switch_port, args.remitter_port, args.beneficiary_port,
                                bank_conn_mode=args.conn_mode)
            switch_url = f"http://127.0.0.1:{args.switch_port}"

        max_keepalive = 0 if args.no_connection_reuse else args.concurrency + args.max_inflight
        limits = httpx.Limits(max_keepalive_connections=max_keepalive,
                              max_connections=args.concurrency + args.max_inflight + 4)

        def make_client() -> httpx.Client:
            headers = {"Connection": "close"} if args.no_connection_reuse else {}
            return httpx.Client(base_url=switch_url, timeout=args.timeout,
                                limits=limits, headers=headers)

        setup_client = make_client()
        t0 = time.monotonic()
        dev, dev_meta = enrol_device(setup_client, provider, args.payer)  # setup phase, timed apart
        setup_ms = (time.monotonic() - t0) * 1e3

        for _ in range(args.warmup):  # warm-up, unmeasured
            payload, rb = build_payment(dev, provider, args.payee, args.amount, args.payload_pad)
            submit_payment(setup_client, payload, rb)
        setup_client.close()

        reps = []
        for _ in range(args.repetitions):
            # Pre-sign this repetition's payments single-threaded, so the measured
            # phase isolates network + server throughput and never signs one key
            # from many threads at once. Fresh txn ids each repetition.
            n = args.count if args.load_model == "closed" else \
                int(args.rate * args.duration * 1.4) + args.max_inflight + 16
            build_t0 = time.monotonic()
            items = prebuild_payments(dev, provider, args.payee, args.amount, args.payload_pad, n)
            prebuild_ms = (time.monotonic() - build_t0) * 1e3
            fallback = (lambda: build_payment(dev, provider, args.payee, args.amount, args.payload_pad)) \
                if args.load_model == "open" else None
            pool = PaymentPool(items, build_fn=fallback)

            sampler = _ServiceSampler(procs) if (procs and psutil) else None
            if sampler:
                sampler.start()
            wall_start = time.monotonic()
            open_meta = {}
            if args.load_model == "closed":
                attempts = run_closed_loop(make_client, pool, args.concurrency)
            else:
                attempts, open_meta = run_open_loop(make_client, pool, args.duration,
                                                    args.rate, args.max_inflight)
            wall_s = time.monotonic() - wall_start
            cpu_mem = sampler.stop() if sampler else None
            rep = _summarize_rep(attempts, wall_s, args, open_meta, cpu_mem)
            rep["prebuild_ms"] = round(prebuild_ms, 1)
            reps.append(rep)

        report = {
            "benchmark": "http-across-running-services",
            "suite": dev.suite.suite_id,
            "load_model": "closed-loop concurrency" if args.load_model == "closed" else "open-loop arrivals",
            "client_connection_reuse": not args.no_connection_reuse,
            "switch_bank_conn_mode": args.conn_mode if args.spawn else "unknown (external stack)",
            "colocated": bool(args.spawn),
            "note": ("services + load generator share this laptop and compete for CPU"
                     if args.spawn else "connected to an externally-running stack"),
            **dev_meta,
            "setup_ms": round(setup_ms, 3),
            "client_crypto": ("device-side signing/wrapping is pre-computed single-threaded in "
                              "setup and EXCLUDED from measured latency; see the in-process and "
                              "crypto-op benchmarks for client crypto cost"),
            "warmup_payments": args.warmup,
            "workload": {
                "count": args.count, "concurrency": args.concurrency, "rate": args.rate,
                "duration_s": args.duration, "amount_paise": args.amount,
                "payload_pad_bytes": args.payload_pad, "timeout_s": args.timeout,
                "deadline_ms": args.deadline_ms,
            },
            "repetitions": reps,
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "processor": platform.processor(),
                "cpu_count": os.cpu_count(),
                "source_revision": _source_revision(),
                "dependencies": _dep_versions(),
                "cpu_mem_method": ("psutil, service process tree" if (procs and psutil)
                                   else "unavailable (psutil not installed or external stack)"),
            },
        }
        text = json.dumps(report, indent=2)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(text + "\n", encoding="utf-8")
            print(f"wrote {args.out}", file=sys.stderr)
        else:
            print(text)
    finally:
        for p in procs:
            try:
                p.terminate() if os.name == "nt" else p.send_signal(signal.SIGTERM)
            except Exception:
                pass
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()


if __name__ == "__main__":
    main()

"""Prove the switch->bank connection policy at the OS socket level.

A configuration flag is not proof. This spawns the switch in each mode, drives a
few sequential payments, and counts the *distinct* local TCP endpoints the switch
process tree opens toward the two bank ports (sampled from the OS socket table).

Expectation: 'fresh' opens a new ephemeral port per payment (distinct count grows
with payments); 'reused' keeps one connection per bank (distinct count stays ~1-2).

Run with detailed sampling here only; the primary benchmarks keep tracing off.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import benchmark_http as b  # noqa: E402
import httpx  # noqa: E402
import psutil  # noqa: E402

class ConnSampler:
    """Sample distinct switch->bank TCP local endpoints from the OS socket table."""

    def __init__(self, bank_ports: set[int]):
        self._bank_ports = bank_ports
        self._seen: set[tuple] = set()
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        # Count by remote bank port rather than owning pid: only the switch dials
        # the bank ports, and short-lived / TIME_WAIT sockets often have no pid on
        # Windows, so a pid filter misses exactly the fresh-mode connections. Each
        # mode uses its own bank ports, so counts cannot bleed across runs.
        while not self._stop.wait(0.02):
            try:
                conns = psutil.net_connections(kind="tcp")
            except Exception:
                continue
            for c in conns:
                if c.raddr and c.raddr.port in self._bank_ports and c.laddr:
                    self._seen.add((c.raddr.port, c.laddr.ip, c.laddr.port))

    def start(self):
        self._t.start()

    def stop(self, rem_port: int, ben_port: int) -> dict:
        self._stop.set()
        self._t.join(timeout=2)
        per_bank: dict[int, set] = {rem_port: set(), ben_port: set()}
        for raddr_port, lip, lport in self._seen:
            per_bank[raddr_port].add((lip, lport))
        return {
            "distinct_switch_to_remitter_connections": len(per_bank[rem_port]),
            "distinct_switch_to_beneficiary_connections": len(per_bank[ben_port]),
            "distinct_total": len(self._seen),
        }


def run_mode(mode: str, payments: int, switch_port: int, rem_port: int, ben_port: int) -> dict:
    procs = b.spawn_stack(sys.executable, "RESEARCH-CLASSICAL", "pure",
                          switch_port, rem_port, ben_port, bank_conn_mode=mode)
    try:
        url = f"http://127.0.0.1:{switch_port}"
        served = httpx.get(f"{url}/switch/health", timeout=5).json().get("bank_conn_mode")
        prov = b.build_provider("pure", False)
        with httpx.Client(base_url=url, timeout=20) as c:
            dev, _ = b.enrol_device(c, prov, "alice@psp")
            for _ in range(3):  # warm-up
                payload, rb = b.build_payment(dev, prov, "bob@psp", 1, 0)
                b.submit_payment(c, payload, rb)

            sampler = ConnSampler({rem_port, ben_port})
            sampler.start()
            latencies = []
            for _ in range(payments):
                payload, rb = b.build_payment(dev, prov, "bob@psp", 1, 0)
                t = time.monotonic()
                b.submit_payment(c, payload, rb)
                latencies.append((time.monotonic() - t) * 1e3)
            conn = sampler.stop(rem_port, ben_port)
        latencies.sort()
        return {
            "mode": mode,
            "health_reports_mode": served,
            "payments": payments,
            "median_latency_ms": round(latencies[len(latencies) // 2], 1),
            **conn,
        }
    finally:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                p.kill()
        time.sleep(1.5)  # let ports free between modes


def run_phases() -> dict:
    """Attribute switch->bank connections to request purpose, in fresh mode."""
    procs = b.spawn_stack(sys.executable, "RESEARCH-CLASSICAL", "pure",
                          8500, 8501, 8502, bank_conn_mode="fresh")
    bank_ports = {8501, 8502}

    def count(action) -> int:
        s = ConnSampler(bank_ports)
        s.start()
        action()
        return s.stop(8501, 8502)["distinct_total"]

    try:
        url = "http://127.0.0.1:8500"
        prov = b.build_provider("pure", False)
        with httpx.Client(base_url=url, timeout=20) as c:
            dev = {}
            enroll = count(lambda: dev.update(zip(("d", "id"), b.enrol_device(c, prov, "alice@psp"))))

            def one_payment():
                payload, rb = b.build_payment(dev["d"], prov, "bob@psp", 1, 0)
                b.submit_payment(c, payload, rb)
            # Warm up key-pinning so the measured payment excludes first-time /bank/keys.
            one_payment()
            payment = count(one_payment)
            accounts = count(lambda: c.get("/accounts"))
            health = count(lambda: c.get("/switch/health"))

            def reversal_payment():
                payload, rb = b.build_payment(dev["d"], prov, "zoe@psp", 1, 0)  # unknown payee -> credit declined -> reverse
                b.submit_payment(c, payload, rb)
            reversal = count(reversal_payment)
        return {
            "enrollment_bank_connections": enroll,
            "one_successful_payment_bank_connections": payment,
            "accounts_endpoint_bank_connections": accounts,
            "switch_health_bank_connections": health,
            "one_reversed_payment_bank_connections": reversal,
            "note": "fresh mode; distinct switch->bank TCP connections per request purpose. "
                    "Health/keys hit the switch only (0 bank connections). A successful payment "
                    "makes one debit + one credit (two banks); a reversed payment adds the "
                    "compensating reversal call to the remitter.",
        }
    finally:
        for p in procs:
            try:
                p.terminate(); p.wait(timeout=5)
            except Exception:
                p.kill()


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "phases":
        print(json.dumps({"diagnostic": "switch-bank-connections-by-purpose",
                          "run": run_phases()}, indent=2))
        return
    payments = int(sys.argv[1]) if len(sys.argv) > 1 else 15
    # Distinct ports per mode so TIME_WAIT sockets from one run cannot be counted
    # against the other.
    results = [
        run_mode("fresh", payments, 8500, 8501, 8502),
        run_mode("reused", payments, 8510, 8511, 8512),
    ]
    print(json.dumps({"diagnostic": "switch-bank-connection-reuse", "runs": results}, indent=2))
    print("\nInterpretation: 'fresh' distinct connections should grow with payments; "
          "'reused' should stay ~1-2 per bank.", file=sys.stderr)


if __name__ == "__main__":
    main()

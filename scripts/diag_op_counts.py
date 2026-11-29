"""Per-actor cryptographic operation counts, verified by instrumentation.

Wraps the real provider with a counter for each primitive and injects a distinct
counter into each actor (remitter bank, beneficiary bank, switch). The device
shares the switch process's provider in the in-process harness, so the device's
own per-payment build is measured separately and subtracted to isolate the switch.

Counts are a property of the protocol code path, so they are independent of which
provider implementation (pure/liboqs/simulated) or connection mode is used.

Usage: python scripts/diag_op_counts.py [SUITE_ID]
"""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
os.environ.setdefault("PQ_UPI_RESEARCH_SUITES", "1")
sys.path.insert(0, str(REPO / "backend"))
sys.path.insert(0, str(REPO / "backend" / "tests"))

import crypto_provider  # noqa: E402
import pqcrypto as pq  # noqa: E402

PRIMITIVES = [
    "generate_x25519_keypair", "x25519_exchange",
    "generate_kem_keypair", "kem_encapsulate", "kem_decapsulate",
    "generate_ecdsa_keypair", "ecdsa_sign", "ecdsa_verify",
    "generate_sig_keypair", "sig_sign", "sig_verify",
]


class CountingProvider:
    """Delegates to a real provider, counting every primitive call."""

    def __init__(self, inner):
        self._inner = inner
        self.counts: Counter = Counter()
        self.name = inner.name
        self.is_post_quantum = inner.is_post_quantum

    def _wrap(self, method):
        def call(*a, **k):
            self.counts[method] += 1
            return getattr(self._inner, method)(*a, **k)
        return call

    def __getattr__(self, item):
        if item in PRIMITIVES:
            return self._wrap(item)
        return getattr(self._inner, item)


def _friendly(counts: Counter) -> dict:
    """Group raw primitive counts into readable crypto-operation rows."""
    return {
        "ML-KEM keygen": counts.get("generate_kem_keypair", 0),
        "ML-KEM encapsulate": counts.get("kem_encapsulate", 0),
        "ML-KEM decapsulate": counts.get("kem_decapsulate", 0),
        "ML-DSA keygen": counts.get("generate_sig_keypair", 0),
        "ML-DSA sign": counts.get("sig_sign", 0),
        "ML-DSA verify": counts.get("sig_verify", 0),
        "X25519 keygen": counts.get("generate_x25519_keypair", 0),
        "X25519 exchange": counts.get("x25519_exchange", 0),
        "ECDSA keygen": counts.get("generate_ecdsa_keypair", 0),
        "ECDSA sign": counts.get("ecdsa_sign", 0),
        "ECDSA verify": counts.get("ecdsa_verify", 0),
    }


def _sub(a: Counter, b: Counter) -> Counter:
    return Counter({k: a.get(k, 0) - b.get(k, 0) for k in set(a) | set(b)})


def main() -> None:
    suite_id = sys.argv[1] if len(sys.argv) > 1 else "PQ-UPI-HYBRID-01"
    os.environ["PROVIDER_MODE"] = "pure"
    os.environ["SWITCH_SUITE"] = suite_id
    os.environ["BANK_SUITE"] = suite_id

    created: list[CountingProvider] = []
    real_build = crypto_provider.build_provider

    def counting_build(mode, allow_simulated):
        cp = CountingProvider(real_build("pure", False))
        created.append(cp)
        return cp

    crypto_provider.build_provider = counting_build
    from harness import Network  # noqa: E402  (imports after patch so modules use it)

    net = Network(opening_balance=100, client_factory=__import__("fastapi").testclient.TestClient)
    # created order: remitter, beneficiary, switch (module load order in harness)
    remitter_cp, beneficiary_cp, switch_cp = created[0], created[1], created[2]

    device, device_id = net.enrolled_device("alice@psp")

    # Isolate the device's per-payment build on its own counter.
    device_cp = CountingProvider(real_build("pure", False))
    suite = net.suite
    dev_kp = pq.CompositeKeyPair(device_cp, suite)
    device_cp.counts.clear()  # keygen is registration-time, not per-payment
    import canon
    import config
    transcript = canon.pay_canonical(suite.suite_id, "txn-count", device_id,
                                     "alice@psp", "bob@psp", 1, net.now(),
                                     __import__("messages").CapabilityFlags(),
                                     is_legacy=suite.is_legacy)
    pq.wrap_credential(device_cp, net.switch_kem, suite, config.DOMAIN_KEY_ESTABLISHMENT,
                       b"MPIN:1234", aad=transcript, transcript=transcript)
    dev_kp.sign(suite, config.DOMAIN_PAY, transcript)

    # Reset actor counters, then run exactly one successful payment.
    for cp in (remitter_cp, beneficiary_cp, switch_cp):
        cp.counts.clear()
    r = net.pay(device, device_id, "alice@psp", "bob@psp", 1)
    assert r.json()["status"] == "SUCCESS", r.text

    # The device used the switch process's provider, so subtract it out.
    switch_only = _sub(switch_cp.counts, device_cp.counts)

    per_actor = {
        "device (customer)": _friendly(device_cp.counts),
        "switch": _friendly(switch_only),
        "remitter bank": _friendly(remitter_cp.counts),
        "beneficiary bank": _friendly(beneficiary_cp.counts),
    }
    totals = _friendly(remitter_cp.counts + beneficiary_cp.counts + switch_cp.counts)

    # Recovery path: force a credit-leg failure and count the reversal extras.
    net.drop_leg = "beneficiary"
    for cp in (remitter_cp, beneficiary_cp, switch_cp):
        cp.counts.clear()
    rr = net.pay(device, device_id, "alice@psp", "bob@psp", 1)
    assert rr.json()["reversed"] is True
    recovery_switch = _friendly(switch_cp.counts)
    recovery_remitter = _friendly(remitter_cp.counts)

    report = {
        "suite": suite_id,
        "note": "Counts are protocol-determined; identical under pure/liboqs/simulated "
                "providers and under fresh/reused connection modes (transport only).",
        "per_payment_by_actor": per_actor,
        "per_payment_totals_all_actors": totals,
        "composite_sign_total": totals["ECDSA sign"] + totals["ML-DSA sign"],
        "composite_verify_total": totals["ECDSA verify"] + totals["ML-DSA verify"],
        "recovery_extra_on_credit_failure": {
            "switch (reversal sign)": recovery_switch,
            "remitter bank (reversal verify + compensating credit)": recovery_remitter,
        },
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

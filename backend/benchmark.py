"""Cost of post-quantum protection, measured against a classical baseline.

Emits both timings and on-wire sizes, optionally as JSON so the UI can render
the same numbers it shows in the "what does PQ cost" panel.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

import config
import pqcrypto as pq
from crypto_provider import build_provider


def bench(label: str, fn, iters: int) -> dict:
    fn()  # warmup
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e6)
    samples.sort()
    return {
        "operation": label,
        "mean_us": round(statistics.mean(samples), 1),
        "median_us": round(samples[len(samples) // 2], 1),
        "p95_us": round(samples[min(len(samples) - 1, int(len(samples) * 0.95))], 1),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("iters", nargs="?", type=int, default=200)
    ap.add_argument("--suite", default=pq.DEFAULT_SUITE_ID)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    provider = build_provider(config.PROVIDER_MODE, config.ALLOW_SIMULATED)
    suite = pq.get_suite(args.suite)

    kem_kp = pq.HybridKEMKeyPair(provider, suite)
    kem_pub = kem_kp.public_key
    encap, _ = pq.hybrid_encapsulate(provider, kem_pub, suite, "BENCH", b"t")
    comp = pq.CompositeKeyPair(provider, suite)
    comp_pub = comp.public_key
    msg = b"PAY|txn-0001|alice@psp|bob@psp|50000"
    sig = comp.sign(suite, "BENCH", msg)

    x_static = X25519PrivateKey.generate()
    x_static_pub = x_static.public_key().public_bytes_raw()
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = ec_priv.public_key()
    ec_sig = ec_priv.sign(msg, ec.ECDSA(hashes.SHA256()))

    def classical_kex():
        X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(x_static_pub))

    timings = [
        bench("hybrid KEM  keygen", lambda: pq.HybridKEMKeyPair(provider, suite), args.iters),
        bench("hybrid KEM  encaps",
              lambda: pq.hybrid_encapsulate(provider, kem_pub, suite, "BENCH", b"t"), args.iters),
        bench("hybrid KEM  decaps",
              lambda: kem_kp.decapsulate(encap, suite, "BENCH", b"t"), args.iters),
        bench("composite   keygen", lambda: pq.CompositeKeyPair(provider, suite), args.iters),
        bench("composite   sign", lambda: comp.sign(suite, "BENCH", msg), args.iters),
        bench("composite   verify",
              lambda: pq.composite_verify(provider, comp_pub, suite, "BENCH", msg, sig), args.iters),
        bench("X25519      kex", classical_kex, args.iters),
        bench("ECDSA-P256  sign",
              lambda: ec_priv.sign(msg, ec.ECDSA(hashes.SHA256())), args.iters),
        bench("ECDSA-P256  verify",
              lambda: ec_pub.verify(ec_sig, msg, ec.ECDSA(hashes.SHA256())), args.iters),
    ]

    sizes = {
        "hybrid KEM public key": len(kem_pub.to_bytes()),
        "hybrid KEM encapsulation": len(encap),
        "composite public key": len(comp_pub.to_bytes()),
        "composite signature": len(sig),
        "classical X25519 pubkey": 32,
        "classical ECDSA sig (DER)": len(ec_sig),
    }
    report = {
        "suite": suite.describe(),
        "provider": provider.name,
        "post_quantum": provider.is_post_quantum,
        "iterations": args.iters,
        "timings": timings,
        "sizes_bytes": sizes,
        "signature_blowup_x": round(len(sig) / max(len(ec_sig), 1), 1),
        "encapsulation_blowup_x": round(len(encap) / 32, 1),
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return

    print(f"suite={suite.suite_id}  provider={provider.name}  "
          f"post_quantum={provider.is_post_quantum}  iters={args.iters}")
    if not provider.is_post_quantum:
        print("WARNING: simulated provider -- timings are NOT representative of ML-KEM/ML-DSA\n")
    else:
        print()
    print(f"{'operation':<22}{'mean (us)':>12}{'median (us)':>14}{'p95 (us)':>12}")
    print("-" * 60)
    for row in timings:
        print(f"{row['operation']:<22}{row['mean_us']:>12.1f}"
              f"{row['median_us']:>14.1f}{row['p95_us']:>12.1f}")

    print("\non-wire sizes (bytes)")
    print("-" * 60)
    for k, v in sizes.items():
        print(f"{k:<32}{v:>8}")
    print(f"\nsignature blow-up vs ECDSA:        {report['signature_blowup_x']:5.1f}x")
    print(f"encapsulation blow-up vs X25519:   {report['encapsulation_blowup_x']:5.1f}x")


if __name__ == "__main__":
    main()

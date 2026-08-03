from __future__ import annotations

import statistics
import sys
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

import pqcrypto as pq


def bench(label: str, fn, iters: int) -> tuple[str, float, float]:
    # one warmup
    fn()
    samples = []
    for _ in range(iters):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1e6)  # microseconds
    samples.sort()
    return label, statistics.mean(samples), samples[len(samples) // 2]


def main() -> None:
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 500
    print(f"liboqs KEM={pq.KEM_ALG}  SIG={pq.SIG_ALG}  iters={iters}\n")

    # ---- fixtures ----
    kem_kp = pq.HybridKEMKeyPair()
    kem_pub = kem_kp.public_key
    enc, _ = pq.hybrid_encapsulate(kem_pub)
    comp = pq.CompositeKeyPair()
    comp_pub = comp.public_key
    msg = b"PAY|txn-0001|alice@psp|bob@psp|50000"
    sig = comp.sign(msg)

    # classical baseline
    x_static = X25519PrivateKey.generate()
    x_static_pub = x_static.public_key()
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ec_pub = ec_priv.public_key()
    ec_sig = ec_priv.sign(msg, ec.ECDSA(hashes.SHA256()))

    def classical_kex():
        eph = X25519PrivateKey.generate()
        eph.exchange(X25519PublicKey.from_public_bytes(x_static_pub.public_bytes_raw()))

    rows = [
        bench("hybrid KEM  keygen", lambda: pq.HybridKEMKeyPair(), iters),
        bench("hybrid KEM  encaps", lambda: pq.hybrid_encapsulate(kem_pub), iters),
        bench("hybrid KEM  decaps", lambda: kem_kp.decapsulate(enc), iters),
        bench("composite   keygen", lambda: pq.CompositeKeyPair(), iters),
        bench("composite   sign", lambda: comp.sign(msg), iters),
        bench("composite   verify", lambda: pq.composite_verify(comp_pub, msg, sig), iters),
        ("--- classical baseline ---", 0.0, 0.0),
        bench("X25519      kex", classical_kex, iters),
        bench("ECDSA-P256  sign", lambda: ec_priv.sign(msg, ec.ECDSA(hashes.SHA256())), iters),
        bench("ECDSA-P256  verify",
              lambda: ec_pub.verify(ec_sig, msg, ec.ECDSA(hashes.SHA256())), iters),
    ]

    print(f"{'operation':<22}{'mean (us)':>12}{'median (us)':>14}")
    print("-" * 48)
    for label, mean, med in rows:
        if mean == 0.0 and med == 0.0:
            print(label)
        else:
            print(f"{label:<22}{mean:>12.1f}{med:>14.1f}")

    # ---- payload sizes ----
    print("\non-wire sizes (bytes)")
    print("-" * 48)
    sizes = {
        "hybrid KEM public key": len(kem_pub.to_bytes()),
        "hybrid KEM encapsulation": len(enc),
        "composite public key": len(comp_pub.to_bytes()),
        "composite signature": len(sig),
        "classical X25519 pubkey": 32,
        "classical ECDSA sig (DER)": len(ec_sig),
    }
    for k, v in sizes.items():
        print(f"{k:<32}{v:>8}")

    blowup_sig = len(sig) / max(len(ec_sig), 1)
    blowup_kem = len(enc) / 32
    print(f"\nsignature blow-up vs ECDSA:        {blowup_sig:5.1f}x")
    print(f"encapsulation blow-up vs X25519:   {blowup_kem:5.1f}x")


if __name__ == "__main__":
    main()

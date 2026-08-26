"""Generate cross-language test vectors from the Python implementation.

These pin down the parts of the protocol that two independent implementations
must agree on byte for byte:

* canonical statement encodings (``canon.py``)
* suite/domain binding prefixes (``CryptoSuite.bind_*``)
* HKDF derivation, including the empty-salt convention

``scripts/verify_ts.ts`` recomputes every one of them in TypeScript and fails
loudly on any mismatch. All of this is pure byte manipulation, so it runs
without liboqs -- which matters, because encoding drift is both the most likely
divergence and the easiest to miss.
"""

from __future__ import annotations

import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

os.environ.setdefault("PROVIDER_MODE", "simulated")
os.environ.setdefault("PQ_UPI_ALLOW_SIMULATED", "1")

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

import canon  # noqa: E402
import config  # noqa: E402
import pqcrypto as pq  # noqa: E402
from messages import CapabilityFlags, b64e  # noqa: E402

OUT = ROOT / "test-vectors"

CAPS_DEFAULT = CapabilityFlags()
CAPS_MIXED = CapabilityFlags(classical=True, hybrid_kem=False, composite_sig=True)


def canonical_vectors() -> list[dict]:
    vectors = []

    for suite_id in ("PQ-UPI-HYBRID-01", "PQ-UPI-HYBRID-02"):
        for label, caps in (("default_caps", CAPS_DEFAULT), ("mixed_caps", CAPS_MIXED)):
            inputs = {
                "suite_id": suite_id,
                "device_id": "dev-1234",
                "vpa": "alice@psp",
                "device_verify_public_b64": b64e(b"\x01\x02\x03\x04" * 8),
                "caps": caps.model_dump(),
            }
            vectors.append(
                {
                    "name": f"bind/{suite_id}/{label}",
                    "kind": "bind",
                    "inputs": inputs,
                    "expected_b64": b64e(
                        canon.bind_statement(
                            suite_id,
                            inputs["device_id"],
                            inputs["vpa"],
                            b"\x01\x02\x03\x04" * 8,
                            caps,
                        )
                    ),
                }
            )

            pay_inputs = {
                "suite_id": suite_id,
                "txn_id": "txn-abc123",
                "device_id": "dev-1234",
                "payer_vpa": "alice@psp",
                "payee_vpa": "bob@psp",
                "amount_paise": 50_000,
                "ts": "2026-01-01T00:00:00+00:00",
                "caps": caps.model_dump(),
            }
            vectors.append(
                {
                    "name": f"pay/{suite_id}/{label}",
                    "kind": "pay",
                    "inputs": pay_inputs,
                    "expected_b64": b64e(
                        canon.pay_canonical(
                            suite_id,
                            pay_inputs["txn_id"],
                            pay_inputs["device_id"],
                            pay_inputs["payer_vpa"],
                            pay_inputs["payee_vpa"],
                            pay_inputs["amount_paise"],
                            pay_inputs["ts"],
                            caps,
                        )
                    ),
                }
            )

    # Field-boundary case: moving a character across a boundary must change the
    # encoding. If either implementation ever drops length prefixing, this pair
    # collides and the check fails.
    a = canon.pay_canonical(
        "S", "t1", "d1", "ab@psp", "c@psp", 100, "2026-01-01T00:00:00+00:00", CAPS_DEFAULT
    )
    b = canon.pay_canonical(
        "S", "t1", "d1", "a@psp", "bc@psp", 100, "2026-01-01T00:00:00+00:00", CAPS_DEFAULT
    )
    assert a != b
    vectors.append(
        {
            "name": "pay/field-boundary/left",
            "kind": "pay",
            "inputs": {
                "suite_id": "S",
                "txn_id": "t1",
                "device_id": "d1",
                "payer_vpa": "ab@psp",
                "payee_vpa": "c@psp",
                "amount_paise": 100,
                "ts": "2026-01-01T00:00:00+00:00",
                "caps": CAPS_DEFAULT.model_dump(),
            },
            "expected_b64": b64e(a),
        }
    )
    vectors.append(
        {
            "name": "pay/field-boundary/right",
            "kind": "pay",
            "inputs": {
                "suite_id": "S",
                "txn_id": "t1",
                "device_id": "d1",
                "payer_vpa": "a@psp",
                "payee_vpa": "bc@psp",
                "amount_paise": 100,
                "ts": "2026-01-01T00:00:00+00:00",
                "caps": CAPS_DEFAULT.model_dump(),
            },
            "expected_b64": b64e(b),
        }
    )
    return vectors


def suite_binding_vectors() -> list[dict]:
    transcript = b"transcript-under-test"
    out = []
    for suite in (pq.PQ_UPI_HYBRID_01, pq.PQ_UPI_HYBRID_02):
        for domain in (
            config.DOMAIN_BIND,
            config.DOMAIN_PAY,
            config.DOMAIN_KEY_ESTABLISHMENT,
        ):
            out.append(
                {
                    "suite_id": suite.suite_id,
                    "domain": domain,
                    "transcript_b64": b64e(transcript),
                    "signature_message_b64": b64e(
                        suite.bind_signature_message(domain, transcript)
                    ),
                    "hkdf_info_b64": b64e(suite.bind_hkdf_info(domain, transcript)),
                }
            )
    return out


def hkdf_vectors() -> list[dict]:
    """Pin the KDF, including the empty-salt convention.

    Python passes ``salt=b""`` and noble passes a zero-length Uint8Array. Both
    end up as an all-zero HMAC key block, but that equivalence is worth proving
    rather than assuming -- it silently changes every derived key if it breaks.
    """
    out = []
    for ss_c, ss_pq, info in (
        (b"A" * 32, b"B" * 32, b"PQ-UPI-HYBRID-01|PQ-UPI/KEY-ESTABLISHMENT/v2|transcript"),
        (bytes(range(32)), bytes(range(32, 64)), b"PQ-UPI-HYBRID-02|PQ-UPI/BIND/v2|x"),
        (b"\x00" * 32, b"\xff" * 32, b""),
    ):
        okm = HKDF(algorithm=hashes.SHA384(), length=32, salt=b"", info=info).derive(
            ss_c + ss_pq
        )
        out.append(
            {
                "ss_classical_b64": b64e(ss_c),
                "ss_pq_b64": b64e(ss_pq),
                "info_b64": b64e(info),
                "okm_b64": b64e(okm),
            }
        )
    return out


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    bundle = {
        "version": config.PROTOCOL_VERSION,
        "generated_by": "scripts/generate_test_vectors.py",
        "note": "Byte-exact expectations shared by the Python and TypeScript implementations.",
        "canonical": canonical_vectors(),
        "suite_binding": suite_binding_vectors(),
        "hkdf": hkdf_vectors(),
    }
    path = OUT / "protocol_vectors.json"
    path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

    counts = {k: len(v) for k, v in bundle.items() if isinstance(v, list)}
    print(f"wrote {path.relative_to(ROOT)}")
    for name, n in counts.items():
        print(f"  {name:<16} {n:>3} vectors")


if __name__ == "__main__":
    main()

"""Cross-language conformance between the Python switch and the browser client.

Two tiers:

**Tier 1 -- encodings (always runs).** Regenerates the shared vectors and has
TypeScript recompute every canonical statement, suite/domain binding prefix and
HKDF derivation. No post-quantum library required, because none of it needs one.

**Tier 2 -- live interop (requires liboqs).** Exchanges real artefacts in both
directions: Python signs and TypeScript verifies, then TypeScript signs and
wraps a credential to the switch's hybrid KEM key and Python verifies and
unwraps it. This is the only tier that proves ML-DSA and ML-KEM themselves
interoperate, so it is skipped -- loudly -- when liboqs is unavailable.

    python scripts/verify_differential.py
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
sys.path.insert(0, str(ROOT / "backend"))

import generate_test_vectors  # noqa: E402  (same directory)


def run_npx(args: list[str], **kw) -> subprocess.CompletedProcess:
    """npx is a .cmd shim on Windows, so it needs the shell resolution path."""
    return subprocess.run(
        args, cwd=str(FRONTEND), capture_output=True, text=True, shell=os.name == "nt", **kw
    )


def tier1_encodings() -> bool:
    print("== Tier 1: canonical encodings, suite binding, HKDF ==")
    generate_test_vectors.main()
    print()
    result = run_npx(["npx", "tsx", "scripts/verify_ts.ts"])
    sys.stdout.write(result.stdout)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        return False
    return True


def tier2_live_interop() -> bool | None:
    """Returns True/False, or None when no post-quantum provider is available."""
    print("\n== Tier 2: live ML-DSA / ML-KEM interoperability ==")

    # A real post-quantum provider is mandatory here: the browser side uses
    # noble's ML-KEM-768 and ML-DSA-65, and the simulated provider cannot
    # interoperate with them by construction.
    os.environ["PROVIDER_MODE"] = os.environ.get("INTEROP_PROVIDER", "auto")
    os.environ["PQ_UPI_ALLOW_SIMULATED"] = "0"
    for module in [m for m in list(sys.modules) if m in ("crypto_provider", "pqcrypto")]:
        del sys.modules[module]

    import pqcrypto as pq
    from crypto_provider import build_provider
    from messages import b64d, b64e

    try:
        provider = build_provider(os.environ["PROVIDER_MODE"], False)
    except RuntimeError as exc:
        print(f"SKIPPED — {exc}")
        print("  Tier 1 still covers every shared encoding.")
        return None
    print(f"  provider: {provider.name} (post_quantum={provider.is_post_quantum})")

    suite = pq.PQ_UPI_HYBRID_01
    domain = "PQ-UPI/PAY/v2"
    message = b"DIFFERENTIAL-TEST-TRANSCRIPT"

    signer = pq.CompositeKeyPair(provider, suite)
    kem = pq.HybridKEMKeyPair(provider, suite)
    python_sig = signer.sign(suite, domain, message)

    challenge = {
        "suite_id": suite.suite_id,
        "domain": domain,
        "message_b64": b64e(message),
        "python_pub_ecdsa_b64": b64e(signer.public_key.ecdsa),
        "python_pub_mldsa_b64": b64e(signer.public_key.mldsa),
        "python_signature_b64": b64e(python_sig),
        # Public key only -- no private material ever leaves this process.
        "switch_kem_x25519_b64": b64e(kem.public_key.x25519),
        "switch_kem_mlkem_b64": b64e(kem.public_key.mlkem),
        "credential_b64": b64e(b"MPIN:4321"),
    }

    with tempfile.TemporaryDirectory() as tmp:
        challenge_path = pathlib.Path(tmp) / "challenge.json"
        response_path = pathlib.Path(tmp) / "response.json"
        challenge_path.write_text(json.dumps(challenge), encoding="utf-8")

        result = run_npx(
            ["npx", "tsx", "scripts/interop_ts.ts", str(challenge_path), str(response_path)]
        )
        sys.stdout.write(result.stdout)
        if result.returncode != 0:
            sys.stderr.write(result.stderr)
            return False

        response = json.loads(response_path.read_text(encoding="utf-8"))

    ok = True

    ts_pub = pq.CompositePublicKey(
        ecdsa=b64d(response["ts_pub_ecdsa_b64"]),
        mldsa=b64d(response["ts_pub_mldsa_b64"]),
    )
    if pq.composite_verify(
        provider, ts_pub, suite, domain, message, b64d(response["ts_signature_b64"])
    ):
        print("  [ok]   python verified a TypeScript composite signature")
    else:
        print("  [FAIL] python could not verify the TypeScript signature")
        ok = False

    try:
        plaintext = pq.unwrap_credential(
            kem,
            suite,
            "PQ-UPI/KEY-ESTABLISHMENT/v2",
            b64d(response["wrapped_credential_b64"]),
            aad=message,
            transcript=message,
        )
        if plaintext == b64d(challenge["credential_b64"]):
            print("  [ok]   python unwrapped a TypeScript hybrid-wrapped credential")
        else:
            print(f"  [FAIL] credential mismatch: {plaintext!r}")
            ok = False
    except Exception as exc:
        print(f"  [FAIL] python could not unwrap the TypeScript credential: {exc}")
        ok = False

    return ok


def main() -> None:
    if not (FRONTEND / "node_modules").exists():
        print("frontend/node_modules is missing. Run `npm install` in frontend/ first.")
        sys.exit(1)

    if not tier1_encodings():
        sys.exit(1)

    tier2 = tier2_live_interop()
    if tier2 is False:
        sys.exit(1)

    print("\nDifferential verification complete.", end=" ")
    print("Both tiers passed." if tier2 else "Tier 1 passed; tier 2 skipped.")


if __name__ == "__main__":
    main()

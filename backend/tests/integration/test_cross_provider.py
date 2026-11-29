"""Cross-provider cryptographic interoperability: pure-Python <-> liboqs.

These are **cryptographic interoperability** tests, not byte-for-byte output
tests: ML-KEM encapsulation and ML-DSA signing are randomized, so we check that
a value produced by one real provider is accepted/opened by the other, in both
directions. They matter because the protocol lets different actors run different
real providers (e.g. a phone vs the switch) — the wire encodings must match.

Both real providers must be importable, so the module is skipped unless the
pure-Python implementations *and* liboqs are available (e.g. inside the WSL
native environment). It never falls back to simulated cryptography.
"""

from __future__ import annotations

import pytest

import pqcrypto as pq
from crypto_provider import build_provider, oqs_available, pure_available

pytestmark = pytest.mark.skipif(
    not (pure_available() and oqs_available()),
    reason="needs BOTH pure-Python and liboqs providers (run in the WSL native env)",
)

KEMS = ["ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ML-DSA-65", "ML-DSA-87"]


@pytest.fixture(scope="module")
def pure():
    return build_provider("pure", allow_simulated=False)


@pytest.fixture(scope="module")
def oqs():
    return build_provider("liboqs", allow_simulated=False)


@pytest.mark.parametrize("alg", SIGS)
def test_sign_pure_verify_liboqs_and_reverse(pure, oqs, alg):
    msg = b"PAY|txn-xprov|alice@psp|bob@psp|50000"
    # pure signs -> liboqs verifies
    pk, sk = pure.generate_sig_keypair(alg)
    sig = pure.sig_sign(alg, sk, msg)
    assert oqs.sig_verify(alg, pk, msg, sig) is True
    assert oqs.sig_verify(alg, pk, b"PAY|txn-xprov|alice@psp|EVE@psp|50000", sig) is False
    # liboqs signs -> pure verifies
    pk2, sk2 = oqs.generate_sig_keypair(alg)
    sig2 = oqs.sig_sign(alg, sk2, msg)
    assert pure.sig_verify(alg, pk2, msg, sig2) is True
    bad = bytearray(sig2); bad[0] ^= 0x01
    assert pure.sig_verify(alg, pk2, msg, bytes(bad)) is False


@pytest.mark.parametrize("alg", KEMS)
def test_kem_encapsulate_decapsulate_across_providers(pure, oqs, alg):
    # pure keypair, liboqs encapsulates, pure decapsulates
    ek, dk = pure.generate_kem_keypair(alg)
    ct, ss_enc = oqs.kem_encapsulate(alg, ek)
    assert pure.kem_decapsulate(alg, dk, ct) == ss_enc
    # liboqs keypair, pure encapsulates, liboqs decapsulates
    ek2, dk2 = oqs.generate_kem_keypair(alg)
    ct2, ss_enc2 = pure.kem_encapsulate(alg, ek2)
    assert oqs.kem_decapsulate(alg, dk2, ct2) == ss_enc2


@pytest.mark.parametrize("suite_id", ["PQ-UPI-HYBRID-01", "PQ-UPI-HYBRID-02"])
def test_composite_signature_interop(pure, oqs, suite_id):
    """A composite signature made with one provider verifies under the other."""
    suite = pq.get_suite(suite_id)
    signer = pq.CompositeKeyPair(pure, suite)
    sig = signer.sign(suite, "PAY", b"payment-transcript")
    # Verify with the liboqs provider (classical half shared; PQ half cross-checked).
    assert pq.composite_verify(oqs, signer.public_key, suite, "PAY", b"payment-transcript", sig)
    assert not pq.composite_verify(oqs, signer.public_key, suite, "PAY", b"tampered", sig)


@pytest.mark.parametrize("suite_id", ["PQ-UPI-HYBRID-01", "PQ-UPI-HYBRID-02"])
def test_credential_wrap_unwrap_interop(pure, oqs, suite_id):
    """Wrap a credential to a pure-generated KEM key, unwrap with liboqs, both ways."""
    suite = pq.get_suite(suite_id)
    transcript = b"aad-and-transcript"
    # Recipient key made with pure; sender wraps with liboqs; recipient unwraps with pure.
    kp_pure = pq.HybridKEMKeyPair(pure, suite)
    wrapped = pq.wrap_credential(oqs, kp_pure.public_key, suite,
                                 "KEY-ESTABLISHMENT", b"MPIN:1234",
                                 aad=transcript, transcript=transcript)
    assert pq.unwrap_credential(kp_pure, suite, "KEY-ESTABLISHMENT", wrapped,
                                aad=transcript, transcript=transcript) == b"MPIN:1234"
    # And the reverse: recipient key made with liboqs; sender wraps with pure.
    kp_oqs = pq.HybridKEMKeyPair(oqs, suite)
    wrapped2 = pq.wrap_credential(pure, kp_oqs.public_key, suite,
                                  "KEY-ESTABLISHMENT", b"MPIN:9999",
                                  aad=transcript, transcript=transcript)
    assert pq.unwrap_credential(kp_oqs, suite, "KEY-ESTABLISHMENT", wrapped2,
                                aad=transcript, transcript=transcript) == b"MPIN:9999"

import pytest

import pqcrypto as pq


def test_composite_signature_roundtrip(provider, suite):
    kp = pq.CompositeKeyPair(provider, suite)
    msg = b"test message"
    sig = kp.sign(suite, "DOMAIN", msg)

    assert pq.composite_verify(provider, kp.public_key, suite, "DOMAIN", msg, sig)
    assert not pq.composite_verify(provider, kp.public_key, suite, "DOMAIN", b"bad", sig)
    assert not pq.composite_verify(provider, kp.public_key, suite, "OTHER-DOMAIN", msg, sig)


def test_signature_is_not_malleable(provider, suite):
    """Trailing bytes must invalidate a signature, not be silently ignored."""
    kp = pq.CompositeKeyPair(provider, suite)
    msg = b"test message"
    sig = kp.sign(suite, "D", msg)

    assert pq.composite_verify(provider, kp.public_key, suite, "D", msg, sig)
    assert not pq.composite_verify(provider, kp.public_key, suite, "D", msg, sig + b"\x00")
    assert not pq.composite_verify(provider, kp.public_key, suite, "D", msg, sig + b"JUNK")
    assert not pq.composite_verify(provider, kp.public_key, suite, "D", msg, sig[:-1])


def test_public_key_parsing_rejects_trailing_bytes(provider, suite):
    kp = pq.CompositeKeyPair(provider, suite)
    encoded = kp.public_key.to_bytes()

    assert pq.CompositePublicKey.from_bytes(encoded) == kp.public_key
    with pytest.raises(pq.WireFormatError):
        pq.CompositePublicKey.from_bytes(encoded + b"JUNK")
    with pytest.raises(pq.WireFormatError):
        pq.CompositePublicKey.from_bytes(encoded[:-2])


def test_oversized_length_prefix_is_rejected():
    """A 4-byte header must never trigger a huge allocation."""
    with pytest.raises(pq.WireFormatError):
        pq.CompositePublicKey.from_bytes(b"\xff\xff\xff\xff" + b"x")


def test_both_signature_halves_are_required(provider, suite):
    """Corrupting either half alone must invalidate the composite signature."""
    kp = pq.CompositeKeyPair(provider, suite)
    msg = b"m"
    sig = kp.sign(suite, "D", msg)
    ec_sig, pq_sig = pq._parse_exact(sig, 2)

    broken_pq = pq._lp(ec_sig) + pq._lp(b"\x00" * len(pq_sig))
    broken_ec = pq._lp(b"\x00" * len(ec_sig)) + pq._lp(pq_sig)

    assert not pq.composite_verify(provider, kp.public_key, suite, "D", msg, broken_pq)
    assert not pq.composite_verify(provider, kp.public_key, suite, "D", msg, broken_ec)


def test_hybrid_kem_binds_suite_domain_and_transcript(provider, suite):
    static_kp = pq.HybridKEMKeyPair(provider, suite)
    transcript = b"test-transcript"

    encapsulation, key = pq.hybrid_encapsulate(
        provider, static_kp.public_key, suite, "DOMAIN", transcript
    )
    assert static_kp.decapsulate(encapsulation, suite, "DOMAIN", transcript) == key
    assert static_kp.decapsulate(encapsulation, suite, "DOMAIN", b"wrong") != key
    assert static_kp.decapsulate(encapsulation, suite, "OTHER", transcript) != key


def test_credential_wrap_is_bound_to_its_aad(provider, suite):
    kem = pq.HybridKEMKeyPair(provider, suite)
    wrapped = pq.wrap_credential(
        provider, kem.public_key, suite, "K", b"MPIN:1234", aad=b"request-a", transcript=b"t"
    )

    assert pq.unwrap_credential(kem, suite, "K", wrapped, aad=b"request-a", transcript=b"t") == b"MPIN:1234"
    with pytest.raises(Exception):
        pq.unwrap_credential(kem, suite, "K", wrapped, aad=b"request-b", transcript=b"t")


def test_disabled_suite_cannot_be_negotiated():
    with pytest.raises(pq.SuiteNotAcceptable):
        pq.get_suite("LEGACY_POC_V1")
    # It remains reachable for interop testing only via an explicit override.
    assert pq.get_suite("LEGACY_POC_V1", allow_disabled=True).is_legacy


def test_unknown_suite_raises_typed_error():
    with pytest.raises(pq.SuiteNotAcceptable):
        pq.get_suite("EVIL-SUITE")


def test_suite_mismatch_between_key_and_operation(provider):
    """A key generated for one parameter set must not sign under another."""
    s1 = pq.get_suite("PQ-UPI-HYBRID-01")
    s2 = pq.get_suite("PQ-UPI-HYBRID-02")
    kp = pq.CompositeKeyPair(provider, s1)

    with pytest.raises(pq.SuiteNotAcceptable):
        kp.sign(s2, "D", b"m")


def test_higher_strength_suite_produces_larger_artifacts(provider):
    s1 = pq.get_suite("PQ-UPI-HYBRID-01")
    s2 = pq.get_suite("PQ-UPI-HYBRID-02")
    sig1 = pq.CompositeKeyPair(provider, s1).sign(s1, "D", b"m")
    sig2 = pq.CompositeKeyPair(provider, s2).sign(s2, "D", b"m")
    assert len(sig2) > len(sig1)

@pytest.mark.parametrize("classical", [True, False])
def test_single_family_suite_requires_its_signature_and_rejects_extra_fields(provider, classical):
    suite = pq.CryptoSuite("comparison", "ML-KEM-768", "ML-DSA-65",
                           classical=classical, pq=not classical)
    signer = pq.CompositeKeyPair(provider, suite)
    signature = signer.sign(suite, "PAY", b"payment")
    assert pq.composite_verify(provider, signer.public_key, suite, "PAY", b"payment", signature)
    assert not pq.composite_verify(provider, signer.public_key, suite, "PAY", b"other", signature)
    parts = pq._parse_exact(signature, 2)
    unused = 1 if classical else 0
    assert parts[unused] == b""
    parts[unused] = b"extra"
    assert not pq.composite_verify(provider, signer.public_key, suite, "PAY", b"payment",
                                   pq._lp(parts[0]) + pq._lp(parts[1]))

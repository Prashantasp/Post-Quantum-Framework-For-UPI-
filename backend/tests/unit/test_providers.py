"""Provider selection policy and wire-format parity.

The simulated provider pads its artefacts to the size of the real algorithm it
stands in for, so payload figures stay honest and a suite swap is exercised the
same way under either backend. These tests pin that down, and pin down the rule
that nothing ever silently falls back to non-post-quantum cryptography.
"""

from __future__ import annotations

import pytest

import pqcrypto as pq
from crypto_provider import (
    KEM_SIZES,
    SIG_SIZES,
    PurePythonProvider,
    SimulatedPQProvider,
    UnsupportedAlgorithm,
    build_provider,
    key_fingerprint,
    pure_available,
)

pure_only = pytest.mark.skipif(
    not pure_available(), reason="kyber-py / dilithium-py not installed"
)


def test_auto_never_selects_a_non_post_quantum_provider():
    provider = build_provider("auto", allow_simulated=True)
    assert provider.is_post_quantum, "auto must not resolve to the simulated provider"


def test_simulated_requires_explicit_optin():
    with pytest.raises(RuntimeError, match="PQ_UPI_ALLOW_SIMULATED"):
        build_provider("simulated", allow_simulated=False)


def test_unknown_mode_is_rejected():
    with pytest.raises(RuntimeError, match="unknown PROVIDER_MODE"):
        build_provider("whatever", allow_simulated=True)


def test_unsupported_algorithm_is_typed():
    provider = SimulatedPQProvider()
    with pytest.raises(UnsupportedAlgorithm):
        provider.generate_kem_keypair("ML-KEM-512")
    with pytest.raises(UnsupportedAlgorithm):
        provider.generate_sig_keypair("ML-DSA-44")


@pytest.mark.parametrize("alg", sorted(KEM_SIZES))
def test_simulated_kem_matches_real_wire_sizes(alg):
    provider = SimulatedPQProvider()
    pub_len, ct_len = KEM_SIZES[alg]
    pub, sec = provider.generate_kem_keypair(alg)
    ct, ss = provider.kem_encapsulate(alg, pub)

    assert len(pub) == pub_len
    assert len(ct) == ct_len
    assert provider.kem_decapsulate(alg, sec, ct) == ss


@pytest.mark.parametrize("alg", sorted(SIG_SIZES))
def test_simulated_sig_matches_real_wire_sizes(alg):
    provider = SimulatedPQProvider()
    pub_len, sig_len = SIG_SIZES[alg]
    pub, sec = provider.generate_sig_keypair(alg)
    sig = provider.sig_sign(alg, sec, b"message")

    assert len(pub) == pub_len
    assert len(sig) == sig_len
    assert provider.sig_verify(alg, pub, b"message", sig)
    assert not provider.sig_verify(alg, pub, b"other", sig)


@pure_only
@pytest.mark.parametrize("alg", sorted(KEM_SIZES))
def test_pure_kem_matches_fips_sizes(alg):
    """The pure implementation must produce standard-sized artefacts, or it
    cannot interoperate with liboqs or with the browser."""
    provider = PurePythonProvider()
    pub_len, ct_len = KEM_SIZES[alg]
    pub, sec = provider.generate_kem_keypair(alg)
    ct, ss = provider.kem_encapsulate(alg, pub)

    assert len(pub) == pub_len
    assert len(ct) == ct_len
    assert len(ss) == 32
    assert provider.kem_decapsulate(alg, sec, ct) == ss


@pure_only
@pytest.mark.parametrize("alg", sorted(SIG_SIZES))
def test_pure_sig_matches_fips_sizes(alg):
    provider = PurePythonProvider()
    pub_len, sig_len = SIG_SIZES[alg]
    pub, sec = provider.generate_sig_keypair(alg)
    sig = provider.sig_sign(alg, sec, b"message")

    assert len(pub) == pub_len
    assert len(sig) == sig_len
    assert provider.sig_verify(alg, pub, b"message", sig)
    assert not provider.sig_verify(alg, pub, b"tampered", sig)


@pure_only
def test_pure_provider_drives_the_full_composite_protocol():
    provider = PurePythonProvider()
    suite = pq.get_suite(pq.DEFAULT_SUITE_ID)

    signer = pq.CompositeKeyPair(provider, suite)
    sig = signer.sign(suite, "PQ-UPI/PAY/v2", b"transcript")
    assert pq.composite_verify(
        provider, signer.public_key, suite, "PQ-UPI/PAY/v2", b"transcript", sig
    )
    assert not pq.composite_verify(
        provider, signer.public_key, suite, "PQ-UPI/BIND/v2", b"transcript", sig
    )

    kem = pq.HybridKEMKeyPair(provider, suite)
    wrapped = pq.wrap_credential(
        provider, kem.public_key, suite, "K", b"MPIN:1234", aad=b"a", transcript=b"t"
    )
    assert pq.unwrap_credential(kem, suite, "K", wrapped, aad=b"a", transcript=b"t") == b"MPIN:1234"


def test_fingerprints_are_stable_and_distinguish_keys():
    a = key_fingerprint(b"one", b"two")
    assert a == key_fingerprint(b"one", b"two")
    # Length prefixing means the split between fields matters.
    assert a != key_fingerprint(b"onet", b"wo")

"""Composite signatures, hybrid key establishment, and credential wrapping.

Design rules enforced here:

* **Strict parsing.** Every wire structure must be consumed exactly. Trailing
  bytes are a parse error, so signatures and public keys are non-malleable.
* **No PQ-optional path.** A composite signature is valid only when *both* the
  classical and the post-quantum half verify. There is no flag to skip one.
* **Everything is domain-separated.** Signatures and KDF invocations are bound
  to (suite_id, domain, transcript); a value produced for one context can never
  be replayed into another.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Iterable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from crypto_provider import CryptoProvider, key_fingerprint

# Hard ceiling on any single length-prefixed field. Prevents a 4-byte header
# from causing a multi-gigabyte allocation attempt.
MAX_FIELD_LEN = 1 << 20  # 1 MiB


class WireFormatError(ValueError):
    """Malformed length-prefixed encoding."""


# --------------------------------------------------------------------------- #
# Length-prefixed wire helpers
# --------------------------------------------------------------------------- #


def _lp(b: bytes) -> bytes:
    if len(b) > MAX_FIELD_LEN:
        raise WireFormatError("field exceeds maximum length")
    return struct.pack(">I", len(b)) + b


def _read_lp(buf: bytes, off: int) -> tuple[bytes, int]:
    if off + 4 > len(buf):
        raise WireFormatError("buffer too short to read length prefix")
    (n,) = struct.unpack_from(">I", buf, off)
    if n > MAX_FIELD_LEN:
        raise WireFormatError("declared field length exceeds maximum")
    off += 4
    if off + n > len(buf):
        raise WireFormatError("buffer too short for payload")
    return buf[off : off + n], off + n


def _parse_exact(buf: bytes, count: int) -> list[bytes]:
    """Read exactly ``count`` length-prefixed fields and require full consumption."""
    out: list[bytes] = []
    off = 0
    for _ in range(count):
        field, off = _read_lp(buf, off)
        out.append(field)
    if off != len(buf):
        raise WireFormatError("trailing bytes after final field")
    return out


# --------------------------------------------------------------------------- #
# Crypto suites
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CryptoSuite:
    """A named, fully specified algorithm set.

    The suite identifier is prepended to every signed message and every KDF
    info string, so a transcript signed under one suite cannot be reinterpreted
    under another. This is what makes downgrade detectable rather than silent.
    """

    suite_id: str
    kem_alg: str
    sig_alg: str
    #: Legacy suites keep the pre-v2 binding format for interop testing only.
    is_legacy: bool = False
    #: Disabled suites can be named but never negotiated.
    enabled: bool = True

    classical: bool = True
    pq: bool = True

    def __post_init__(self):
        if not (self.classical or self.pq):
            raise ValueError("A suite requires at least one algorithm family")

    @property
    def kdf_hash(self):
        return hashes.SHA384()

    def bind_signature_message(self, domain_separator: str, transcript: bytes) -> bytes:
        if self.is_legacy:
            return transcript
        return f"{self.suite_id}|{domain_separator}|".encode("utf-8") + transcript

    def bind_hkdf_info(self, domain_separator: str, transcript: bytes) -> bytes:
        if self.is_legacy:
            return b"UPI-PQ-v1|" + transcript
        return f"{self.suite_id}|{domain_separator}|".encode("utf-8") + transcript

    def describe(self) -> dict:
        return {
            "suite_id": self.suite_id,
            "kem": " + ".join(filter(None, ("X25519" if self.classical else "", self.kem_alg if self.pq else ""))),
            "sig": " + ".join(filter(None, ("ECDSA-P256" if self.classical else "", self.sig_alg if self.pq else ""))),
            "kdf": "HKDF-SHA384",
            "aead": "AES-256-GCM",
            "post_quantum": self.pq and not self.is_legacy,
        }


#: NIST level 3 hybrid. The default for all new bindings.
PQ_UPI_HYBRID_01 = CryptoSuite(
    suite_id="PQ-UPI-HYBRID-01", kem_alg="ML-KEM-768", sig_alg="ML-DSA-65"
)

#: NIST level 5 hybrid. Demonstrates that suite negotiation is real: the same
#: protocol carries a stronger parameter set with no code changes.
PQ_UPI_HYBRID_02 = CryptoSuite(
    suite_id="PQ-UPI-HYBRID-02", kem_alg="ML-KEM-1024", sig_alg="ML-DSA-87"
)

#: Retained so the downgrade tests have something to downgrade *to*. Disabled by
#: default: it can be named, but `get_suite` refuses to return it for use.
LEGACY_POC_V1 = CryptoSuite(
    suite_id="LEGACY_POC_V1",
    kem_alg="ML-KEM-768",
    sig_alg="ML-DSA-65",
    is_legacy=True,
    enabled=False,
)

_SUITES = {s.suite_id: s for s in (PQ_UPI_HYBRID_01, PQ_UPI_HYBRID_02, LEGACY_POC_V1)}

# Explicit startup configuration for isolated research deployments.
#
# These make the fair-comparison experiment possible: the same payment protocol
# carried under a classical baseline and under PQC-only parameter sets, next to
# the two production hybrids. They are gated behind an explicit environment flag
# so a deployment can never negotiate a non-hybrid (or classical) suite by
# accident -- only a benchmark process that opts in can name them.
#
# Parameter sets are kept deliberately separate (768/65 vs 1024/87): their cost
# differs, so collapsing them into one "PQC-only" row would hide the difference
# the experiment is meant to measure. Each PQC-only suite matches the parameter
# set of exactly one hybrid (RESEARCH-PQ-ONLY-768 <-> PQ-UPI-HYBRID-01, etc.).
if os.environ.get("PQ_UPI_RESEARCH_SUITES") == "1":
    for comparison in (
        # Classical migration baseline: X25519 + ECDSA-P256, no PQ component.
        CryptoSuite("RESEARCH-CLASSICAL", "", "", pq=False),
        # PQC-only, classical half removed, at both NIST parameter sets.
        CryptoSuite("RESEARCH-PQ-ONLY-768", "ML-KEM-768", "ML-DSA-65", classical=False),
        CryptoSuite("RESEARCH-PQ-ONLY-1024", "ML-KEM-1024", "ML-DSA-87", classical=False),
    ):
        _SUITES[comparison.suite_id] = comparison

DEFAULT_SUITE_ID = PQ_UPI_HYBRID_01.suite_id

#: The five fair-comparison configurations, in experiment-table order
#: (classical, PQC-768/65, hybrid-768/65, PQC-1024/87, hybrid-1024/87). The
#: three RESEARCH-* entries only resolve when PQ_UPI_RESEARCH_SUITES=1; the two
#: hybrids are always available. Benchmark runners treat this as the single
#: source of truth for "which suites make up the comparison".
COMPARISON_SUITE_IDS = (
    "RESEARCH-CLASSICAL",
    "RESEARCH-PQ-ONLY-768",
    "PQ-UPI-HYBRID-01",
    "RESEARCH-PQ-ONLY-1024",
    "PQ-UPI-HYBRID-02",
)


class SuiteNotAcceptable(ValueError):
    """Suite is unknown, or known but not permitted by policy."""


def get_suite(suite_id: str, *, allow_disabled: bool = False) -> CryptoSuite:
    """Resolve a suite identifier, rejecting anything policy does not allow."""
    suite = _SUITES.get(suite_id)
    if suite is None:
        raise SuiteNotAcceptable(f"unknown crypto suite: {suite_id!r}")
    if not suite.enabled and not allow_disabled:
        raise SuiteNotAcceptable(f"crypto suite is disabled by policy: {suite_id!r}")
    return suite


def enabled_suites() -> list[CryptoSuite]:
    return [s for s in _SUITES.values() if s.enabled]


# --------------------------------------------------------------------------- #
# Hybrid KEM
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class HybridKEMPublicKey:
    x25519: bytes
    mlkem: bytes

    def to_bytes(self) -> bytes:
        return _lp(self.x25519) + _lp(self.mlkem)

    @classmethod
    def from_bytes(cls, data: bytes) -> "HybridKEMPublicKey":
        x, m = _parse_exact(data, 2)
        return cls(x25519=x, mlkem=m)

    @property
    def fingerprint(self) -> str:
        return key_fingerprint(self.x25519, self.mlkem)


class HybridKEMKeyPair:
    """Static X25519 + ML-KEM decapsulation key.

    The derived key depends on *both* shared secrets. An adversary who breaks
    X25519 (including retroactively, with a quantum computer) still cannot
    derive the wrapping key without also breaking ML-KEM.
    """

    def __init__(self, provider: CryptoProvider, suite: CryptoSuite) -> None:
        self.provider = provider
        self.suite = suite
        self._x_pub, self._x_priv = provider.generate_x25519_keypair() if suite.classical else (b"", None)
        self._kem_pub, self._kem_secret = provider.generate_kem_keypair(suite.kem_alg) if suite.pq else (b"", None)

    @property
    def public_key(self) -> HybridKEMPublicKey:
        return HybridKEMPublicKey(x25519=self._x_pub, mlkem=self._kem_pub)

    def decapsulate(
        self, encapsulation: bytes, suite: CryptoSuite, domain: str, transcript: bytes
    ) -> bytes:
        if suite != self.suite:
            raise SuiteNotAcceptable(
                f"KEM key was generated for {self.suite.kem_alg}, not {suite.kem_alg}"
            )
        eph_x, ct = _parse_exact(encapsulation, 2)
        if (bool(eph_x), bool(ct)) != (suite.classical, suite.pq):
            raise WireFormatError("encapsulation does not match suite")
        ss_classical = self.provider.x25519_exchange(self._x_priv, eph_x) if suite.classical else b""
        ss_pq = self.provider.kem_decapsulate(suite.kem_alg, self._kem_secret, ct) if suite.pq else b""
        info = suite.bind_hkdf_info(domain, transcript)
        return HKDF(
            algorithm=suite.kdf_hash, length=32, salt=b"", info=info
        ).derive(ss_classical + ss_pq)


def hybrid_encapsulate(
    provider: CryptoProvider,
    peer_pub: HybridKEMPublicKey,
    suite: CryptoSuite,
    domain: str,
    transcript: bytes,
) -> tuple[bytes, bytes]:
    """Return ``(encapsulation_bytes, derived_key)``."""
    if (bool(peer_pub.x25519), bool(peer_pub.mlkem)) != (suite.classical, suite.pq):
        raise WireFormatError("KEM public key does not match suite")
    x_pub, x_priv = provider.generate_x25519_keypair() if suite.classical else (b"", None)
    ss_classical = provider.x25519_exchange(x_priv, peer_pub.x25519) if suite.classical else b""
    ct, ss_pq = provider.kem_encapsulate(suite.kem_alg, peer_pub.mlkem) if suite.pq else (b"", b"")

    info = suite.bind_hkdf_info(domain, transcript)
    key = HKDF(algorithm=suite.kdf_hash, length=32, salt=b"", info=info).derive(
        ss_classical + ss_pq
    )
    return _lp(x_pub) + _lp(ct), key


# --------------------------------------------------------------------------- #
# Composite signatures
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CompositePublicKey:
    ecdsa: bytes
    mldsa: bytes

    def to_bytes(self) -> bytes:
        return _lp(self.ecdsa) + _lp(self.mldsa)

    @classmethod
    def from_bytes(cls, data: bytes) -> "CompositePublicKey":
        e, m = _parse_exact(data, 2)
        return cls(ecdsa=e, mldsa=m)

    @property
    def fingerprint(self) -> str:
        return key_fingerprint(self.ecdsa, self.mldsa)


class CompositeKeyPair:
    def __init__(self, provider: CryptoProvider, suite: CryptoSuite) -> None:
        self.provider = provider
        self.suite = suite
        self._ec_pub, self._ec_priv = provider.generate_ecdsa_keypair() if suite.classical else (b"", None)
        self._pq_pub, self._pq_secret = provider.generate_sig_keypair(suite.sig_alg) if suite.pq else (b"", None)

    @property
    def public_key(self) -> CompositePublicKey:
        return CompositePublicKey(ecdsa=self._ec_pub, mldsa=self._pq_pub)

    def sign(self, suite: CryptoSuite, domain: str, transcript: bytes) -> bytes:
        if suite != self.suite:
            raise SuiteNotAcceptable(
                f"signing key was generated for {self.suite.sig_alg}, not {suite.sig_alg}"
            )
        msg = suite.bind_signature_message(domain, transcript)
        ec_sig = self.provider.ecdsa_sign(self._ec_priv, msg) if suite.classical else b""
        pq_sig = self.provider.sig_sign(suite.sig_alg, self._pq_secret, msg) if suite.pq else b""
        return _lp(ec_sig) + _lp(pq_sig)


def composite_verify(
    provider: CryptoProvider,
    pub: CompositePublicKey,
    suite: CryptoSuite,
    domain: str,
    transcript: bytes,
    signature: bytes,
) -> bool:
    """Verify a composite signature. Both halves must pass.

    Both verifications are always evaluated -- no short-circuit -- so the
    failure mode does not reveal which half was wrong.
    """
    try:
        ec_sig, pq_sig = _parse_exact(signature, 2)
    except WireFormatError:
        return False

    msg = suite.bind_signature_message(domain, transcript)
    required = (suite.classical, suite.pq)
    if (bool(ec_sig), bool(pq_sig)) != required or (bool(pub.ecdsa), bool(pub.mldsa)) != required:
        return False
    ec_ok = not suite.classical or bool(provider.ecdsa_verify(pub.ecdsa, msg, ec_sig))
    try:
        pq_ok = not suite.pq or bool(provider.sig_verify(suite.sig_alg, pub.mldsa, msg, pq_sig))
    except Exception:
        pq_ok = False
    return ec_ok & pq_ok


# --------------------------------------------------------------------------- #
# Credential (MPIN) block wrapping
# --------------------------------------------------------------------------- #


def wrap_credential(
    provider: CryptoProvider,
    peer_pub: HybridKEMPublicKey,
    suite: CryptoSuite,
    domain: str,
    plaintext: bytes,
    aad: bytes = b"",
    transcript: bytes = b"",
) -> bytes:
    """Encrypt a credential to ``peer_pub`` under a freshly derived hybrid key.

    ``aad`` binds the ciphertext to the surrounding request: a wrapped MPIN
    block lifted out of one payment cannot be pasted into another.
    """
    encapsulation, key = hybrid_encapsulate(provider, peer_pub, suite, domain, transcript)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return _lp(encapsulation) + _lp(nonce) + _lp(ct)


def unwrap_credential(
    kem_kp: HybridKEMKeyPair,
    suite: CryptoSuite,
    domain: str,
    wrapped: bytes,
    aad: bytes = b"",
    transcript: bytes = b"",
) -> bytes:
    encapsulation, nonce, ct = _parse_exact(wrapped, 3)
    if len(nonce) != 12:
        raise WireFormatError("AES-GCM nonce must be 12 bytes")
    key = kem_kp.decapsulate(encapsulation, suite, domain, transcript)
    return AESGCM(key).decrypt(nonce, ct, aad)

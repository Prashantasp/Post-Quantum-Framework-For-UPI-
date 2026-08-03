
from __future__ import annotations

import os
import struct
from dataclasses import dataclass

import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

# --------------------------------------------------------------------------- #
# Algorithm selection (NIST Category 3). Fall back to pre-FIPS names for older
# liboqs builds so the PoC runs regardless of the installed liboqs version.
# --------------------------------------------------------------------------- #


def _resolve(preferred: str, fallback: str, available) -> str:
    if preferred in available:
        return preferred
    if fallback in available:
        return fallback
    raise RuntimeError(
        f"Neither {preferred!r} nor {fallback!r} is enabled in this liboqs build. "
        f"Available: {sorted(available)}"
    )


KEM_ALG = _resolve("ML-KEM-768", "Kyber768", oqs.get_enabled_kem_mechanisms())
SIG_ALG = _resolve("ML-DSA-65", "Dilithium3", oqs.get_enabled_sig_mechanisms())

HKDF_INFO_PREFIX = b"UPI-PQ-v1|"
AES_KEY_LEN = 32  # AES-256


# --------------------------------------------------------------------------- #
# Length-prefixed wire helpers (big-endian u32 length, then payload).
# --------------------------------------------------------------------------- #


def _lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _read_lp(buf: bytes, off: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, off)
    off += 4
    return buf[off : off + n], off + n


# --------------------------------------------------------------------------- #
# Hybrid KEM combiner.
# --------------------------------------------------------------------------- #


def hybrid_combine(ss_classical: bytes, ss_pq: bytes, transcript: bytes) -> bytes:
    """Derive a 32-byte AEAD key from both shared secrets, transcript-bound."""
    return HKDF(
        algorithm=hashes.SHA384(),
        length=AES_KEY_LEN,
        salt=b"",
        info=HKDF_INFO_PREFIX + transcript,
    ).derive(ss_classical + ss_pq)


# --------------------------------------------------------------------------- #
# Hybrid KEM keys.
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class HybridKEMPublicKey:
    x25519: bytes  # 32 raw bytes
    mlkem: bytes  # ML-KEM-768 public key (1184 bytes)

    def to_bytes(self) -> bytes:
        return _lp(self.x25519) + _lp(self.mlkem)

    @classmethod
    def from_bytes(cls, data: bytes) -> "HybridKEMPublicKey":
        x, off = _read_lp(data, 0)
        m, _ = _read_lp(data, off)
        return cls(x25519=x, mlkem=m)


class HybridKEMKeyPair:
    """Long-term hybrid KEM keypair held by the switch (the decapsulator)."""

    def __init__(self) -> None:
        self._x_priv = X25519PrivateKey.generate()
        kem = oqs.KeyEncapsulation(KEM_ALG)
        try:
            self._mlkem_pub = kem.generate_keypair()
            self._mlkem_secret = kem.export_secret_key()
        finally:
            kem.free()

    @property
    def public_key(self) -> HybridKEMPublicKey:
        return HybridKEMPublicKey(
            x25519=self._x_priv.public_key().public_bytes_raw(),
            mlkem=self._mlkem_pub,
        )

    def decapsulate(self, encapsulation: bytes, transcript: bytes = b"") -> bytes:
        eph_x, off = _read_lp(encapsulation, 0)
        ct, _ = _read_lp(encapsulation, off)
        ss_classical = self._x_priv.exchange(X25519PublicKey.from_public_bytes(eph_x))
        kem = oqs.KeyEncapsulation(KEM_ALG, secret_key=self._mlkem_secret)
        try:
            ss_pq = kem.decap_secret(ct)
        finally:
            kem.free()
        return hybrid_combine(ss_classical, ss_pq, transcript)


def hybrid_encapsulate(
    peer_pub: HybridKEMPublicKey, transcript: bytes = b""
) -> tuple[bytes, bytes]:
    """Encapsulate to a peer's static hybrid public key.

    Returns (encapsulation_bytes, derived_key). The encapsulation carries an
    ephemeral X25519 public key and the ML-KEM ciphertext.
    """
    eph = X25519PrivateKey.generate()
    ss_classical = eph.exchange(X25519PublicKey.from_public_bytes(peer_pub.x25519))
    kem = oqs.KeyEncapsulation(KEM_ALG)
    try:
        ct, ss_pq = kem.encap_secret(peer_pub.mlkem)
    finally:
        kem.free()
    key = hybrid_combine(ss_classical, ss_pq, transcript)
    encapsulation = _lp(eph.public_key().public_bytes_raw()) + _lp(ct)
    return encapsulation, key


# --------------------------------------------------------------------------- #
# Composite signatures (ECDSA-P256 + ML-DSA-65).
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class CompositePublicKey:
    ecdsa: bytes  # SEC1 compressed point (33 bytes)
    mldsa: bytes  # ML-DSA-65 public key (1952 bytes)

    def to_bytes(self) -> bytes:
        return _lp(self.ecdsa) + _lp(self.mldsa)

    @classmethod
    def from_bytes(cls, data: bytes) -> "CompositePublicKey":
        e, off = _read_lp(data, 0)
        m, _ = _read_lp(data, off)
        return cls(ecdsa=e, mldsa=m)


class CompositeKeyPair:
    """Composite signing keypair for devices, the switch, and banks."""

    def __init__(self) -> None:
        self._ec_priv = ec.generate_private_key(ec.SECP256R1())
        sig = oqs.Signature(SIG_ALG)
        try:
            self._mldsa_pub = sig.generate_keypair()
            self._mldsa_secret = sig.export_secret_key()
        finally:
            sig.free()

    @property
    def public_key(self) -> CompositePublicKey:
        ec_pub = self._ec_priv.public_key().public_bytes(
            Encoding.X962, PublicFormat.CompressedPoint
        )
        return CompositePublicKey(ecdsa=ec_pub, mldsa=self._mldsa_pub)

    def sign(self, message: bytes) -> bytes:
        ec_sig = self._ec_priv.sign(message, ec.ECDSA(hashes.SHA256()))
        sig = oqs.Signature(SIG_ALG, secret_key=self._mldsa_secret)
        try:
            pq_sig = sig.sign(message)
        finally:
            sig.free()
        return _lp(ec_sig) + _lp(pq_sig)


def composite_verify(
    pub: CompositePublicKey,
    message: bytes,
    signature: bytes,
    require_pq: bool = True,
) -> bool:
    """Verify a composite signature.

    require_pq=True  -> PQ-aware verifier: BOTH halves must validate.
    require_pq=False -> legacy verifier: only the classical half is checked
                        (models a not-yet-upgraded node during migration).
    """
    ec_sig, off = _read_lp(signature, 0)
    pq_sig, _ = _read_lp(signature, off)

    ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub.ecdsa)
    try:
        ec_pub.verify(ec_sig, message, ec.ECDSA(hashes.SHA256()))
        ec_ok = True
    except InvalidSignature:
        ec_ok = False

    if not require_pq:
        return ec_ok

    verifier = oqs.Signature(SIG_ALG)
    try:
        pq_ok = bool(verifier.verify(message, pq_sig, pub.mldsa))
    finally:
        verifier.free()
    return ec_ok and pq_ok


# --------------------------------------------------------------------------- #
# Credential (MPIN) block wrapping: hybrid KEM -> AES-256-GCM.
# --------------------------------------------------------------------------- #


def wrap_credential(
    peer_pub: HybridKEMPublicKey,
    plaintext: bytes,
    aad: bytes = b"",
    transcript: bytes = b"",
) -> bytes:
    encapsulation, key = hybrid_encapsulate(peer_pub, transcript)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return _lp(encapsulation) + _lp(nonce) + _lp(ct)


def unwrap_credential(
    kem_kp: HybridKEMKeyPair,
    wrapped: bytes,
    aad: bytes = b"",
    transcript: bytes = b"",
) -> bytes:
    encapsulation, off = _read_lp(wrapped, 0)
    nonce, off = _read_lp(wrapped, off)
    ct, _ = _read_lp(wrapped, off)
    key = kem_kp.decapsulate(encapsulation, transcript)
    return AESGCM(key).decrypt(nonce, ct, aad)

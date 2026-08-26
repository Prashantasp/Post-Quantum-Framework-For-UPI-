"""Pluggable cryptographic backends.

Three providers, in descending order of preference:

``LibOQSProvider`` (``liboqs``)
    Real, fast ML-KEM / ML-DSA via the liboqs C library, plus X25519 and
    ECDSA-P256 from ``cryptography``. Needs a native build toolchain.

``PurePythonProvider`` (``pure``)
    Real, standards-compliant ML-KEM (FIPS 203) and ML-DSA (FIPS 204) from
    ``kyber-py`` / ``dilithium-py``. Pure Python, so it installs anywhere with
    no compiler, and it produces byte-identical wire values to liboqs and to
    the browser's noble implementation. Roughly an order of magnitude slower
    than liboqs, which is irrelevant for a proof of concept and is why it is
    the portable default.

``SimulatedPQProvider`` (``simulated``)
    **Not post-quantum.** The ML-KEM slot is an X25519 KEM and the ML-DSA slot
    is Ed25519, padded to the right wire sizes. It is genuine asymmetric
    cryptography -- signatures are unforgeable and public keys leak nothing --
    so protocol tests against it are meaningful and fast. It cannot interoperate
    with a real ML-KEM/ML-DSA peer, and selecting it requires an explicit
    opt-in so it can never be reached by accident.

The default mode is ``auto``: liboqs if present, otherwise the pure-Python
implementation. Both are genuinely post-quantum, so falling between them is
safe. Nothing ever falls back to ``simulated`` on its own.

Algorithm names are passed in per call rather than hard-coded, so a CryptoSuite
can select its own parameter set (see ``pqcrypto.CryptoSuite``).
"""

from __future__ import annotations

import hashlib
import os
import struct
from typing import Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# liboqs is imported lazily. Importing it eagerly is expensive -- the package
# tries to download and build the native library when it is missing -- and it
# raises RuntimeError or SystemExit rather than ImportError on failure, so the
# error must be captured rather than allowed to abort process startup.
oqs = None
OQS_IMPORT_ERROR: BaseException | None = None
_OQS_TRIED = False


def _load_oqs():
    global oqs, OQS_IMPORT_ERROR, _OQS_TRIED
    if _OQS_TRIED:
        return oqs
    _OQS_TRIED = True
    try:  # pragma: no cover - depends on local liboqs install
        import oqs as _oqs

        oqs = _oqs
    except BaseException as exc:  # noqa: BLE001 - see above
        oqs = None
        OQS_IMPORT_ERROR = exc
    return oqs


def oqs_available() -> bool:
    return _load_oqs() is not None


# --------------------------------------------------------------------------- #
# Algorithm registry
# --------------------------------------------------------------------------- #

# name -> (public key bytes, ciphertext bytes) for the real algorithm. Used by
# the simulated provider to reproduce realistic wire sizes.
KEM_SIZES = {
    "ML-KEM-768": (1184, 1088),
    "ML-KEM-1024": (1568, 1568),
}

# name -> (public key bytes, signature bytes)
SIG_SIZES = {
    "ML-DSA-65": (1952, 3309),
    "ML-DSA-87": (2592, 4627),
}


class UnsupportedAlgorithm(ValueError):
    """Raised when a suite asks for an algorithm the provider cannot supply."""


# --------------------------------------------------------------------------- #
# Interface
# --------------------------------------------------------------------------- #


class CryptoProvider:
    """Abstract backend. All byte strings are raw wire encodings."""

    name: str = "abstract"
    #: True only when the PQ slots are backed by real post-quantum algorithms.
    is_post_quantum: bool = False

    # -- classical key agreement -- #
    def generate_x25519_keypair(self) -> Tuple[bytes, bytes]:
        raise NotImplementedError

    def x25519_exchange(self, priv: bytes, peer_pub: bytes) -> bytes:
        raise NotImplementedError

    # -- post-quantum KEM -- #
    def generate_kem_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        raise NotImplementedError

    def kem_encapsulate(self, alg: str, peer_pub: bytes) -> Tuple[bytes, bytes]:
        raise NotImplementedError

    def kem_decapsulate(self, alg: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        raise NotImplementedError

    # -- classical signatures -- #
    def generate_ecdsa_keypair(self) -> Tuple[bytes, bytes]:
        raise NotImplementedError

    def ecdsa_sign(self, priv: bytes, message: bytes) -> bytes:
        raise NotImplementedError

    def ecdsa_verify(self, pub: bytes, message: bytes, signature: bytes) -> bool:
        raise NotImplementedError

    # -- post-quantum signatures -- #
    def generate_sig_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        raise NotImplementedError

    def sig_sign(self, alg: str, secret_key: bytes, message: bytes) -> bytes:
        raise NotImplementedError

    def sig_verify(self, alg: str, pub: bytes, message: bytes, signature: bytes) -> bool:
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# Shared classical implementation
# --------------------------------------------------------------------------- #


class _ClassicalMixin:
    """X25519 and ECDSA-P256, identical across both providers."""

    def generate_x25519_keypair(self) -> Tuple[bytes, bytes]:
        priv = x25519.X25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return pub_bytes, priv_bytes

    def x25519_exchange(self, priv: bytes, peer_pub: bytes) -> bytes:
        key = x25519.X25519PrivateKey.from_private_bytes(priv)
        # `exchange` raises on an all-zero (small-subgroup) shared secret.
        return key.exchange(x25519.X25519PublicKey.from_public_bytes(peer_pub))

    def generate_ecdsa_keypair(self) -> Tuple[bytes, bytes]:
        priv = ec.generate_private_key(ec.SECP256R1())
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.CompressedPoint,
        )
        return pub_bytes, priv_bytes

    def ecdsa_sign(self, priv: bytes, message: bytes) -> bytes:
        key = serialization.load_der_private_key(priv, password=None)
        return key.sign(message, ec.ECDSA(hashes.SHA256()))

    def ecdsa_verify(self, pub: bytes, message: bytes, signature: bytes) -> bool:
        try:
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except Exception:
            return False


# --------------------------------------------------------------------------- #
# liboqs
# --------------------------------------------------------------------------- #


class LibOQSProvider(_ClassicalMixin, CryptoProvider):
    name = "liboqs"
    is_post_quantum = True

    def __init__(self) -> None:
        if not oqs_available():
            raise RuntimeError(
                "liboqs-python is unavailable "
                f"({type(OQS_IMPORT_ERROR).__name__}: {OQS_IMPORT_ERROR}). "
                "Install liboqs, or run with PROVIDER_MODE=simulated and "
                "PQ_UPI_ALLOW_SIMULATED=1 for non-post-quantum protocol testing."
            )

    @staticmethod
    def _check(alg: str, table: dict) -> None:
        if alg not in table:
            raise UnsupportedAlgorithm(f"algorithm not supported by this build: {alg}")

    # liboqs-python has moved the secret key between a constructor argument and
    # an attribute across releases; support both so the provider is not pinned
    # to one point version.
    @staticmethod
    def _kem_with_secret(alg: str, secret_key: bytes):
        try:
            return oqs.KeyEncapsulation(alg, secret_key)
        except TypeError:
            kem = oqs.KeyEncapsulation(alg)
            kem.secret_key = secret_key
            return kem

    @staticmethod
    def _sig_with_secret(alg: str, secret_key: bytes):
        try:
            return oqs.Signature(alg, secret_key)
        except TypeError:
            sig = oqs.Signature(alg)
            sig.secret_key = secret_key
            return sig

    def generate_kem_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        self._check(alg, KEM_SIZES)
        with oqs.KeyEncapsulation(alg) as kem:
            return kem.generate_keypair(), kem.export_secret_key()

    def kem_encapsulate(self, alg: str, peer_pub: bytes) -> Tuple[bytes, bytes]:
        self._check(alg, KEM_SIZES)
        with oqs.KeyEncapsulation(alg) as kem:
            ciphertext, shared_secret = kem.encap_secret(peer_pub)
            return ciphertext, shared_secret

    def kem_decapsulate(self, alg: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        self._check(alg, KEM_SIZES)
        with self._kem_with_secret(alg, secret_key) as kem:
            return kem.decap_secret(ciphertext)

    def generate_sig_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        self._check(alg, SIG_SIZES)
        with oqs.Signature(alg) as sig:
            return sig.generate_keypair(), sig.export_secret_key()

    def sig_sign(self, alg: str, secret_key: bytes, message: bytes) -> bytes:
        self._check(alg, SIG_SIZES)
        with self._sig_with_secret(alg, secret_key) as sig:
            return sig.sign(message)

    def sig_verify(self, alg: str, pub: bytes, message: bytes, signature: bytes) -> bool:
        self._check(alg, SIG_SIZES)
        try:
            with oqs.Signature(alg) as sig:
                return bool(sig.verify(message, signature, pub))
        except Exception:
            return False


# --------------------------------------------------------------------------- #
# Pure-Python ML-KEM / ML-DSA
# --------------------------------------------------------------------------- #


def _load_pure():
    """Import the pure-Python FIPS 203/204 implementations, if installed."""
    try:
        from dilithium_py.ml_dsa import ML_DSA_65, ML_DSA_87
        from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024
    except ImportError as exc:  # pragma: no cover - depends on install
        return None, exc
    return (
        {"ML-KEM-768": ML_KEM_768, "ML-KEM-1024": ML_KEM_1024},
        {"ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87},
    ), None


class PurePythonProvider(_ClassicalMixin, CryptoProvider):
    """Real ML-KEM / ML-DSA with no native dependencies."""

    name = "pure-python"
    is_post_quantum = True

    def __init__(self) -> None:
        loaded, error = _load_pure()
        if loaded is None:
            raise RuntimeError(
                f"kyber-py / dilithium-py are not installed ({error}). "
                "Run: pip install kyber-py dilithium-py"
            )
        self._kems, self._sigs = loaded

    def _kem(self, alg: str):
        try:
            return self._kems[alg]
        except KeyError:
            raise UnsupportedAlgorithm(alg) from None

    def _sig(self, alg: str):
        try:
            return self._sigs[alg]
        except KeyError:
            raise UnsupportedAlgorithm(alg) from None

    def generate_kem_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        ek, dk = self._kem(alg).keygen()
        return ek, dk

    def kem_encapsulate(self, alg: str, peer_pub: bytes) -> Tuple[bytes, bytes]:
        # kyber-py returns (shared_secret, ciphertext); the interface here is
        # (ciphertext, shared_secret).
        shared_secret, ciphertext = self._kem(alg).encaps(peer_pub)
        return ciphertext, shared_secret

    def kem_decapsulate(self, alg: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        return self._kem(alg).decaps(secret_key, ciphertext)

    def generate_sig_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        pk, sk = self._sig(alg).keygen()
        return pk, sk

    def sig_sign(self, alg: str, secret_key: bytes, message: bytes) -> bytes:
        return self._sig(alg).sign(secret_key, message)

    def sig_verify(self, alg: str, pub: bytes, message: bytes, signature: bytes) -> bool:
        try:
            return bool(self._sig(alg).verify(pub, message, signature))
        except Exception:
            return False


def pure_available() -> bool:
    loaded, _ = _load_pure()
    return loaded is not None


# --------------------------------------------------------------------------- #
# Simulated (non-post-quantum) provider
# --------------------------------------------------------------------------- #


def _pad_to(payload: bytes, target: int) -> bytes:
    """Length-prefix ``payload`` and zero-pad the result to ``target`` bytes."""
    framed = struct.pack(">I", len(payload)) + payload
    if len(framed) > target:
        raise ValueError("payload exceeds the simulated wire size")
    return framed + b"\x00" * (target - len(framed))


def _unpad(blob: bytes) -> bytes:
    if len(blob) < 4:
        raise ValueError("truncated simulated payload")
    (n,) = struct.unpack_from(">I", blob, 0)
    if 4 + n > len(blob):
        raise ValueError("truncated simulated payload")
    return blob[4 : 4 + n]


class SimulatedPQProvider(_ClassicalMixin, CryptoProvider):
    """Real asymmetric crypto standing in for ML-KEM / ML-DSA. NOT quantum safe."""

    name = "simulated"
    is_post_quantum = False

    def generate_kem_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        if alg not in KEM_SIZES:
            raise UnsupportedAlgorithm(alg)
        pub_len, _ = KEM_SIZES[alg]
        pub, priv = self.generate_x25519_keypair()
        return _pad_to(pub, pub_len), priv

    def kem_encapsulate(self, alg: str, peer_pub: bytes) -> Tuple[bytes, bytes]:
        if alg not in KEM_SIZES:
            raise UnsupportedAlgorithm(alg)
        _, ct_len = KEM_SIZES[alg]
        eph_pub, eph_priv = self.generate_x25519_keypair()
        raw = self.x25519_exchange(eph_priv, _unpad(peer_pub))
        shared = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"", info=b"simulated-kem"
        ).derive(raw)
        return _pad_to(eph_pub, ct_len), shared

    def kem_decapsulate(self, alg: str, secret_key: bytes, ciphertext: bytes) -> bytes:
        if alg not in KEM_SIZES:
            raise UnsupportedAlgorithm(alg)
        raw = self.x25519_exchange(secret_key, _unpad(ciphertext))
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"", info=b"simulated-kem"
        ).derive(raw)

    def generate_sig_keypair(self, alg: str) -> Tuple[bytes, bytes]:
        if alg not in SIG_SIZES:
            raise UnsupportedAlgorithm(alg)
        pub_len, _ = SIG_SIZES[alg]
        priv = ed25519.Ed25519PrivateKey.generate()
        priv_bytes = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return _pad_to(pub_bytes, pub_len), priv_bytes

    def sig_sign(self, alg: str, secret_key: bytes, message: bytes) -> bytes:
        if alg not in SIG_SIZES:
            raise UnsupportedAlgorithm(alg)
        _, sig_len = SIG_SIZES[alg]
        key = ed25519.Ed25519PrivateKey.from_private_bytes(secret_key)
        return _pad_to(key.sign(message), sig_len)

    def sig_verify(self, alg: str, pub: bytes, message: bytes, signature: bytes) -> bool:
        if alg not in SIG_SIZES:
            raise UnsupportedAlgorithm(alg)
        try:
            key = ed25519.Ed25519PublicKey.from_public_bytes(_unpad(pub))
            key.verify(_unpad(signature), message)
            return True
        except Exception:
            return False


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #


VALID_MODES = ("auto", "liboqs", "pure", "simulated")


def build_provider(mode: str, allow_simulated: bool) -> CryptoProvider:
    """Instantiate a provider, refusing unsafe fallbacks.

    ``auto`` prefers liboqs and falls back to the pure-Python implementation.
    Both are genuinely post-quantum and produce identical wire values, so that
    fallback changes performance and nothing else.

    The simulated provider is never selected implicitly: an operator must name
    it *and* set the opt-in flag. There is no path by which a missing library
    silently downgrades the deployment to non-post-quantum cryptography.
    """
    if mode in ("simulated", "mock"):
        if not allow_simulated:
            raise RuntimeError(
                "PROVIDER_MODE=simulated requires PQ_UPI_ALLOW_SIMULATED=1. "
                "The simulated provider is NOT post-quantum and must never be "
                "enabled by accident."
            )
        return SimulatedPQProvider()

    if mode == "liboqs":
        return LibOQSProvider()

    if mode == "pure":
        return PurePythonProvider()

    if mode == "auto":
        # Pure-Python first: it is side-effect free, whereas importing
        # liboqs-python without the native library triggers a git clone and an
        # in-place build of liboqs, which is a surprising thing for a service
        # to do at start-up. Ask for liboqs explicitly when you want its speed.
        if pure_available():
            return PurePythonProvider()
        if oqs_available():
            return LibOQSProvider()
        raise RuntimeError(
            "no post-quantum provider is available. Run "
            "`pip install kyber-py dilithium-py`, or install liboqs-python. "
            "Refusing to fall back to non-post-quantum cryptography."
        )

    raise RuntimeError(f"unknown PROVIDER_MODE: {mode!r} (expected one of {VALID_MODES})")


def key_fingerprint(*parts: bytes) -> str:
    """Short, stable, human-comparable fingerprint of a public key."""
    h = hashlib.sha256()
    for p in parts:
        h.update(struct.pack(">I", len(p)))
        h.update(p)
    digest = h.hexdigest()
    return ":".join(digest[i : i + 4] for i in range(0, 16, 4))

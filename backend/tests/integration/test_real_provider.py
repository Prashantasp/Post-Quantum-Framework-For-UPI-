"""Transaction correctness under the *real* post-quantum provider.

The protocol tests elsewhere run against the fast simulated provider (real
asymmetric crypto, but not post-quantum). This module repeats the load-bearing
correctness checks against the genuine pure-Python ML-KEM / ML-DSA provider,
across every fair-comparison configuration, so the classical, PQC-only and
hybrid suites are each exercised end to end with FIPS 203/204 cryptography.

If the real provider is unavailable the whole module is *skipped*, never
silently downgraded to simulated cryptography.

Synthetic accounts and credentials only. Nothing here logs private keys, shared
secrets or decrypted credentials.
"""

from __future__ import annotations

import os

import pytest

import config
import pqcrypto as pq
from crypto_provider import oqs_available, pure_available
from harness import Network
from messages import b64d, b64e

# Which real provider to exercise. Defaults to pure-Python; set
# PQ_TEST_REAL_PROVIDER=liboqs to run the same correctness suite natively (e.g.
# in the WSL native environment). Never simulated.
_REAL_PROVIDER = os.environ.get("PQ_TEST_REAL_PROVIDER", "pure")
_EXPECTED_NAME = {"pure": "pure-python", "liboqs": "liboqs"}[_REAL_PROVIDER]
_AVAILABLE = {"pure": pure_available, "liboqs": oqs_available}[_REAL_PROVIDER]()

pytestmark = pytest.mark.skipif(
    not _AVAILABLE,
    reason=f"real provider {_REAL_PROVIDER!r} not available",
)

ALL_SUITES = list(pq.COMPARISON_SUITE_IDS)
HYBRID_SUITES = ["PQ-UPI-HYBRID-01", "PQ-UPI-HYBRID-02"]

PAYER = "alice@psp"
PAYEE = "bob@psp"


@pytest.fixture
def real_net(monkeypatch):
    """Factory for a fresh switch + two banks on the real (pure) provider."""

    def build(suite_id: str, opening_balance: int = 10_000_000) -> Network:
        monkeypatch.setattr(config, "PROVIDER_MODE", _REAL_PROVIDER)
        monkeypatch.setenv("SWITCH_SUITE", suite_id)
        monkeypatch.setenv("BANK_SUITE", suite_id)
        net = Network(opening_balance=opening_balance)
        # Guard against an accidental fall-through to the simulated provider.
        assert net.provider.name == _EXPECTED_NAME
        assert net.provider.is_post_quantum
        assert net.suite.suite_id == suite_id
        return net

    return build


def _flip_first_byte(b: bytes) -> bytes:
    if not b:
        return b
    ba = bytearray(b)
    ba[0] ^= 0x01
    return bytes(ba)


def _corrupt_signature_half(sig_b64: str, half: str) -> str:
    """Return a composite signature with exactly one family's half corrupted."""
    ec_sig, pq_sig = pq._parse_exact(b64d(sig_b64), 2)
    if half == "classical":
        ec_sig = _flip_first_byte(ec_sig)
    else:
        pq_sig = _flip_first_byte(pq_sig)
    return b64e(pq._lp(ec_sig) + pq._lp(pq_sig))


# --------------------------------------------------------------------------- #
# Happy path across every configuration
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_payment_settles_and_moves_exactly_once(real_net, suite_id):
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)
    payee_before = net.balance(net.beneficiary, PAYEE)

    r = net.pay(device, device_id, PAYER, PAYEE, 50_000)
    body = r.json()

    assert r.status_code == 200, r.text
    assert body["status"] == "SUCCESS"
    assert body["suite_id"] == suite_id
    assert body["remitter_ack"]["status"] == "OK"
    assert body["beneficiary_ack"]["status"] == "OK"
    assert body["reversed"] is False

    # Ledger invariant: one debit on the remitter, one credit on the beneficiary.
    assert net.balance(net.remitter, PAYER) == payer_before - 50_000
    assert net.balance(net.beneficiary, PAYEE) == payee_before + 50_000

    # Health reflects the real post-quantum posture for this suite.
    suite = pq.get_suite(suite_id)
    health = net.client.get("/switch/health").json()
    assert health["post_quantum"] is bool(suite.pq)
    assert health["provider"] == _EXPECTED_NAME


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_exact_retry_does_not_duplicate_the_transfer(real_net, suite_id):
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    req = net.pay_request(device, device_id, PAYER, PAYEE, 10_000)
    first = net.client.post("/pay", json=req.model_dump())
    assert first.status_code == 200 and first.json()["status"] == "SUCCESS"

    # Byte-identical retry (client re-sends because it never saw the response).
    second = net.client.post("/pay", json=req.model_dump())
    assert second.status_code == 409  # replayed txn_id, blocked at the switch

    # The money moved exactly once despite two submissions.
    assert net.balance(net.remitter, PAYER) == payer_before - 10_000


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_reused_txn_id_with_different_details_is_rejected(real_net, suite_id):
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)

    first = net.pay_request(device, device_id, PAYER, PAYEE, 10_000)
    assert net.client.post("/pay", json=first.model_dump()).json()["status"] == "SUCCESS"
    payer_after_first = net.balance(net.remitter, PAYER)

    # Same txn_id, genuinely re-signed, but a different amount: must not settle.
    second = net.pay_request(device, device_id, PAYER, PAYEE, 99_000, txn_id=first.txn_id)
    r = net.client.post("/pay", json=second.model_dump())
    assert r.status_code == 409
    assert net.balance(net.remitter, PAYER) == payer_after_first  # unchanged


# --------------------------------------------------------------------------- #
# Tampering is rejected and never debits the payer
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_tampered_amount_is_rejected_without_debit(real_net, suite_id):
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    req = net.pay_request(device, device_id, PAYER, PAYEE, 10_000)
    tampered = req.model_copy(update={"amount_paise": 20_000})
    body = net.client.post("/pay", json=tampered.model_dump()).json()

    assert body["status"] == "FAILED"
    assert net.balance(net.remitter, PAYER) == payer_before  # authentication failed -> no debit


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_tampered_recipient_is_rejected_without_debit(real_net, suite_id):
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    req = net.pay_request(device, device_id, PAYER, PAYEE, 10_000)
    tampered = req.model_copy(update={"payee_vpa": "carol@psp"})
    body = net.client.post("/pay", json=tampered.model_dump()).json()

    assert body["status"] == "FAILED"
    assert net.balance(net.remitter, PAYER) == payer_before


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_tampered_credential_is_rejected_without_debit(real_net, suite_id):
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    req = net.pay_request(device, device_id, PAYER, PAYEE, 10_000)
    # Corrupt the AEAD ciphertext/tag while leaving the signed transcript intact,
    # so the signature still verifies but the credential unwrap must fail.
    wrapped = bytearray(b64d(req.wrapped_credential))
    wrapped[-1] ^= 0x01
    tampered = req.model_copy(update={"wrapped_credential": b64e(bytes(wrapped))})
    body = net.client.post("/pay", json=tampered.model_dump()).json()

    assert body["status"] == "FAILED"
    assert "credential" in body["reason"].lower()
    assert net.balance(net.remitter, PAYER) == payer_before


@pytest.mark.parametrize("suite_id", HYBRID_SUITES)
@pytest.mark.parametrize("half", ["classical", "pq"])
def test_either_invalid_hybrid_signature_half_is_rejected(real_net, suite_id, half):
    """In hybrid mode both signatures must verify; corrupting one half fails."""
    net = real_net(suite_id)
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    req = net.pay_request(device, device_id, PAYER, PAYEE, 10_000)
    tampered = req.model_copy(
        update={"device_signature": _corrupt_signature_half(req.device_signature, half)}
    )
    body = net.client.post("/pay", json=tampered.model_dump()).json()

    assert body["status"] == "FAILED"
    assert net.balance(net.remitter, PAYER) == payer_before


# --------------------------------------------------------------------------- #
# Suite / device authorisation
# --------------------------------------------------------------------------- #


def test_suite_substitution_is_rejected(real_net):
    """A device bound to one suite cannot pay while claiming another."""
    net = real_net("PQ-UPI-HYBRID-01")
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    # Sign and wrap correctly under the bound suite, then relabel the suite on
    # the wire -- the pinned suite must win over whatever the request claims.
    payload = net.pay_request(device, device_id, PAYER, PAYEE, 10_000).model_dump()
    payload["suite_id"] = "PQ-UPI-HYBRID-02"
    body = net.client.post("/pay", json=payload).json()

    assert body["status"] == "FAILED"
    assert "suite" in body["reason"].lower()
    assert net.balance(net.remitter, PAYER) == payer_before


@pytest.mark.parametrize("suite_id", ALL_SUITES)
def test_unregistered_device_is_rejected(real_net, suite_id):
    net = real_net(suite_id)
    # Build a device but never bind it.
    device = net.new_device()
    r = net.pay(device, "dev-never-bound", PAYER, PAYEE, 10_000)
    assert r.status_code == 404


# --------------------------------------------------------------------------- #
# Bank failure and reversal recovery semantics
# --------------------------------------------------------------------------- #


def test_unreachable_credit_leg_reverses_the_debit(real_net):
    net = real_net("PQ-UPI-HYBRID-01")
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    net.drop_leg = "beneficiary"  # simulate a partition on the credit leg
    body = net.pay(device, device_id, PAYER, PAYEE, 10_000).json()

    assert body["status"] == "FAILED"
    assert body["reversed"] is True
    # The payer is made whole: debit applied then compensated.
    assert net.balance(net.remitter, PAYER) == payer_before


def test_declined_credit_leg_reverses_the_debit(real_net):
    net = real_net("PQ-UPI-HYBRID-01")
    device, device_id = net.enrolled_device(PAYER)
    payer_before = net.balance(net.remitter, PAYER)

    # Pay to a VPA the beneficiary bank has no account for: the credit is
    # declined and the debit must be reversed.
    body = net.pay(device, device_id, PAYER, "zoe@psp", 10_000).json()

    assert body["status"] == "FAILED"
    assert body["reversed"] is True
    assert net.balance(net.remitter, PAYER) == payer_before

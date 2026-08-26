"""Malformed input must produce a 4xx, never a 5xx, and never unbounded state."""

from __future__ import annotations

import config
from store import ReplayGuard


def test_unknown_suite_is_a_client_error_not_a_crash(net):
    """Baseline bug: an unknown suite_id raised an uncaught ValueError -> 500."""
    device, device_id = net.enrolled_device("alice@psp")
    body = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100).model_dump()
    body["suite_id"] = "EVIL-SUITE"

    r = net.client.post("/pay", json=body)

    assert 400 <= r.status_code < 500


def test_unknown_suite_at_the_bank_is_a_client_error(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 100)

    body = dict(net.last_instruction("remitter"), suite_id="EVIL-SUITE")
    r = net.remitter_client.post("/process", json=body)

    assert 400 <= r.status_code < 500


def test_malformed_public_key_is_a_client_error(net):
    from messages import b64e

    body = {
        "suite_id": net.suite.suite_id,
        "device_id": "dev-bad",
        "vpa": "alice@psp",
        "device_verify_public": b64e(b"\xff\xff\xff\xff"),
        "wrapped_token": b64e(b"x"),
        "device_signature": b64e(b"x"),
        "caps": {"classical": True, "hybrid_kem": True, "composite_sig": True},
    }
    r = net.client.post("/bind", json=body)

    assert 400 <= r.status_code < 500


def test_oversized_amount_is_rejected_by_validation(net):
    device, device_id = net.enrolled_device("alice@psp")
    body = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100).model_dump()
    body["amount_paise"] = config.MAX_AMOUNT_PAISE * 100

    r = net.client.post("/pay", json=body)

    assert r.status_code == 422


def test_negative_amount_is_rejected_by_validation(net):
    """Baseline bug: a negative amount inverted the ledger arithmetic."""
    device, device_id = net.enrolled_device("alice@psp")
    body = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100).model_dump()
    body["amount_paise"] = -500_000

    r = net.client.post("/pay", json=body)

    assert r.status_code == 422
    assert net.balance(net.remitter, "alice@psp") == 10_000_000


def test_negative_amount_cannot_reach_the_ledger(net):
    """Defence in depth: even bypassing the API, the ledger refuses it."""
    import pytest

    with pytest.raises(ValueError):
        net.remitter.LEDGER.debit("alice@psp", -100, "txn-x")
    with pytest.raises(ValueError):
        net.remitter.LEDGER.credit("alice@psp", 0, "txn-x")


def test_unknown_device_is_a_404(net):
    device = net.new_device()
    body = net.pay_request(device, "dev-never-bound", "alice@psp", "bob@psp", 100).model_dump()

    r = net.client.post("/pay", json=body)

    assert r.status_code == 404


def test_replay_guard_is_bounded():
    guard = ReplayGuard(ttl_seconds=3600, capacity=100)
    for i in range(1_000):
        guard.reserve(f"txn-{i}")

    assert len(guard) <= 100


def test_replay_guard_reserves_exactly_once():
    guard = ReplayGuard()

    assert guard.reserve("a") is True
    assert guard.reserve("a") is False
    assert guard.seen("a") is True


def test_simulated_provider_requires_explicit_optin():
    import pytest

    from crypto_provider import build_provider

    with pytest.raises(RuntimeError, match="PQ_UPI_ALLOW_SIMULATED"):
        build_provider("simulated", allow_simulated=False)


def test_unknown_provider_mode_is_rejected():
    import pytest

    from crypto_provider import build_provider

    with pytest.raises(RuntimeError, match="unknown PROVIDER_MODE"):
        build_provider("please-just-work", allow_simulated=True)


def test_simulated_provider_does_not_leak_private_keys(provider, suite):
    """Baseline bug: mock public keys literally contained the private key."""
    import pqcrypto as pq

    kp = pq.CompositeKeyPair(provider, suite)
    public = kp.public_key.to_bytes()

    assert kp._ec_priv not in public
    assert kp._pq_secret not in public

    # And a signature does not carry the key that produced it.
    sig = kp.sign(suite, "D", b"m")
    assert kp._pq_secret not in sig
    assert kp._ec_priv not in sig

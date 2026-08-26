"""Replay, freshness, tampering and settlement-integrity defences."""

from __future__ import annotations

import config
from messages import b64e


def test_payment_replay_is_refused(net):
    device, device_id = net.enrolled_device("alice@psp")
    req = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100_000)

    first = net.client.post("/pay", json=req.model_dump())
    second = net.client.post("/pay", json=req.model_dump())

    assert first.json()["status"] == "SUCCESS"
    assert second.status_code == 409
    assert net.balance(net.remitter, "alice@psp") == 10_000_000 - 100_000


def test_unsigned_request_cannot_burn_a_victims_txn_id(net):
    """Baseline bug: txn_id was consumed before the signature was checked."""
    device, device_id = net.enrolled_device("alice@psp")
    real = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100, txn_id="txn-target")

    forged = real.model_dump()
    forged["device_signature"] = b64e(b"garbage-signature")
    blocked = net.client.post("/pay", json=forged)

    assert blocked.json()["status"] == "FAILED"

    # The victim's own transaction still goes through.
    r = net.client.post("/pay", json=real.model_dump())
    assert r.json()["status"] == "SUCCESS"


def test_stale_timestamp_is_refused(net):
    device, device_id = net.enrolled_device("alice@psp")
    stale = net.now(offset_seconds=-(config.REPLAY_WINDOW_SECONDS + 60))

    r = net.pay(device, device_id, "alice@psp", "bob@psp", 100, ts=stale)

    assert r.status_code == 400
    assert "window" in r.json()["detail"]
    assert "freshness.reject" in net.stages()


def test_future_timestamp_is_refused(net):
    device, device_id = net.enrolled_device("alice@psp")
    future = net.now(offset_seconds=config.REPLAY_WINDOW_SECONDS + 60)

    r = net.pay(device, device_id, "alice@psp", "bob@psp", 100, ts=future)

    assert r.status_code == 400


def test_tampering_with_the_amount_invalidates_the_signature(net):
    device, device_id = net.enrolled_device("alice@psp")
    req = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100)

    tampered = req.model_dump()
    tampered["amount_paise"] = 1_000_000
    r = net.client.post("/pay", json=tampered)

    assert r.json()["status"] == "FAILED"
    assert "bad device signature" in r.json()["reason"]
    assert net.balance(net.remitter, "alice@psp") == 10_000_000


def test_tampering_with_the_payee_invalidates_the_signature(net):
    device, device_id = net.enrolled_device("alice@psp")
    req = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100)

    tampered = req.model_dump()
    tampered["payee_vpa"] = "attacker@psp"
    r = net.client.post("/pay", json=tampered)

    assert r.json()["status"] == "FAILED"


def test_wrapped_credential_cannot_be_lifted_into_another_payment(net):
    """The MPIN block is AEAD-bound to its own transcript."""
    device, device_id = net.enrolled_device("alice@psp")
    first = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100)
    second = net.pay_request(device, device_id, "alice@psp", "bob@psp", 200)

    spliced = second.model_dump()
    spliced["wrapped_credential"] = first.wrapped_credential
    r = net.client.post("/pay", json=spliced)

    assert r.json()["status"] == "FAILED"
    assert "unwrap failed" in r.json()["reason"]


def test_bank_replay_moves_money_only_once(net):
    """Baseline bug: the bank had no replay protection at all."""
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 500_000)

    # Replay the exact, genuinely signed instruction straight at the bank.
    captured = net.last_instruction("remitter")
    for _ in range(5):
        r = net.remitter_client.post("/process", json=captured)
        assert r.status_code == 200
        # Idempotent: the caller gets the same answer, the balance does not move.
        assert r.json()["status"] == "OK"

    assert net.balance(net.remitter, "alice@psp") == 10_000_000 - 500_000


def test_bank_refuses_the_same_txn_id_with_different_terms(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 500_000)

    tampered = dict(net.last_instruction("remitter"), amount_paise=999_999)
    r = net.remitter_client.post("/process", json=tampered)

    assert r.json()["status"] == "DECLINED"
    assert net.balance(net.remitter, "alice@psp") == 10_000_000 - 500_000


def test_bank_rejects_a_forged_switch_signature(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 100)

    forged = dict(net.last_instruction("remitter"))
    forged["txn_id"] = "txn-forged"
    r = net.remitter_client.post("/process", json=forged)

    assert r.json()["status"] == "DECLINED"
    assert "switch signature invalid" in r.json()["reason"]


def test_bank_declines_an_instruction_for_the_other_role(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 100)

    debit = net.last_instruction("remitter")
    r = net.beneficiary_client.post("/process", json=debit)

    assert r.json()["status"] == "DECLINED"
    assert "role" in r.json()["reason"]


def test_bank_declines_unknown_accounts(net):
    """Baseline bug: a defaultdict handed every unknown VPA a funded account."""
    device, device_id = net.enrolled_device("alice@psp")

    r = net.pay(device, device_id, "alice@psp", "nobody@psp", 100)

    assert r.json()["status"] == "FAILED"
    assert not net.beneficiary.LEDGER.exists("nobody@psp")


def test_insufficient_funds_is_declined(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.remitter.LEDGER._balances["alice@psp"] = 500

    r = net.pay(device, device_id, "alice@psp", "bob@psp", 1_000)

    assert r.json()["status"] == "FAILED"
    assert "insufficient funds" in r.json()["reason"]
    assert net.balance(net.remitter, "alice@psp") == 500

"""Settlement atomicity and bank-response integrity."""

from __future__ import annotations

from messages import b64e


def test_failed_credit_leg_reverses_the_debit(net):
    """Baseline bug: a declined credit left the payer debited with no recourse."""
    device, device_id = net.enrolled_device("alice@psp")
    # bob has no account at the beneficiary bank, so the credit leg declines.
    net.beneficiary.LEDGER._balances.pop("bob@psp")
    opening = net.balance(net.remitter, "alice@psp")

    r = net.pay(device, device_id, "alice@psp", "bob@psp", 250_000)
    body = r.json()

    assert body["status"] == "FAILED"
    assert body["reversed"] is True
    assert net.balance(net.remitter, "alice@psp") == opening
    assert "bank.reversed" in net.stages()


def test_unreachable_credit_leg_reverses_the_debit(net):
    """A partition after the debit must still leave the payer whole."""
    device, device_id = net.enrolled_device("alice@psp")
    opening = net.balance(net.remitter, "alice@psp")
    net.drop_leg = "beneficiary"

    r = net.pay(device, device_id, "alice@psp", "bob@psp", 300_000)
    body = r.json()

    assert body["status"] == "FAILED"
    assert body["reversed"] is True
    assert net.balance(net.remitter, "alice@psp") == opening


def test_reversal_is_idempotent(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.beneficiary.LEDGER._balances.pop("bob@psp")
    opening = net.balance(net.remitter, "alice@psp")

    net.pay(device, device_id, "alice@psp", "bob@psp", 250_000)
    reversal = next(body for path, body in reversed(net.sent) if path == "/reverse")

    for _ in range(3):
        r = net.remitter_client.post("/reverse", json=reversal)
        assert r.status_code == 200

    assert net.balance(net.remitter, "alice@psp") == opening


def test_unsigned_reversal_is_refused(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 100_000)
    debit = net.last_instruction("remitter")

    forged = {
        "version": debit["version"],
        "suite_id": debit["suite_id"],
        "txn_id": debit["txn_id"],
        "role": "remitter",
        "vpa": debit["vpa"],
        "amount_paise": debit["amount_paise"],
        "ts": debit["ts"],
        "switch_signature": b64e(b"not-a-signature"),
    }
    r = net.remitter_client.post("/reverse", json=forged)

    assert r.status_code == 400
    assert net.balance(net.remitter, "alice@psp") == 10_000_000 - 100_000


def test_ack_for_a_different_transaction_is_refused(net):
    """Baseline bug: the ack transcript was rebuilt from the bank's own reply."""
    device, device_id = net.enrolled_device("alice@psp")

    original_post = net.switch.httpx.AsyncClient.post

    async def lying_post(self, url, json=None, **kw):
        response = await original_post(self, url, json=json, **kw)
        if "/process" in url:
            body = response.json()

            class Lying:
                status_code = 200

                @staticmethod
                def json():
                    return {**body, "txn_id": "txn-somebody-elses"}

                @staticmethod
                def raise_for_status():
                    return None

            return Lying()
        return response

    net.switch.httpx.AsyncClient.post = lying_post
    try:
        r = net.pay(device, device_id, "alice@psp", "bob@psp", 100)
    finally:
        net.switch.httpx.AsyncClient.post = original_post

    assert r.status_code == 502
    assert "does not correspond" in r.json()["detail"]


def test_ack_with_a_tampered_status_is_refused(net):
    """A bank cannot flip DECLINED to OK without a valid signature."""
    device, device_id = net.enrolled_device("alice@psp")
    net.remitter.LEDGER._balances["alice@psp"] = 1

    original_post = net.switch.httpx.AsyncClient.post

    async def flipping_post(self, url, json=None, **kw):
        response = await original_post(self, url, json=json, **kw)
        if "/process" in url:
            body = response.json()

            class Flipped:
                status_code = 200

                @staticmethod
                def json():
                    return {**body, "status": "OK", "reason": ""}

                @staticmethod
                def raise_for_status():
                    return None

            return Flipped()
        return response

    net.switch.httpx.AsyncClient.post = flipping_post
    try:
        r = net.pay(device, device_id, "alice@psp", "bob@psp", 100)
    finally:
        net.switch.httpx.AsyncClient.post = original_post

    assert r.status_code == 502
    assert "signature invalid" in r.json()["detail"]

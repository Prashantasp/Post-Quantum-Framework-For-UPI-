"""Authorisation and downgrade defences.

Each test here corresponds to a vulnerability that was present in the baseline
implementation and is now closed.
"""

from __future__ import annotations

import uuid

import config
import pqcrypto as pq
from messages import CapabilityFlags


def test_device_cannot_spend_from_a_vpa_it_is_not_bound_to(net):
    """Baseline bug: payer_vpa was never compared against the bound VPA."""
    device, device_id = net.enrolled_device("alice@psp")

    r = net.pay(device, device_id, "carol@psp", "dave@psp", 99_900)

    assert r.status_code == 200
    assert r.json()["status"] == "FAILED"
    assert "not authorised" in r.json()["reason"]
    assert net.balance(net.remitter, "carol@psp") == 10_000_000
    assert "pay.authz_blocked" in net.stages()


def test_suite_switch_after_binding_is_refused(net):
    """Baseline bug: the suite came from the request, not the binding.

    The device signs correctly under its bound suite but asks the switch to
    interpret the request under a different one. The pinned suite wins.
    """
    device, device_id = net.enrolled_device("alice@psp")
    body = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100).model_dump()
    body["suite_id"] = "PQ-UPI-HYBRID-02"

    r = net.client.post("/pay", json=body)

    assert r.json()["status"] == "FAILED"
    assert "bound device suite" in r.json()["reason"]
    assert "pay.downgrade_blocked" in net.stages()
    assert net.balance(net.remitter, "alice@psp") == 10_000_000


def test_legacy_suite_cannot_be_negotiated_on_the_wire(net):
    """The weak legacy binding format is disabled by policy, not merely unused."""
    device, device_id = net.enrolled_device("alice@psp")
    body = net.pay_request(device, device_id, "alice@psp", "bob@psp", 100).model_dump()
    body["suite_id"] = "LEGACY_POC_V1"

    r = net.client.post("/pay", json=body)

    assert r.status_code == 400
    assert "disabled by policy" in r.json()["detail"]
    assert net.balance(net.remitter, "alice@psp") == 10_000_000


def test_a_device_cannot_bind_under_a_disabled_suite(net):
    device = net.new_device()
    token = net.reg_token("alice@psp")
    legacy = pq.get_suite("LEGACY_POC_V1", allow_disabled=True)

    body = {
        "suite_id": legacy.suite_id,
        "device_id": "dev-legacy",
        "vpa": "alice@psp",
        "device_verify_public": _b64(device.public_key.to_bytes()),
        "wrapped_token": _b64(token),
        "device_signature": _b64(b"x"),
        "caps": {"classical": True, "hybrid_kem": True, "composite_sig": True},
    }
    r = net.client.post("/bind", json=body)

    assert r.status_code == 400
    assert net.switch.DEVICES.get("dev-legacy") is None


def _b64(b: bytes) -> str:
    from messages import b64e

    return b64e(b)


def test_binding_requires_a_switch_issued_token(net):
    """Baseline bug: any blob starting with REG: was accepted."""
    device = net.new_device()

    r = net.bind(device, "dev-forged", "victim@psp", token=b"REG:i-made-this-up")

    assert r.status_code == 400
    assert net.switch.DEVICES.get("dev-forged") is None


def test_registration_token_is_bound_to_one_vpa(net):
    token = net.reg_token("alice@psp")
    device = net.new_device()

    r = net.bind(device, "dev-x", "victim@psp", token=token)

    assert r.status_code == 400
    assert "different vpa" in r.json()["detail"]


def test_registration_token_is_single_use(net):
    token = net.reg_token("alice@psp")

    first = net.bind(net.new_device(), "dev-1", "alice@psp", token=token)
    second = net.bind(net.new_device(), "dev-2", "alice@psp", token=token)

    assert first.status_code == 200
    assert second.status_code == 400
    assert "already used" in second.json()["detail"]


def test_registration_token_expires(net, monkeypatch):
    token = net.reg_token("alice@psp")
    monkeypatch.setattr(config, "REG_TOKEN_TTL_SECONDS", 0)

    import datetime as _dt

    real = _dt.datetime

    class Future(real):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) + _dt.timedelta(seconds=config.REG_TOKEN_TTL_SECONDS + 10_000)

    monkeypatch.setattr(net.switch, "_now", lambda: real.now(_dt.timezone.utc) + _dt.timedelta(hours=1))
    r = net.bind(net.new_device(), "dev-late", "alice@psp", token=token)

    assert r.status_code == 400
    assert "expired" in r.json()["detail"]


def test_device_id_cannot_be_taken_over(net):
    """Baseline bug: re-binding an existing device_id silently replaced its key."""
    victim, device_id = net.enrolled_device("alice@psp")
    attacker = net.new_device()

    r = net.bind(attacker, device_id, "alice@psp")

    assert r.status_code == 409
    assert net.switch.DEVICES.get(device_id).verify_pub == victim.public_key


def test_rebinding_the_same_key_is_idempotent(net):
    device, device_id = net.enrolled_device("alice@psp")

    r = net.bind(device, device_id, "alice@psp")

    assert r.status_code == 200
    assert net.switch.DEVICES.get(device_id).verify_pub == device.public_key


def test_self_payment_is_refused(net):
    device, device_id = net.enrolled_device("alice@psp")

    r = net.pay(device, device_id, "alice@psp", "alice@psp", 100)

    assert r.json()["status"] == "FAILED"
    assert "must differ" in r.json()["reason"]


def test_capability_flags_are_taken_from_the_binding(net):
    """The transcript must use the bound capabilities, not request-supplied ones."""
    caps = CapabilityFlags(classical=True, hybrid_kem=True, composite_sig=True)
    device, device_id = net.enrolled_device("alice@psp")

    # Signing with a different capability set yields a different transcript and
    # therefore a signature the switch will not accept.
    other = CapabilityFlags(classical=False, hybrid_kem=True, composite_sig=True)
    r = net.pay(device, device_id, "alice@psp", "bob@psp", 100, caps=other)

    assert r.json()["status"] == "FAILED"
    assert "bad device signature" in r.json()["reason"]

"""Happy-path settlement across the whole network."""

from __future__ import annotations

import canon
import config
import pqcrypto as pq
from messages import b64d


def test_end_to_end_payment_settles(net):
    device, device_id = net.enrolled_device("alice@psp")
    alice_before = net.balance(net.remitter, "alice@psp")
    bob_before = net.balance(net.beneficiary, "bob@psp")

    r = net.pay(device, device_id, "alice@psp", "bob@psp", 50_000)
    body = r.json()

    assert r.status_code == 200, r.text
    assert body["status"] == "SUCCESS"
    assert body["remitter_ack"]["status"] == "OK"
    assert body["beneficiary_ack"]["status"] == "OK"
    assert body["reversed"] is False
    assert body["suite_id"] == net.suite.suite_id

    assert net.balance(net.remitter, "alice@psp") == alice_before - 50_000
    assert net.balance(net.beneficiary, "bob@psp") == bob_before + 50_000


def test_binding_certificate_verifies_against_the_switch_key(net):
    from messages import CapabilityFlags

    device = net.new_device()
    device_id = "dev-cert"
    r = net.bind(device, device_id, "alice@psp")
    assert r.status_code == 200

    statement = canon.bind_statement(
        net.suite.suite_id, device_id, "alice@psp",
        device.public_key.to_bytes(), CapabilityFlags(),
    )
    assert pq.composite_verify(
        net.provider, net.switch_verify, net.suite, config.DOMAIN_BIND,
        statement, b64d(r.json()["binding_cert"]),
    )


def test_stronger_suite_settles_end_to_end(net):
    """Crypto agility: the same protocol carries a higher parameter set."""
    stronger = pq.get_suite("PQ-UPI-HYBRID-02")
    net.switch.SUITE = stronger
    net.switch.KEM = pq.HybridKEMKeyPair(net.provider, stronger)
    net.switch.SIGNER = pq.CompositeKeyPair(net.provider, stronger)
    for bank in (net.remitter, net.beneficiary):
        bank.SUITE = stronger
        bank.SIGNER = pq.CompositeKeyPair(net.provider, stronger)
        bank._SWITCH_KEY = net.switch.SIGNER.public_key
    net.switch.BANK_KEYS.clear()
    net.suite = stronger
    keys = net.client.get("/switch/keys").json()
    net.switch_kem = pq.HybridKEMPublicKey.from_bytes(b64d(keys["kem_public"]))
    net.switch_verify = pq.CompositePublicKey.from_bytes(b64d(keys["verify_public"]))

    device = pq.CompositeKeyPair(net.provider, stronger)
    assert net.bind(device, "dev-strong", "alice@psp", suite=stronger).status_code == 200

    r = net.pay(device, "dev-strong", "alice@psp", "bob@psp", 1_000, suite=stronger)

    assert r.json()["status"] == "SUCCESS"
    assert r.json()["suite_id"] == "PQ-UPI-HYBRID-02"


def test_event_stream_describes_the_whole_transfer(net):
    """The visualisation is driven by these events, so their shape is a contract."""
    device, device_id = net.enrolled_device("alice@psp")
    req = net.pay_request(device, device_id, "alice@psp", "bob@psp", 12_345)
    net.client.post("/pay", json=req.model_dump())

    stages = net.stages(req.txn_id)

    for expected in (
        "pay.request",
        "pay.verify_signature",
        "pay.unwrap_credential",
        "bank.instruct",
        "bank.ack",
        "pay.settled",
    ):
        assert expected in stages, f"missing {expected} in {stages}"

    events = net.events(req.txn_id)
    assert all({"seq", "at", "actor", "stage", "label", "status"} <= set(e) for e in events)
    assert [e["seq"] for e in events] == sorted(e["seq"] for e in events)

    verify = next(e for e in events if e["stage"] == "pay.verify_signature")
    assert verify["duration_us"] is not None
    assert "ECDSA-P256" in verify["detail"]["algorithms"]


def test_accounts_endpoint_aggregates_both_banks(net):
    device, device_id = net.enrolled_device("alice@psp")
    net.pay(device, device_id, "alice@psp", "bob@psp", 7_500)

    accounts = {a["vpa"]: a["balance_paise"] for a in net.client.get("/accounts").json()}

    assert accounts["alice@psp"] == 10_000_000 - 7_500
    assert "bob@psp" in accounts


def test_health_reports_the_security_posture(net):
    health = net.client.get("/switch/health").json()

    assert health["version"] == config.PROTOCOL_VERSION
    assert health["suite"] == net.suite.suite_id
    assert "post_quantum" in health
    assert health["replay_window_seconds"] == config.REPLAY_WINDOW_SECONDS

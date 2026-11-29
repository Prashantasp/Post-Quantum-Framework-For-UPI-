"""Reused-mode connection lifecycle, exercised through the ASGI lifespan.

The switch owns one outbound bank client for its whole process in `reused` mode,
created at startup and closed at shutdown (`switch._lifespan`). The default test
harness builds a `TestClient` without entering it, so lifespan never runs; here we
use a context-managed `TestClient`, which does run startup/shutdown.

These are client-lifecycle tests (that the app owns, reuses and closes one client
correctly). They are NOT proof of physical TCP reuse — the in-process router has
no sockets. Socket-level reuse is proven separately by
`scripts/diag_connections.py`.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from harness import Network

PAYER, PAYEE = "alice@psp", "bob@psp"


def _build_network(monkeypatch, mode: str) -> Network:
    # The switch reads SWITCH_BANK_CONN_MODE at import, so set it before boot.
    monkeypatch.setenv("SWITCH_BANK_CONN_MODE", mode)
    net = Network(opening_balance=10_000_000)
    assert net.switch.BANK_CONN_MODE == mode
    assert net.switch._SHARED_BANK_CLIENT is None  # lifespan has not run yet
    return net


def _pay(net, client, device, device_id, amount):
    req = net.pay_request(device, device_id, PAYER, PAYEE, amount)
    return client.post("/pay", json=req.model_dump()), req


def test_reused_lifespan_owns_reuses_and_closes_one_client(monkeypatch):
    net = _build_network(monkeypatch, "reused")
    assert net.client.get("/switch/health").json()["bank_conn_mode"] == "reused"

    with TestClient(net.switch.app) as c:           # (1) startup
        net.client = c                              # route harness helpers through the lifespan client
        assert net.switch._SHARED_BANK_CLIENT is not None, "startup must create the reused client"
        shared = net.switch._SHARED_BANK_CLIENT

        device, device_id = net.enrolled_device(PAYER)
        payer0 = net.balance(net.remitter, PAYER)
        payee0 = net.balance(net.beneficiary, PAYEE)

        # (2) multiple payments reuse the one app-owned client (same object).
        for _ in range(3):
            r, _ = _pay(net, c, device, device_id, 1_000)
            assert r.json()["status"] == "SUCCESS", r.text
            assert net.switch._SHARED_BANK_CLIENT is shared, "must not recreate the client per payment"

        # (4) correctness + idempotency: balances reconcile, exact replay refused.
        assert net.balance(net.remitter, PAYER) == payer0 - 3_000
        assert net.balance(net.beneficiary, PAYEE) == payee0 + 3_000
        r, req = _pay(net, c, device, device_id, 1_000)
        assert r.json()["status"] == "SUCCESS"
        assert c.post("/pay", json=req.model_dump()).status_code == 409  # replay

        # (3)+(5) reversal uses the same policy and leaves the client usable.
        payer_before_rev = net.balance(net.remitter, PAYER)
        net.drop_leg = "beneficiary"
        body = c.post("/pay", json=net.pay_request(device, device_id, PAYER, PAYEE, 1_000).model_dump()).json()
        assert body["status"] == "FAILED" and body["reversed"] is True
        assert net.balance(net.remitter, PAYER) == payer_before_rev  # payer made whole
        assert net.switch._SHARED_BANK_CLIENT is shared
        net.drop_leg = None
        r, _ = _pay(net, c, device, device_id, 1_000)               # still usable after the error
        assert r.json()["status"] == "SUCCESS"

    # (6) shutdown released and closed the client.
    assert net.switch._SHARED_BANK_CLIENT is None, "shutdown must release the reused client"
    assert getattr(shared, "closed", False) is True

    # (7) a later lifecycle creates a fresh, usable client (not the closed one).
    with TestClient(net.switch.app) as c2:
        assert net.switch._SHARED_BANK_CLIENT is not None
        assert net.switch._SHARED_BANK_CLIENT is not shared
        r, _ = _pay(net, c2, device, device_id, 500)
        assert r.json()["status"] == "SUCCESS"
    assert net.switch._SHARED_BANK_CLIENT is None


def test_fresh_mode_never_owns_a_shared_client(monkeypatch):
    # (8) fresh mode preserves its per-payment lifecycle even under lifespan.
    net = _build_network(monkeypatch, "fresh")
    assert net.client.get("/switch/health").json()["bank_conn_mode"] == "fresh"

    with TestClient(net.switch.app) as c:
        net.client = c
        assert net.switch._SHARED_BANK_CLIENT is None, "fresh mode must not own a shared client"
        device, device_id = net.enrolled_device(PAYER)
        payer0 = net.balance(net.remitter, PAYER)
        for _ in range(3):
            r, _ = _pay(net, c, device, device_id, 1_000)
            assert r.json()["status"] == "SUCCESS"
            assert net.switch._SHARED_BANK_CLIENT is None  # a client per payment, none retained
        assert net.balance(net.remitter, PAYER) == payer0 - 3_000

    assert net.switch._SHARED_BANK_CLIENT is None

"""In-process test network: one switch and two banks, wired together.

The switch talks to the banks over ``httpx.AsyncClient``; here that class is
replaced with a router that dispatches to FastAPI ``TestClient`` instances. The
real request/response bodies, signatures and verification paths are exercised --
only the socket is removed.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import sys
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

BACKEND = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import canon  # noqa: E402
import config  # noqa: E402
import pqcrypto as pq  # noqa: E402
from messages import (  # noqa: E402
    BindRequest,
    CapabilityFlags,
    PayRequest,
    b64d,
    b64e,
)

REMITTER_URL = "http://127.0.0.1:8101"
BENEFICIARY_URL = "http://127.0.0.1:8102"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


class Network:
    """A freshly booted switch + remitter bank + beneficiary bank."""

    def __init__(self, opening_balance: int = 10_000_000, client_factory=TestClient) -> None:
        os.environ["OPENING_BALANCE_PAISE"] = str(opening_balance)
        os.environ["REMITTER_URL"] = REMITTER_URL
        os.environ["BENEFICIARY_URL"] = BENEFICIARY_URL

        token = uuid.uuid4().hex[:8]

        os.environ["ROLE"] = "remitter"
        self.remitter = _load_module(f"bank_rem_{token}", BACKEND / "bank.py")
        os.environ["ROLE"] = "beneficiary"
        self.beneficiary = _load_module(f"bank_ben_{token}", BACKEND / "bank.py")

        self.switch = _load_module(f"switch_{token}", BACKEND / "switch.py")

        self.remitter_client = client_factory(self.remitter.app)
        self.beneficiary_client = client_factory(self.beneficiary.app)
        self.client = client_factory(self.switch.app)

        # Pin the switch verify key into both banks out of band, which is what
        # a real deployment would do anyway.
        for bank in (self.remitter, self.beneficiary):
            bank._SWITCH_KEY = self.switch.SIGNER.public_key

        self._install_router()

        self.suite = self.switch.SUITE
        self.provider = self.switch.provider
        keys = self.client.get("/switch/keys").json()
        self.switch_kem = pq.HybridKEMPublicKey.from_bytes(b64d(keys["kem_public"]))
        self.switch_verify = pq.CompositePublicKey.from_bytes(b64d(keys["verify_public"]))

    # -- transport ------------------------------------------------------- #

    def _install_router(self) -> None:
        network = self

        class _Response:
            def __init__(self, raw):
                self._raw = raw
                self.status_code = raw.status_code

            def json(self):
                return self._raw.json()

            def raise_for_status(self):
                if self._raw.status_code >= 400:
                    raise RuntimeError(f"HTTP {self._raw.status_code}: {self._raw.text}")

        class RoutedAsyncClient:
            def __init__(self, *a, **kw):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def aclose(self):
                # The switch's 'reused' lifespan owns this client and closes it
                # at shutdown; in-process routing has nothing to tear down.
                self.closed = True
                return None

            @staticmethod
            def _route(url: str):
                if url.startswith(REMITTER_URL):
                    return network.remitter_client, url[len(REMITTER_URL) :]
                if url.startswith(BENEFICIARY_URL):
                    return network.beneficiary_client, url[len(BENEFICIARY_URL) :]
                raise AssertionError(f"unrouted url: {url}")

            async def get(self, url, **kw):
                client, path = self._route(url)
                return _Response(client.get(path))

            async def post(self, url, json=None, **kw):
                client, path = self._route(url)
                network.sent.append((path, json))
                if network.drop_leg and path.startswith("/process"):
                    if json.get("role") == network.drop_leg:
                        raise RuntimeError("simulated network partition")
                return _Response(client.post(path, json=json))

        self.drop_leg: str | None = None
        #: Every (path, body) the switch pushed to a bank, in order. Lets tests
        #: replay a genuinely signed instruction verbatim.
        self.sent: list[tuple[str, dict]] = []
        self.switch.httpx.AsyncClient = RoutedAsyncClient

    # -- protocol helpers ------------------------------------------------- #

    @staticmethod
    def now(offset_seconds: float = 0.0) -> str:
        return (datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)).isoformat()

    def reg_token(self, vpa: str) -> bytes:
        r = self.client.post("/register/token", json={"vpa": vpa})
        r.raise_for_status()
        return b64d(r.json()["token"])

    def new_device(self, suite: pq.CryptoSuite | None = None) -> pq.CompositeKeyPair:
        return pq.CompositeKeyPair(self.provider, suite or self.suite)

    def bind(
        self,
        device: pq.CompositeKeyPair,
        device_id: str,
        vpa: str,
        *,
        suite: pq.CryptoSuite | None = None,
        token: bytes | None = None,
        caps: CapabilityFlags | None = None,
    ):
        suite = suite or self.suite
        caps = caps or CapabilityFlags()
        token = self.reg_token(vpa) if token is None else token
        statement = canon.bind_statement(
            suite.suite_id, device_id, vpa, device.public_key.to_bytes(), caps,
            is_legacy=suite.is_legacy,
        )
        wrapped = pq.wrap_credential(
            self.provider, self.switch_kem, suite, config.DOMAIN_KEY_ESTABLISHMENT,
            token, aad=statement, transcript=statement,
        )
        req = BindRequest(
            suite_id=suite.suite_id,
            device_id=device_id,
            vpa=vpa,
            device_verify_public=b64e(device.public_key.to_bytes()),
            wrapped_token=b64e(wrapped),
            device_signature=b64e(device.sign(suite, config.DOMAIN_BIND, statement)),
            caps=caps,
        )
        return self.client.post("/bind", json=req.model_dump())

    def pay_request(
        self,
        device: pq.CompositeKeyPair,
        device_id: str,
        payer: str,
        payee: str,
        amount: int,
        *,
        txn_id: str | None = None,
        ts: str | None = None,
        suite: pq.CryptoSuite | None = None,
        sign_suite: pq.CryptoSuite | None = None,
        caps: CapabilityFlags | None = None,
        credential: bytes = b"MPIN:1234",
    ) -> PayRequest:
        """Build a signed payment.

        ``suite`` is what the request *claims*; ``sign_suite`` is what actually
        signs it. They differ only in downgrade tests.
        """
        suite = suite or self.suite
        sign_suite = sign_suite or suite
        caps = caps or CapabilityFlags()
        txn_id = txn_id or ("txn-" + uuid.uuid4().hex[:10])
        ts = ts or self.now()

        transcript = canon.pay_canonical(
            sign_suite.suite_id, txn_id, device_id, payer, payee, amount, ts, caps,
            is_legacy=sign_suite.is_legacy,
        )
        wrapped = pq.wrap_credential(
            self.provider, self.switch_kem, sign_suite, config.DOMAIN_KEY_ESTABLISHMENT,
            credential, aad=transcript, transcript=transcript,
        )
        return PayRequest(
            suite_id=suite.suite_id,
            txn_id=txn_id,
            device_id=device_id,
            payer_vpa=payer,
            payee_vpa=payee,
            amount_paise=amount,
            ts=ts,
            wrapped_credential=b64e(wrapped),
            device_signature=b64e(device.sign(sign_suite, config.DOMAIN_PAY, transcript)),
        )

    def pay(self, *args, **kwargs):
        return self.client.post("/pay", json=self.pay_request(*args, **kwargs).model_dump())

    def enrolled_device(self, vpa: str = "alice@psp", device_id: str | None = None):
        device_id = device_id or ("dev-" + uuid.uuid4().hex[:8])
        device = self.new_device()
        r = self.bind(device, device_id, vpa)
        assert r.status_code == 200, r.text
        return device, device_id

    # -- observation ------------------------------------------------------ #

    def balance(self, bank, vpa: str) -> int:
        return bank.LEDGER.balance(vpa)

    def events(self, txn_id: str | None = None) -> list[dict]:
        params = {"txn_id": txn_id} if txn_id else {}
        return self.client.get("/events", params=params).json()["events"]

    def stages(self, txn_id: str | None = None) -> list[str]:
        return [e["stage"] for e in self.events(txn_id)]

    def last_instruction(self, role: str) -> dict:
        """The most recent genuinely signed instruction sent to ``role``."""
        for path, body in reversed(self.sent):
            if path == "/process" and body.get("role") == role:
                return dict(body)
        raise AssertionError(f"no instruction was sent to {role}")

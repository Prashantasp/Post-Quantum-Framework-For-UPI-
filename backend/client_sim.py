"""End-to-end client walkthrough against a running switch.

Run ``scripts/run_local.sh`` first, then ``python client_sim.py``.
"""

from __future__ import annotations

import argparse
import uuid
from datetime import datetime, timezone

import httpx

import canon
import config
import pqcrypto as pq
from crypto_provider import build_provider
from messages import (
    BindRequest,
    CapabilityFlags,
    PayRequest,
    RegTokenRequest,
    RegTokenResponse,
    SwitchKeys,
    b64d,
    b64e,
)

SWITCH = "http://127.0.0.1:8100"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--payer", default="alice@psp")
    ap.add_argument("--payee", default="bob@psp")
    ap.add_argument("--amount", type=int, default=50_000, help="paise")
    ap.add_argument("--switch", default=SWITCH)
    args = ap.parse_args()

    provider = build_provider(config.PROVIDER_MODE, config.ALLOW_SIMULATED)
    caps = CapabilityFlags()

    with httpx.Client(base_url=args.switch, timeout=30.0) as c:
        keys = SwitchKeys(**c.get("/switch/keys").json())
        suite = pq.get_suite(keys.suite_id)
        switch_kem = pq.HybridKEMPublicKey.from_bytes(b64d(keys.kem_public))
        switch_verify = pq.CompositePublicKey.from_bytes(b64d(keys.verify_public))

        print(f"[keys] suite={keys.suite_id} provider={keys.provider} "
              f"post_quantum={keys.post_quantum}")
        print(f"       kem fp    {keys.kem_fingerprint}")
        print(f"       verify fp {keys.verify_fingerprint}")
        if not keys.post_quantum:
            print("       WARNING: switch is running a simulated, non-post-quantum provider")

        # Device key lives in StrongBox / Secure Enclave on a real handset.
        device = pq.CompositeKeyPair(provider, suite)
        device_id = "dev-" + uuid.uuid4().hex[:8]

        # ---- 1. Obtain a registration token ------------------------------- #
        tok = RegTokenResponse(
            **c.post("/register/token", json=RegTokenRequest(vpa=args.payer).model_dump()).json()
        )
        print(f"[token] issued for {args.payer}, expires {tok.expires_at}")

        # ---- 2. Device binding -------------------------------------------- #
        statement = canon.bind_statement(
            suite.suite_id, device_id, args.payer, device.public_key.to_bytes(), caps
        )
        wrapped_token = pq.wrap_credential(
            provider, switch_kem, suite, config.DOMAIN_KEY_ESTABLISHMENT,
            b64d(tok.token), aad=statement, transcript=statement,
        )
        bind_req = BindRequest(
            suite_id=suite.suite_id,
            device_id=device_id,
            vpa=args.payer,
            device_verify_public=b64e(device.public_key.to_bytes()),
            wrapped_token=b64e(wrapped_token),
            device_signature=b64e(device.sign(suite, config.DOMAIN_BIND, statement)),
            caps=caps,
        )
        r = c.post("/bind", json=bind_req.model_dump())
        r.raise_for_status()
        bind_resp = r.json()
        assert pq.composite_verify(
            provider, switch_verify, suite, config.DOMAIN_BIND, statement,
            b64d(bind_resp["binding_cert"]),
        ), "switch binding certificate failed to verify"
        print(f"[bind]  {device_id} -> {args.payer} at {bind_resp['bound_at']}")
        print(f"        device fp {bind_resp['device_fingerprint']}")

        # ---- 3. Payment ---------------------------------------------------- #
        txn_id = "txn-" + uuid.uuid4().hex[:10]
        ts = now()
        transcript = canon.pay_canonical(
            suite.suite_id, txn_id, device_id, args.payer, args.payee, args.amount, ts, caps
        )
        wrapped_credential = pq.wrap_credential(
            provider, switch_kem, suite, config.DOMAIN_KEY_ESTABLISHMENT,
            b"MPIN:1234", aad=transcript, transcript=transcript,
        )
        pay_req = PayRequest(
            suite_id=suite.suite_id,
            txn_id=txn_id,
            device_id=device_id,
            payer_vpa=args.payer,
            payee_vpa=args.payee,
            amount_paise=args.amount,
            ts=ts,
            wrapped_credential=b64e(wrapped_credential),
            device_signature=b64e(device.sign(suite, config.DOMAIN_PAY, transcript)),
        )
        resp = c.post("/pay", json=pay_req.model_dump()).json()
        print(f"[pay]   {txn_id}: {resp['status']} {resp.get('reason', '')}".rstrip())
        for leg in ("remitter_ack", "beneficiary_ack"):
            ack = resp.get(leg)
            print(f"        {leg:<16} {ack['status'] if ack else '-'}")
        if resp.get("reversed"):
            print("        debit was reversed")

        print("\n[balances]")
        for acct in c.get("/accounts").json():
            print(f"        {acct['vpa']:<14} {acct['balance_paise'] / 100:>12,.2f} INR")


if __name__ == "__main__":
    main()

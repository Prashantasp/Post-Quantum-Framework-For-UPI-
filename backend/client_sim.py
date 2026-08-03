
from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx

import canon
import pqcrypto as pq
from messages import (
    BindRequest,
    CapabilityFlags,
    PayRequest,
    SwitchKeys,
    b64d,
    b64e,
)

SWITCH = "http://127.0.0.1:8100"


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def main() -> None:
    caps = CapabilityFlags()
    device = pq.CompositeKeyPair()  # would live in StrongBox / Secure Enclave
    device_id = "dev-" + uuid.uuid4().hex[:8]
    payer_vpa, payee_vpa = "alice@psp", "bob@psp"

    with httpx.Client() as c:
        switch_keys = SwitchKeys(**c.get(f"{SWITCH}/switch/keys").json())
        switch_kem = pq.HybridKEMPublicKey.from_bytes(b64d(switch_keys.kem_public))
        switch_verify = pq.CompositePublicKey.from_bytes(b64d(switch_keys.verify_public))

        # ---- 1. Device binding ------------------------------------------- #
        statement = canon.bind_statement(
            device_id, payer_vpa, device.public_key.to_bytes(), caps
        )
        wrapped_token = pq.wrap_credential(
            switch_kem, b"REG:" + uuid.uuid4().hex.encode(),
            aad=statement, transcript=statement,
        )
        bind_req = BindRequest(
            device_id=device_id, vpa=payer_vpa,
            device_verify_public=b64e(device.public_key.to_bytes()),
            wrapped_token=b64e(wrapped_token),
            device_signature=b64e(device.sign(statement)),
        )
        bind_resp = c.post(f"{SWITCH}/bind", json=bind_req.model_dump()).json()
        assert pq.composite_verify(
            switch_verify, statement, b64d(bind_resp["binding_cert"])
        ), "switch binding cert failed to verify"
        print(f"[bind] device {device_id} bound at {bind_resp['bound_at']}")

        # ---- 2. Payment -------------------------------------------------- #
        txn_id = "txn-" + uuid.uuid4().hex[:10]
        ts = now()
        amount = 50_000  # Rs 500.00 in paise
        transcript = canon.pay_canonical(
            txn_id, device_id, payer_vpa, payee_vpa, amount, ts, caps
        )
        wrapped_credential = pq.wrap_credential(
            switch_kem, b"MPIN:1234", aad=transcript, transcript=transcript
        )
        pay_req = PayRequest(
            txn_id=txn_id, device_id=device_id, payer_vpa=payer_vpa,
            payee_vpa=payee_vpa, amount_paise=amount, ts=ts,
            wrapped_credential=b64e(wrapped_credential),
            device_signature=b64e(device.sign(transcript)),
        )
        resp = c.post(f"{SWITCH}/pay", json=pay_req.model_dump()).json()
        print(f"[pay]  {txn_id}: {resp['status']} {resp.get('reason', '')}".rstrip())
        print(f"       remitter:    {resp['remitter_ack']['status'] if resp['remitter_ack'] else '-'}")
        print(f"       beneficiary: {resp['beneficiary_ack']['status'] if resp['beneficiary_ack'] else '-'}")


if __name__ == "__main__":
    main()

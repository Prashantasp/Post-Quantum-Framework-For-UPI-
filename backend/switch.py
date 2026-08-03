
from __future__ import annotations

import os
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

import canon
import pqcrypto as pq
from messages import (
    BankAck,
    BankKeys,
    BindRequest,
    BindResponse,
    CapabilityFlags,
    PayRequest,
    PayResponse,
    SwitchKeys,
    b64d,
    b64e,
)

REMITTER_URL = os.environ.get("REMITTER_URL", "http://127.0.0.1:8101")
BENEFICIARY_URL = os.environ.get("BENEFICIARY_URL", "http://127.0.0.1:8102")

app = FastAPI(title="PQ-UPI Switch")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Long-term switch keys (PoC: regenerated each boot; production: load from HSM).
KEM = pq.HybridKEMKeyPair()
SIGNER = pq.CompositeKeyPair()

# In-memory state.
DEVICES: dict[str, dict] = {}  # device_id -> {"vpa", "verify_pub": CompositePublicKey}
SEEN_TXN: set[str] = set()
BANK_KEYS: dict[str, pq.CompositePublicKey] = {}  # url -> verify key (cached)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _bank_verify_key(client: httpx.AsyncClient, url: str) -> pq.CompositePublicKey:
    if url not in BANK_KEYS:
        r = await client.get(f"{url}/bank/keys", timeout=5.0)
        r.raise_for_status()
        keys = BankKeys(**r.json())
        BANK_KEYS[url] = pq.CompositePublicKey.from_bytes(b64d(keys.verify_public))
    return BANK_KEYS[url]


@app.get("/switch/keys", response_model=SwitchKeys)
def switch_keys() -> SwitchKeys:
    return SwitchKeys(
        kem_public=b64e(KEM.public_key.to_bytes()),
        verify_public=b64e(SIGNER.public_key.to_bytes()),
    )


@app.post("/bind", response_model=BindResponse)
def bind(req: BindRequest) -> BindResponse:
    device_pub = pq.CompositePublicKey.from_bytes(b64d(req.device_verify_public))

    # 1. Proof of possession: device signed the binding statement.
    statement = canon.bind_statement(req.device_id, req.vpa, device_pub.to_bytes(), req.caps)
    if not pq.composite_verify(device_pub, statement, b64d(req.device_signature)):
        raise HTTPException(400, "device signature invalid")

    # 2. Unwrap the registration token: proves the device encapsulated to the
    #    switch's genuine hybrid KEM key. Bound to the binding statement.
    try:
        token = pq.unwrap_credential(
            KEM, b64d(req.wrapped_token), aad=statement, transcript=statement
        )
    except Exception:
        raise HTTPException(400, "registration token unwrap failed")
    if not token.startswith(b"REG:"):
        raise HTTPException(400, "malformed registration token")

    DEVICES[req.device_id] = {"vpa": req.vpa, "verify_pub": device_pub}

    binding_cert = SIGNER.sign(statement)  # switch attests the binding
    return BindResponse(
        device_id=req.device_id, binding_cert=b64e(binding_cert), bound_at=_now()
    )


@app.post("/pay", response_model=PayResponse)
async def pay(req: PayRequest) -> PayResponse:
    if req.txn_id in SEEN_TXN:
        raise HTTPException(409, "replayed txn_id")
    SEEN_TXN.add(req.txn_id)

    dev = DEVICES.get(req.device_id)
    if dev is None:
        raise HTTPException(404, "unknown device; bind first")

    caps = CapabilityFlags()
    transcript = canon.pay_canonical(
        req.txn_id, req.device_id, req.payer_vpa, req.payee_vpa,
        req.amount_paise, req.ts, caps,
    )

    # 1. Verify the device's composite signature over the transaction.
    if not pq.composite_verify(dev["verify_pub"], transcript, b64d(req.device_signature)):
        return PayResponse(txn_id=req.txn_id, status="FAILED", reason="bad device signature")

    # 2. Unwrap the MPIN credential block (transcript- and AAD-bound).
    try:
        cred = pq.unwrap_credential(
            KEM, b64d(req.wrapped_credential), aad=transcript, transcript=transcript
        )
    except Exception:
        return PayResponse(txn_id=req.txn_id, status="FAILED", reason="credential unwrap failed")
    if not cred.startswith(b"MPIN:"):
        return PayResponse(txn_id=req.txn_id, status="FAILED", reason="malformed credential")

    # 3. Build and sign debit + credit instructions, forward to the banks.
    async with httpx.AsyncClient() as client:
        debit = _instruction(req.txn_id, "remitter", req.payer_vpa, req.amount_paise, req.ts)
        credit = _instruction(req.txn_id, "beneficiary", req.payee_vpa, req.amount_paise, req.ts)

        remitter_ack = await _forward(client, REMITTER_URL, debit)
        if remitter_ack.status != "OK":
            return PayResponse(
                txn_id=req.txn_id, status="FAILED",
                reason=f"debit declined: {remitter_ack.reason}", remitter_ack=remitter_ack,
            )
        beneficiary_ack = await _forward(client, BENEFICIARY_URL, credit)
        status = "SUCCESS" if beneficiary_ack.status == "OK" else "FAILED"
        return PayResponse(
            txn_id=req.txn_id, status=status,
            reason="" if status == "SUCCESS" else beneficiary_ack.reason,
            remitter_ack=remitter_ack, beneficiary_ack=beneficiary_ack,
        )


def _instruction(txn_id: str, role: str, vpa: str, amount: int, ts: str) -> dict:
    body = canon.instruction_canonical(txn_id, role, vpa, amount, ts)
    return {
        "version": "UPI-PQ/1.0", "txn_id": txn_id, "role": role, "vpa": vpa,
        "amount_paise": amount, "ts": ts, "switch_signature": b64e(SIGNER.sign(body)),
    }


async def _forward(client: httpx.AsyncClient, url: str, instruction: dict) -> BankAck:
    r = await client.post(f"{url}/process", json=instruction, timeout=10.0)
    r.raise_for_status()
    ack = BankAck(**r.json())
    bank_key = await _bank_verify_key(client, url)
    body = canon.ack_canonical(ack.txn_id, ack.role, ack.status, ack.reason)
    if not pq.composite_verify(bank_key, body, b64d(ack.bank_signature)):
        raise HTTPException(502, "bank ack signature invalid")
    return ack

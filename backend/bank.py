from __future__ import annotations

import os
from collections import defaultdict

import httpx
from fastapi import FastAPI

import canon
import pqcrypto as pq
from messages import BankAck, BankInstruction, BankKeys, SwitchKeys, b64d, b64e

ROLE = os.environ.get("ROLE", "remitter")
SWITCH_URL = os.environ.get("SWITCH_URL", "http://127.0.0.1:8100")

app = FastAPI(title=f"PQ-UPI Bank ({ROLE})")

SIGNER = pq.CompositeKeyPair()
LEDGER: dict[str, int] = defaultdict(lambda: 100_000_00)  # paise; everyone starts with Rs 100000
_SWITCH_KEY: pq.CompositePublicKey | None = None


async def _switch_key() -> pq.CompositePublicKey:
    global _SWITCH_KEY
    if _SWITCH_KEY is None:
        async with httpx.AsyncClient() as client:
            r = await client.get(f"{SWITCH_URL}/switch/keys", timeout=5.0)
            r.raise_for_status()
            keys = SwitchKeys(**r.json())
            _SWITCH_KEY = pq.CompositePublicKey.from_bytes(b64d(keys.verify_public))
    return _SWITCH_KEY


@app.get("/bank/keys", response_model=BankKeys)
def bank_keys() -> BankKeys:
    return BankKeys(role=ROLE, verify_public=b64e(SIGNER.public_key.to_bytes()))


@app.post("/process", response_model=BankAck)
async def process(instr: BankInstruction) -> BankAck:
    def ack(status: str, reason: str = "") -> BankAck:
        body = canon.ack_canonical(instr.txn_id, ROLE, status, reason)
        return BankAck(
            txn_id=instr.txn_id, role=ROLE, status=status, reason=reason,
            bank_signature=b64e(SIGNER.sign(body)),
        )

    if instr.role != ROLE:
        return ack("DECLINED", f"instruction role {instr.role} != {ROLE}")

    # Verify the switch's composite signature over the canonical instruction.
    switch_key = await _switch_key()
    body = canon.instruction_canonical(
        instr.txn_id, instr.role, instr.vpa, instr.amount_paise, instr.ts
    )
    if not pq.composite_verify(switch_key, body, b64d(instr.switch_signature)):
        return ack("DECLINED", "switch signature invalid")

    # Apply to ledger.
    if ROLE == "remitter":
        if LEDGER[instr.vpa] < instr.amount_paise:
            return ack("DECLINED", "insufficient funds")
        LEDGER[instr.vpa] -= instr.amount_paise
    else:  # beneficiary
        LEDGER[instr.vpa] += instr.amount_paise

    return ack("OK")

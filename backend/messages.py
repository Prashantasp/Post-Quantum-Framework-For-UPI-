from __future__ import annotations

import base64

from pydantic import BaseModel


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode("ascii"))


PROTOCOL_VERSION = "UPI-PQ/1.0"


class CapabilityFlags(BaseModel):
    classical: bool = True
    hybrid_kem: bool = True
    composite_sig: bool = True


# ----------------------------- key distribution ---------------------------- #


class SwitchKeys(BaseModel):
    version: str = PROTOCOL_VERSION
    kem_public: str  # HybridKEMPublicKey.to_bytes(), b64
    verify_public: str  # CompositePublicKey.to_bytes(), b64
    caps: CapabilityFlags = CapabilityFlags()


class BankKeys(BaseModel):
    version: str = PROTOCOL_VERSION
    role: str  # "remitter" | "beneficiary"
    verify_public: str  # CompositePublicKey.to_bytes(), b64


# ----------------------------- device binding ------------------------------ #


class BindRequest(BaseModel):
    version: str = PROTOCOL_VERSION
    device_id: str
    vpa: str  # virtual payment address, e.g. alice@psp
    device_verify_public: str  # device CompositePublicKey, b64
    wrapped_token: str  # wrap_credential(switch_kem_pub, registration_token), b64
    device_signature: str  # composite sig over bind_statement (proof of possession), b64
    caps: CapabilityFlags = CapabilityFlags()


class BindResponse(BaseModel):
    version: str = PROTOCOL_VERSION
    device_id: str
    binding_cert: str  # switch composite signature over the binding statement, b64
    bound_at: str  # ISO-8601


# ------------------------------ transaction -------------------------------- #


class PayRequest(BaseModel):
    version: str = PROTOCOL_VERSION
    txn_id: str
    device_id: str
    payer_vpa: str
    payee_vpa: str
    amount_paise: int  # integer minor units, avoid float money
    ts: str  # ISO-8601, replay window
    wrapped_credential: str  # wrapped MPIN block, b64
    device_signature: str  # composite sig over the canonical request, b64


class BankInstruction(BaseModel):
    version: str = PROTOCOL_VERSION
    txn_id: str
    role: str  # "remitter" -> debit ; "beneficiary" -> credit
    vpa: str
    amount_paise: int
    ts: str
    switch_signature: str  # composite sig over the canonical instruction, b64


class BankAck(BaseModel):
    version: str = PROTOCOL_VERSION
    txn_id: str
    role: str
    status: str  # "OK" | "DECLINED"
    reason: str = ""
    bank_signature: str  # composite sig over the canonical ack, b64


class PayResponse(BaseModel):
    version: str = PROTOCOL_VERSION
    txn_id: str
    status: str  # "SUCCESS" | "FAILED"
    reason: str = ""
    remitter_ack: BankAck | None = None
    beneficiary_ack: BankAck | None = None

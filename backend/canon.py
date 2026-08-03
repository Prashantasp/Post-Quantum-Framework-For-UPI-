
from __future__ import annotations

import struct

from messages import CapabilityFlags, PROTOCOL_VERSION


def _f(*parts: bytes) -> bytes:
    out = bytearray()
    for p in parts:
        out += struct.pack(">I", len(p)) + p
    return bytes(out)


def _caps(caps: CapabilityFlags) -> bytes:
    return f"{int(caps.classical)}{int(caps.hybrid_kem)}{int(caps.composite_sig)}".encode()


def bind_statement(
    device_id: str, vpa: str, device_verify_public: bytes, caps: CapabilityFlags
) -> bytes:
    return _f(
        b"BIND",
        PROTOCOL_VERSION.encode(),
        device_id.encode(),
        vpa.encode(),
        device_verify_public,
        _caps(caps),
    )


def pay_canonical(
    txn_id: str,
    device_id: str,
    payer_vpa: str,
    payee_vpa: str,
    amount_paise: int,
    ts: str,
    caps: CapabilityFlags,
) -> bytes:
    return _f(
        b"PAY",
        PROTOCOL_VERSION.encode(),
        txn_id.encode(),
        device_id.encode(),
        payer_vpa.encode(),
        payee_vpa.encode(),
        str(amount_paise).encode(),
        ts.encode(),
        _caps(caps),
    )


def instruction_canonical(
    txn_id: str, role: str, vpa: str, amount_paise: int, ts: str
) -> bytes:
    return _f(
        b"INSTR",
        PROTOCOL_VERSION.encode(),
        txn_id.encode(),
        role.encode(),
        vpa.encode(),
        str(amount_paise).encode(),
        ts.encode(),
    )


def ack_canonical(txn_id: str, role: str, status: str, reason: str) -> bytes:
    return _f(
        b"ACK",
        PROTOCOL_VERSION.encode(),
        txn_id.encode(),
        role.encode(),
        status.encode(),
        reason.encode(),
    )

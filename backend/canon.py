"""Canonical byte encodings for everything that gets signed.

Every statement is a sequence of big-endian uint32 length-prefixed fields, so
no two distinct field tuples can produce the same byte string. The suite
identifier is the first field of every v2 statement: the negotiated algorithm
set is part of the signed content, not merely a hint carried alongside it.
"""

from __future__ import annotations

import struct

from config import PROTOCOL_VERSION
from messages import CapabilityFlags


def _f(*parts: bytes) -> bytes:
    out = bytearray()
    for p in parts:
        out += struct.pack(">I", len(p)) + p
    return bytes(out)


def _caps(caps: CapabilityFlags) -> bytes:
    return f"{int(caps.classical)}{int(caps.hybrid_kem)}{int(caps.composite_sig)}".encode()


def reg_token_statement(nonce: bytes, vpa: str, expires: str) -> bytes:
    """Signed by the switch when it issues a registration token."""
    return _f(b"REG-TOKEN", PROTOCOL_VERSION.encode(), nonce, vpa.encode(), expires.encode())


def bind_statement(
    suite_id: str,
    device_id: str,
    vpa: str,
    device_verify_public: bytes,
    caps: CapabilityFlags,
    is_legacy: bool = False,
) -> bytes:
    if is_legacy:
        return _f(
            b"BIND",
            PROTOCOL_VERSION.encode(),
            device_id.encode(),
            vpa.encode(),
            device_verify_public,
            _caps(caps),
        )
    return _f(
        suite_id.encode(),
        PROTOCOL_VERSION.encode(),
        device_id.encode(),
        vpa.encode(),
        device_verify_public,
        _caps(caps),
    )


def pay_canonical(
    suite_id: str,
    txn_id: str,
    device_id: str,
    payer_vpa: str,
    payee_vpa: str,
    amount_paise: int,
    ts: str,
    caps: CapabilityFlags,
    is_legacy: bool = False,
) -> bytes:
    if is_legacy:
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
    return _f(
        suite_id.encode(),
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
    suite_id: str,
    txn_id: str,
    role: str,
    vpa: str,
    counterparty_vpa: str,
    amount_paise: int,
    ts: str,
    is_legacy: bool = False,
) -> bytes:
    if is_legacy:
        return _f(
            b"INSTR",
            PROTOCOL_VERSION.encode(),
            txn_id.encode(),
            role.encode(),
            vpa.encode(),
            str(amount_paise).encode(),
            ts.encode(),
        )
    return _f(
        suite_id.encode(),
        PROTOCOL_VERSION.encode(),
        txn_id.encode(),
        role.encode(),
        vpa.encode(),
        counterparty_vpa.encode(),
        str(amount_paise).encode(),
        ts.encode(),
    )


def reversal_canonical(
    suite_id: str, txn_id: str, role: str, vpa: str, amount_paise: int, ts: str
) -> bytes:
    """Compensating credit issued by the switch when a leg cannot be completed."""
    return _f(
        suite_id.encode(),
        PROTOCOL_VERSION.encode(),
        b"REVERSAL",
        txn_id.encode(),
        role.encode(),
        vpa.encode(),
        str(amount_paise).encode(),
        ts.encode(),
    )


def ack_canonical(
    suite_id: str,
    txn_id: str,
    role: str,
    vpa: str,
    amount_paise: int,
    status: str,
    reason: str,
    is_legacy: bool = False,
) -> bytes:
    """Bank acknowledgement.

    The acknowledgement covers the *identifying* fields of the instruction it
    answers -- txn_id, role, vpa and amount -- so the switch can rebuild the
    expected transcript from what it sent, rather than from what the bank
    claims to have received.
    """
    if is_legacy:
        return _f(
            b"ACK",
            PROTOCOL_VERSION.encode(),
            txn_id.encode(),
            role.encode(),
            status.encode(),
            reason.encode(),
        )
    return _f(
        suite_id.encode(),
        PROTOCOL_VERSION.encode(),
        txn_id.encode(),
        role.encode(),
        vpa.encode(),
        str(amount_paise).encode(),
        status.encode(),
        reason.encode(),
    )

import struct

import pytest

import canon
import config
from messages import CapabilityFlags, PayRequest, parse_ts


def read_field(buf, off):
    (n,) = struct.unpack_from(">I", buf, off)
    off += 4
    return buf[off : off + n], off + n


def test_suite_id_is_the_first_signed_field(caps):
    """The negotiated suite is part of the signed content, not just metadata."""
    stmt = canon.bind_statement("PQ-UPI-HYBRID-01", "dev-1", "u@psp", b"k", caps)
    first, _ = read_field(stmt, 0)
    assert first == b"PQ-UPI-HYBRID-01"

    pay = canon.pay_canonical(
        "PQ-UPI-HYBRID-01", "t1", "d1", "a@psp", "b@psp", 100, "2026-01-01T00:00:00Z", caps
    )
    first, _ = read_field(pay, 0)
    assert first == b"PQ-UPI-HYBRID-01"


def test_different_suites_produce_different_transcripts(caps):
    a = canon.bind_statement("PQ-UPI-HYBRID-01", "dev-1", "u@psp", b"k", caps)
    b = canon.bind_statement("PQ-UPI-HYBRID-02", "dev-1", "u@psp", b"k", caps)
    assert a != b


def test_length_prefixing_prevents_field_confusion(caps):
    """Moving a character across a field boundary must change the encoding."""
    a = canon.pay_canonical(
        "S", "t1", "d1", "ab@psp", "c@psp", 100, "2026-01-01T00:00:00Z", caps
    )
    b = canon.pay_canonical(
        "S", "t1", "d1", "a@psp", "bc@psp", 100, "2026-01-01T00:00:00Z", caps
    )
    assert a != b


def test_ack_covers_the_instruction_identity(caps):
    """An ack transcript must pin vpa and amount, not only status."""
    base = canon.ack_canonical("S", "t1", "remitter", "a@psp", 100, "OK", "")
    assert base != canon.ack_canonical("S", "t1", "remitter", "b@psp", 100, "OK", "")
    assert base != canon.ack_canonical("S", "t1", "remitter", "a@psp", 999, "OK", "")
    assert base != canon.ack_canonical("S", "t1", "beneficiary", "a@psp", 100, "OK", "")


def test_instruction_and_reversal_do_not_collide():
    instr = canon.instruction_canonical(
        "S", "t1", "remitter", "a@psp", "b@psp", 100, "2026-01-01T00:00:00Z"
    )
    rev = canon.reversal_canonical("S", "t1", "remitter", "a@psp", 100, "2026-01-01T00:00:00Z")
    assert instr != rev


@pytest.mark.parametrize(
    "field,value",
    [
        ("amount_paise", 0),
        ("amount_paise", -100),
        ("amount_paise", config.MAX_AMOUNT_PAISE + 1),
        ("payer_vpa", "not-a-vpa"),
        ("payer_vpa", "a" * 200 + "@psp"),
        ("txn_id", "has spaces"),
        ("txn_id", "../../etc/passwd"),
        ("ts", "not-a-timestamp"),
        ("wrapped_credential", "!!!not base64!!!"),
    ],
)
def test_pay_request_rejects_invalid_input(field, value):
    body = dict(
        suite_id="PQ-UPI-HYBRID-01",
        txn_id="txn-1",
        device_id="dev-1",
        payer_vpa="alice@psp",
        payee_vpa="bob@psp",
        amount_paise=100,
        ts="2026-01-01T00:00:00Z",
        wrapped_credential="QUJD",
        device_signature="QUJD",
    )
    body[field] = value
    with pytest.raises(Exception):
        PayRequest(**body)


def test_pay_request_rejects_unknown_fields():
    with pytest.raises(Exception):
        PayRequest(
            suite_id="PQ-UPI-HYBRID-01",
            txn_id="txn-1",
            device_id="dev-1",
            payer_vpa="alice@psp",
            payee_vpa="bob@psp",
            amount_paise=100,
            ts="2026-01-01T00:00:00Z",
            wrapped_credential="QUJD",
            device_signature="QUJD",
            smuggled_field="surprise",
        )


def test_timestamp_parsing_normalises_to_utc():
    assert parse_ts("2026-01-01T00:00:00Z").tzinfo is not None
    # IST midnight-and-a-half is the previous UTC evening.
    assert parse_ts("2026-01-01T05:30:00+05:30").isoformat() == "2026-01-01T00:00:00+00:00"
    assert parse_ts("2026-01-01T05:00:00+05:30").isoformat() == "2025-12-31T23:30:00+00:00"

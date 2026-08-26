"""Wire models.

Validation here is part of the security boundary, not cosmetics. Amounts are
bounded and strictly positive, identifiers are length- and charset-constrained,
timestamps must be real ISO-8601 instants, and base64 fields must decode. A
malformed request is rejected by FastAPI with a 422 before it reaches any
handler, so no route ever sees an unparseable value.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from config import (
    ID_PATTERN,
    MAX_AMOUNT_PAISE,
    MAX_REASON_LEN,
    MIN_AMOUNT_PAISE,
    PROTOCOL_VERSION,
    VPA_PATTERN,
)


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    """Strict urlsafe base64 decode.

    ``validate=True`` rejects stray characters instead of silently discarding
    them; without it several distinct strings decode to the same bytes, which
    would make a signed blob's encoding malleable.
    """
    try:
        return base64.b64decode(s.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(f"invalid base64 field: {exc}") from exc


def parse_ts(ts: str) -> datetime:
    """Parse an ISO-8601 instant, normalising to UTC."""
    value = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


# --------------------------------------------------------------------------- #
# Reusable field types
# --------------------------------------------------------------------------- #

Amount = Field(ge=MIN_AMOUNT_PAISE, le=MAX_AMOUNT_PAISE)
Identifier = Field(pattern=ID_PATTERN)
Vpa = Field(pattern=VPA_PATTERN)


def _must_decode(v: str) -> str:
    """Reject a base64 field at the model boundary rather than deep in a handler."""
    b64d(v)
    return v


#: A base64 field that is guaranteed to decode. Validating here means no route
#: ever has to defend against an undecodable blob.
B64Str = Annotated[
    str, Field(min_length=1, max_length=1_000_000), AfterValidator(_must_decode)
]


class _Base(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class _Timestamped(_Base):
    ts: str = Field(max_length=64)

    @field_validator("ts")
    @classmethod
    def _check_ts(cls, v: str) -> str:
        parse_ts(v)  # raises if not a valid instant
        return v


class CapabilityFlags(_Base):
    classical: bool = True
    hybrid_kem: bool = True
    composite_sig: bool = True


# ----------------------------- key distribution ---------------------------- #


class SuiteInfo(_Base):
    suite_id: str
    kem: str
    sig: str
    kdf: str
    aead: str
    post_quantum: bool


class SwitchKeys(_Base):
    version: str = PROTOCOL_VERSION
    kem_public: str  # HybridKEMPublicKey.to_bytes(), b64
    verify_public: str  # CompositePublicKey.to_bytes(), b64
    kem_fingerprint: str
    verify_fingerprint: str
    suite_id: str
    supported_suites: list[SuiteInfo] = []
    provider: str
    post_quantum: bool
    caps: CapabilityFlags = CapabilityFlags()


class BankKeys(_Base):
    version: str = PROTOCOL_VERSION
    role: str
    verify_public: str
    verify_fingerprint: str
    suite_id: str
    provider: str
    post_quantum: bool


# --------------------------- device registration --------------------------- #


class RegTokenRequest(_Base):
    version: str = PROTOCOL_VERSION
    vpa: str = Vpa


class RegTokenResponse(_Base):
    version: str = PROTOCOL_VERSION
    #: Opaque, switch-signed, single-use, VPA-bound, short-lived. b64.
    token: str
    expires_at: str


class BindRequest(_Base):
    version: str = PROTOCOL_VERSION
    #: Required. There is no default suite on the wire: the algorithm set is
    #: always an explicit, signed choice.
    suite_id: str = Field(max_length=64)
    device_id: str = Identifier
    vpa: str = Vpa
    device_verify_public: B64Str
    #: wrap_credential(switch_kem_pub, registration_token)
    wrapped_token: B64Str
    #: Composite signature over bind_statement -- proof of possession.
    device_signature: B64Str
    caps: CapabilityFlags = CapabilityFlags()


class BindResponse(_Base):
    version: str = PROTOCOL_VERSION
    suite_id: str
    device_id: str
    device_fingerprint: str
    #: Switch composite signature over the binding statement.
    binding_cert: str
    bound_at: str


# ------------------------------ transaction -------------------------------- #


class PayRequest(_Timestamped):
    version: str = PROTOCOL_VERSION
    suite_id: str = Field(max_length=64)
    txn_id: str = Identifier
    device_id: str = Identifier
    payer_vpa: str = Vpa
    payee_vpa: str = Vpa
    amount_paise: int = Amount
    wrapped_credential: B64Str
    device_signature: B64Str


class BankInstruction(_Timestamped):
    version: str = PROTOCOL_VERSION
    #: Required -- the bank must verify under the same suite the switch signed
    #: with. A missing or mismatched suite is a hard failure, never a default.
    suite_id: str = Field(max_length=64)
    txn_id: str = Identifier
    role: str = Field(pattern=r"^(remitter|beneficiary)$")
    vpa: str = Vpa
    counterparty_vpa: str = Vpa
    amount_paise: int = Amount
    switch_signature: B64Str


class ReversalInstruction(_Timestamped):
    version: str = PROTOCOL_VERSION
    suite_id: str = Field(max_length=64)
    txn_id: str = Identifier
    role: str = Field(pattern=r"^(remitter|beneficiary)$")
    vpa: str = Vpa
    amount_paise: int = Amount
    switch_signature: B64Str


class BankAck(_Base):
    version: str = PROTOCOL_VERSION
    suite_id: str = Field(max_length=64)
    txn_id: str = Identifier
    role: str = Field(pattern=r"^(remitter|beneficiary)$")
    vpa: str = Vpa
    amount_paise: int = Amount
    status: str = Field(pattern=r"^(OK|DECLINED)$")
    reason: str = Field(default="", max_length=MAX_REASON_LEN)
    bank_signature: B64Str


class PayResponse(_Base):
    version: str = PROTOCOL_VERSION
    suite_id: str = ""
    txn_id: str
    status: str  # "SUCCESS" | "FAILED"
    reason: str = ""
    remitter_ack: BankAck | None = None
    beneficiary_ack: BankAck | None = None
    #: True when a debit was reversed because the credit leg could not complete.
    reversed: bool = False


class AccountView(_Base):
    vpa: str
    balance_paise: int
    #: Which bank's ledger this balance came from. Both banks keep their own
    #: books, so a transfer shows as a debit at one and a credit at the other;
    #: collapsing them into a single number would hide exactly that.
    bank: str = ""

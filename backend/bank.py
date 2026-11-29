"""PQ-UPI bank (remitter or beneficiary).

Security properties this service is responsible for:

* **Idempotent settlement.** A validly signed instruction moves a balance
  exactly once. Replaying it returns the original acknowledgement verbatim
  instead of applying the transfer again.
* **Explicit accounts.** An unknown VPA has no account and is declined. There is
  no default balance.
* **Suite fidelity.** The instruction carries the suite the switch signed under,
  and the bank verifies under exactly that suite -- never a fallback default.
* **Freshness.** Instructions outside the replay window are declined.
* **Compensation.** A signed reversal from the switch restores a debited payer,
  and is itself idempotent.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, HTTPException, Request

import canon
import config
import pqcrypto as pq
from crypto_provider import build_provider
from messages import (
    AccountView,
    BankAck,
    BankInstruction,
    BankKeys,
    ReversalInstruction,
    SwitchKeys,
    b64d,
    b64e,
    parse_ts,
)
from store import Ledger, SettlementLog

ROLE = os.environ.get("ROLE", "remitter")
if ROLE not in ("remitter", "beneficiary"):
    raise RuntimeError(f"ROLE must be 'remitter' or 'beneficiary', got {ROLE!r}")

SWITCH_URL = os.environ.get("SWITCH_URL", "http://127.0.0.1:8100")

provider = build_provider(config.PROVIDER_MODE, config.ALLOW_SIMULATED)
SUITE = pq.get_suite(os.environ.get("BANK_SUITE", pq.DEFAULT_SUITE_ID))

app = FastAPI(title=f"PQ-UPI Bank ({ROLE})", version=config.PROTOCOL_VERSION)

SIGNER = pq.CompositeKeyPair(provider, SUITE)

LEDGER = Ledger()
SETTLEMENTS = SettlementLog()

#: Accounts are provisioned explicitly. Seeded here so the demo has something to
#: move; a real deployment would load them from core banking.
OPENING_BALANCE = int(os.environ.get("OPENING_BALANCE_PAISE", 10_000_000))
for _vpa in os.environ.get("ACCOUNTS", "alice@psp,bob@psp,carol@psp,dave@psp").split(","):
    if _vpa.strip():
        LEDGER.provision(_vpa.strip(), OPENING_BALANCE)

#: Pinned switch verify key. Prefer out-of-band pinning; fall back to first-use.
_SWITCH_KEY: pq.CompositePublicKey | None = None
if os.environ.get("SWITCH_VERIFY_KEY"):
    _SWITCH_KEY = pq.CompositePublicKey.from_bytes(b64d(os.environ["SWITCH_VERIFY_KEY"]))


@app.exception_handler(pq.SuiteNotAcceptable)
async def _suite_error(request: Request, exc: pq.SuiteNotAcceptable):
    raise HTTPException(400, str(exc))


@app.exception_handler(pq.WireFormatError)
async def _wire_error(request: Request, exc: pq.WireFormatError):
    raise HTTPException(400, f"malformed encoding: {exc}")


async def _switch_key() -> pq.CompositePublicKey:
    global _SWITCH_KEY
    if _SWITCH_KEY is None:
        async with httpx.AsyncClient() as client:
            r = await client.get(f"{SWITCH_URL}/switch/keys", timeout=5.0)
            r.raise_for_status()
            keys = SwitchKeys(**r.json())
            _SWITCH_KEY = pq.CompositePublicKey.from_bytes(b64d(keys.verify_public))
    return _SWITCH_KEY


def _fresh(ts: str) -> bool:
    delta = abs((datetime.now(timezone.utc) - parse_ts(ts)).total_seconds())
    return delta <= config.REPLAY_WINDOW_SECONDS


# --------------------------------------------------------------------------- #
# Key distribution
# --------------------------------------------------------------------------- #


@app.get("/bank/keys", response_model=BankKeys)
def bank_keys() -> BankKeys:
    return BankKeys(
        role=ROLE,
        verify_public=b64e(SIGNER.public_key.to_bytes()),
        verify_fingerprint=SIGNER.public_key.fingerprint,
        suite_id=SUITE.suite_id,
        provider=provider.name,
        post_quantum=SUITE.pq and provider.is_post_quantum,
    )


@app.get("/bank/accounts", response_model=list[AccountView])
def bank_accounts() -> list[AccountView]:
    return [
        AccountView(vpa=vpa, balance_paise=bal, bank=ROLE)
        for vpa, bal in sorted(LEDGER.snapshot().items())
    ]


# --------------------------------------------------------------------------- #
# Settlement
# --------------------------------------------------------------------------- #


def _ack(
    suite: pq.CryptoSuite,
    txn_id: str,
    vpa: str,
    amount: int,
    status: str,
    reason: str = "",
) -> BankAck:
    body = canon.ack_canonical(
        suite.suite_id, txn_id, ROLE, vpa, amount, status, reason, is_legacy=suite.is_legacy
    )
    return BankAck(
        suite_id=suite.suite_id,
        txn_id=txn_id,
        role=ROLE,
        vpa=vpa,
        amount_paise=amount,
        status=status,
        reason=reason,
        bank_signature=b64e(SIGNER.sign(suite, config.DOMAIN_ACK, body)),
    )


@app.post("/process", response_model=BankAck)
async def process(instr: BankInstruction) -> BankAck:
    suite = pq.get_suite(instr.suite_id)

    def ack(status: str, reason: str = "") -> BankAck:
        return _ack(suite, instr.txn_id, instr.vpa, instr.amount_paise, status, reason)

    if instr.role != ROLE:
        return ack("DECLINED", f"instruction role {instr.role} != {ROLE}")

    if not _fresh(instr.ts):
        return ack("DECLINED", "instruction timestamp outside the accepted window")

    switch_key = await _switch_key()
    body = canon.instruction_canonical(
        suite.suite_id,
        instr.txn_id,
        instr.role,
        instr.vpa,
        instr.counterparty_vpa,
        instr.amount_paise,
        instr.ts,
        is_legacy=suite.is_legacy,
    )
    if not pq.composite_verify(
        provider, switch_key, suite, config.DOMAIN_BANK_INSTRUCTION, body, b64d(instr.switch_signature)
    ):
        return ack("DECLINED", "switch signature invalid")

    # Idempotency. A replayed instruction must not move money a second time.
    # The stored acknowledgement is returned verbatim so the caller cannot tell
    # the difference, which is exactly the behaviour a payments network wants.
    prior = SETTLEMENTS.get(instr.txn_id)
    if prior is not None:
        if (
            prior["vpa"] != instr.vpa
            or prior["amount_paise"] != instr.amount_paise
            or prior["role"] != instr.role
        ):
            return ack("DECLINED", "txn_id already settled with different terms")
        return BankAck(**prior["ack"])

    if not LEDGER.exists(instr.vpa):
        return ack("DECLINED", "unknown account")

    try:
        if ROLE == "remitter":
            LEDGER.debit(instr.vpa, instr.amount_paise, instr.txn_id)
        else:
            LEDGER.credit(instr.vpa, instr.amount_paise, instr.txn_id)
    except ValueError as exc:
        return ack("DECLINED", str(exc))
    except KeyError:
        return ack("DECLINED", "unknown account")

    result = ack("OK")
    SETTLEMENTS.put(
        instr.txn_id,
        {
            "role": instr.role,
            "vpa": instr.vpa,
            "amount_paise": instr.amount_paise,
            "ack": result.model_dump(),
            "reversed": False,
        },
    )
    return result


@app.post("/reverse")
async def reverse(instr: ReversalInstruction) -> dict:
    """Apply a switch-signed compensating entry for a settled transaction."""
    suite = pq.get_suite(instr.suite_id)

    if instr.role != ROLE:
        raise HTTPException(400, f"reversal role {instr.role} != {ROLE}")
    if not _fresh(instr.ts):
        raise HTTPException(400, "reversal timestamp outside the accepted window")

    switch_key = await _switch_key()
    body = canon.reversal_canonical(
        suite.suite_id, instr.txn_id, instr.role, instr.vpa, instr.amount_paise, instr.ts
    )
    if not pq.composite_verify(
        provider, switch_key, suite, config.DOMAIN_REVERSAL, body, b64d(instr.switch_signature)
    ):
        raise HTTPException(400, "switch signature invalid")

    prior = SETTLEMENTS.get(instr.txn_id)
    if prior is None:
        raise HTTPException(404, "nothing to reverse for this txn_id")
    if prior["vpa"] != instr.vpa or prior["amount_paise"] != instr.amount_paise:
        raise HTTPException(400, "reversal terms do not match the settled transaction")

    # Idempotent: a repeated reversal is acknowledged but applied only once.
    if not SETTLEMENTS.mark_reversed(instr.txn_id):
        return {"status": "OK", "txn_id": instr.txn_id, "already_reversed": True}

    # A remitter reversal refunds the debit; a beneficiary reversal claws back
    # the credit. Either way the entry is journalled as a reversal.
    try:
        if ROLE == "remitter":
            LEDGER.credit(instr.vpa, instr.amount_paise, instr.txn_id, kind="reversal")
        else:
            LEDGER.debit(instr.vpa, instr.amount_paise, instr.txn_id)
    except (ValueError, KeyError) as exc:
        raise HTTPException(409, f"reversal could not be applied: {exc}") from exc

    return {
        "status": "OK",
        "txn_id": instr.txn_id,
        "balance_paise": LEDGER.balance(instr.vpa),
        "already_reversed": False,
    }


@app.get("/bank/health")
def health() -> dict:
    return {
        "role": ROLE,
        "version": config.PROTOCOL_VERSION,
        "provider": provider.name,
        "post_quantum": SUITE.pq and provider.is_post_quantum,
        "suite": SUITE.suite_id,
        "accounts": len(LEDGER.snapshot()),
    }

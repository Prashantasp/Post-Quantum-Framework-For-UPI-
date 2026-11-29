"""PQ-UPI switch.

Security properties this service is responsible for:

* **Suite pinning.** A device's algorithm suite is fixed at bind time. A payment
  that names a different suite is rejected outright, so a downgrade cannot be
  negotiated even by the legitimate device.
* **Authorisation.** A device may only spend from the VPA it was bound to.
* **Freshness.** Requests carry a timestamp checked against a bounded window.
* **Replay.** A transaction id is consumed only after the request has been fully
  authenticated, so an unsigned request cannot burn a victim's id.
* **Atomic settlement.** If the credit leg fails after the debit leg succeeded,
  the switch issues a signed compensating reversal rather than leaving funds in
  limbo.
* **Ack integrity.** Bank acknowledgements are verified against the transcript
  the switch *sent*, never against the fields the bank echoed back.
"""

from __future__ import annotations

import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

import canon
import config
import pqcrypto as pq
from crypto_provider import build_provider
from events import ACTOR_DEVICE, ACTOR_SWITCH, BUS, timed
from messages import (
    AccountView,
    BankAck,
    BankKeys,
    BindRequest,
    BindResponse,
    CapabilityFlags,
    PayRequest,
    PayResponse,
    RegTokenRequest,
    RegTokenResponse,
    SuiteInfo,
    SwitchKeys,
    b64d,
    b64e,
    parse_ts,
)
from store import (
    CapacityError,
    ConflictError,
    DeviceRecord,
    DeviceRegistry,
    RegTokenStore,
    ReplayGuard,
)

REMITTER_URL = os.environ.get("REMITTER_URL", "http://127.0.0.1:8101")
BENEFICIARY_URL = os.environ.get("BENEFICIARY_URL", "http://127.0.0.1:8102")

ALLOWED_ORIGINS = os.environ.get(
    "ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
).split(",")

provider = build_provider(config.PROVIDER_MODE, config.ALLOW_SIMULATED)

#: The suite this switch runs its own long-term keys under.
SUITE = pq.get_suite(os.environ.get("SWITCH_SUITE", pq.DEFAULT_SUITE_ID))

# --------------------------------------------------------------------------- #
# Switch -> bank connection policy (an experimental factor; the default
# preserves the historical per-payment behaviour).
#
#   "fresh"  -- a new httpx.AsyncClient (hence a new connection) per payment.
#   "reused" -- one long-lived client/pool per switch process, opened at
#               application startup and closed at shutdown, shared by every
#               payment's debit, credit and reversal calls.
#
# Only the switch's OUTBOUND bank requests are affected. Protocol, crypto,
# payloads, timeouts and authentication are identical across both modes.
# --------------------------------------------------------------------------- #
BANK_CONN_MODE = os.environ.get("SWITCH_BANK_CONN_MODE", "fresh")
if BANK_CONN_MODE not in ("fresh", "reused"):
    raise RuntimeError(
        f"SWITCH_BANK_CONN_MODE must be 'fresh' or 'reused', got {BANK_CONN_MODE!r}"
    )

_SHARED_BANK_CLIENT: httpx.AsyncClient | None = None


@asynccontextmanager
async def _lifespan(_app: "FastAPI"):
    """Own the long-lived bank client for the whole process in 'reused' mode."""
    global _SHARED_BANK_CLIENT
    if BANK_CONN_MODE == "reused":
        _SHARED_BANK_CLIENT = httpx.AsyncClient()
    try:
        yield
    finally:
        if _SHARED_BANK_CLIENT is not None:
            await _SHARED_BANK_CLIENT.aclose()
            _SHARED_BANK_CLIENT = None


@asynccontextmanager
async def _bank_client():
    """Yield an outbound bank client under the configured connection policy.

    'reused' hands back the one process-wide client (never closed here); 'fresh'
    opens and closes a new client, and therefore a new connection, per call.
    """
    if BANK_CONN_MODE == "reused" and _SHARED_BANK_CLIENT is not None:
        yield _SHARED_BANK_CLIENT
    else:
        async with httpx.AsyncClient() as client:
            yield client


app = FastAPI(title="PQ-UPI Switch", version=config.PROTOCOL_VERSION, lifespan=_lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in ALLOWED_ORIGINS if o.strip()],
    allow_methods=["GET", "POST"],
    allow_headers=["content-type"],
)

# Long-term switch keys. PoC: regenerated each boot; production: load from an
# HSM via a keystore abstraction (see docs/SECURITY_GAPS.md).
KEM = pq.HybridKEMKeyPair(provider, SUITE)
SIGNER = pq.CompositeKeyPair(provider, SUITE)

DEVICES = DeviceRegistry()
TXN_GUARD = ReplayGuard()
REG_TOKENS = RegTokenStore()

#: url -> pinned bank verify key. Pinned on first use and never replaced; an
#: operator can pre-pin via REMITTER_VERIFY_KEY / BENEFICIARY_VERIFY_KEY.
BANK_KEYS: dict[str, pq.CompositePublicKey] = {}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso() -> str:
    return _now().isoformat()


def _preload_pinned_keys() -> None:
    for env, url in (
        ("REMITTER_VERIFY_KEY", REMITTER_URL),
        ("BENEFICIARY_VERIFY_KEY", BENEFICIARY_URL),
    ):
        raw = os.environ.get(env)
        if raw:
            BANK_KEYS[url] = pq.CompositePublicKey.from_bytes(b64d(raw))


_preload_pinned_keys()


# --------------------------------------------------------------------------- #
# Error translation
#
# A bad suite id or a malformed wire structure is a client error. Neither may
# escape as an unhandled exception and surface as a 500.
# --------------------------------------------------------------------------- #


@app.exception_handler(pq.SuiteNotAcceptable)
async def _suite_error(request: Request, exc: pq.SuiteNotAcceptable):
    BUS.emit(stage="suite.reject", label=str(exc), status="fail")
    raise HTTPException(400, str(exc))


@app.exception_handler(pq.WireFormatError)
async def _wire_error(request: Request, exc: pq.WireFormatError):
    raise HTTPException(400, f"malformed encoding: {exc}")


def _resolve_suite(suite_id: str) -> pq.CryptoSuite:
    try:
        return pq.get_suite(suite_id)
    except pq.SuiteNotAcceptable as exc:
        BUS.emit(
            stage="suite.reject",
            label=f"refused suite {suite_id!r}",
            status="fail",
            detail={"reason": str(exc)},
        )
        raise HTTPException(400, str(exc)) from exc


def _check_freshness(ts: str, txn_id: str | None = None) -> None:
    delta = abs((_now() - parse_ts(ts)).total_seconds())
    if delta > config.REPLAY_WINDOW_SECONDS:
        BUS.emit(
            stage="freshness.reject",
            label=f"timestamp outside +/-{config.REPLAY_WINDOW_SECONDS}s window",
            status="fail",
            txn_id=txn_id,
            detail={"skew_seconds": round(delta, 1)},
        )
        raise HTTPException(400, "request timestamp outside the accepted window")


# --------------------------------------------------------------------------- #
# Key distribution
# --------------------------------------------------------------------------- #


@app.get("/switch/keys", response_model=SwitchKeys)
def switch_keys() -> SwitchKeys:
    return SwitchKeys(
        kem_public=b64e(KEM.public_key.to_bytes()),
        verify_public=b64e(SIGNER.public_key.to_bytes()),
        kem_fingerprint=KEM.public_key.fingerprint,
        verify_fingerprint=SIGNER.public_key.fingerprint,
        suite_id=SUITE.suite_id,
        supported_suites=[SuiteInfo(**s.describe()) for s in pq.enabled_suites()],
        provider=provider.name,
        post_quantum=SUITE.pq and provider.is_post_quantum,
    )


@app.get("/switch/health")
def health() -> dict:
    return {
        "version": config.PROTOCOL_VERSION,
        "provider": provider.name,
        "post_quantum": SUITE.pq and provider.is_post_quantum,
        "suite": SUITE.suite_id,
        "bank_conn_mode": BANK_CONN_MODE,
        "devices": DEVICES.count(),
        "reserved_txns": len(TXN_GUARD),
        "replay_window_seconds": config.REPLAY_WINDOW_SECONDS,
        "max_amount_paise": config.MAX_AMOUNT_PAISE,
    }


# --------------------------------------------------------------------------- #
# Device registration
# --------------------------------------------------------------------------- #


@app.post("/register/token", response_model=RegTokenResponse)
def register_token(req: RegTokenRequest) -> RegTokenResponse:
    """Issue a single-use, VPA-bound, expiring registration token.

    Binding used to accept any blob beginning with ``REG:``, which let anyone
    enrol a device against any VPA. The token is now minted and signed by the
    switch itself, so the bind step verifies an authorisation it issued rather
    than one the client asserted.

    In a production deployment this endpoint sits behind the PSP's customer
    authentication (OTP / bank login); here it is open so the demo can run.
    """
    nonce = secrets.token_bytes(32)
    expires = _now() + timedelta(seconds=config.REG_TOKEN_TTL_SECONDS)
    expires_iso = expires.isoformat()

    statement = canon.reg_token_statement(nonce, req.vpa, expires_iso)
    signature = SIGNER.sign(SUITE, config.DOMAIN_REG_TOKEN, statement)

    try:
        REG_TOKENS.issue(nonce, expires.timestamp())
    except CapacityError as exc:
        raise HTTPException(503, str(exc)) from exc

    token = pq._lp(nonce) + pq._lp(req.vpa.encode()) + pq._lp(expires_iso.encode()) + pq._lp(signature)
    BUS.emit(
        stage="register.token",
        label=f"issued registration token for {req.vpa}",
        detail={"vpa": req.vpa, "expires_at": expires_iso, "bytes": len(token)},
    )
    return RegTokenResponse(token=b64e(token), expires_at=expires_iso)


def _verify_reg_token(raw: bytes, vpa: str) -> None:
    """Validate a switch-issued registration token, consuming its nonce."""
    try:
        nonce, token_vpa, expires_iso, signature = pq._parse_exact(raw, 4)
    except pq.WireFormatError as exc:
        raise HTTPException(400, f"malformed registration token: {exc}") from exc

    statement = canon.reg_token_statement(nonce, token_vpa.decode(), expires_iso.decode())
    if not pq.composite_verify(
        provider, SIGNER.public_key, SUITE, config.DOMAIN_REG_TOKEN, statement, signature
    ):
        raise HTTPException(400, "registration token signature invalid")
    if token_vpa.decode() != vpa:
        raise HTTPException(400, "registration token was issued for a different vpa")
    if parse_ts(expires_iso.decode()) < _now():
        raise HTTPException(400, "registration token has expired")
    if not REG_TOKENS.consume(nonce):
        raise HTTPException(400, "registration token already used or unknown")


@app.post("/bind", response_model=BindResponse)
def bind(req: BindRequest) -> BindResponse:
    suite = _resolve_suite(req.suite_id)
    device_pub = pq.CompositePublicKey.from_bytes(b64d(req.device_verify_public))

    BUS.emit(
        stage="bind.request",
        label=f"bind request for {req.vpa}",
        actor=ACTOR_DEVICE,
        target=ACTOR_SWITCH,
        detail={
            "device_id": req.device_id,
            "suite_id": suite.suite_id,
            "device_fingerprint": device_pub.fingerprint,
        },
    )

    statement = canon.bind_statement(
        suite.suite_id,
        req.device_id,
        req.vpa,
        device_pub.to_bytes(),
        req.caps,
        is_legacy=suite.is_legacy,
    )

    with timed() as t:
        ok = pq.composite_verify(
            provider, device_pub, suite, config.DOMAIN_BIND, statement, b64d(req.device_signature)
        )
    BUS.emit(
        stage="bind.verify_pop",
        label="verify device proof-of-possession (composite signature)",
        status="ok" if ok else "fail",
        duration_us=t.us,
        detail={"algorithms": suite.describe()["sig"]},
    )
    if not ok:
        raise HTTPException(400, "device signature invalid")

    try:
        with timed() as t:
            token = pq.unwrap_credential(
                KEM,
                suite,
                config.DOMAIN_KEY_ESTABLISHMENT,
                b64d(req.wrapped_token),
                aad=statement,
                transcript=statement,
            )
    except Exception as exc:
        BUS.emit(stage="bind.unwrap", label="registration token unwrap failed", status="fail")
        raise HTTPException(400, "registration token unwrap failed") from exc
    BUS.emit(
        stage="bind.unwrap",
        label="hybrid KEM decapsulate + AES-GCM open (registration token)",
        duration_us=t.us,
        detail={"algorithms": suite.describe()["kem"]},
    )

    _verify_reg_token(token, req.vpa)
    BUS.emit(stage="bind.token_ok", label="registration token verified and consumed")

    record = DeviceRecord(
        device_id=req.device_id,
        vpa=req.vpa,
        verify_pub=device_pub,
        suite_id=suite.suite_id,
        caps_classical=req.caps.classical,
        caps_hybrid_kem=req.caps.hybrid_kem,
        caps_composite_sig=req.caps.composite_sig,
        bound_at=_iso(),
    )
    try:
        DEVICES.bind(record)
    except ConflictError as exc:
        BUS.emit(stage="bind.conflict", label=str(exc), status="fail")
        raise HTTPException(409, str(exc)) from exc
    except CapacityError as exc:
        raise HTTPException(503, str(exc)) from exc

    binding_cert = SIGNER.sign(suite, config.DOMAIN_BIND, statement)
    BUS.emit(
        stage="bind.complete",
        label=f"device bound to {req.vpa}, suite pinned to {suite.suite_id}",
        actor=ACTOR_SWITCH,
        target=ACTOR_DEVICE,
        detail={"device_id": req.device_id, "binding_cert_bytes": len(binding_cert)},
    )
    return BindResponse(
        suite_id=suite.suite_id,
        device_id=req.device_id,
        device_fingerprint=device_pub.fingerprint,
        binding_cert=b64e(binding_cert),
        bound_at=record.bound_at,
    )


# --------------------------------------------------------------------------- #
# Payment
# --------------------------------------------------------------------------- #


def _fail(txn_id: str, suite_id: str, reason: str, **extra) -> PayResponse:
    BUS.emit(stage="pay.reject", label=reason, status="fail", txn_id=txn_id)
    return PayResponse(txn_id=txn_id, suite_id=suite_id, status="FAILED", reason=reason, **extra)


@app.post("/pay", response_model=PayResponse)
async def pay(req: PayRequest) -> PayResponse:
    BUS.emit(
        stage="pay.request",
        label=f"payment {req.amount_paise / 100:.2f} INR {req.payer_vpa} -> {req.payee_vpa}",
        actor=ACTOR_DEVICE,
        target=ACTOR_SWITCH,
        txn_id=req.txn_id,
        detail={
            "amount_paise": req.amount_paise,
            "payer_vpa": req.payer_vpa,
            "payee_vpa": req.payee_vpa,
            "suite_id": req.suite_id,
        },
    )

    # An unknown or policy-disabled suite is a client error in its own right,
    # answered before any device state is consulted.
    _resolve_suite(req.suite_id)

    dev = DEVICES.get(req.device_id)
    if dev is None:
        raise HTTPException(404, "unknown device; bind first")

    # Suite pinning: the algorithm set is whatever was bound, not whatever the
    # request asks for. This is the downgrade defence.
    if req.suite_id != dev.suite_id:
        BUS.emit(
            stage="pay.downgrade_blocked",
            label=f"suite {req.suite_id!r} does not match the bound suite {dev.suite_id!r}",
            status="fail",
            txn_id=req.txn_id,
        )
        return _fail(req.txn_id, dev.suite_id, "suite does not match the bound device suite")
    suite = _resolve_suite(dev.suite_id)

    # Authorisation: a device may only spend from the VPA it was bound to.
    if req.payer_vpa != dev.vpa:
        BUS.emit(
            stage="pay.authz_blocked",
            label=f"device is bound to {dev.vpa}, not {req.payer_vpa}",
            status="fail",
            txn_id=req.txn_id,
        )
        return _fail(req.txn_id, suite.suite_id, "device is not authorised for this payer vpa")

    if req.payer_vpa == req.payee_vpa:
        return _fail(req.txn_id, suite.suite_id, "payer and payee must differ")

    _check_freshness(req.ts, req.txn_id)

    caps = CapabilityFlags(
        classical=dev.caps_classical,
        hybrid_kem=dev.caps_hybrid_kem,
        composite_sig=dev.caps_composite_sig,
    )
    transcript = canon.pay_canonical(
        suite.suite_id,
        req.txn_id,
        req.device_id,
        req.payer_vpa,
        req.payee_vpa,
        req.amount_paise,
        req.ts,
        caps,
        is_legacy=suite.is_legacy,
    )

    with timed() as t:
        sig_ok = pq.composite_verify(
            provider,
            dev.verify_pub,
            suite,
            config.DOMAIN_PAY,
            transcript,
            b64d(req.device_signature),
        )
    BUS.emit(
        stage="pay.verify_signature",
        label="verify device composite signature over the payment transcript",
        status="ok" if sig_ok else "fail",
        txn_id=req.txn_id,
        duration_us=t.us,
        detail={"algorithms": suite.describe()["sig"], "transcript_bytes": len(transcript)},
    )
    if not sig_ok:
        return _fail(req.txn_id, suite.suite_id, "bad device signature")

    try:
        with timed() as t:
            cred = pq.unwrap_credential(
                KEM,
                suite,
                config.DOMAIN_KEY_ESTABLISHMENT,
                b64d(req.wrapped_credential),
                aad=transcript,
                transcript=transcript,
            )
    except Exception:
        return _fail(req.txn_id, suite.suite_id, "credential unwrap failed")
    if not cred.startswith(b"MPIN:"):
        return _fail(req.txn_id, suite.suite_id, "malformed credential")
    BUS.emit(
        stage="pay.unwrap_credential",
        label="hybrid KEM decapsulate + AES-GCM open (MPIN block)",
        txn_id=req.txn_id,
        duration_us=t.us,
        detail={"algorithms": suite.describe()["kem"], "aad_bytes": len(transcript)},
    )

    # Only now, with the request fully authenticated, is the transaction id
    # consumed. Reserving earlier would let an unsigned request permanently
    # block a victim's txn_id.
    if not TXN_GUARD.reserve(req.txn_id):
        BUS.emit(
            stage="pay.replay_blocked",
            label="transaction id already used",
            status="fail",
            txn_id=req.txn_id,
        )
        raise HTTPException(409, "replayed txn_id")

    async with _bank_client() as client:
        debit = _instruction(
            suite, req.txn_id, "remitter", req.payer_vpa, req.payee_vpa, req.amount_paise, req.ts
        )
        credit = _instruction(
            suite, req.txn_id, "beneficiary", req.payee_vpa, req.payer_vpa, req.amount_paise, req.ts
        )

        try:
            remitter_ack = await _forward(client, REMITTER_URL, suite, debit, "remitter")
        except HTTPException:
            raise
        if remitter_ack.status != "OK":
            return _fail(
                req.txn_id,
                suite.suite_id,
                f"debit declined: {remitter_ack.reason}",
                remitter_ack=remitter_ack,
            )

        try:
            beneficiary_ack = await _forward(
                client, BENEFICIARY_URL, suite, credit, "beneficiary"
            )
        except HTTPException as exc:
            # The credit leg could not be completed at all. The debit has
            # already happened, so it must be compensated before returning.
            reversed_ok = await _reverse(
                client, REMITTER_URL, suite, req.txn_id, "remitter", req.payer_vpa,
                req.amount_paise, req.ts,
            )
            return _fail(
                req.txn_id,
                suite.suite_id,
                f"credit leg unavailable: {exc.detail}",
                remitter_ack=remitter_ack,
                reversed=reversed_ok,
            )

        if beneficiary_ack.status != "OK":
            reversed_ok = await _reverse(
                client, REMITTER_URL, suite, req.txn_id, "remitter", req.payer_vpa,
                req.amount_paise, req.ts,
            )
            return _fail(
                req.txn_id,
                suite.suite_id,
                f"credit declined: {beneficiary_ack.reason}",
                remitter_ack=remitter_ack,
                beneficiary_ack=beneficiary_ack,
                reversed=reversed_ok,
            )

        BUS.emit(
            stage="pay.settled",
            label=f"settled {req.amount_paise / 100:.2f} INR",
            status="ok",
            txn_id=req.txn_id,
            actor=ACTOR_SWITCH,
            target=ACTOR_DEVICE,
        )
        return PayResponse(
            txn_id=req.txn_id,
            suite_id=suite.suite_id,
            status="SUCCESS",
            remitter_ack=remitter_ack,
            beneficiary_ack=beneficiary_ack,
        )


def _instruction(
    suite: pq.CryptoSuite,
    txn_id: str,
    role: str,
    vpa: str,
    counterparty_vpa: str,
    amount: int,
    ts: str,
) -> dict:
    body = canon.instruction_canonical(
        suite.suite_id, txn_id, role, vpa, counterparty_vpa, amount, ts, is_legacy=suite.is_legacy
    )
    return {
        "version": config.PROTOCOL_VERSION,
        # The suite the switch signed under travels with the instruction. Without
        # it the bank would fall back to a default and every signature check
        # would fail (or, worse, succeed under weaker binding rules).
        "suite_id": suite.suite_id,
        "txn_id": txn_id,
        "role": role,
        "vpa": vpa,
        "counterparty_vpa": counterparty_vpa,
        "amount_paise": amount,
        "ts": ts,
        "switch_signature": b64e(SIGNER.sign(suite, config.DOMAIN_BANK_INSTRUCTION, body)),
    }


async def _bank_verify_key(
    client: httpx.AsyncClient, url: str, actor: str
) -> pq.CompositePublicKey:
    """Fetch and pin a bank's verify key.

    Trust-on-first-use over plain HTTP is a real weakness (see SECURITY_GAPS);
    it is mitigated here by pinning -- the key is never replaced once learned --
    and by allowing an operator to pre-pin it out of band via the environment.
    """
    if url not in BANK_KEYS:
        r = await client.get(f"{url}/bank/keys", timeout=5.0)
        r.raise_for_status()
        keys = BankKeys(**r.json())
        key = pq.CompositePublicKey.from_bytes(b64d(keys.verify_public))
        BANK_KEYS[url] = key
        BUS.emit(
            stage="keys.pinned",
            label=f"pinned {actor} bank verify key",
            actor=actor,
            status="warn",
            detail={"fingerprint": key.fingerprint, "trust": "first-use"},
        )
    return BANK_KEYS[url]


async def _forward(
    client: httpx.AsyncClient,
    url: str,
    suite: pq.CryptoSuite,
    instruction: dict,
    actor: str,
) -> BankAck:
    BUS.emit(
        stage="bank.instruct",
        label=f"signed {instruction['role']} instruction -> {actor} bank",
        actor=ACTOR_SWITCH,
        target=actor,
        txn_id=instruction["txn_id"],
        detail={
            "role": instruction["role"],
            "vpa": instruction["vpa"],
            "amount_paise": instruction["amount_paise"],
            "signature_bytes": len(b64d(instruction["switch_signature"])),
        },
    )
    try:
        r = await client.post(f"{url}/process", json=instruction, timeout=10.0)
        r.raise_for_status()
        ack = BankAck(**r.json())
    except HTTPException:
        raise
    except Exception as exc:
        BUS.emit(
            stage="bank.unreachable",
            label=f"{actor} bank did not answer",
            actor=actor,
            status="fail",
            txn_id=instruction["txn_id"],
        )
        raise HTTPException(502, f"{actor} bank unreachable: {exc}") from exc

    # The acknowledgement must answer the instruction that was actually sent.
    # Rebuilding the transcript from the response fields would let a bank sign
    # an ack for an entirely different transaction and have it accepted.
    if (
        ack.txn_id != instruction["txn_id"]
        or ack.role != instruction["role"]
        or ack.vpa != instruction["vpa"]
        or ack.amount_paise != instruction["amount_paise"]
        or ack.suite_id != suite.suite_id
    ):
        BUS.emit(
            stage="bank.ack_mismatch",
            label=f"{actor} bank answered a different instruction",
            actor=actor,
            status="fail",
            txn_id=instruction["txn_id"],
        )
        raise HTTPException(502, "bank ack does not correspond to the instruction sent")

    body = canon.ack_canonical(
        suite.suite_id,
        instruction["txn_id"],
        instruction["role"],
        instruction["vpa"],
        instruction["amount_paise"],
        ack.status,
        ack.reason,
        is_legacy=suite.is_legacy,
    )
    bank_key = await _bank_verify_key(client, url, actor)
    with timed() as t:
        ok = pq.composite_verify(
            provider, bank_key, suite, config.DOMAIN_ACK, body, b64d(ack.bank_signature)
        )
    if not ok:
        BUS.emit(
            stage="bank.ack_invalid",
            label=f"{actor} bank ack signature invalid",
            actor=actor,
            status="fail",
            txn_id=instruction["txn_id"],
        )
        raise HTTPException(502, "bank ack signature invalid")

    BUS.emit(
        stage="bank.ack",
        label=f"{actor} bank: {ack.status}" + (f" ({ack.reason})" if ack.reason else ""),
        actor=actor,
        target=ACTOR_SWITCH,
        status="ok" if ack.status == "OK" else "fail",
        txn_id=ack.txn_id,
        duration_us=t.us,
    )
    return ack


async def _reverse(
    client: httpx.AsyncClient,
    url: str,
    suite: pq.CryptoSuite,
    txn_id: str,
    role: str,
    vpa: str,
    amount: int,
    ts: str,
) -> bool:
    """Issue a signed compensating credit for a debit that cannot be completed."""
    body = canon.reversal_canonical(suite.suite_id, txn_id, role, vpa, amount, ts)
    payload = {
        "version": config.PROTOCOL_VERSION,
        "suite_id": suite.suite_id,
        "txn_id": txn_id,
        "role": role,
        "vpa": vpa,
        "amount_paise": amount,
        "ts": ts,
        "switch_signature": b64e(SIGNER.sign(suite, config.DOMAIN_REVERSAL, body)),
    }
    BUS.emit(
        stage="bank.reverse",
        label=f"credit leg failed -- reversing debit of {amount / 100:.2f} INR",
        actor=ACTOR_SWITCH,
        target=role,
        status="warn",
        txn_id=txn_id,
    )
    try:
        r = await client.post(f"{url}/reverse", json=payload, timeout=10.0)
        r.raise_for_status()
        ok = r.json().get("status") == "OK"
    except Exception as exc:
        BUS.emit(
            stage="bank.reverse_failed",
            label=f"reversal could not be applied: {exc}",
            actor=role,
            status="fail",
            txn_id=txn_id,
        )
        return False
    BUS.emit(
        stage="bank.reversed",
        label="debit reversed; payer made whole",
        actor=role,
        target=ACTOR_SWITCH,
        status="ok" if ok else "fail",
        txn_id=txn_id,
    )
    return ok


# --------------------------------------------------------------------------- #
# Observability -- drives the live visualisation
# --------------------------------------------------------------------------- #


@app.get("/events")
def events(after: int = 0, txn_id: str | None = None) -> dict:
    return {"latest_seq": BUS.latest_seq(), "events": BUS.history(after, txn_id)}


@app.get("/events/stream")
async def events_stream(after: int = 0) -> StreamingResponse:
    return StreamingResponse(
        BUS.stream(after_seq=after),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/accounts", response_model=list[AccountView])
async def accounts() -> list[AccountView]:
    """Balances from both banks, each labelled with the ledger it came from.

    The two banks keep independent books: a transfer is a debit on the
    remitter's ledger and a credit on the beneficiary's. Merging them into one
    figure per VPA would report whichever bank answered first and hide the
    movement entirely, so both views are returned.
    """
    out: list[AccountView] = []
    async with _bank_client() as client:
        for url, role in ((REMITTER_URL, "remitter"), (BENEFICIARY_URL, "beneficiary")):
            try:
                r = await client.get(f"{url}/bank/accounts", timeout=5.0)
                r.raise_for_status()
                for row in r.json():
                    out.append(AccountView(**{**row, "bank": role}))
            except Exception:
                continue
    return sorted(out, key=lambda a: (a.vpa, a.bank))

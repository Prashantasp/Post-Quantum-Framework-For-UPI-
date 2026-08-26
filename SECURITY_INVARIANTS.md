# Security invariants

The properties the implementation is required to hold, and where each is
enforced. Status reflects the current code, verified by the named tests.

---

## INVARIANT 1 — NO DOWNGRADE

*If hybrid cryptography is required by policy, a classical-only exchange or
signature must never be accepted. Changing the crypto suite, KEM algorithm,
signature algorithm, capability flags or protocol version must invalidate the
transcript, the signature and the key derivation.*

**Status: ENFORCED.** Three independent mechanisms:

1. **Suite pinning.** The suite is fixed at enrolment and stored on the device
   record. A payment naming any other suite is rejected before verification —
   the request cannot select the algorithm set, the binding did.
   (`switch.py`, `pay`; `test_suite_switch_after_binding_is_refused`)
2. **Transcript binding.** The suite identifier is the **first field** of every
   v2 canonical statement, alongside protocol version and capability flags.
   (`canon.py`; `test_suite_id_is_the_first_signed_field`)
3. **Domain binding.** Every signed message is prefixed
   `"{suite_id}|{domain}|"` and every HKDF `info` carries the same prefix, so a
   value produced under one suite cannot be reinterpreted under another.
   (`pqcrypto.CryptoSuite`)

Weak suites are additionally **disabled by policy**: `LEGACY_POC_V1` can be
named but `get_suite` refuses to return it for use.
(`test_legacy_suite_cannot_be_negotiated_on_the_wire`)

There is no PQ-optional verification path. `composite_verify` requires both
halves and evaluates both without short-circuiting.
(`test_both_signature_halves_are_required`)

---

## INVARIANT 2 — TRANSCRIPT BINDING

*All security-sensitive negotiated and authorisation context must be bound to
the cryptographic transcript.*

**Status: ENFORCED.**

| Statement | Bound fields |
|---|---|
| BIND | suite_id, version, device_id, vpa, device_verify_public, caps |
| PAY | suite_id, version, txn_id, device_id, payer_vpa, payee_vpa, amount_paise, ts, caps |
| INSTRUCTION | suite_id, version, txn_id, role, vpa, counterparty_vpa, amount_paise, ts |
| ACK | suite_id, version, txn_id, role, vpa, amount_paise, status, reason |
| REVERSAL | suite_id, version, `"REVERSAL"`, txn_id, role, vpa, amount_paise, ts |
| REG-TOKEN | `"REG-TOKEN"`, version, nonce, vpa, expires |

All fields are `u32`-big-endian length-prefixed, so no two distinct field tuples
produce the same byte string. (`test_length_prefixing_prevents_field_confusion`)

Two additions worth calling out, because their absence was exploitable:

- **ACK binds the instruction's identity** (vpa and amount), so the switch can
  rebuild the expected transcript from what it *sent*. Previously the ack
  transcript was rebuilt from the bank's own reply, which let a bank sign an ack
  for an unrelated transaction and have it accepted.
  (`test_ack_for_a_different_transaction_is_refused`)
- **Capability flags come from the device record**, not the request, so they
  authenticate something.

`ts` is a real freshness field now, checked against a bounded window at both the
switch and the banks. A dedicated sequence number is still future work; the
txn_id replay guard plus the timestamp window covers the same ground for a
single-shot payment.

---

## INVARIANT 3 — REPLAY PROTECTION

*Replays of identical transactions, and stale transactions, must be rejected.*

**Status: ENFORCED (in-memory).**

- **Switch**: single-use txn ids in a bounded, TTL'd `ReplayGuard`. The id is
  reserved only *after* the request has fully authenticated — reserving earlier
  let an unsigned request permanently burn a victim's txn_id.
  (`test_unsigned_request_cannot_burn_a_victims_txn_id`)
- **Banks**: idempotent settlement. A replayed instruction returns the original
  acknowledgement verbatim and moves no balance; the same txn_id presented with
  different terms is declined.
  (`test_bank_replay_moves_money_only_once`)
- **Freshness**: requests outside `REPLAY_WINDOW_SECONDS` (default 120 s) are
  refused at both tiers, in both directions.
- **Bounded**: the guard evicts by TTL and by capacity, so replay state cannot
  be grown without limit. (`test_replay_guard_is_bounded`)

**Remaining gap:** all of this is in process memory. A restarted switch forgets
which ids it has seen, reopening the window. Durability is the prerequisite for
calling this production-grade.

---

## INVARIANT 4 — KEY ISOLATION

*Private key material must never cross the keystore abstraction boundary.*

**Status: PRODUCTION GAP.** Private keys are generated in-process and held as
byte strings in Python and JavaScript memory. There is no `SecureKeyStore`.

What *is* enforced: no provider embeds private material in a public key or a
signature. The previous mock provider returned `pub = "mock-pub:" + secret`,
which made every key trivially forgeable; it has been replaced by real
asymmetric constructions in all three providers.
(`test_simulated_provider_does_not_leak_private_keys`)

---

## INVARIANT 5 — AUTHORISED SPEND

*A device may only move funds from the account it was enrolled against.*

**Status: ENFORCED.** `payer_vpa` is compared against the bound VPA on the
device record. Enrolment itself requires a switch-issued token that is signed,
VPA-bound, single-use and expiring, so a device cannot enrol against an account
it has no authorisation for; and an existing `device_id` cannot be rebound to a
different key.
(`test_device_cannot_spend_from_a_vpa_it_is_not_bound_to`,
`test_binding_requires_a_switch_issued_token`,
`test_device_id_cannot_be_taken_over`)

---

## INVARIANT 6 — SETTLEMENT ATOMICITY

*A payment either moves both legs or neither. Funds are never left debited
without a corresponding credit.*

**Status: ENFORCED (best-effort).** If the credit leg declines or is
unreachable, the switch issues a signed, idempotent compensating reversal to the
remitter before responding, and reports `reversed: true`.
(`test_failed_credit_leg_reverses_the_debit`,
`test_unreachable_credit_leg_reverses_the_debit`)

**Remaining gap:** the reversal is attempted once, in-request. If it also fails,
the debit stands and only an event records it. A durable outbox with retry and
reconciliation is required for a real settlement guarantee.

---

## INVARIANT 7 — NON-MALLEABILITY

*A signed or encoded value must have exactly one valid encoding.*

**Status: ENFORCED.** Every wire structure is parsed with `_parse_exact`, which
requires the buffer to be fully consumed; trailing bytes are a parse error.
Length prefixes are capped at 1 MiB so a 4-byte header cannot trigger a huge
allocation. Base64 fields are decoded with `validate=True` at the model
boundary, so padding and stray characters cannot produce alternate encodings of
the same bytes.
(`test_signature_is_not_malleable`,
`test_public_key_parsing_rejects_trailing_bytes`,
`test_oversized_length_prefix_is_rejected`)

---

## INVARIANT 8 — NO SILENT NON-PQ FALLBACK

*The system must never run non-post-quantum cryptography without an operator
explicitly asking for it.*

**Status: ENFORCED.** `PROVIDER_MODE=auto` resolves only to post-quantum
providers (pure-Python FIPS 203/204, or liboqs) and raises if neither is
available. The non-PQ `simulated` provider must be named *and* accompanied by
`PQ_UPI_ALLOW_SIMULATED=1`. The active provider and its `post_quantum` flag are
published on `/switch/keys` and `/switch/health`, and the console shows a
prominent banner when it is false.
(`test_auto_never_selects_a_non_post_quantum_provider`,
`test_simulated_requires_explicit_optin`)

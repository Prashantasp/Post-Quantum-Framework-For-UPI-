# Security posture

Two tables: what the protocol now enforces, and what is still missing before
this could be deployed. Every row in the first table has a regression test in
`backend/tests/security/`; the test name is given so a claim can be checked
rather than trusted.

## Enforced

| Threat | Mechanism | Test |
|---|---|---|
| **Suite downgrade** | Suite pinned at enrolment; it is the first field of every signed transcript, and a request naming a different suite is refused. Legacy suites are disabled by policy, not merely unused. | `test_suite_switch_after_binding_is_refused`, `test_legacy_suite_cannot_be_negotiated_on_the_wire` |
| **Harvest-now-decrypt-later** | Wrapping key is `HKDF-SHA384(X25519 ‖ ML-KEM)`. Both must break. | `test_hybrid_kem_binds_suite_domain_and_transcript` |
| **Signature forgery** | Composite ECDSA-P256 + ML-DSA-65; both halves required, no PQ-optional path. | `test_both_signature_halves_are_required` |
| **Signature malleability** | Strict parsing: every wire structure must be consumed exactly. | `test_signature_is_not_malleable` |
| **Unauthorised spend** | A device may only debit the VPA it was bound to. | `test_device_cannot_spend_from_a_vpa_it_is_not_bound_to` |
| **Forged enrolment** | Binding requires a switch-issued token: signed, VPA-bound, single-use, expiring. | `test_binding_requires_a_switch_issued_token`, `test_registration_token_is_single_use` |
| **Device takeover** | Re-binding an existing `device_id` to a different key is a conflict, not an overwrite. | `test_device_id_cannot_be_taken_over` |
| **Transaction replay** | Single-use txn ids at the switch; idempotent settlement at the banks, returning the original ack. | `test_payment_replay_is_refused`, `test_bank_replay_moves_money_only_once` |
| **Pre-emptive txn-id burn** | The txn id is consumed only *after* the request authenticates. | `test_unsigned_request_cannot_burn_a_victims_txn_id` |
| **Stale / future requests** | Bounded freshness window, enforced at switch and banks. | `test_stale_timestamp_is_refused`, `test_future_timestamp_is_refused` |
| **Credential splicing** | The MPIN block is AEAD-bound to its own transcript. | `test_wrapped_credential_cannot_be_lifted_into_another_payment` |
| **Lost funds on partial settlement** | A debit whose credit leg fails or times out is reversed with a signed compensating entry; reversal is idempotent. | `test_failed_credit_leg_reverses_the_debit`, `test_unreachable_credit_leg_reverses_the_debit` |
| **Malicious bank ack** | Acks are verified against the transcript the switch *sent*, and their identifying fields must match the instruction. | `test_ack_for_a_different_transaction_is_refused`, `test_ack_with_a_tampered_status_is_refused` |
| **Value manipulation** | Amounts are bounded and strictly positive at the model boundary, and again at the ledger. | `test_negative_amount_is_rejected_by_validation`, `test_negative_amount_cannot_reach_the_ledger` |
| **Phantom accounts** | Accounts must be provisioned; an unknown VPA is declined, never auto-created. | `test_bank_declines_unknown_accounts` |
| **Resource exhaustion** | Every server-side collection is bounded with an eviction policy. | `test_replay_guard_is_bounded` |
| **Malformed input → 5xx** | Typed errors mapped to 4xx; validation at the model boundary. | `backend/tests/security/test_robustness.py` |
| **Accidental non-PQ deployment** | `simulated` requires an explicit opt-in; `auto` never resolves to it. | `test_auto_never_selects_a_non_post_quantum_provider` |

## Outstanding

| Gap | Current state | Required before production |
|---|---|---|
| **Key custody** | Long-term keys are generated per boot and held in process memory. | Keystore abstraction over an HSM; device keys in StrongBox / Secure Enclave. |
| **PKI & revocation** | Bank and switch keys are pinned on first use, or out of band via env. No certificates, no revocation. | Composite X.509 (see `docs/composite-certs.md`), OCSP/CRL, key rotation. |
| **Durability** | Ledger, device registry and replay guard are in-memory; a restart loses them. | Durable store behind the interfaces in `store.py`. The replay guard in particular is only sound while it survives. |
| **Transport security** | Services speak plain HTTP; the switch↔bank hop is unauthenticated apart from message signatures. | Hybrid TLS (`X25519MLKEM768`) with mutual authentication. |
| **Side channels** | The pure-Python ML-KEM/ML-DSA backend is not constant-time or side-channel hardened. | A vetted, certified implementation. |
| **Enrolment authorisation** | `/register/token` is open so the demo runs unattended. | Behind PSP customer authentication (OTP / SIM binding), rate limited. |
| **Settlement model** | Reversal is best-effort in-request; if the reversal call also fails, the debit stands and only an event records it. | Durable outbox with retry, reconciliation, and a settlement state machine. |
| **Rate limiting / DoS** | No per-device or per-VPA request limits. ML-DSA verification is ~13 ms, so unauthenticated request volume is a real cost. | Rate limiting ahead of signature verification. |
| **Audit** | Events are an in-memory ring buffer, unsigned. | Append-only signed audit log. |
| **Formal analysis** | The protocol has not been machine-checked. | Tamarin/ProVerif model of bind and pay. |

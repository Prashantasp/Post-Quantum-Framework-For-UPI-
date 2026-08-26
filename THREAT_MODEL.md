# Threat model

Threats against the current implementation, the mechanism that addresses each,
and its status. `[ENFORCED]` entries have a regression test in
`backend/tests/security/`; `[GAP]` entries do not yet hold.

## Cryptographic

| Threat | Mechanism | Status |
|---|---|---|
| **Harvest-now-decrypt-later** | Credential blocks wrapped under `HKDF-SHA384(X25519 ‖ ML-KEM-768)`. A CRQC breaking X25519 retroactively still cannot derive the key. | [ENFORCED] |
| **Signature forgery by a CRQC** | Composite ECDSA-P256 + ML-DSA-65. Both halves are required and both are always evaluated. | [ENFORCED] |
| **PQ-stripping** | Blanking the ML-DSA half leaves a valid ECDSA signature and is still rejected. Exercised live by the attack lab's "strip the post-quantum half". | [ENFORCED] |
| **Suite downgrade** | Suite pinned at enrolment, carried as the first signed field, and prefixed into every signature and KDF. Weak suites disabled by policy. | [ENFORCED] |
| **Domain confusion** | A BIND signature cannot verify as a PAY signature: each domain has its own prefix. | [ENFORCED] |
| **Signature malleability** | Strict parsing; trailing bytes are a parse error. | [ENFORCED] |
| **Side-channel key recovery** | None. The pure-Python backend is not constant-time. | [GAP] |

## Transaction

| Threat | Mechanism | Status |
|---|---|---|
| **Amount / payee tampering** | Every field is in the signed transcript. | [ENFORCED] |
| **Transaction replay** | Single-use txn ids at the switch; idempotent settlement at the banks. | [ENFORCED] |
| **Pre-emptive txn-id burn** | The id is consumed only after authentication succeeds. | [ENFORCED] |
| **Stale or post-dated requests** | Bounded freshness window at switch and banks. | [ENFORCED] |
| **Credential splicing** | The MPIN block is AEAD-bound to its own transcript via AAD. | [ENFORCED] |
| **Value manipulation** | Amounts bounded and strictly positive at the model boundary and again at the ledger. | [ENFORCED] |
| **Lost funds on partial settlement** | Signed, idempotent compensating reversal when the credit leg fails. | [ENFORCED, best-effort] |
| **Reversal storm / stuck funds** | If the reversal call itself fails, the debit stands; only an event records it. | [GAP] |

## Identity and authorisation

| Threat | Mechanism | Status |
|---|---|---|
| **Spending from another's VPA** | `payer_vpa` must equal the bound VPA. | [ENFORCED] |
| **Forged enrolment** | Registration token is switch-signed, VPA-bound, single-use and expiring. | [ENFORCED] |
| **Device-id takeover** | Re-binding to a different key is a 409 conflict, not an overwrite. | [ENFORCED] |
| **Enrolment abuse** | `/register/token` is unauthenticated so the demo runs; a real deployment must put it behind PSP customer authentication. | [GAP] |
| **Stolen device key** | No revocation; a compromised device key remains valid until the switch restarts. | [GAP] |
| **Certificate spoofing** | Binding certificates are raw composite signatures, not X.509, with no chain to validate. | [GAP] |

## Network and infrastructure

| Threat | Mechanism | Status |
|---|---|---|
| **Bank ack forgery** | Banks composite-sign acks; the switch verifies against the transcript it *sent* and checks the ack's identifying fields match the instruction. | [ENFORCED] |
| **Malicious bank cross-transaction ack** | Ack must correspond to the instruction sent, or the leg fails with 502. | [ENFORCED] |
| **Bank key substitution** | Keys are pinned on first use and never replaced; an operator can pre-pin out of band via the environment. | [PARTIAL] |
| **First-use MITM on bank keys** | Trust-on-first-use over plain HTTP: an attacker present at the first fetch owns that bank permanently. | [GAP] |
| **Transport interception** | No TLS in the PoC. Assumed hybrid TLS (`X25519MLKEM768`) in deployment. | [GAP] |
| **Resource exhaustion** | Every server-side collection is bounded with an eviction policy; field lengths and amounts are capped. | [ENFORCED] |
| **Verification-cost DoS** | ML-DSA verification is ~13 ms in the pure backend and runs before rate limiting. Unauthenticated volume is a real cost. | [GAP] |
| **Malformed input → 5xx** | Typed errors mapped to 4xx; validation at the model boundary. | [ENFORCED] |

## Deployment

| Threat | Mechanism | Status |
|---|---|---|
| **Accidental non-PQ deployment** | `auto` resolves only to post-quantum providers; `simulated` needs an explicit opt-in and is surfaced in `/switch/health` and the console. | [ENFORCED] |
| **Memory extraction of keys** | Keys live in process memory; no keystore abstraction. | [GAP] |
| **State loss on restart** | Ledger, device registry and replay guard are in-memory. A restart reopens the replay window. | [GAP] |
| **Audit tampering** | Events are an unsigned in-memory ring buffer. | [GAP] |

## Attackers modelled

- **Network attacker** — intercepts, modifies, drops, replays and reorders.
  Addressed at the application layer; transport security is assumed, not
  implemented.
- **Compromised PSP app** — can sign anything the device key can sign, but is
  confined to the bound VPA and the pinned suite.
- **Compromised bank** — cannot forge the switch's instructions, cannot make the
  switch accept an ack for a different transaction, and cannot flip DECLINED to
  OK without the switch's verification failing.
- **Quantum attacker (CRQC)** — cannot decrypt recorded credential blocks or
  forge composite signatures, assuming ML-KEM and ML-DSA hold.
- **Insider** — not addressed. Keys are in process memory and the audit log is
  unsigned.

# Security model

What is being protected, from whom, and where the boundaries sit.
See [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) for the properties that are
enforced and [THREAT_MODEL.md](THREAT_MODEL.md) for the threat matrix.

## 1. Assets

| Asset | Protection |
|---|---|
| Device composite private key | Browser memory `[GAP]`; belongs in StrongBox / Secure Enclave |
| Switch hybrid KEM + composite signing keys | Process memory `[GAP]`; belongs in an HSM |
| Bank composite signing keys | Process memory `[GAP]` |
| MPIN blocks in transit | AES-256-GCM under a hybrid-derived key, AAD-bound to the request transcript |
| Registration tokens | Switch-signed, VPA-bound, single-use, expiring; hybrid-wrapped in transit |
| Transaction integrity (amount, payer, payee, time) | Inside the composite-signed transcript |
| Ledger balances | Explicit accounts, bounded positive amounts, idempotent settlement |

## 2. Attackers modelled

- **Network attacker** — intercepts, modifies, drops, replays and reorders
  traffic. Defended at the application layer; transport security is assumed.
- **Compromised PSP app** — controls the device key. It can sign anything that
  key can sign, but is confined to the bound VPA and the pinned suite, and
  cannot replay its own transactions.
- **Compromised bank** — a malicious bank service. It cannot forge switch
  instructions, cannot have an ack accepted for a different transaction, and
  cannot flip DECLINED to OK.
- **Quantum attacker (CRQC)** — cannot decrypt recorded credential blocks or
  forge composite signatures, assuming ML-KEM and ML-DSA hold.
- **Insider** — not defended against. Keys are in process memory and the audit
  log is unsigned.

## 3. Trust boundaries

**Device ↔ Switch.** The strongest boundary. The device proves possession of its
composite key at enrolment; the switch proves possession of its own key by
returning a binding certificate the device verifies. Credentials are wrapped
under a key derived from a fresh hybrid encapsulation and bound to the request
transcript, so a wrapped block is useless in any other request. The switch never
receives a private key. `[ENFORCED]`

**Switch ↔ Bank.** Instructions are composite-signed by the switch and verified
by the bank; acknowledgements are composite-signed by the bank and verified by
the switch *against the transcript it sent*. Bank keys are pinned on first use.
The first fetch is unauthenticated, which is the weak point. `[PARTIAL]`

**Process ↔ Key material.** No keystore abstraction exists; private keys are
ordinary byte strings in memory. `[GAP]`

**Transport.** No TLS in the PoC. A deployment is assumed to run hybrid TLS
(`X25519MLKEM768`) underneath; the credential wrapping and composite signatures
are the application-layer defence in depth that does not depend on it. `[GAP]`

## 4. Goals

| Goal | Status |
|---|---|
| **Confidentiality against a future CRQC** — recorded MPIN blocks stay unreadable | ENFORCED |
| **Unforgeability against a CRQC** — signatures hold | ENFORCED |
| **No downgrade** — the negotiated suite cannot be weakened after enrolment | ENFORCED |
| **Authorisation** — a device spends only its own account | ENFORCED |
| **Freshness and replay resistance** — within a single process lifetime | ENFORCED |
| **Settlement atomicity** — no debit without a credit or a reversal | ENFORCED, best-effort |
| **Availability under load** | NOT ADDRESSED — no rate limiting ahead of signature verification |
| **Key custody** | NOT ADDRESSED |
| **Durability** | NOT ADDRESSED |

## 5. Assumptions

1. ML-KEM-768 and ML-DSA-65 remain computationally secure, including against a
   CRQC. The hybrid construction means a break of the *classical* half alone is
   survivable; a break of the PQ half alone is likewise survivable for
   confidentiality, since the key derives from both.
2. The chosen implementation is correct. The pure-Python backend is
   standards-compliant but **not** side-channel hardened; a deployment should
   use a certified implementation.
3. The execution environment respects process boundaries. This is currently the
   *only* thing protecting private keys.
4. Clocks across switch and banks agree to within the freshness window
   (default 120 s).
5. Transport confidentiality and integrity are provided underneath. Nothing here
   relies on it for authenticity, but bank-key trust-on-first-use does rely on
   it for the initial fetch.

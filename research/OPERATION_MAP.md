# Operation map — where each cryptographic operation executes

*Written for the research team, to make the trust boundary explicit before any
performance claim. Derived by reading `backend/switch.py`, `backend/bank.py`,
`backend/pqcrypto.py` and `frontend/lib/pqcrypto.ts`; verified by the
integration tests.*

This is a **UPI-inspired experimental overlay**, not a verified implementation
of production UPI. It models one customer device, a switch, and two simulated
banks (remitter and beneficiary), each a separate FastAPI service.

## Actors, key custody, and who can decrypt the credential

| Actor | Private keys it holds | Can decrypt the MPIN credential? | Runtime today |
|---|---|---|---|
| **Customer device** | Device composite signing key: ECDSA-P256 priv **+** ML-DSA priv | **No** — it *wraps to* the switch's KEM public key | Browser (`@noble/post-quantum`, TypeScript) or a Python client (benchmarks / `client_sim.py`) |
| **Switch** | Switch hybrid KEM key: X25519 priv **+** ML-KEM decaps key; Switch composite signing key | **Yes** — the credential is wrapped to the switch KEM key | Python (`pure`/`liboqs` provider) |
| **Remitter bank** | Bank composite signing key | No (never sees the wrapped credential) | Python |
| **Beneficiary bank** | Bank composite signing key | No | Python |

The MPIN block is encrypted **to the switch** (AES-256-GCM under a key derived
by hybrid KEM from the switch's public key). Only the switch decapsulates and
opens it. The banks receive signed debit/credit *instructions*, never the MPIN.

A "composite" signature = ECDSA-P256 **and** ML-DSA, both of which must verify
(hybrid suites). A "hybrid KEM" shared secret = X25519 **and** ML-KEM, combined
through HKDF-SHA384. In the PQC-only research suites the classical half is
dropped; in the classical research suite the PQ half is dropped.

## Per-phase operation map

Legend: **D** = device, **S** = switch, **Br** = remitter bank, **Bb** = beneficiary bank.

### Registration (once per device — long-lived key generation)
| Operation | Actor | When |
|---|---|---|
| Generate device composite keypair (ECDSA + ML-DSA keygen) | D | registration only |
| Issue + sign registration token (composite sign) | S | registration only |
| Wrap registration token to switch KEM (hybrid encaps + AES-GCM) | D | registration only |
| Sign bind statement — proof of possession (composite sign) | D | registration only |
| Verify device PoP (composite verify) | S | registration only |
| Unwrap registration token (hybrid decaps + AES-GCM open) | S | registration only |
| Verify registration-token signature (composite verify) | S | registration only |
| Sign binding certificate (composite sign) | S | registration only |
| Verify binding certificate (composite verify) | D | registration only |

### Connection setup (per session / first use)
| Operation | Actor | When |
|---|---|---|
| Fetch switch KEM + verify keys (`GET /switch/keys`) | D | connection setup |
| Pin bank verify key (trust-on-first-use, or pre-pinned out of band) | S | first instruction to each bank |
| Fetch/accept switch verify key | Br, Bb | first instruction, or pre-pinned |

### Every payment
| Operation | Actor | When |
|---|---|---|
| Build pay transcript; wrap MPIN to switch KEM (hybrid encaps + AES-GCM) | D | every payment |
| Sign pay transcript (composite sign) | D | every payment |
| Verify device signature (composite verify) | S | every payment |
| Unwrap MPIN credential (hybrid decaps + AES-GCM open) | S | every payment |
| Sign debit instruction (composite sign) | S | every payment |
| Verify debit instruction (composite verify) | Br | every payment |
| Sign debit ack (composite sign) | Br | every payment |
| Verify debit ack (composite verify) | S | every payment |
| Sign credit instruction (composite sign) | S | every payment |
| Verify credit instruction (composite verify) | Bb | every payment |
| Sign credit ack (composite sign) | Bb | every payment |
| Verify credit ack (composite verify) | S | every payment |

**Per-payment public-key operation count (hybrid suites):**
- Composite **signs**: 5 — device (1), switch instructions (2), bank acks (2).
- Composite **verifies**: 5 — switch of device (1), switch of acks (2), banks of instructions (2).
- Hybrid KEM: 1 encapsulation (device) + 1 decapsulation (switch).

This is why the in-process *settlement* time is dominated by server-side ML-DSA
work: a single payment drives ten composite sign/verify operations across the
switch and the two banks, over and above the device's own signature.

### Recovery (only when the credit leg fails after a successful debit)
| Operation | Actor | When |
|---|---|---|
| Sign compensating reversal (composite sign) | S | credit-leg failure only |
| Verify reversal, apply compensating credit (idempotent) | Br | credit-leg failure only |

## Trust-boundary notes

- Device cryptography is **not** relocated to the backend. In the browser the
  device key is generated and used by `frontend/lib/pqcrypto.ts`; in the Python
  benchmarks it is generated and used by the load generator process, which
  stands in for the phone. The switch only ever sees public keys, signatures and
  ciphertext wrapped *to it*.
- Suite is **pinned at bind time**. A payment that names a different suite than
  the device was bound under is rejected (`pay.downgrade_blocked`); there is no
  silent downgrade.
- The transaction id is consumed only **after** full authentication, so an
  unsigned request cannot burn a victim's id.
- Recovery state is **in-memory only**. See `research/METHODOLOGY.md` →
  Limitations: there is no durable recovery across a process restart.

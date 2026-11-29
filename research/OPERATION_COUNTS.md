# Per-payment cryptographic operation counts (instrumented)

*Written for the research team. Produced by `scripts/diag_op_counts.py`, which
wraps the provider with a per-primitive counter and injects a distinct counter
into each actor, then drives exactly one payment through the real switch + bank
handlers. These are the explicit counts behind the earlier shorthand "ten
composite operations".*

Counts are a property of the **protocol code path**, so they are **identical**
under the pure-Python, liboqs and simulated providers, and under the fresh and
reused connection modes (connection mode changes transport only, never crypto).
Verified for `PQ-UPI-HYBRID-01`, `RESEARCH-CLASSICAL` and `RESEARCH-PQ-ONLY-768`.

## Successful payment — per actor (hybrid suite, both families)

| Actor | ML-KEM | ML-DSA | X25519 | ECDSA | Phase |
|---|---|---|---|---|---|
| Device (customer) | encaps 1 | sign 1 | keygen 1, exch 1 | sign 1 | every payment |
| Switch | decaps 1 | sign 2, verify 3 | exch 1 | sign 2, verify 3 | every payment |
| Remitter bank | — | sign 1, verify 1 | — | sign 1, verify 1 | every payment |
| Beneficiary bank | — | sign 1, verify 1 | — | sign 1, verify 1 | every payment |
| **Total** | **encaps 1, decaps 1** | **sign 5, verify 5** | **keygen 1, exch 2** | **sign 5, verify 5** | — |

Read as composite operations: **5 composite signatures** (device 1, switch 2
bank-instructions, banks 1 each) and **5 composite verifications** (switch of
device 1, switch of the 2 acks, banks of the 2 instructions), plus **1 hybrid KEM
encapsulation** (device, wrapping the MPIN) and **1 hybrid KEM decapsulation**
(switch, unwrapping it). Each composite operation is one ECDSA **and** one ML-DSA
call; each hybrid KEM operation is one X25519 **and** one ML-KEM call.

### How the family changes per suite (same structure, different algorithms)
- `RESEARCH-CLASSICAL` (classical only): the ML-KEM / ML-DSA columns are 0; only
  X25519 (keygen 1, exch 2) and ECDSA (sign 5, verify 5) run.
- `RESEARCH-PQ-ONLY-768` / `-1024` (PQC only): the X25519 / ECDSA columns are 0;
  only ML-KEM (encaps 1, decaps 1) and ML-DSA (sign 5, verify 5) run.
- `PQ-UPI-HYBRID-01` / `-02` (hybrid): both families run, as in the table above.

This is exactly why the classical baseline is a *negative control*: it performs
the same number of composite operations structurally, but with no post-quantum
work, so a provider label change must not give it a different workload.

## Setup (once per device, not per payment)
Device: 1 composite keypair generation (ECDSA keygen + ML-DSA keygen). Switch:
1 reg-token composite sign, 1 reg-token hybrid unwrap (decaps), 1 PoP verify,
1 binding-cert sign. These are excluded from steady-state payment timing.

## Recovery extra — only when the credit leg fails after a successful debit
Over and above a normal payment, a credit-leg failure adds, at the **switch**,
**1 composite signature** (the compensating reversal: ECDSA sign +1, ML-DSA sign
+1), and at the **remitter bank**, **1 composite verification** of that reversal
plus the compensating credit ledger entry. The beneficiary ack is never produced
(its leg failed), so the switch performs one fewer ack verification than a
successful payment.

## Invariance check
Because the counts come from the protocol code path, the diagnostic confirms the
required cryptographic work does **not** change when the provider implementation
or the connection mode changes. The four-way experiment therefore varies only
*how fast* the same fixed set of operations runs (implementation) and *how* the
switch reaches the banks (connections) — never *how much* crypto is done.

# PQ-UPI — formal design

A post-quantum-safe overlay for UPI device binding, key exchange, and
transaction signing. This document specifies the entities, the cryptographic
suite, the wire messages, the protocol state machines, and the
algorithm-negotiation / downgrade-protection rules implemented in the PoC.

## 1. Scope and threat model

The adversary is a network attacker who can record, drop, replay, and modify
traffic, and who will gain a cryptographically-relevant quantum computer (CRQC)
at some future point. Two distinct threats follow:

- **Harvest-now-decrypt-later (HNDL).** Recorded ciphertext (TLS records, the
  wrapped MPIN/credential block) can be decrypted once a CRQC exists.
  Confidentiality is therefore the *urgent* migration target.
- **Future forgery.** A signature can only be forged with a *live* CRQC at the
  moment of forgery. Authentication can migrate slightly later than key
  establishment, but long-lived device-binding keys must move early.

Shor's algorithm breaks RSA/ECDH/ECDSA. Grover's algorithm only halves the
effective strength of symmetric primitives, so the suite uses AES-256 and
SHA-384.

## 2. Entities and trust boundaries

| Entity | Holds | Verifies |
|---|---|---|
| PSP app (device) | composite signing key (ML-DSA-65 + ECDSA-P256) in a secure element | switch attestation |
| UPI switch (NPCI) | hybrid KEM key (X25519 + ML-KEM-768), composite signing key | device signature, bank acks |
| Remitter bank | composite signing key | switch instruction |
| Beneficiary bank | composite signing key | switch instruction |
| NPCI PQ root CA | composite root key | — (issues certs) |

Trust boundaries: device↔switch (TLS + credential wrap + transaction
signature), switch↔bank (instruction signature), and the PKI that anchors all
public keys. The PoC pre-distributes switch and bank public keys at startup
(`GET /switch/keys`, `GET /bank/keys`); in production these arrive as cached,
CA-issued composite certificates so they are not retransmitted per handshake.

## 3. Cryptographic suite (NIST Category 3)

| Function | Algorithm | Sizes (bytes) |
|---|---|---|
| Key encapsulation | ML-KEM-768 (FIPS 203) | pk 1184 · ct 1088 · ss 32 |
| Classical KEM half | X25519 | pk 32 · ss 32 |
| Signature | ML-DSA-65 (FIPS 204) | pk 1952 · sig 3309 |
| Classical sig half | ECDSA-P256 / SHA-256 | pk 33 (compressed) · sig ~70 (DER) |
| AEAD | AES-256-GCM | nonce 12 · tag 16 |
| KDF / combiner | HKDF-SHA384 | out 32 |

Combiner: `key = HKDF-SHA384(salt="", ikm = ss_x25519 ‖ ss_mlkem, info = "UPI-PQ-v1|" ‖ transcript)`.
Secure if either X25519 or ML-KEM-768 holds. The transcript binds the
operation context (binding statement or transaction), preventing key reuse
across operations and binding the negotiated parameters.

## 4. Wire messages

All byte fields are base64url. Signed/transcript-bound structures use the fixed
length-prefixed encoding in `canon.py` (never JSON) so signer and verifier
agree byte-for-byte.

### 4.1 Key distribution

```
SwitchKeys   { version, kem_public, verify_public, caps }
BankKeys     { version, role, verify_public }
```

### 4.2 Device binding

```
BindRequest  { version, device_id, vpa, device_verify_public,
               wrapped_token, device_signature, caps }
BindResponse { version, device_id, binding_cert, bound_at }
```

`wrapped_token` = `wrap_credential(switch_kem, "REG:<nonce>", aad=stmt, transcript=stmt)`
where `stmt = bind_statement(device_id, vpa, device_pub, caps)`.
`device_signature` = composite signature over `stmt` (proof of possession).
`binding_cert` = switch composite signature over `stmt` (attestation).

### 4.3 Transaction

```
PayRequest   { version, txn_id, device_id, payer_vpa, payee_vpa,
               amount_paise, ts, wrapped_credential, device_signature }
BankInstruction { version, txn_id, role, vpa, amount_paise, ts, switch_signature }
BankAck      { version, txn_id, role, status, reason, bank_signature }
PayResponse  { version, txn_id, status, reason, remitter_ack, beneficiary_ack }
```

`transcript = pay_canonical(txn_id, device_id, payer_vpa, payee_vpa, amount_paise, ts, caps)`.
`wrapped_credential` wraps the MPIN block with `aad = transcript = transcript`,
binding the credential to the exact transaction. `device_signature` is the
composite signature over `transcript`. The switch verifies it, unwraps the
credential, then signs each `BankInstruction`; each bank verifies and returns a
signed `BankAck`.

Amounts are integer **paise** (minor units) — never floats.

## 5. State machines

### 5.1 Device binding

```mermaid
stateDiagram-v2
    [*] --> Unbound
    Unbound --> KeyGen: install / first run
    KeyGen --> Wrapping: ML-DSA + ECDSA keypair in secure element
    Wrapping --> AwaitAttest: POST /bind (wrapped token + PoP signature)
    AwaitAttest --> Bound: binding_cert verifies
    AwaitAttest --> Unbound: switch rejects (bad sig / unwrap fail)
    Bound --> [*]
```

### 5.2 Transaction

```mermaid
stateDiagram-v2
    [*] --> Idle
    Idle --> Signing: user confirms, enters MPIN
    Signing --> Submitted: POST /pay (wrapped MPIN + composite sig)
    Submitted --> SwitchVerify: switch checks device sig + replay
    SwitchVerify --> Failed: bad signature / replayed txn_id / unwrap fail
    SwitchVerify --> Debiting: signed debit -> remitter bank
    Debiting --> Failed: insufficient funds / bad switch sig
    Debiting --> Crediting: signed credit -> beneficiary bank
    Crediting --> Failed: bad switch sig
    Crediting --> Success: both acks verified
    Success --> [*]
    Failed --> [*]
```

## 6. Algorithm negotiation and downgrade protection

`CapabilityFlags {classical, hybrid_kem, composite_sig}` are advertised in the
binding and payment requests. A hybrid-capable switch serves PQ to new clients
and pure-classical to legacy clients (dual stack). Downgrade protection comes
from two mechanisms working together:

1. **Transcript binding.** The negotiated capability set is part of the
   canonical bytes fed into both the HKDF `info` and the signed message. An
   attacker who flips a flag to force a weaker suite changes the transcript,
   which breaks both the KEM key agreement and the signature.
2. **Composite "must verify both."** Verification requires *both* the ECDSA and
   ML-DSA halves to validate, unconditionally — there is no PQ-optional
   parameter. Stripping the PQ half does not yield a valid composite signature,
   so an on-path attacker cannot present a classical-only signature to a
   PQ-aware node. The attack lab exercises exactly this ("strip the
   post-quantum half") against the running switch.

See `docs/composite-certs.md` for the X.509 encoding and a game-based sketch of
the downgrade-resistance argument.

## 7. Key management and rotation

- Device keys: generated in StrongBox / Secure Enclave, non-exportable,
  one per (device, VPA). Re-bind on device change or key compromise.
- Switch / bank keys: in an HSM, rotated on a published schedule. Because
  public keys are cached by relying parties, rotation needs an overlap window
  where both old and new keys verify.
- CA: composite root, offline; issues composite intermediate and leaf certs.

## 8. Migration phases

| Phase | KEM | Signatures | Flag state |
|---|---|---|---|
| 0 inventory | classical | classical | crypto-agility refactor only |
| 1 hybrid KEM | hybrid | classical | `hybrid_kem=true`, `composite_sig=false` |
| 2 hybrid auth | hybrid | composite | all true |
| 3 PQ-only | ML-KEM | ML-DSA | classical halves deprecated on sunset date |

Phase 1 closes the HNDL window first, which is the urgent threat. The PoC
implements the Phase 2 end state with all flags enabled.

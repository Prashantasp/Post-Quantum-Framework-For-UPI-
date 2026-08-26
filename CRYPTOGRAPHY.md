# Cryptography

The suites, domain separations, combiners and encodings used by PQ-UPI. Both the
Python services and the browser client implement exactly what is written here;
`scripts/verify_differential.py` fails if they ever disagree.

---

## 1. Crypto suites

A suite names its own parameter sets. Switching suites is configuration, not a
protocol change.

### PQ-UPI-HYBRID-01 — default

| | |
|---|---|
| KEM | X25519 + ML-KEM-768 (FIPS 203) |
| Signature | ECDSA-P256 + ML-DSA-65 (FIPS 204) |
| AEAD | AES-256-GCM, 12-byte nonce, 16-byte tag |
| KDF | HKDF-SHA384 |

### PQ-UPI-HYBRID-02 — higher assurance

| | |
|---|---|
| KEM | X25519 + ML-KEM-1024 |
| Signature | ECDSA-P256 + ML-DSA-87 |
| AEAD | AES-256-GCM, 12-byte nonce, 16-byte tag |
| KDF | HKDF-SHA384 |

### LEGACY_POC_V1 — **disabled**

The original proof-of-concept construction, retained only so downgrade tests
have a target. `get_suite` refuses to return it unless explicitly asked with
`allow_disabled=True`, which no request path does. It can be named on the wire;
it can never be negotiated.

---

## 2. Domain separation

Every signature and every KDF invocation is bound to exactly one domain. A value
produced for one domain cannot verify or re-derive under another.

| Domain | Use |
|---|---|
| `PQ-UPI/REG-TOKEN/v2` | Switch-issued registration tokens |
| `PQ-UPI/BIND/v2` | Device binding, and the switch's binding certificate |
| `PQ-UPI/PAY/v2` | Transaction initiation |
| `PQ-UPI/KEY-ESTABLISHMENT/v2` | KEM credential wrapping |
| `PQ-UPI/BANK-INSTRUCTION/v2` | Switch → bank instruction |
| `PQ-UPI/ACK/v2` | Bank acknowledgement |
| `PQ-UPI/REVERSAL/v2` | Compensating entry for a failed credit leg |

---

## 3. Combiners and framing

### 3.1 KEM combiner

Derives the 32-byte AEAD key from both shared secrets:

```
key = HKDF-SHA384(
    ikm  = ss_classical ‖ ss_pq,          # X25519 first, then ML-KEM
    salt = b"",                            # empty
    info = b"{suite_id}|{domain}|" ‖ transcript,
    L    = 32,
)
```

An adversary must break **both** primitives. Breaking X25519 retroactively — the
harvest-now-decrypt-later scenario — does not recover the key.

**Empty salt.** Python passes `salt=b""`; noble passes a zero-length array. Both
reduce to an all-zero HMAC key block, so they agree — but this is pinned by a
test vector rather than assumed, because a divergence here silently changes
every derived key.

**Failure behaviour.** A mismatched transcript, domain or suite produces a
different key, and AES-GCM then fails its tag check. Fails closed.

### 3.2 Encapsulation framing

```
encapsulation = u32_be(len(X25519_eph_pub)) ‖ X25519_eph_pub
              ‖ u32_be(len(ML-KEM_ct))      ‖ ML-KEM_ct
```

### 3.3 Wrapped credential framing

```
wrapped = u32_be(len(encapsulation)) ‖ encapsulation
        ‖ u32_be(len(nonce))         ‖ nonce          # exactly 12 bytes
        ‖ u32_be(len(ciphertext))    ‖ ciphertext     # tag appended
```

The AAD is the request transcript, so a wrapped MPIN block lifted out of one
payment cannot be pasted into another.

### 3.4 Composite signatures

```
signature   = u32_be(len(ECDSA_DER)) ‖ ECDSA_DER
            ‖ u32_be(len(ML-DSA))    ‖ ML-DSA

signed over = b"{suite_id}|{domain}|" ‖ transcript
```

Both halves cover the same domain-bound payload, and **both must verify**. There
is no flag to skip the post-quantum half — the earlier `require_pq` parameter
has been removed rather than defaulted, so no caller can reintroduce a
classical-only path. Verification evaluates both halves without short-circuiting,
so failure does not reveal which half was wrong.

ECDSA is DER over SHA-256; the P-256 public key is the compressed point
(33 bytes). ML-DSA uses an empty context string.

---

## 4. Canonical encodings

Everything that gets signed is a sequence of `u32`-big-endian length-prefixed
fields, so no two distinct field tuples can produce the same byte string.

**The suite identifier is the first field of every v2 statement.** The negotiated
algorithm set is part of the signed content, not metadata carried alongside it,
which is what makes a downgrade attempt produce a signature that simply does not
verify.

| Statement | Fields |
|---|---|
| REG-TOKEN | `"REG-TOKEN"`, version, nonce, vpa, expires |
| BIND | suite_id, version, device_id, vpa, device_verify_public, caps |
| PAY | suite_id, version, txn_id, device_id, payer_vpa, payee_vpa, amount_paise, ts, caps |
| INSTRUCTION | suite_id, version, txn_id, role, vpa, counterparty_vpa, amount_paise, ts |
| ACK | suite_id, version, txn_id, role, vpa, amount_paise, status, reason |
| REVERSAL | suite_id, version, `"REVERSAL"`, txn_id, role, vpa, amount_paise, ts |

`caps` is the three capability bits rendered as ASCII, e.g. `111`, taken from the
device record rather than the request.

---

## 5. Strict parsing

Every structure is read with `_parse_exact`: a fixed field count, and the buffer
must be **fully consumed**. Trailing bytes are a parse error, not padding. This
makes signatures and public keys non-malleable — appending arbitrary bytes to a
signature does not yield a second valid encoding of it.

Length prefixes are capped at 1 MiB, so a 4-byte header cannot trigger a large
allocation. Base64 fields are decoded with `validate=True` at the model boundary,
so stray characters cannot produce alternate encodings of the same bytes.

---

## 6. Implementations

| Backend | Post-quantum | Notes |
|---|---|---|
| `pure` (`kyber-py` / `dilithium-py`) | yes | Real FIPS 203/204, pure Python, no compiler. The portable default. |
| `liboqs` | yes | Same algorithms via C, roughly 10× faster. |
| `simulated` | **no** | X25519/Ed25519 padded to PQ wire sizes, for fast protocol tests. Opt-in only. |
| Browser (`@noble/post-quantum`) | yes | ML-KEM-768 / ML-DSA-65. |

The `pure`, `liboqs` and browser implementations produce byte-identical wire
values and interoperate. `simulated` deliberately does not — it cannot talk to a
real ML-KEM/ML-DSA peer, which is why it is never selected implicitly.

Neither PQ backend is side-channel hardened. Production requires a certified
implementation.

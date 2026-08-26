# Composite certificates and downgrade resistance

This note covers how the composite (ECDSA-P256 + ML-DSA-65) keys and signatures
used by PQ-UPI are carried in X.509, and gives a game-based sketch of why the
construction resists downgrade.

## 1. Terminology

- **PQ/T hybrid** — a key-establishment or signature scheme combining a
  post-quantum (PQ) and a traditional (T) algorithm.
- **Composite** — the specific IETF LAMPS approach where the two component
  keys/signatures are bundled into *one* X.509 key and *one* signature, with a
  single composite algorithm identifier. The relevant drafts are
  `draft-ietf-lamps-pq-composite-sigs` (signatures) and
  `draft-ietf-lamps-pq-composite-kem` (KEM). Pin OID numeric values to the exact
  draft revision you deploy; they are still being finalized and have changed
  between revisions, so the names below are placeholders for the registered arcs.

The PoC uses a *non-standard, simplified* framing on the wire
(`lp(ecdsa) ‖ lp(mldsa)`) for clarity. The structures below are what a
production deployment should emit so off-the-shelf X.509 tooling interoperates.

## 2. Composite public key in a certificate

A composite public key is a single `SubjectPublicKeyInfo` whose algorithm is a
composite OID and whose `subjectPublicKey` BIT STRING wraps the DER of a
sequence of the two component `SubjectPublicKeyInfo`s:

```asn1
CompositePublicKey ::= SEQUENCE SIZE (2) OF SubjectPublicKeyInfo
-- component[0] = ML-DSA-65   (id-ml-dsa-65, from FIPS 204 / draft-ietf-lamps-dilithium-certificates)
-- component[1] = ECDSA P-256 (id-ecPublicKey + secp256r1 named curve)

SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm        AlgorithmIdentifier { id-MLDSA65-ECDSA-P256 },
    subjectPublicKey BIT STRING            -- DER of CompositePublicKey
}
```

Component **order is fixed** by the composite OID's definition (PQ component
first in the current drafts). Order is part of the signed certificate, so it
cannot be swapped without invalidating the issuer's signature.

## 3. Composite signature

```asn1
CompositeSignatureValue ::= SEQUENCE SIZE (2) OF BIT STRING
-- [0] = ML-DSA-65 signature
-- [1] = ECDSA-P256 signature (DER ECDSA-Sig-Value: SEQUENCE { r INTEGER, s INTEGER })
```

Both component signatures are computed over the **same** message preceded by a
domain-separating prefix (the composite OID and a fixed label), so a component
signature lifted from a composite cannot be replayed as a stand-alone
single-algorithm signature, and vice versa. Verification requires *both*
components to validate — this is the property `composite_verify` models. There
is no parameter to relax it: an earlier `require_pq` flag was removed rather
than defaulted, so no caller can reintroduce a classical-only path.

## 4. Certificate signed by a composite CA

The leaf's `signatureAlgorithm` and the outer `Certificate.signatureValue` are
themselves composite: the NPCI PQ root signs the `tbsCertificate` with both its
ML-DSA and ECDSA keys. A verifier that only understands the classical half can
still validate the ECDSA component during migration (a "non-aware" verifier),
while a PQ-aware verifier demands both — giving graceful, downgrade-resistant
backward compatibility.

## 5. Downgrade-resistance sketch

Setting: a man-in-the-middle `A` wants a PQ-aware verifier `V` to accept a
session/transaction authenticated under a *weaker* suite than both endpoints
support — e.g. classical-only — so that breaking ECDSA alone (a quantum
adversary) suffices to impersonate.

Two independent barriers:

**(a) Composite unforgeability.** A composite signature is
EUF-CMA secure if *at least one* component is EUF-CMA secure (the standard
result for the "verify-both" combiner with domain separation). Because `V`
always requires both halves, a forged composite must include a valid ML-DSA-65
signature.
Against a purely classical adversary, ML-DSA holds, so no forgery exists.
Against a quantum adversary, ECDSA holds, so still no forgery. Stripping the PQ
component yields a structurally invalid composite — `V` rejects it.

**(b) Transcript-bound negotiation.** The capability flags are committed into
(i) the HKDF `info` that derives every session/credential key and (ii) the
canonical message every signature covers. Model the negotiation as the
adversary choosing a downgraded flag vector `c'` while the endpoints intended
`c`. Then:

- the device's signature is over `transcript(c)`, but `V` recomputes
  `transcript(c')` and verifies against it — the check fails unless `c' = c`;
- the credential key on each side is `HKDF(..., info = prefix ‖ transcript(c))`,
  so a flag flip yields different keys and AES-GCM tag verification fails.

To win, `A` must produce a composite signature over `transcript(c')` that
verifies under the device's genuine key — i.e. forge a composite signature,
contradicting (a). Therefore the probability that `V` accepts a downgraded
suite is bounded by the composite forgery advantage, which is negligible if
either component is secure.

This is a sketch, not a machine-checked proof. A full treatment would model the
KEM as IND-CCA2 (the X-Wing combiner gives this for the hybrid KEM), state the
domain-separation assumptions precisely, and reduce to the EUF-CMA advantage of
ML-DSA-65 and ECDSA-P256 individually.

## 6. Practical notes

- Composite certs are large (an ML-DSA-65 leaf is several KB). **Cache and
  pre-distribute** switch/bank/CA certs to PSP apps so they never appear in the
  handshake — this is the single biggest latency win (see `docs/design.md` §2
  and the performance discussion in the project README).
- If signature *size* dominates a specific link, consider FN-DSA (FALCON,
  FIPS 206) for ~666-byte signatures, accepting the harder constant-time
  implementation (do it inside an HSM).
- Always pin component **order** and **domain-separation labels** to the draft
  revision; mismatches are the most common composite interop failure.

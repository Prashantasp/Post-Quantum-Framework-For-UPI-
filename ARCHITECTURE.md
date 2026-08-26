# Architecture

The current implementation. `[SIMULATED]` marks something that stands in for
real infrastructure; `[GAP]` marks something a production deployment needs and
this does not have.

## Topology

```
  Browser console            Switch                 Banks
  ───────────────            ──────                 ─────
  device keygen              /register/token        /process    (settle)
  composite sign     ──────► /bind          ──────► /reverse    (compensate)
  hybrid wrap                /pay                   /bank/keys
  cert verify        ◄────── /events/stream ◄────── /bank/accounts
```

Two bank instances run from the same module with different `ROLE`: the remitter
debits, the beneficiary credits. Each keeps its own ledger, so a transfer is
visible as a debit on one set of books and a credit on the other.

## Components

### Frontend — PSP application `[SIMULATED]`

Next.js / TypeScript / React. Performs the device half of the protocol for real:
generates a composite key pair, hybrid-wraps the MPIN block to the switch's
ML-KEM key, composite-signs each transcript, and independently verifies the
switch's binding certificate and published key fingerprints. Private keys never
leave the browser.

- `lib/pqcrypto.ts` — wire format, byte-compatible with `backend/pqcrypto.py`
- `lib/wallet.ts` — enrolment and payment flows, plus the attack scenarios
- `lib/api.ts` — switch client and SSE subscription
- `components/` — flow canvas, timeline, cost tiles, attack lab

Crypto: `@noble/post-quantum` (ML-KEM-768, ML-DSA-65), `@noble/curves`
(X25519, P-256), `@noble/hashes` (HKDF-SHA384), WebCrypto (AES-256-GCM).

### Backend — switch and banks `[SIMULATED]`

Python / FastAPI / httpx.

| Module | Responsibility |
|---|---|
| `config.py` | Protocol constants and the security policy — limits, windows, bounds — in one auditable place. |
| `crypto_provider.py` | Three interchangeable backends behind one interface. |
| `pqcrypto.py` | Crypto suites, hybrid KEM, composite signatures, credential wrapping, strict wire parsing. |
| `canon.py` | Deterministic length-prefixed encodings for everything that gets signed. |
| `messages.py` | Pydantic wire models. This is the input-validation boundary: amounts, identifiers, timestamps and base64 are all validated before a handler runs. |
| `store.py` | Bounded replay guard, device registry, ledger, settlement log. |
| `events.py` | Protocol event bus behind the SSE stream. |
| `switch.py` | Enrolment, authorisation, suite pinning, settlement orchestration, compensation. |
| `bank.py` | Signature verification, idempotent settlement, reversals. |

## Crypto providers

Selected by `PROVIDER_MODE`; the active choice is published on `/switch/keys`
and `/switch/health`.

| Mode | Post-quantum | Implementation |
|---|---|---|
| `auto` *(default)* | yes | pure-Python, falling back to liboqs |
| `pure` | yes | `kyber-py` / `dilithium-py` — real FIPS 203/204, no compiler needed |
| `liboqs` | yes | liboqs C library, ~10× faster, needs a toolchain |
| `simulated` | **no** | X25519/Ed25519 padded to PQ wire sizes; opt-in only |

All three produce the same wire sizes, so payload figures and suite switching
behave identically under any of them. The pure and liboqs backends are
byte-compatible with each other and with the browser.

`auto` never resolves to `simulated`: a missing library is a hard error, not a
silent downgrade to non-post-quantum cryptography.

## Crypto agility

A `CryptoSuite` names its own KEM and signature parameter sets. Two are enabled:

| Suite | KEM | Signature |
|---|---|---|
| `PQ-UPI-HYBRID-01` | X25519 + ML-KEM-768 | ECDSA-P256 + ML-DSA-65 |
| `PQ-UPI-HYBRID-02` | X25519 + ML-KEM-1024 | ECDSA-P256 + ML-DSA-87 |

`LEGACY_POC_V1` exists so downgrade tests have a target, and is disabled by
policy — it can be named but never negotiated.

The suite is pinned to the device at enrolment and is the first field of every
signed transcript. Changing parameter sets is a configuration change, not a
protocol change.

## State and storage `[GAP]`

All state is in memory, behind small interfaces in `store.py`:

| Store | Bound | Eviction |
|---|---|---|
| `ReplayGuard` | 100 000 | TTL + capacity |
| `DeviceRegistry` | 50 000 | none (rejects when full) |
| `RegTokenStore` | 50 000 | expiry + capacity |
| `SettlementLog` | 100 000 | FIFO |
| `EventBus` | 2 000 | ring buffer |

Nothing survives a restart. This matters most for the replay guard: a restarted
switch forgets which transaction ids it has seen. Substituting a durable backend
is the intended next step and requires no protocol change.

## Observability

Every security-relevant step — signature verified, KEM decapsulated, downgrade
refused, debit reversed — is published to an event bus with an actor, a target,
a status and a real measured duration. `/events/stream` serves it as
Server-Sent Events; the console renders it as the animated flow, the step
timeline and the latency tiles. The event shape is covered by a test, because
the visualisation depends on it.

## PKI and certificates `[GAP]`

The switch returns a `binding_cert`: a raw composite signature over the binding
statement, which the device verifies. There is no certificate hierarchy, no
chain validation and no revocation. Bank verify keys are pinned on first use, or
pre-pinned out of band through the environment. Production needs composite X.509
(see `docs/composite-certs.md`) and a revocation path.

## Key management `[GAP]`

Long-term switch and bank keys are generated at boot and held in process memory;
device keys live in browser memory. There is no keystore abstraction. Production
requires StrongBox / Secure Enclave on the device and an HSM at the switch and
banks.

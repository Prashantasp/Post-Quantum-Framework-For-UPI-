# PQ-UPI — a post-quantum-safe framework for the UPI network

A working proof of concept of a quantum-resistant overlay for UPI device
binding, key establishment and transaction signing, using the NIST-standardised
post-quantum algorithms in a hybrid (post-quantum **+** classical) construction —
with a live console that renders each transfer as it happens.

- **Hybrid KEM** — X25519 + ML-KEM-768 (FIPS 203), HKDF-SHA384 combiner
- **Composite signatures** — ECDSA-P256 + ML-DSA-65 (FIPS 204); *both* halves
  must verify
- **AEAD** — AES-256-GCM, bound to the request transcript
- **Crypto agility** — a second suite (ML-KEM-1024 + ML-DSA-87) rides the same
  protocol, and the suite is pinned per device and signed into every transcript
- Backend: Python / FastAPI simulating the switch and two banks
- Frontend: Next.js console doing the real post-quantum crypto in-browser
  (`@noble/post-quantum`)

Everything below has been run end to end: 90 backend tests, byte-level TS↔Python
differential vectors, and a browser-code-against-live-switch run in which all
eight attack scenarios are refused.

---

## Quick start

```bash
# backend
python -m venv .venv && source .venv/bin/activate     # Windows: .venv/Scripts/activate
pip install -r backend/requirements.txt

# frontend
cd frontend && npm install && cd ..

# everything: switch :8100, banks :8101/:8102, console :3000
./scripts/run_local.sh
```

Open <http://localhost:3000>, click **Enrol device**, then **Send payment**.

No compiler is required. `kyber-py` / `dilithium-py` provide real FIPS 203/204
ML-KEM and ML-DSA in pure Python, so the default install is genuinely
post-quantum out of the box.

### Provider selection

| `PROVIDER_MODE` | Post-quantum? | Notes |
|---|---|---|
| `auto` *(default)* | yes | pure-Python ML-KEM/ML-DSA; uses liboqs if it is the only one present |
| `pure` | yes | force the pure-Python FIPS 203/204 implementation |
| `liboqs` | yes | ~10× faster; needs `pip install liboqs-python`, cmake and a C toolchain |
| `simulated` | **no** | X25519/Ed25519 stand-ins padded to PQ wire sizes; for fast protocol tests only |

`simulated` additionally requires `PQ_UPI_ALLOW_SIMULATED=1`. Nothing ever falls
back to it implicitly: a missing library is a hard error, never a silent
downgrade to non-post-quantum cryptography. Note that the browser always uses
real ML-KEM/ML-DSA, so the console cannot talk to a `simulated` switch.

---

## Measuring payment cost locally (classical vs PQC vs hybrid)

A **colocated laptop** experiment compares five configurations under an identical
payment flow. Full methodology, definitions and limitations are in
[`research/METHODOLOGY.md`](research/METHODOLOGY.md); where each cryptographic
operation runs is in [`research/OPERATION_MAP.md`](research/OPERATION_MAP.md); the
later phone phase is in [`research/ANDROID.md`](research/ANDROID.md). This is a
UPI-inspired experimental overlay, not production UPI, and the numbers establish
**no** mobile, microcontroller or TPS/latency target.

| Configuration | Key establishment | Signature |
|---|---|---|
| `RESEARCH-CLASSICAL` | X25519 | ECDSA-P256 |
| `RESEARCH-PQ-ONLY-768` | ML-KEM-768 | ML-DSA-65 |
| `PQ-UPI-HYBRID-01` | X25519 + ML-KEM-768 | ECDSA-P256 + ML-DSA-65 |
| `RESEARCH-PQ-ONLY-1024` | ML-KEM-1024 | ML-DSA-87 |
| `PQ-UPI-HYBRID-02` | X25519 + ML-KEM-1024 | ECDSA-P256 + ML-DSA-87 |

Three separate measurement layers (never mixed — in-process timings are **not**
network latency):

```bash
# (a) crypto-operation microbenchmark
python backend/benchmark.py 200 --suite PQ-UPI-HYBRID-01 --json

# (b) in-process integration: full payment, no sockets (writes JSON)
python scripts/benchmark_payment.py --suite RESEARCH-CLASSICAL --iterations 30 --warmup 2 \
    --out research/results/inprocess/RESEARCH-CLASSICAL.json

# (c) HTTP across spawned colocated services (closed-loop, full outcome accounting)
python scripts/benchmark_http.py --spawn --suite PQ-UPI-HYBRID-01 --provider pure \
    --load-model closed --count 80 --concurrency 8 --warmup 5 --deadline-ms 1000 \
    --out research/results/http/PQ-UPI-HYBRID-01.json

# comparison table across all three layers
python scripts/make_comparison.py > research/results/COMPARISON.md
```

Each runner records provider, `post_quantum`, Python + library versions, platform,
source revision and workload settings. The research suites are enabled per-process
via `PQ_UPI_RESEARCH_SUITES=1`. A missing real provider is a hard error, never a
silent simulated fallback. Raw results and the comparison table are under
[`research/results/`](research/results/).

**Measured bottlenecks (baseline only — no optimisations applied):** classical→PQC
cost is dominated by server-side pure-Python ML-DSA (per-payment op counts verified
in [`research/OPERATION_COUNTS.md`](research/OPERATION_COUNTS.md)); over HTTP, a fixed
~250 ms Windows-loopback fresh-connection setup per payment (the switch opens a new
bank client each time) dominates absolute latency, independent of suite. See
`research/METHODOLOGY.md` §6.

**Four-way baseline (provider × connection-mode).** A controlled 2×2 experiment —
pure-Python/liboqs × fresh/reused switch→bank connections — across all five suites.
The switch exposes `SWITCH_BANK_CONN_MODE` (`fresh` default, `reused`), reused owns
one long-lived client per process; reuse is proven at the OS socket level. Measured:
on Windows loopback reused connections cut low-load latency 22× for Classical down
to ~1.5–1.8× for PQC/hybrid. Run it with `python scripts/run_four_way.py`; see
[`research/results/four_way_baseline/REPORT.md`](research/results/four_way_baseline/REPORT.md).

**All four conditions (native liboqs included).** Native liboqs cannot be built on
the Windows host (no 64-bit toolchain), so the full A/B/C/D matrix runs in **WSL**:
`scripts/build_liboqs_wsl.sh` → `scripts/setup_native_wsl.sh` → `scripts/run_four_way_wsl.sh`.
There, the **provider** effect dominates — native liboqs is **~10–14× faster** than
pure-Python for PQC/hybrid (and the Classical control is unchanged, ~1×) — while the
**connection** effect is a small, near-constant ~10 ms on Linux (the ~250 ms was
Windows-loopback-specific). Correctness passes under both real providers (incl.
pure↔liboqs interop). Recommended backend baseline: **native + reused**. See
[`research/results/four_way_native/REPORT.md`](research/results/four_way_native/REPORT.md).

## The console

The UI is not a mock. The browser generates its own composite device key,
hybrid-wraps the MPIN block to the switch's ML-KEM key and composite-signs every
transcript; the switch publishes each protocol step over Server-Sent Events. The
page shows:

- **Transfer flow** — animated topology (device → switch → both banks) driven by
  the live event stream
- **Step timeline** — every signature verified, KEM decapsulated and instruction
  signed, with real per-operation timings
- **Cost of post-quantum protection** — measured payload sizes against their
  classical counterparts
- **Attack lab** — eight tampering scenarios run against the live switch, each
  reporting what stopped it
- **Balances** — both bank ledgers, so a transfer visibly debits one and credits
  the other

---

## Layout

```
├── backend/
│   ├── config.py            protocol constants and the security policy in one place
│   ├── crypto_provider.py   liboqs / pure-Python / simulated backends
│   ├── pqcrypto.py          suites, hybrid KEM, composite signatures, credential wrap
│   ├── canon.py             deterministic encodings for everything that gets signed
│   ├── messages.py          validated wire models (the input-validation boundary)
│   ├── store.py             bounded replay guard, device registry, ledger, settlement log
│   ├── events.py            protocol event bus behind the SSE stream
│   ├── switch.py            UPI switch service
│   ├── bank.py              remitter / beneficiary bank service
│   ├── client_sim.py        CLI walkthrough of the full flow
│   ├── benchmark.py         latency and payload-size harness (--json)
│   └── tests/               90 tests; every closed vulnerability has a regression test
├── frontend/
│   ├── lib/pqcrypto.ts      browser crypto, byte-compatible with pqcrypto.py
│   ├── lib/wallet.ts        the device half of the protocol + attack scenarios
│   ├── lib/api.ts           switch client and SSE subscription
│   ├── components/          flow canvas, timeline, cost tiles, attack lab
│   ├── app/page.tsx         the console
│   └── scripts/             differential + live end-to-end verifiers
├── scripts/
│   ├── run_local.sh         bring up the whole network
│   ├── generate_test_vectors.py
│   └── verify_differential.py
└── docs/
```

---

## Verification

```bash
# 90 backend tests (fast: uses the simulated provider)
pytest

# TS ↔ Python byte-level agreement, then live ML-KEM/ML-DSA interop
python scripts/verify_differential.py

# the browser's own wallet code against a running switch, incl. all 8 attacks
cd frontend && npm run verify:e2e

# latency and payload sizes
python backend/benchmark.py 200
```

`verify_differential.py` runs two tiers. Tier 1 pins the canonical encodings,
suite/domain binding prefixes and HKDF derivation — pure byte manipulation, so
it needs no PQ library and catches the drift that is easiest to miss. Tier 2
exchanges real artefacts in both directions: Python signs and TypeScript
verifies, then TypeScript signs and wraps a credential that Python unwraps.

---

## What the protocol enforces

| Property | Mechanism |
|---|---|
| **Downgrade resistance** | The suite is pinned at enrolment and is the first field of every signed transcript. A payment naming a different suite is refused — even from the legitimate device. |
| **Harvest-now-decrypt-later** | The wrapping key is `HKDF(X25519 ‖ ML-KEM)`. Breaking X25519 retroactively is not enough. |
| **Signature forgery** | Composite ECDSA + ML-DSA; both halves must verify, with no PQ-optional path. |
| **Authorisation** | A device may only spend from the VPA it was bound to. |
| **Enrolment** | Binding requires a switch-issued, VPA-bound, single-use, expiring token. A `device_id` cannot be rebound to a different key. |
| **Replay** | Single-use transaction ids, consumed only *after* authentication; banks settle idempotently and return the original acknowledgement. |
| **Freshness** | Timestamps are checked against a bounded window at both the switch and the banks. |
| **Atomicity** | A debit whose credit leg fails is reversed with a signed compensating entry. |
| **Ack integrity** | Bank acknowledgements are verified against the transcript the switch *sent*, never the fields the bank echoed back. |
| **Malleability** | Every wire structure must be consumed exactly; trailing bytes are a parse error. |
| **Resource exhaustion** | Every server-side collection is bounded with an eviction policy. |

Each row has a regression test in `backend/tests/security/`.

---

## Interop notes (TS ↔ Python)

Byte-level compatibility rests on:

- length prefix = `u32` big-endian; identical framing in `canon.py` and `pqcrypto.ts`
- suite id is the **first field** of every v2 canonical statement
- signed message = `"{suite_id}|{domain}|" ‖ transcript`
- ML-KEM-768 / ML-DSA-65 are the **FIPS final** variants on both sides (not
  legacy Kyber/Dilithium); ML-DSA context empty
- ECDSA = DER signature over SHA-256; P-256 public key compressed (33 bytes)
- HKDF-SHA384, empty salt (equivalent to a zero-filled key block on both sides —
  this is pinned by a vector rather than assumed)
- AES-256-GCM, 12-byte nonce, 128-bit tag appended

`npm run verify:vectors` fails loudly on any divergence.

---

## Remaining production gaps

Tracked in [SECURITY_GAPS.md](SECURITY_GAPS.md). The significant ones:

- Keys live in process memory, not an HSM or secure element.
- No certificate hierarchy or revocation; bank keys are pinned on first use.
- Ledger and registry state is in-memory and does not survive a restart.
- No TLS in the PoC; the transport is assumed to be hybrid TLS
  (`X25519MLKEM768`) in a real deployment.
- The pure-Python PQ backend is not side-channel hardened. Use a vetted,
  certified implementation in production.
- `/register/token` is open so the demo can run; in production it belongs behind
  the PSP's customer authentication.

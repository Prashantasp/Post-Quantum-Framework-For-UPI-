# PQ-UPI — post-quantum-safe framework for UPI (proof of concept)

A working PoC of a quantum-resistant overlay for UPI device binding, key
exchange, and transaction signing, using NIST-standardized post-quantum
algorithms in a hybrid (PQ + classical) construction.

- **Hybrid KEM** — X25519 + ML-KEM-768 (FIPS 203), HKDF-SHA384 combiner
- **Composite signatures** — ECDSA-P256 + ML-DSA-65 (FIPS 204)
- **AEAD** — AES-256-GCM
- Backend: Python / FastAPI simulating the UPI switch and two banks
- Frontend: Next.js PSP app doing the PQ crypto in-browser (`@noble/post-quantum`)

> Not run in the authoring environment (no network / native libs there). The
> Python compiles cleanly; the TS↔Python wire format is designed for byte-level
> interop (see §Interop). Follow the steps below on your machine.

## Layout

```
pq-upi/
├── README.md
├── docs/
│   ├── design.md            formal design: schemas, state machines, negotiation
│   └── composite-certs.md   X.509 composite encoding + downgrade-resistance sketch
├── backend/
│   ├── pqcrypto.py          hybrid KEM, composite sig, credential wrap (core)
│   ├── canon.py             deterministic encodings for signed/transcript data
│   ├── messages.py          Pydantic wire schemas
│   ├── switch.py            UPI switch service (FastAPI)
│   ├── bank.py              remitter/beneficiary bank service (FastAPI)
│   ├── client_sim.py        end-to-end PSP-app simulator (no npm needed)
│   ├── benchmark.py         crypto latency + payload-size harness
│   └── requirements.txt
├── frontend/
│   ├── lib/pqcrypto.ts       browser crypto, wire-compatible with pqcrypto.py
│   ├── app/page.tsx          PSP app UI (bind + pay)
│   └── package.json
└── scripts/run_local.sh      launch switch + both banks
```

## Backend setup

`liboqs-python` needs the liboqs C library. The simplest path:

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Run the services

```bash
chmod +x scripts/run_local.sh
./scripts/run_local.sh          # switch :8100, remitter :8101, beneficiary :8102
```

Then, in another shell, drive an end-to-end payment:

```bash
cd backend && source .venv/bin/activate
python client_sim.py
```

## Run the benchmark

```bash
cd backend && python benchmark.py 1000
```

Reports per-operation latency (hybrid keygen/encaps/decaps, composite
sign/verify) against a classical X25519 + ECDSA baseline, plus on-wire sizes
and the signature/encapsulation blow-up factors. Expect lattice *compute* to be
competitive with or faster than RSA; the real cost is payload size and its
effect on handshake round trips, which is why the design pre-distributes and
caches public keys (see `docs/design.md` §2).

## Run the frontend

```bash
cd frontend
npm install
npm run dev        # http://localhost:3000  (switch must be running for CORS)
```

Click **Bind device**, then **Pay ₹500 → bob@psp**. The browser generates an
ML-DSA-65 device key, hybrid-wraps the MPIN block to the switch's ML-KEM key,
and composite-signs the transaction. (PoC keys live in memory; production keys
belong in StrongBox / Secure Enclave.)

## Interop (TS ↔ Python)

Byte-level compatibility relies on:

- length prefix = u32 big-endian; framing identical in `canon.py` / `pqcrypto.ts`
- ML-KEM-768 and ML-DSA-65 are the **FIPS final** variants on both sides (not
  legacy Kyber/Dilithium), ML-DSA context empty
- ECDSA = DER signature over SHA-256, P-256 public key compressed (33 bytes)
- HKDF-SHA384, empty salt, `info = "UPI-PQ-v1|" ‖ transcript`
- AES-256-GCM, 12-byte nonce, 128-bit tag appended to ciphertext

`@noble/post-quantum` has changed `sign/verify` argument order across releases;
this code targets `ml_dsa65.sign(secretKey, message)`. Confirm against the
version you install.

## Security caveats (PoC, not production)

- Keys are in process memory, not an HSM / secure element.
- No constant-time / side-channel hardening; use vetted, certified
  implementations in production.
- Device-binding trust here is trust-on-first-use; real UPI anchors it via the
  encrypted-SMS / SIM-binding path and CA-issued composite certificates.
- TLS is assumed to be hybrid (`X25519MLKEM768`) at the transport layer; the
  credential wrap and composite signatures are the application-layer
  defense-in-depth modeled here.

## Where to go next

- `docs/design.md` — schemas, both protocol state machines, migration phases.
- `docs/composite-certs.md` — X.509 composite encoding and the
  downgrade-resistance argument.

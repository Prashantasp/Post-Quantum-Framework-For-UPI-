# Four-way native report — provider × connection-mode (all four conditions, same environment)

*Written for the research team. This campaign runs **A, B, C and D in one
environment** (WSL Ubuntu, native liboqs), so the provider effect and the
connection effect can finally be compared cleanly. Native cryptography and
connection pooling are baseline engineering, not our research contribution.*

Companion files: `ANALYSIS.md` (generated per-suite tables), `manifest.json`
(every cell, seed, versions, environment), `runs/*.json` (raw), `test_results.txt`
(correctness under both providers). See also `research/OPERATION_COUNTS.md` and
`research/results/four_way_baseline/` (the earlier Windows A/B campaign, retained
as background evidence).

## Environment (all four conditions identical except the two factors)

- Platform: `Linux WSL2 (Ubuntu 26.04)`, x86-64, Python 3.14.4. Colocated: switch
  + both banks + load generator share the CPU (recorded).
- **Native setup (reproducible):** `scripts/build_liboqs_wsl.sh` builds liboqs
  **0.16.0** from source with **gcc 15.2.0 + CMake 4.2 + Ninja**, Release,
  `OQS_DIST_BUILD=ON`, shared library, installed user-local to
  `~/liboqs-install` (64-bit ELF `liboqs.so.0.16.0`). `scripts/setup_native_wsl.sh`
  creates a venv with pinned deps and **liboqs-python 0.16.0**, then verifies the
  provider: loads liboqs, enumerates ML-KEM-768/1024 + ML-DSA-65/87, runs KEM key
  establishment (shared secrets match) and ML-DSA sign/verify, and **rejects
  tampered messages and corrupted signatures**. No fallback to simulated crypto.
- Why WSL and not Windows: the Windows host has no 64-bit C toolchain (only 32-bit
  MinGW; no cmake/MSVC), so native liboqs cannot be built there. Per the task, the
  fallback runs **all four conditions in the same (WSL) environment**; the earlier
  Windows A/B numbers are **not** compared directly against these.

> **Clean-experiment caveat:** absolute latencies here are WSL2/Linux loopback
> values and are not directly comparable to the Windows campaign. The four-way
> contrasts below are all within this one environment.

## The four contrasts (low-load, concurrency 1, p50 ms, median of 3 reps)

| Suite | A pure/fresh | B pure/reused | C liboqs/fresh | D liboqs/reused |
|---|---|---|---|---|
| Classical (control) | 22.8 | 12.0 | 22.3 | 12.2 |
| PQC-768/65 | 264.6 | 259.0 | 22.3 | 13.1 |
| Hybrid-768/65 | 251.5 | 257.9 | 24.6 | 15.8 |
| PQC-1024/87 | 334.3 | 292.0 | 24.1 | 15.9 |
| Hybrid-1024/87 | 343.7 | 329.7 | 25.4 | 14.7 |

**Provider effect (pure → liboqs), the dominant factor for post-quantum suites:**

| Suite | A→C (fresh) | B→D (reused) |
|---|---|---|
| Classical (control) | 1.02× (no PQC work) | 0.98× |
| PQC-768/65 | 11.9× | 19.8× |
| Hybrid-768/65 | 10.2× | 16.3× |
| PQC-1024/87 | 13.9× | 18.4× |
| Hybrid-1024/87 | 13.5× | 22.4× |

**Connection effect (fresh → reused), small and near-constant on Linux:**

| Suite | A→B (pure) | C→D (liboqs) |
|---|---|---|
| Classical | 1.9× (−10.8 ms) | 1.8× (−10.1 ms) |
| PQC-768/65 | 1.02× (−5.6 ms) | 1.70× (−9.2 ms) |
| Hybrid-1024/87 | 1.04× (−14.0 ms) | 1.73× (−10.7 ms) |

**Load ladder (concurrency 8), successful TPS (median of reps):** native lifts
PQC/hybrid throughput ~8× fresh (A→C) and ~12–13× reused (B→D); e.g. PQC-768/65
A=6.0 → C=49.3 TPS, B=7.1 → D=90.0 TPS. Classical (control) is ~50 TPS under both
providers; connection reuse alone gives it ~1.6× (A=50.4 → B=82.3). Full table in
`ANALYSIS.md`.

## What the numbers mean

1. **The PQC implementation is the big lever.** Moving pure-Python → native liboqs
   cuts post-quantum payment latency ~10–14× at low load and raises throughput
   ~8–13×. This is the decisive factor for the PQC and hybrid suites.
2. **The connection factor is small on Linux (~10 ms), not ~250 ms.** On this Linux
   loopback a fresh connection costs ~10 ms (seen cleanly on the Classical control:
   22.8 fresh vs 12.0 reused). It is a constant ~10 ms whether crypto is pure or
   native, so as a *ratio* it looks large for native (10 ms out of ~25 ms) and
   negligible for pure (10 ms out of ~260 ms).
3. **The two factors are roughly additive in absolute time**, not multiplicative:
   payment latency ≈ (connection setup ~10 ms) + (crypto, provider-dependent). The
   differing speedup ratios across suites are a consequence of that additive
   structure and the denominator, **not** evidence of a statistical interaction.
   D (native + reused) is simply A with both costs removed.
4. **The Classical control is clean.** Changing the PQC provider leaves Classical
   latency unchanged (22.8 vs 22.3 ms; 12.0 vs 12.2 ms), confirming the control
   carries no post-quantum workload and that a provider label does not alter it.

## Reconciliation of earlier findings (see also `research/results/four_way_baseline/`)

- **The earlier "~250 ms" was a Windows-loopback fresh-connection cost, not crypto
  and not universal.** Here, fresh connections cost ~10 ms. The Windows A/B
  campaign measured a real effect *on Windows*; it does not generalise, and is kept
  as background evidence, not merged with these runs.
- **"250 ms → 15 ms" vs "22.3×"** (Windows): those were two framings of the Windows
  classical measurements — a single-connection socket trace (`connection_trace.json`,
  classical, concurrency 1) and the concurrency-1 low-load A/B latency ratio
  (`four_way_baseline/ANALYSIS.md`, Classical row). They are not the same run; the
  socket trace isolates one connection's setup, the 22.3× is the end-to-end p50
  latency ratio. Both are Windows-specific.
- **~71 connections across ~18 payments is all payment traffic.** The per-purpose
  breakdown (`four_way_baseline/connection_by_purpose.json`) shows enrollment and
  `/switch/health` make **0** switch→bank connections (switch-only endpoints); a
  successful payment drives its debit + credit legs, a reversed payment adds the
  compensating reversal call, and `/accounts` reads both banks. The >1-per-leg
  distinct-connection count in fresh mode reflects Windows-loopback connection
  setup and TIME_WAIT churn; the uncontaminated proof of the policy is the reused
  result — exactly **one persistent connection per bank** regardless of payment
  count.
- **Operation counts** are explicit and instrumented in `research/OPERATION_COUNTS.md`
  (5 composite signatures + 5 composite verifications + 1 ML-KEM encaps + 1 decaps
  per payment), identical across providers and connection modes; the Classical
  control executes **zero** ML-KEM/ML-DSA operations.

## Correctness (both real providers)

Run by `scripts/run_tests_wsl.sh` in the native environment (`test_results.txt`):
- Full suite — **144 passed** — simulated protocol tests + **pure** real-provider
  integration + **reused-mode lifespan** tests + **cross-provider** interop
  (pure↔liboqs: sign with one / verify with the other; encapsulate/decapsulate
  across implementations; composite-signature and credential-wrap interop). (On
  Windows the same suite is 136 passed, 8 skipped — the 8 cross-provider tests skip
  without liboqs.)
- Real-provider integration suite re-run **under liboqs** — **42 passed**:
  successful settlement + ledger invariants, retry/duplicate idempotency, txn-id
  reuse with changed contents, amount/recipient/credential tampering, either
  invalid hybrid signature half, suite substitution, unauthorized devices, and
  credit-failure reversal.

## Limitations

- WSL2 colocated laptop; `/mnt/c` source over the 9p filesystem; services share the
  CPU with the load generator. Not mobile, not microcontroller, not production UPI,
  no sustainable-TPS claim. Linux loopback ≠ Windows loopback ≠ a real network.
- 3 low-load reps + 1 ladder rep per cell; variability shown as min–max. Tail
  percentiles from small samples are indicative only; no strong tail claims.
- Process RSS is Python working set, not cryptographic or Cortex-M memory.

## Conclusion and next research decision

**The native + reused configuration (D) is the clear backend baseline.** It removes
both the implementation cost (native liboqs, ~10–14× faster PQC) and the
connection-setup cost (pooling), giving ~14–16 ms low-load PQC/hybrid payment
latency and ~70–90 TPS at concurrency 8 on this colocated laptop — while the
required cryptographic work and all correctness properties are unchanged, and
correctness passes under both real providers.

Readiness for later Android testing: the backend baseline (native + reused) is
**ready**, since its correctness tests under both providers pass and its
representative payment benchmarks pass. Android itself is **not** validated here.

**Next research decision supported by these measurements:** the server-side PQC
cost is now small with native liboqs, so the remaining first-order cost for the
post-quantum suites is **not** the backend — it is the device/client side (the
phone's own ML-KEM/ML-DSA in the browser) and the on-wire sizes. The next baseline
step is to measure the Android client against this native + reused backend, before
selecting and testing the research optimization. Do not begin Android or the
optimization yet.

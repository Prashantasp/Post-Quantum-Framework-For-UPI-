# Four-way baseline — provider × connection-mode

*Written for the research team. This separates two engineering factors —
**which PQC implementation** runs, and **how the switch connects to the banks** —
so neither is mistaken for the other, and neither is mistaken for a research
contribution. Native cryptography and connection pooling are baseline engineering
improvements, not our novel algorithm.*

Companion artifacts in this directory:
- `ANALYSIS.md` — auto-generated per-suite tables (low-load latency, ladder TPS, the four contrasts).
- `manifest.json` — every cell, its status, order seed, environment, dependencies, revision.
- `connection_trace.json` — OS-socket proof of the connection policy.
- `runs/*.json` — raw per-cell `benchmark_http` output.
- `op_counts_*.json` — instrumented per-actor operation counts (see `research/OPERATION_COUNTS.md`).

## Design

| Experiment | PQC provider | switch→bank connections |
|---|---|---|
| **A** | pure-Python (kyber-py / dilithium-py) | fresh (new client per payment) |
| **B** | pure-Python | reused (one long-lived client per switch process) |
| **C** | liboqs (native) | fresh |
| **D** | liboqs (native) | reused |

Run across all five suites: `RESEARCH-CLASSICAL`, `RESEARCH-PQ-ONLY-768`,
`PQ-UPI-HYBRID-01`, `RESEARCH-PQ-ONLY-1024`, `PQ-UPI-HYBRID-02` (discovered from
`pqcrypto.COMPARISON_SUITE_IDS`, not invented).

**Held constant** (changed only the two factors): payment semantics and required
acknowledgements; per-suite security parameters; symmetric encryption (AES-256-GCM)
and KDF (HKDF-SHA384); serialization and payloads; the signing/verification
requirement (both halves in hybrid); worker counts, workload, warm-up, drain,
logging and instrumentation; the load-generator→switch connection behaviour;
account initialization and key lifecycle. The classical suite is a **negative
control**: it contains no PQC operations, and the instrumented operation counts
(`research/OPERATION_COUNTS.md`) confirm the required cryptographic work does not
change when the provider label or connection mode changes.

## liboqs status (experiments C and D)

**Blocked on this laptop.** Importing `oqs` triggers `liboqs-python`'s native
auto-build, which fails: the only compiler present is **32-bit MinGW gcc 6.3.0
(`mingw32`)** while the Python runtime is **64-bit AMD64**, and there is no
`cmake`, no MSVC, and no 64-bit MinGW/clang. A 32-bit compiler cannot produce a
64-bit `oqs` shared library loadable by this Python, and installing a full 64-bit
toolchain is an out-of-scope global environment change.

The `LibOQSProvider` adapter was inspected and is correct: it targets the
finalized `ML-KEM-*` / `ML-DSA-*` mechanisms, preserves protocol encodings,
requires both signature halves in hybrid mode, and raises a clear error when the
library is unavailable (no silent fallback). **C and D are therefore reported as
blocked, never fabricated.** `scripts/run_four_way.py` records the exact failure
in `manifest.json` and will execute C and D automatically once a 64-bit liboqs is
installed. The provider-effect contrasts (A vs C, B vs D) cannot be measured here.

## Connection policy — implemented and proven

`switch.py` now exposes `SWITCH_BANK_CONN_MODE` (`fresh` default, `reused`),
applied **only** to the switch's outbound bank requests (debit, credit, reversal,
and account reads). `reused` owns one `httpx.AsyncClient` for the whole process,
created in a FastAPI `lifespan` at startup and closed at shutdown; `fresh` keeps
the historical per-payment client. Timeouts, payloads, auth and TLS handling are
identical across modes.

Reuse was verified at the OS socket level (`connection_trace.json`), not by the
flag alone — the switch's `/switch/health` also reports the active mode:

| Mode | Distinct switch→bank connections (≈18 payments) | Median latency |
|---|---|---|
| fresh | 71 (≈ one new connection per payment, per bank) | 250 ms |
| reused | **2 (exactly one persistent connection per bank)** | **15 ms** |

This directly attributes the previously-observed ~250 ms: on this Windows
loopback, establishing a **fresh** TCP connection costs ~250 ms, while a reused
connection is ~0 ms. It is connection *establishment*, not cryptography (the trace
used the classical suite, which performs no PQC work), and not "zero network
latency" in reused mode — reuse removes new-connection setup, nothing more. This
is a Windows-loopback characteristic and should not be generalised to other
deployments.

## Results (see `ANALYSIS.md` for the full per-suite tables)

- **A vs B (connection effect, pure-Python):** measured for every suite, at low
  load (concurrency 1, service cost with minimal queueing) and on a bounded load
  ladder (concurrency 8, throughput/queueing). Reused connections remove the
  per-payment fresh-connection cost; the absolute saving is largest where crypto
  is cheapest (classical) and proportionally smaller where pure-Python ML-DSA
  dominates the payment.
- **C vs D, A vs C, B vs D:** blocked (liboqs unavailable). The provider effect —
  expected to be large, since pure-Python ML-DSA is roughly an order of magnitude
  slower than native — **cannot be quantified on this machine** and is not
  estimated here.

### Headline measured effects (30/30 executable cells OK; see `ANALYSIS.md`)

**Connection effect, low load (concurrency 1), p50 latency, B vs A:**

| Suite | A pure/fresh | B pure/reused | B vs A |
|---|---|---|---|
| Classical | 250 ms | 11 ms | **22.3× faster** (−239 ms) |
| PQC-768/65 | 578 ms | 320 ms | 1.81× (−258 ms) |
| Hybrid-768/65 | 578 ms | 316 ms | 1.83× (−262 ms) |
| PQC-1024/87 | 636 ms | 430 ms | 1.48× (−206 ms) |
| Hybrid-1024/87 | 672 ms | 430 ms | 1.56× (−242 ms) |

The **absolute** saving from reuse is near-constant (~240–260 ms — the fresh-
connection tax), but the **relative** speedup falls from 22× (Classical, almost no
crypto) to ~1.5–1.8× (PQC/hybrid), because pure-Python ML-DSA then dominates the
payment. Variability across the two repetitions is tight (e.g. Classical fresh
250–250 ms; PQC-768 fresh 570–586 ms).

**Throughput, load ladder (concurrency 8), successful TPS, B vs A:**

| Suite | A pure/fresh | B pure/reused | B vs A |
|---|---|---|---|
| Classical | 3.8 | 50.2 | **13.2× TPS** |
| PQC-768/65 | 2.3 | 4.7 | 2.04× |
| Hybrid-768/65 | 2.2 | 4.2 | 1.91× |
| PQC-1024/87 | 2.0 | 3.9 | 1.95× |
| Hybrid-1024/87 | 1.9 | 4.1 | 2.16× |

**The two factors interact.** Reusing connections raises Classical throughput
13.2× (connection setup *was* the entire bottleneck), but only ~2× for the PQC/
hybrid suites, where pure-Python ML-DSA remains the bottleneck even with the
connection cost removed. So the connection factor is fully characterised on this
machine; the provider factor — expected to be the large lever for the PQC suites —
is the missing (blocked) half, which is exactly why A vs C / B vs D matter and
must be run on a machine with native liboqs before drawing a provider conclusion.

## Interpreting the two factors (do not conflate)

These five cost sources are kept distinct:
1. **Python implementation cost** — pure-Python ML-KEM/ML-DSA; dominates PQC/hybrid
   payment time (see `research/results/inprocess/` and `crypto_ops/`).
2. **Native cryptographic cost** — liboqs; *unmeasured here* (blocked).
3. **Connection-management overhead** — the ~250 ms fresh-connection tax, removed
   by reuse (proven above).
4. **Queueing / service concurrency** — visible on the ladder (concurrency 8);
   the single-process switch serialises, so per-payment latency rises under load.
5. **Load-generator limits** — the generator pre-signs payments and reuses its own
   client; open-loop scheduling-delay reporting (in `benchmark_http.py`) flags
   saturation when offered rate exceeds achieved throughput.

## Limitations

- Colocated laptop: switch + both banks + load generator share one CPU; recorded,
  not corrected for. Not mobile, not microcontroller, not production UPI, no TPS
  target claimed.
- Windows-loopback networking inflates the fresh-connection cost; Linux loopback
  would differ.
- Process RSS is Python working set, not cryptographic or Cortex-M memory.
- Small, bounded samples; tail percentiles are indicative only. Provider and
  connection effects are not assumed independent — but with C/D blocked, the
  interaction (whether reuse helps more or less under native crypto) is untested.

## Conclusion — is native + reused ready as the backend baseline for Android?

**Partially, with one open item.**
- **Reused connections (B/D factor): ready.** Implemented, default-off,
  lifespan-managed, proven to use one persistent connection per bank, and it
  removes the dominant system-level latency on loopback. This is the connection
  baseline to carry forward.
- **Native provider (C/D): not established on this machine** — blocked purely by a
  missing 64-bit toolchain. The adapter is ready; a machine with liboqs installed
  can run C/D unchanged and complete the provider-effect comparison.

Android has **not** been validated. The recommended backend baseline for the later
phone phase is **pure-Python + reused connections (B)** as the measured floor, with
**native + reused (D)** to be confirmed once a 64-bit liboqs build is available,
before selecting and testing the research contribution.

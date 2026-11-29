# Methodology and limitations — PQ-UPI laptop payment benchmark

*Written for the research team and reviewers. This document is the trustworthy
experimental baseline: it states exactly what was measured, how, and what the
numbers do **not** establish. No performance-optimisation or novelty claims are
made here.*

## 1. What this is

A colocated **laptop** experiment that runs the same payment scenario under five
cryptographic configurations, verifies correctness, and exports reliable
measurements. It is a UPI-inspired experimental overlay, **not** production UPI,
**not** a mobile measurement, and **not** a national-scale capacity study.

All services (switch, remitter bank, beneficiary bank) and the load generator
run on **one Windows laptop** and share its CPU. This is recorded in every
result file (`colocated: true`, `note: ... share this laptop ...`).

## 2. The five fair-comparison configurations

| Config id | Key establishment | Signature | Parameter set |
|---|---|---|---|
| `RESEARCH-CLASSICAL` | X25519 | ECDSA-P256 | classical baseline |
| `RESEARCH-PQ-ONLY-768` | ML-KEM-768 | ML-DSA-65 | PQC-only, 768/65 |
| `PQ-UPI-HYBRID-01` | X25519 + ML-KEM-768 | ECDSA-P256 + ML-DSA-65 | hybrid, 768/65 |
| `RESEARCH-PQ-ONLY-1024` | ML-KEM-1024 | ML-DSA-87 | PQC-only, 1024/87 |
| `PQ-UPI-HYBRID-02` | X25519 + ML-KEM-1024 | ECDSA-P256 + ML-DSA-87 | hybrid, 1024/87 |

"PQC-only" refers to the **public-key** components only. HKDF-SHA384 and
AES-256-GCM (symmetric) and the length-prefixed serialization are identical
across all five, so only the public-key family changes. Payment semantics,
authorization checks, payload meaning and required acknowledgements are
preserved across suites — the same `backend/` code path serves all five; only
the suite's `classical`/`pq` flags differ. Parameter sets are kept **separate**
in results (768/65 vs 1024/87), never collapsed.

The classical row is a **migration baseline**, not a claim of equal security
strength across suites.

Finalized algorithm implementations and versions are recorded in each result
file under `dependencies` / `environment.dependencies` (pure-Python FIPS 203
`kyber-py`, FIPS 204 `dilithium-py`; `cryptography` for X25519/ECDSA-P256).

## 3. Three separate measurement layers

These answer different questions and are **never** mixed. In particular,
in-process timings are **not** network end-to-end latency.

### (a) Cryptographic-operation microbenchmark — `backend/benchmark.py`
Per-operation cost (keygen/encaps/decaps/sign/verify) and on-wire artifact
sizes, isolated from the protocol. Output: `research/results/crypto_ops/*.json`.

### (b) In-process integration benchmark — `scripts/benchmark_payment.py`
A full payment through the real switch + two bank handlers with **no sockets**:
JSON is dispatched straight to the FastAPI handlers and the async `/pay`
coroutine is stepped synchronously. Includes model validation and the complete
crypto + settlement path; **excludes** ASGI middleware, sockets, TLS and the
browser. This isolates *cryptography + settlement logic*. Output:
`research/results/inprocess/*.json`. Device/setup time (registration + long-lived
key generation) is measured separately (`setup_ms`) from steady-state payments.

### (c) HTTP benchmark across running services — `scripts/benchmark_http.py`
A headless load generator that submits payments to a **running** switch over
TCP/HTTP (loopback here). Includes connection setup, serialization, the ASGI
stack and networking. It can spawn a colocated stack (`--spawn`) or attach to an
already-running one (`--switch-url`). Output: `research/results/http/*.json`.

Device-side signing/wrapping is **pre-computed single-threaded in setup** and
excluded from measured latency, so this layer isolates network + server
throughput. (Client crypto cost lives in layers (a) and (b).) This also avoids
signing one device key from many threads at once, which corrupts signatures
under the pure-Python signer.

## 4. Provider policy

`--provider pure` (default) uses real FIPS 203/204 pure-Python ML-KEM/ML-DSA.
`liboqs` is supported when installed. **A missing real provider is a hard error
or a skipped experiment — never an automatic fallback to the non-post-quantum
`simulated` provider.** The simulated provider requires an explicit opt-in flag
and is used only for fast protocol unit tests, never for reported timings.

## 5. Metrics and definitions

- **Clocks.** All local durations use `time.monotonic` / `perf_counter_ns`. The
  benchmark never subtracts clocks from two machines (relevant for Android).
- **Outcome accounting (HTTP).** Every attempt is classified: `offered`,
  `admitted` (got a complete HTTP response), `successful` (status SUCCESS + both
  acks OK), `failed` (definitive non-success, incl. HTTP 4xx/5xx and 409
  replays), `timed_out` (client read timeout), `unresolved` (never classified by
  end of the bounded drain). Timeouts and unresolved are **never** counted as
  successful TPS. `non_success_reasons` gives a reason histogram. `retries` and
  `duplicates` are tracked separately (0 in the steady-state workload: every
  payment uses a unique CSPRNG transaction id; a workload seed never replaces
  secure randomness).
- **Throughput** = successful / wall-seconds (monotonic), successful payments
  only.
- **Client-observed latency** reported as p50 / p95 / p99 / max / mean, for
  successful payments and separately for all responded payments.
- **Deadline misses** are reported with an explicit denominator
  (`deadline_denominator_successful`).
- **Sizes** = length of the JSON request/response body (bytes), excluding HTTP
  headers and TCP/TLS framing (stated in each file as `bytes_definition`).
- **CPU / memory** (HTTP, when `psutil` is installed and the stack is spawned):
  mean/peak CPU% summed across the uvicorn **service process tree** (parent +
  children; can exceed 100% across cores) and peak RSS of that tree. This is a
  Python-process working set — **not** total native-library memory, and **not**
  Cortex-M working memory.
- **Load model** is stated explicitly: closed-loop concurrency (N workers each
  loop request→response) or open-loop arrivals (Poisson at rate λ, with a
  bounded drain and scheduling-delay reporting).

## 6. Key measured findings (bottlenecks, not optimisations)

Two distinct bottlenecks, matched to two distinct questions:

1. **Classical → PQC cost (isolated by the in-process layer).** With the
   pure-Python provider, a full payment's crypto + settlement is ~1 ms for the
   classical baseline versus a few hundred ms for the PQC-only and hybrid
   suites. A single payment drives ten composite sign/verify operations across
   the switch and both banks (see `research/OPERATION_MAP.md`), so server-side
   ML-DSA dominates. Pure-Python ML-DSA is roughly an order of magnitude slower
   than a native (`liboqs`) build; the native provider is the obvious lever for
   the "how much does optimising an unchanged suite help?" question and is **not
   applied here** — this run establishes the baseline only.

2. **System / HTTP cost (isolated by the HTTP layer).** On this Windows laptop,
   establishing a **fresh** TCP connection on loopback costs ~250 ms, while a
   reused connection costs ~0 ms (measured directly: sync-reused ≈ 0 ms,
   sync-fresh ≈ 250 ms, async-fresh ≈ 242 ms). The switch opens a **new** HTTP
   client to the banks on every payment, so each payment pays this fixed
   connection tax once — independent of the cryptographic suite. This dominates
   absolute HTTP latency here and is a Windows-loopback characteristic; on Linux
   loopback it would be far smaller. **Connection reuse / pooling at the switch
   is the indicated next step**, and is deliberately not implemented in this
   baseline.

Consequence: the cleanest classical-vs-PQC *crypto* comparison is the in-process
layer; the HTTP layer's absolute numbers are bounded by the connection tax above
and should be read as system behaviour of the current (non-pooling) switch on
Windows loopback, not as the cost of post-quantum cryptography.

**Follow-up controlled experiment.** The provider and connection factors are
isolated in a 2×2 matrix (pure/liboqs × fresh/reused connections) across all five
suites — see `research/results/four_way_baseline/` (`ANALYSIS.md`, `manifest.json`,
`connection_trace.json`) and `research/OPERATION_COUNTS.md`. The switch now exposes
an explicit `SWITCH_BANK_CONN_MODE` (`fresh` default, `reused`) applied only to its
outbound bank calls; `reused` owns one long-lived client per process via a FastAPI
lifespan. Connection reuse is verified at the OS socket level, not merely by the
flag. The native (liboqs) provider half may be blocked by local toolchain
availability; when so, it is reported as blocked, never fabricated.

## 7. Limitations (what these numbers do NOT establish)

- **Not mobile.** The device crypto here runs in Python on the laptop, not on a
  phone. Android performance is a separate, later stage (see
  `research/ANDROID.md`).
- **Not a microcontroller measurement.** Python process RSS is not Cortex-M
  working memory. Cortex-M testing is a separate future stage.
- **Not production UPI** and not a capacity/scale study. Do not infer sustainable
  national-scale TPS from these small, colocated smoke runs. Tail percentiles
  from small samples are indicative only.
- **Colocated resource contention.** Services and the load generator share one
  laptop and compete for CPU; recorded, not corrected for.
- **In-memory state / recovery.** All switch and bank state is in memory. The
  switch issues a signed compensating reversal when the credit leg fails after a
  debit (tested), but there is **no durable recovery across a process restart**:
  restarting a service loses its ledger, settlement log and reserved-txn set.
  Durable recovery is explicitly out of scope for this baseline.
- **Windows loopback networking** inflates the HTTP absolute latencies as
  described in §6.
- **1,000 TPS / latency / performance-loss targets are NOT claimed.** This run
  establishes the baseline and the measured bottlenecks that should guide the
  next research decision; it does not establish any throughput or latency target.

## 8. Reproduction

From the repository root, using the project's Python environment (`.winvenv` on
this machine; any venv with `backend/requirements.txt` + `psutil` works):

```bash
# Correctness: all protocol tests (simulated) + real-provider integration
python -m pytest -q
python -m pytest backend/tests/integration/test_real_provider.py -q   # real ML-KEM/ML-DSA

# Layer (a) crypto-operation microbenchmark, per suite
python backend/benchmark.py 200 --suite PQ-UPI-HYBRID-01 --json

# Layer (b) in-process integration, per suite (writes JSON)
python scripts/benchmark_payment.py --suite RESEARCH-CLASSICAL   --iterations 30 --warmup 2 --out research/results/inprocess/RESEARCH-CLASSICAL.json
python scripts/benchmark_payment.py --suite RESEARCH-PQ-ONLY-768  --iterations 30 --warmup 2 --out research/results/inprocess/RESEARCH-PQ-ONLY-768.json
python scripts/benchmark_payment.py --suite PQ-UPI-HYBRID-01      --iterations 30 --warmup 2 --out research/results/inprocess/PQ-UPI-HYBRID-01.json
python scripts/benchmark_payment.py --suite RESEARCH-PQ-ONLY-1024 --iterations 30 --warmup 2 --out research/results/inprocess/RESEARCH-PQ-ONLY-1024.json
python scripts/benchmark_payment.py --suite PQ-UPI-HYBRID-02      --iterations 30 --warmup 2 --out research/results/inprocess/PQ-UPI-HYBRID-02.json

# Layer (c) HTTP across spawned colocated services, per suite (closed loop)
python scripts/benchmark_http.py --spawn --suite PQ-UPI-HYBRID-01 --provider pure \
    --load-model closed --count 80 --concurrency 8 --warmup 5 --deadline-ms 1000 \
    --out research/results/http/PQ-UPI-HYBRID-01.json

# Comparison table across all layers
python scripts/make_comparison.py > research/results/COMPARISON.md
```

Each result file records: suite, provider, post_quantum flag, Python + library
versions, platform, source revision, workload and connection settings, and
(HTTP) the colocated note. Raw per-sample data is retained alongside the
summaries.

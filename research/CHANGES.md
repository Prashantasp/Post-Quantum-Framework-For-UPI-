# Changed files and their purpose

*Written for a reviewer picking up this branch. Baseline commit: `6614eeb`
("PQ-UPI v2 with hybrid post-quantum security"). Nothing is committed; this
summarises the working tree.*

## Modified (backend)

| File | Purpose of change |
|---|---|
| `backend/pqcrypto.py` | Added `classical` / `pq` flags to `CryptoSuite` so a suite can carry only one algorithm family; per-family strict wire enforcement in `hybrid_encapsulate`/`decapsulate`/`composite_verify` (empty halves must stay empty, both halves required in hybrid). Registered three comparison suites behind `PQ_UPI_RESEARCH_SUITES=1` (`RESEARCH-CLASSICAL`, `RESEARCH-PQ-ONLY-768`, `RESEARCH-PQ-ONLY-1024`) and added `COMPARISON_SUITE_IDS` as the single source of truth for the five configs. KEM/signing key-identity checks now compare the whole suite, not just the algorithm name. |
| `backend/switch.py` | `/switch/keys` and `/switch/health` report `post_quantum` as `SUITE.pq and provider.is_post_quantum`, so a classical research suite is correctly reported as non-PQ. |
| `backend/bank.py` | Same per-suite `post_quantum` reporting on `/bank/keys` and `/bank/health`. |
| `backend/tests/harness.py` | `Network(client_factory=...)` so an in-process dispatch client can replace `TestClient`; no longer force-sets the simulated provider (it now inherits the process's `PROVIDER_MODE`, letting a test select the real provider). |
| `backend/tests/unit/test_pqcrypto.py` | Added a test that a single-family suite requires exactly its own signature half and rejects a stuffed extra field. |
| `backend/tests/conftest.py` | Enable the research comparison suites in the test session (`PQ_UPI_RESEARCH_SUITES=1`) before `pqcrypto` is imported, so the real-provider tests can use all five configs. Changes no production negotiation behaviour. |
| `README.md` | Rewrote the benchmark section: five-config table, the three measurement layers, links to the `research/` docs, the no-silent-fallback note, and the measured bottlenecks. |

## Added (backend tests)

| File | Purpose |
|---|---|
| `backend/tests/integration/test_real_provider.py` | Transaction-correctness coverage under the **real** pure-Python ML-KEM/ML-DSA provider, parametrised across all five configs: settle-exactly-once, exact-retry idempotency, txn-id reuse with different details, amount/recipient/credential tampering, either hybrid signature half invalid, suite substitution, unregistered device, and unreachable/declined credit-leg reversal. Skips (never downgrades) if the real provider is absent. |

## Added (benchmarks and tooling under `scripts/`)

| File | Purpose |
|---|---|
| `scripts/benchmark_payment.py` | **In-process integration** benchmark (rewritten): full payment via switch + two bank handlers with no sockets; five-config `--suite`; separate setup timing; `--provider` (no silent simulated fallback); `--warmup` / `--iterations` / `--out`; records provider, `post_quantum`, source revision and library versions. |
| `scripts/benchmark_http.py` | **HTTP-across-running-services** load generator (new): spawns a colocated stack (`--spawn`) or attaches to one (`--switch-url`); closed-loop concurrency or open-loop Poisson arrivals; full outcome accounting (offered/admitted/successful/failed/timed-out/unresolved + reason histogram); client-observed p50/p95/p99/max; sizes; bounded drain; monotonic clocks; optional `psutil` service-tree CPU/RSS; pre-signs device crypto in setup to isolate network+server throughput. |
| `scripts/make_comparison.py` | Renders `research/results/COMPARISON.md` across the three measurement layers; keeps parameter sets separate; missing data renders as `-`. |

## Added (research docs and results under `research/`)

| Path | Purpose |
|---|---|
| `research/OPERATION_MAP.md` | Which actor performs each crypto operation, who holds each private key, who can decrypt the credential, and in which phase (registration / setup / every payment / recovery). |
| `research/METHODOLOGY.md` | Methodology and limitations: the five configs, three measurement layers, metric definitions, provider policy, the two measured bottlenecks, and exact reproduction commands. |
| `research/ANDROID.md` | Preparation for the later phone phase: device-vs-backend split, configurable URLs, `adb reverse` vs HTTPS secure-context, CORS, confirming crypto runs on the phone, `txn_id`-keyed timing, and remaining mobile blockers. |
| `research/CHANGES.md` | This file. |
| `research/results/inprocess/*.json` | In-process integration results, one per config (30 measured + 2 warm-up payments). |
| `research/results/http/*.json` | HTTP results, one per config (closed-loop, concurrency 8, 80 payments). |
| `research/results/crypto_ops/*.json` | Crypto-operation microbenchmark, one per config (200 iterations). |
| `research/results/COMPARISON.md` | Generated cross-layer comparison table. |

## Four-way baseline additions (provider × connection-mode)

| File | Purpose |
|---|---|
| `backend/switch.py` | Added an explicit switch→bank **connection policy** (`SWITCH_BANK_CONN_MODE` = `fresh` \| `reused`, default `fresh`). `reused` owns one long-lived `httpx.AsyncClient` per switch process via a FastAPI `lifespan`, shared by every payment's debit/credit/reversal; `fresh` keeps the historical per-payment client. Only outbound bank calls change; `/switch/health` reports the mode. |
| `scripts/benchmark_http.py` | Added `--conn-mode fresh\|reused`, plumbed to the spawned switch; records `switch_bank_conn_mode` in output. |
| `scripts/diag_connections.py` | OS-socket-level proof of the connection policy: counts distinct switch→bank TCP connections per mode (distinct ports per mode to avoid TIME_WAIT bleed). |
| `scripts/diag_op_counts.py` | Instruments the provider with per-primitive counters injected per actor; emits the verified per-payment operation counts. |
| `scripts/run_four_way.py` | Orchestrates the A/B/C/D matrix (provider × connection-mode) across all five suites: probes liboqs (records blocked + reason if unavailable, never fabricates), shells out to `benchmark_http.py` per cell, randomises order (recorded seed), writes `research/results/four_way_baseline/runs/*.json` + `manifest.json`. |
| `research/OPERATION_COUNTS.md` | Instrumented per-actor operation table (replaces the "ten composite operations" shorthand). |
| `research/results/four_way_baseline/` | Matrix results, `manifest.json`, `connection_trace.json`, `op_counts_*.json`, and `REPORT.md`. |

**liboqs status — RESOLVED via WSL (experiments C and D now executed).** Native
liboqs cannot be built on the **Windows** host (only 32-bit MinGW gcc 6.3.0; no
cmake/MSVC/64-bit toolchain), so C/D were blocked there. They are now run in
**WSL Ubuntu**, which has gcc 15.2 + cmake + ninja: liboqs 0.16.0 is built
user-local and all four conditions A/B/C/D run in that one environment. See the
native-campaign section below. The earlier Windows A/B campaign in
`research/results/four_way_baseline/` is retained as background evidence and is
**not** compared directly against the Linux native runs.

## Native four-way campaign additions (experiments C and D)

| File | Purpose |
|---|---|
| `scripts/build_liboqs_wsl.sh` | Reproducible user-local liboqs 0.16.0 build in WSL (gcc + cmake + ninja, Release, shared), installed to `~/liboqs-install` with recorded build info. |
| `scripts/setup_native_wsl.sh` | Creates the WSL venv with pinned deps + `liboqs-python 0.16.0`; **verifies** the native provider (load, enumerate ML-KEM-768/1024 + ML-DSA-65/87, KEM key establishment, ML-DSA sign/verify, reject tampered/bad signatures). |
| `scripts/run_four_way_wsl.sh` | Runs the matrix in WSL with liboqs available → A/B/C/D into `research/results/four_way_native/`. |
| `scripts/run_tests_wsl.sh` | Runs the correctness suite under both real providers in WSL (pure default + cross-provider interop + reused lifespan; then real-provider suite under liboqs). |
| `scripts/run_four_way.py`, `analyze_four_way.py` | Added `--outdir` (and `--reps`) so the native campaign writes to a new directory, preserving history. |
| `scripts/diag_connections.py` | Added a `phases` sub-mode: switch→bank connections by request purpose (enrollment/payment/accounts/health/reversal). |
| `backend/switch.py` | (see connection-mode section above) `SWITCH_BANK_CONN_MODE` reused client via FastAPI lifespan. |
| `backend/tests/integration/test_reused_connection_lifespan.py` | Reused-mode lifecycle tests via a context-managed `TestClient` (startup creates / reuses / shutdown closes the client; reversal + idempotency; fresh-mode control). |
| `backend/tests/integration/test_cross_provider.py` | pure↔liboqs cryptographic interop (sign/verify both ways, KEM across implementations, composite + credential-wrap); skips unless both providers present. |
| `backend/tests/integration/test_real_provider.py` | `PQ_TEST_REAL_PROVIDER` env selects pure or liboqs, so the 42-case suite runs under both real providers. |
| `backend/tests/harness.py` | `RoutedAsyncClient.aclose()` so the reused lifespan can close the in-process client. |
| `research/results/four_way_native/` | Native campaign: `REPORT.md`, `ANALYSIS.md`, `manifest.json`, `runs/*.json` (80 cells), `test_results.txt`. |

**Test status:** Windows `136 passed, 8 skipped` (cross-provider skips without
liboqs). WSL `144 passed` (incl. 8 cross-provider) + `42 passed` real-provider
under liboqs.

## Known cleanup item

`research/results/*.json` at the directory **root**
(`RESEARCH-CLASSICAL.json`, `RESEARCH-PQ-ONLY.json`, `PQ-UPI-HYBRID-01.json`,
`PQ-UPI-HYBRID-02.json`) are **superseded** legacy outputs from the first run,
before results were reorganised into `inprocess/`, `http/` and `crypto_ops/`
subdirectories. `RESEARCH-PQ-ONLY.json` in particular uses a suite id that no
longer exists (`RESEARCH-PQ-ONLY`, now split into `-768`/`-1024`). They can be
deleted; the canonical results are in the subdirectories. (Deletion was blocked
by the local destructive-command policy during this session.)

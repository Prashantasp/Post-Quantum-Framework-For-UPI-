# Laptop (x86) on-device client-crypto result

*The **same** `/bench` browser benchmark the Android phones ran — but on an x86-64
laptop (Windows 11, **Chrome 158**, `@noble/post-quantum`, `performance.now()`).
Identical page, identical harness, identical Chrome version: this is the
**laptop-class control** for the mobile client numbers (x86 vs ARM, same code).
Numbers were read directly off the browser; nothing was retrieved from any device.*

> This is **not** the backend liboqs campaign (`research/results/four_way_native/`,
> Python + native liboqs, a different runtime and a different actor). This measures
> the **client/device** crypto in the browser, exactly as the phones did.

## Environment

| Field | Value |
|---|---|
| Device | Laptop, x86-64, Windows 11 (10.0.26300) |
| CPU | x86-64, 16 logical cores |
| RAM | 16 GB |
| Browser | Chrome 158 (`@noble/post-quantum`, browser JavaScript) |
| Clock | `performance.now()` (monotonic, on-device) |
| Reps | 1 run; adaptive batched timing per operation |
| Measured | 2026-12-02 |

## Headline — per-payment device crypto

Device per-payment work = **composite sign** (ECDSA-P256 + ML-DSA) **+ hybrid KEM
encaps** (X25519 + ML-KEM + HKDF).

| Suite | composite sign | hybrid KEM encaps | **total** |
|---|---|---|---|
| 768/65 | 5.05 ms | 1.59 ms | **~6.6 ms** |
| 1024/87 | 7.08 ms | 1.58 ms | **~8.7 ms** |

## Laptop vs the phones (per-payment, 768/65)

| Device | SoC tier | per-payment (768/65) |
|---|---|---|
| **Laptop (x86)** | **desktop/laptop** | **~6.6 ms** |
| Samsung Galaxy S23 | flagship (SD 8 Gen 2) | ~10.4 ms |
| Realme 11 Pro (run 2) | mid (Dimensity 7050) | ~8.4 ms |
| iQOO Neo 7 Pro | flagship (SD 8+ Gen 1) | ~13.6 ms |
| Motorola Edge 40 Neo | mid | ~16.1 ms |
| Vivo Y51A | budget (SD 662) | ~40–100 ms |

**Takeaway:** the x86 laptop runs the post-quantum payment crypto in **~6.6 ms
(768/65) / ~8.7 ms (1024/87)** — faster than every phone tested and, because there
is no thermal throttling, with a very tight spread (p95 within ~2–5 % of the median).
It is the clean upper-bound reference against which the mobile client numbers sit:
mid-range/flagship phones land ~1.3–2.5× slower than the laptop, a budget SoC several
times slower. Post-quantum client crypto is comfortably sub-10 ms on laptop-class
hardware.

## Other per-operation notes (medians, ms)

- **ML-KEM is cheap:** keygen/encaps/decaps ~0.54–0.70 ms (768) and ~0.81–1.12 ms (1024).
- **ML-DSA sign is clean here (no cold-JIT inversion):** 4.23 ms (65) < 4.93 ms (87) —
  the *expected* ordering, unlike the single-run cold artifact seen on some phones.
  (The laptop's `benchAdaptive` warm-up + batching removes the rejection-sampling noise.)
- **ML-DSA verify** ~2.0 ms (65) / ~3.3 ms (87); **ML-DSA keygen** ~1.9 / ~3.2 ms.
- **Classical ops sub-1.3 ms** and suite-independent (X25519 ~0.53 ms, ECDSA sign
  ~0.30–0.34 ms, ECDSA verify ~1.15–1.25 ms) — a useful sanity check that the
  classical half does not change between suites.

## Raw data

- [`laptop-x86-chrome.json`](laptop-x86-chrome.json) — full per-operation medians + p95,
  both suites, normalized to the same schema as the `android/` samples.

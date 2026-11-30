# Android on-device client-crypto results

*Written for the research team. These measure the **customer/device** cryptography
running in a real phone's browser (`@noble/post-quantum`, JavaScript), timed with
the device's own monotonic clock by `frontend/app/bench` (`/bench`). The operator
read the numbers off the phone and pasted them — **nothing was retrieved from the
device.** This is a distinct result set from the Python/liboqs backend numbers
(different runtime) and is kept separate, per `research/METHODOLOGY.md`.*

## Devices

Five physical devices, seven samples (the Realme 11 Pro and Vivo Y51A were each
measured twice) — spanning budget → mid-range → flagship SoCs:

| File | Device | SoC | RAM | Android | Browser |
|---|---|---|---|---|---|
| `vivo-y51a.json` | Vivo Y51A — run 1 | Snapdragon 662 (**budget**) | 6 GB | 13 | Chrome 158 |
| `vivo-y51a-run2.json` | Vivo Y51A — run 2 | Snapdragon 662 (**budget**) | 6 GB | 13 | Chrome 158 |
| `realme-11-pro-run1.json` | Realme 11 Pro (RMX3771) — run 1 | MediaTek Dimensity 7050 (mid-range) | 8 GB | 13 | Chrome 158 |
| `realme-11-pro-run2.json` | Realme 11 Pro (RMX3771) — run 2 | MediaTek Dimensity 7050 (mid-range) | 8 GB | 13 | Chrome 158 |
| `motorola-edge-40-neo.json` | Motorola Edge 40 Neo | "Snapdragon" per operator — **likely MediaTek Dimensity 7030, verify** | 8 GB | 14 | Chrome 158 |
| `iqoo-neo7-pro.json` | iQOO Neo 7 Pro (I2217) | Snapdragon 8+ Gen 1 (**flagship**) | 8 GB (+8 virtual) | 16 | Chrome 158 |
| `samsung-s23.json` | Samsung Galaxy S23 | Snapdragon 8 Gen 2 for Galaxy (**flagship**) | 8 GB | 17 | Chrome 158 |

*Chrome's reduced user-agent freezes the platform to "Android 10; K" regardless of
the real OS and hides the model, so these are labelled by hand. All were Chrome 158
on 8-core phones. Add more devices by opening `/bench` on each phone and pasting its
JSON with the device's specs.*

## Headline — per-payment device crypto (what the phone computes each payment)

Device per-payment work = **composite sign** (ECDSA-P256 + ML-DSA) **+ hybrid KEM
encaps** (X25519 + ML-KEM + HKDF). Device keygen is one-time at registration.

Per-payment device crypto (composite sign + hybrid-KEM wrap), per sample:

| Device | SoC tier | 768/65 | 1024/87 |
|---|---|---|---|
| Vivo Y51A | budget (SD 662) | ~101 ms* | ~43 ms |
| Realme 11 Pro — run 1 | mid (Dimensity 7050) | ~14.2 ms | ~24.0 ms |
| Realme 11 Pro — run 2 | mid (Dimensity 7050) | ~8.4 ms | ~10.8 ms |
| Motorola Edge 40 Neo | mid | ~16.1 ms | ~20.5 ms |
| iQOO Neo 7 Pro | flagship (SD 8+ Gen 1) | ~13.6 ms | ~8.1 ms |
| Samsung Galaxy S23 | flagship (SD 8 Gen 2) | ~10.4 ms | ~8.4 ms |

*\*Vivo 768 is inflated by its single-sample cold sign (89 ms, iters=1); its more
stable 1024 figure (~43 ms) is the better budget-tier estimate.*

**Across five real Android phones (budget → flagship), the device-side
post-quantum payment crypto is ~8–24 ms on mid-range/flagship and ~40–100 ms on a
budget Snapdragon 662** — still within a payment UX budget even at the low end.

**Caveat on ranking the phones:** the per-payment total is dominated by the
**composite-sign** op, which is single-run-noisy (rejection sampling + cold-JIT on
whichever suite runs first), so the totals above do **not** cleanly rank the
hardware. The *stable* ops do: on **ML-DSA sign** and **ML-KEM keygen** the flagship
**iQOO Neo 7 Pro is the fastest** (ML-DSA sign 5.5/6.2 ms vs the Realme's 10–28 ms;
ML-KEM keygen 0.57 ms) — as expected for a Snapdragon 8+ Gen 1 vs a mid-range
Dimensity. For a clean per-device ranking, re-run with the sign warm-up fix.

**Aggregated across 4 samples** (see `SUMMARY.md`, via `scripts/aggregate_android.py`):
robust per-payment device crypto **~13.7 ms (768/65)** / **~15.7 ms (1024/87)**
(median of per-run medians). ML-DSA sign is the one variable component (median
~8–10 ms, run range 5–28 ms); ML-KEM ~0.7–1.5 ms and classical sub-1.5 ms, both
tight across runs.

## Per-operation notes (medians, ms)

- **ML-KEM is cheap:** keygen/encaps/decaps ~0.8–1.2 ms (768) and ~1.3–1.9 ms (1024).
- **ML-DSA verify** ~3.0 ms (65) / ~5.4 ms (87); **ML-DSA keygen** ~2.9 / ~4.6 ms.
- **Classical ops are sub-2 ms** and suite-independent (X25519 ~0.75 ms, ECDSA sign
  ~0.52 ms, ECDSA verify ~1.5 ms) — a useful sanity check that the classical half
  does not change between suites.
- **ML-DSA *sign* is the heaviest and noisiest op.** The standalone ML-DSA-65 sign
  read **28.2 ms (p95 43.4)** while ML-DSA-87 read **9.0 ms** — an inversion that is
  **not** real: ML-DSA signing is randomized (rejection sampling), and the 768/65
  suite ran *first* (cold JIT), so its single-run sign median is inflated. The
  warmed-up, representative figure is the **composite sign** (11.65 ms for 768/65),
  which already includes the ML-DSA sign. Treat standalone sign numbers as
  high-variance; re-run or add reps for a clean sign figure. **Handset B's run
  confirms this:** its ML-DSA sign reads **10.85 ms (65) < 15.15 ms (87)** — the
  expected ordering, with tight p95 — so handset A's 28 ms/9 ms inversion was a
  cold-JIT / rejection-sampling artifact, not a real result.

## How this sits against the backend (do not conflate)

The backend four-way (`research/results/four_way_native/`) measured the *server*
crypto in Python with native liboqs (microseconds per op). The phone runs the
*client* crypto in JavaScript (`@noble`, milliseconds per op) — a different
runtime and a different actor. They are **not** directly comparable and are
reported separately. What this adds to the picture: the four-way report concluded
that, with a native backend, the remaining first-order PQC cost shifts to the
**client**; this run shows that client cost on real mid-range mobile hardware is
**~14–24 ms per payment** — tractable, not a blocker.

## Limitations

- **One device, one run.** Single-run medians (especially ML-DSA sign) carry
  rejection-sampling + JIT variance; use multiple reps and several devices for a
  robust spread.
- Chrome's reduced user-agent hides the exact model ("Android 10; K").
- Browser JS (`@noble`), not a native mobile PQC library — a native Android build
  (e.g. via JNI/liboqs) would be faster; this is the browser/console path.
- Not a secure-element / Cortex-M measurement.

## Next

- Re-run a few times per device and average, and test 2–3 phones (budget →
  flagship) for the hardware spread.
- Optionally capture the on-wire payload sizes the device sends (the other PQC
  cost besides time) as a companion result.

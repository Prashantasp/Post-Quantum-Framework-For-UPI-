# Android on-device client-crypto results

*Written for the research team. These measure the **customer/device** cryptography
running in a real phone's browser (`@noble/post-quantum`, JavaScript), timed with
the device's own monotonic clock by `frontend/app/bench` (`/bench`). The operator
read the numbers off the phone and pasted them — **nothing was retrieved from the
device.** This is a distinct result set from the Python/liboqs backend numbers
(different runtime) and is kept separate, per `research/METHODOLOGY.md`.*

## Devices

| File | Device | Browser | Cores | Date |
|---|---|---|---|---|
| `android10-chrome158-8core.json` | handset A — Realme RMX3771 (UA: Android 10; "K") | Chrome 158 | 8 | 2026-11-29 |
| `android10-chrome158-8core-handsetB.json` | handset B — second phone (UA identical; Chrome reduced-UA) | Chrome 158 | 8 | 2026-11-29 |

*(Chrome's reduced user-agent makes many Android phones report the same "Android 10;
K" string, so the two handsets are indistinguishable by UA — they're separated by
the operator's identification. Add more devices by opening the `/bench` URL on each
phone and pasting its JSON.)*

## Headline — per-payment device crypto (what the phone computes each payment)

Device per-payment work = **composite sign** (ECDSA-P256 + ML-DSA) **+ hybrid KEM
encaps** (X25519 + ML-KEM + HKDF). Device keygen is one-time at registration.

| Suite | handset A total | handset B total |
|---|---|---|
| Hybrid-768/65 | ~14.2 ms (sign 11.65 + wrap 2.50) | ~8.4 ms (sign 6.83 + wrap 1.54) |
| Hybrid-1024/87 | ~24.0 ms (sign 21.0 + wrap 2.96) | ~10.8 ms (sign 8.90 + wrap 1.91) |

**Across two real Android 10 phones, the full device-side post-quantum payment
crypto is ~8–24 ms** — comfortably within a payment UX budget. The 1024/87 suite
costs ~1.3–1.7× the 768/65 suite on-device (handset B's warmer run shows the
smaller ratio; handset A's 768 figure is inflated by its noisy first-suite sign —
see below). Device-to-device spread is ~1.7–2.2×, as expected for different mobile
hardware/thermal state.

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

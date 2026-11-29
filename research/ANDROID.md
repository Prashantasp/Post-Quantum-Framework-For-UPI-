# Preparing the Android phase (not required for the laptop baseline)

*Written for whoever runs the mobile stage next. The current task does **not**
require a phone; this document records the interface and the remaining
mobile-specific blockers so the later deployment can be:*

> **Android phone:** customer/device cryptography + payment initiation →
> **Laptop:** switch + both simulated banks

No new native Android app is built or required. The device/customer endpoint is
the existing Next.js console (`frontend/`), which already performs **real**
ML-KEM/ML-DSA in the browser via `@noble/post-quantum` (`frontend/lib/pqcrypto.ts`).
On a phone it runs in mobile Chrome; the device key is generated and used
in-browser, exactly as on the laptop. The backend is unchanged.

## What already makes this possible

- **Device crypto is in the browser, not the backend.** `frontend/lib/pqcrypto.ts`
  generates the composite device key, signs the pay transcript, and wraps the
  MPIN to the switch KEM. The switch only ever receives public keys, signatures
  and ciphertext wrapped to it (see `research/OPERATION_MAP.md`).
- **Backend URL is configurable.** The console reads `NEXT_PUBLIC_SWITCH_URL`
  (`frontend/lib/api.ts`); nothing hard-codes `localhost` for the device.
- **CORS origin is configurable.** The switch reads `ALLOWED_ORIGINS`
  (`backend/switch.py`), defaulting to `http://localhost:3000` /
  `http://127.0.0.1:3000`.
- **Common protocol + serialization + suite ids** across endpoints: the browser
  and Python encodings are byte-for-byte mirrors, checked by
  `frontend/scripts/interop_ts.ts`, `verify_ts.ts`, `e2e_browser_sim.ts` and the
  shared `test-vectors/`.
- **Device↔backend association.** The device generates the `txn_id` and signs it;
  the switch's `PayResponse` and `/events` echo the same `txn_id`. Phone-side and
  backend records therefore **join on `txn_id`** — no clock comparison needed.

## Start the services on the laptop

```bash
# Real post-quantum, backend only (no liboqs required: pure-Python provider)
cd backend
PROVIDER_MODE=pure ALLOWED_ORIGINS=http://localhost:3000 \
  python -m uvicorn switch:app --host 0.0.0.0 --port 8100
# in two more shells, with ROLE=remitter (8101) and ROLE=beneficiary (8102),
# each with SWITCH_URL=http://127.0.0.1:8100
```

`scripts/run_local.sh` brings up the whole stack, but note it defaults to
`PROVIDER_MODE=liboqs`; on a machine without liboqs, export `PROVIDER_MODE=pure`
first, or extend the script.

## How the phone reaches the laptop

Two options. **Prefer (A)** — it keeps the browser in a secure context and
requires no firewall or certificate changes.

### (A) USB tunnel with `adb reverse` (recommended)
```bash
adb reverse tcp:3000 tcp:3000     # phone's localhost:3000 -> laptop console
adb reverse tcp:8100 tcp:8100     # phone's localhost:8100 -> laptop switch
```
On the phone, open `http://localhost:3000` and set
`NEXT_PUBLIC_SWITCH_URL=http://localhost:8100`. `localhost` is a **secure
context** in Chrome, so WebCrypto (`crypto.subtle` AES-GCM / HKDF) works, and the
default `ALLOWED_ORIGINS` already permits `http://localhost:3000`. No firewall or
TLS changes.

### (B) Trusted local Wi-Fi (requires a secure context)
Bind services to `0.0.0.0`, and on the phone use `http://<laptop-LAN-IP>:3000`.
**Blocker:** a plain-`http` LAN origin is **not** a secure context, so
`crypto.subtle` is unavailable and credential wrapping fails. To use (B) you must
provide HTTPS (e.g. a locally-trusted dev certificate via `mkcert`) for both the
console and the switch, and add the phone's `https://<laptop-ip>:3000` origin to
`ALLOWED_ORIGINS`. Do **not** disable certificate verification globally, weaken
origin checks, or expose the prototype publicly. Do not change firewall settings
without authorization.

## Confirming the cryptography actually runs on the phone

- The console generates the device key in-browser; the **device fingerprint**
  shown in the UI is computed locally (`keyFingerprint` in `frontend/lib/pqcrypto.ts`).
- Browser-origin protocol events are tagged `local: true` (`frontend/lib/api.ts`),
  distinguishing device-side steps from switch-reported ones.
- The switch never receives a private key; inspect `/events` for a payment and
  confirm only `pay.verify_signature` / `pay.unwrap_credential` (server verifying
  what the phone produced) appear server-side.
- Optional sanity check: temporarily stop the switch; the phone can still
  generate a key and build/sign a request offline (crypto is local), it just
  cannot submit it.

## Phone-side timing and client-observed latency

- Use `performance.now()` (a **monotonic** clock) in the browser for device-crypto
  spans (keygen, sign, wrap) and for request→response latency. Record these
  **separately** from the backend's own `duration_us` event timings.
- **Do not** subtract phone and laptop wall-clock timestamps — the clocks are not
  synchronised. Report each side's monotonic local durations and join the two
  record sets on `txn_id`.
- Keep browser, Python and native-provider results in separate result sets;
  never present a browser/JS timing as a Python or liboqs timing.

## Known browser / provider compatibility limitations

- `@noble/post-quantum` runs in modern mobile Chrome; ML-KEM-1024 / ML-DSA-87 are
  noticeably heavier in JS than 768/65 and than native liboqs.
- **Secure-context requirement** (above) is the main gotcha: WebCrypto AES-GCM and
  HKDF require `localhost` or HTTPS.
- iOS/Safari WebCrypto differences are out of scope for this stage.

## Remaining mobile-specific blockers (to resolve in the Android stage)

1. Secure context on a LAN origin — needs `adb reverse` (A) or a dev TLS cert (B).
2. `frontend/node_modules` must be installed and the console served
   (`npm install && npm run dev` in `frontend/`).
3. Phone-side instrumentation to capture `performance.now()` device-crypto spans
   and export them keyed by `txn_id` is not yet wired into the console.
4. Android and Cortex-M performance are **separate future stages**; laptop/Android
   browser numbers are not microcontroller RAM or CPU measurements.

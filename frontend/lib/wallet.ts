// lib/wallet.ts
//
// The device half of the protocol. Everything here runs in the browser: key
// generation, composite signing and hybrid credential wrapping all happen on
// the handset, exactly as they would in a real PSP app. The switch never sees a
// private key.
//
// Each step publishes a local event with the same shape as the switch's own
// protocol events, so the visualisation can render one continuous timeline
// across both sides of the wire.

import {
  CryptoSuite,
  DEFAULT_CAPS,
  DOMAIN,
  DeviceKeyPair,
  HybridKEMPublicKey,
  NobleCryptoProvider,
  CompositePublicKey,
  b64d,
  b64e,
  bindStatement,
  compositeSign,
  compositeVerify,
  generateDeviceKeyPair,
  getSuite,
  keyFingerprint,
  parseCompositePublicKey,
  parseHybridKEMPublicKey,
  payCanonical,
  serializeCompositePublicKey,
  wrapCredential,
} from "./pqcrypto";
import { ProtocolEvent, api } from "./api";

export type EmitFn = (event: Omit<ProtocolEvent, "seq" | "at" | "local">) => void;

export interface WalletContext {
  provider: NobleCryptoProvider;
  suite: CryptoSuite;
  switchKem: HybridKEMPublicKey;
  switchVerify: CompositePublicKey;
}

export interface EnrolledDevice {
  keyPair: DeviceKeyPair;
  deviceId: string;
  vpa: string;
  suiteId: string;
  fingerprint: string;
}

/** The tampering the "attack lab" applies to an otherwise valid payment. */
export type Attack =
  | "none"
  | "tamper-amount"
  | "tamper-payee"
  | "replay"
  | "wrong-payer"
  | "suite-downgrade"
  | "stale-timestamp"
  | "splice-credential"
  | "strip-pq-signature";

export interface AttackInfo {
  id: Attack;
  title: string;
  blurb: string;
  /** What stops it. Shown next to the result. */
  defence: string;
}

export const ATTACKS: AttackInfo[] = [
  {
    id: "tamper-amount",
    title: "Inflate the amount",
    blurb: "Sign for ₹1, then rewrite the request to ₹5,000 in flight.",
    defence: "The amount is inside the signed transcript.",
  },
  {
    id: "tamper-payee",
    title: "Redirect the payee",
    blurb: "Swap the beneficiary VPA after the device has signed.",
    defence: "The payee is inside the signed transcript.",
  },
  {
    id: "replay",
    title: "Replay the payment",
    blurb: "Capture a valid, correctly signed payment and send it twice.",
    defence: "Transaction ids are single-use; banks settle idempotently.",
  },
  {
    id: "wrong-payer",
    title: "Spend someone else's money",
    blurb: "Use a legitimately bound device to debit a different VPA.",
    defence: "The device may only spend from the VPA it was bound to.",
  },
  {
    id: "suite-downgrade",
    title: "Downgrade the crypto suite",
    blurb: "Ask the switch to interpret the request under a different suite.",
    defence: "The suite is pinned at bind time and signed into the transcript.",
  },
  {
    id: "stale-timestamp",
    title: "Use a stale timestamp",
    blurb: "Present a correctly signed payment from an hour ago.",
    defence: "Requests outside the freshness window are refused.",
  },
  {
    id: "splice-credential",
    title: "Splice in another MPIN block",
    blurb: "Paste the encrypted credential from a different payment.",
    defence: "The MPIN block is AEAD-bound to its own transcript.",
  },
  {
    id: "strip-pq-signature",
    title: "Strip the post-quantum half",
    blurb: "Keep the ECDSA signature, blank out ML-DSA -- the 'harvest now' endgame.",
    defence: "Both halves of a composite signature must verify.",
  },
];

const uid = (prefix: string) =>
  prefix + crypto.getRandomValues(new Uint8Array(5)).reduce((s, b) => s + b.toString(16).padStart(2, "0"), "");

function nowIso(offsetSeconds = 0): string {
  return new Date(Date.now() + offsetSeconds * 1000).toISOString();
}

async function step<T>(
  emit: EmitFn,
  info: {
    stage: string;
    label: string;
    txnId?: string | null;
    target?: string | null;
    detail?: Record<string, unknown>;
  },
  fn: () => T | Promise<T>,
): Promise<T> {
  const t0 = performance.now();
  const value = await fn();
  emit({
    actor: "device",
    target: info.target ?? null,
    stage: info.stage,
    label: info.label,
    status: "ok",
    txn_id: info.txnId ?? null,
    detail: info.detail ?? {},
    duration_us: Math.round((performance.now() - t0) * 1000),
  });
  return value;
}

// --------------------------------------------------------------------------- //
// Bootstrap
// --------------------------------------------------------------------------- //

export async function loadContext(emit: EmitFn): Promise<WalletContext & { keys: Awaited<ReturnType<typeof api.switchKeys>> }> {
  const keys = await api.switchKeys();
  const suite = getSuite(keys.suite_id);
  const switchKem = parseHybridKEMPublicKey(b64d(keys.kem_public));
  const switchVerify = parseCompositePublicKey(b64d(keys.verify_public));

  emit({
    actor: "switch",
    target: "device",
    stage: "keys.fetch",
    label: `switch keys retrieved — suite ${keys.suite_id}`,
    status: "ok",
    txn_id: null,
    detail: {
      kem_fingerprint: keys.kem_fingerprint,
      verify_fingerprint: keys.verify_fingerprint,
      kem_public_bytes: b64d(keys.kem_public).length,
      verify_public_bytes: b64d(keys.verify_public).length,
      provider: keys.provider,
    },
    duration_us: null,
  });

  // Independently recompute the fingerprints the switch published. A mismatch
  // means the key material was altered between the switch and this browser.
  const kemFp = keyFingerprint(switchKem.x25519, switchKem.mlkem);
  const verifyFp = keyFingerprint(switchVerify.ecdsa, switchVerify.mldsa);
  const matches = kemFp === keys.kem_fingerprint && verifyFp === keys.verify_fingerprint;
  emit({
    actor: "device",
    target: null,
    stage: "keys.verify_fingerprint",
    label: matches
      ? "recomputed switch key fingerprints locally — match"
      : "switch key fingerprints DO NOT match",
    status: matches ? "ok" : "fail",
    txn_id: null,
    detail: { kem: kemFp, verify: verifyFp },
    duration_us: null,
  });

  return { provider: new NobleCryptoProvider(), suite, switchKem, switchVerify, keys };
}

// --------------------------------------------------------------------------- //
// Enrolment
// --------------------------------------------------------------------------- //

export async function enrollDevice(
  ctx: WalletContext,
  vpa: string,
  emit: EmitFn,
  opts: { forgeToken?: boolean } = {},
): Promise<EnrolledDevice> {
  const { provider, suite } = ctx;
  const deviceId = uid("dev-");

  const keyPair = await step(
    emit,
    {
      stage: "device.keygen",
      label: `generate composite device key (${suite.describe().sig})`,
      detail: { note: "in a real handset this happens inside StrongBox / Secure Enclave" },
    },
    () => generateDeviceKeyPair(provider, suite),
  );

  const pubBytes = serializeCompositePublicKey(keyPair.publicKey);
  const fingerprint = keyFingerprint(keyPair.publicKey.ecdsa, keyPair.publicKey.mldsa);
  emit({
    actor: "device",
    target: null,
    stage: "device.key_sizes",
    label: `device public key is ${pubBytes.length.toLocaleString()} bytes`,
    status: "info",
    txn_id: null,
    detail: {
      ecdsa_p256_bytes: keyPair.publicKey.ecdsa.length,
      mldsa_bytes: keyPair.publicKey.mldsa.length,
      fingerprint,
    },
    duration_us: null,
  });

  // A registration token must be issued by the switch. Forging one is the
  // baseline vulnerability this step closes, and the attack lab can exercise it.
  let token: Uint8Array;
  if (opts.forgeToken) {
    token = new TextEncoder().encode("REG:forged-by-the-attacker");
    emit({
      actor: "device",
      target: null,
      stage: "register.forge",
      label: "ATTACK — fabricating a registration token instead of requesting one",
      status: "warn",
      txn_id: null,
      detail: {},
      duration_us: null,
    });
  } else {
    const issued = await api.regToken(vpa);
    token = b64d(issued.token);
  }

  const statement = bindStatement(suite.suite_id, deviceId, vpa, pubBytes, DEFAULT_CAPS);

  const wrappedToken = await step(
    emit,
    {
      stage: "device.wrap_token",
      label: `hybrid-wrap the registration token (${suite.describe().kem})`,
      detail: { transcript_bytes: statement.length },
    },
    () =>
      wrapCredential(
        provider,
        ctx.switchKem,
        suite,
        DOMAIN.KEY_ESTABLISHMENT,
        token,
        statement,
        statement,
      ),
  );

  const signature = await step(
    emit,
    {
      stage: "device.sign_bind",
      label: "composite-sign the binding statement (proof of possession)",
      target: "switch",
      detail: {
        domain: DOMAIN.BIND,
        transcript_bytes: statement.length,
      },
    },
    () => compositeSign(keyPair, suite, DOMAIN.BIND, statement),
  );

  const resp = await api.bind({
    version: "UPI-PQ/2.0",
    suite_id: suite.suite_id,
    device_id: deviceId,
    vpa,
    device_verify_public: b64e(pubBytes),
    wrapped_token: b64e(wrappedToken),
    device_signature: b64e(signature),
    caps: DEFAULT_CAPS,
  });

  // The switch returns a certificate over the same statement. Verifying it here
  // is what makes the binding mutual rather than one-sided.
  const certOk = compositeVerify(
    provider,
    ctx.switchVerify,
    suite,
    DOMAIN.BIND,
    statement,
    b64d(resp.binding_cert),
  );
  emit({
    actor: "device",
    target: null,
    stage: "device.verify_cert",
    label: certOk
      ? "switch binding certificate verified on-device"
      : "switch binding certificate FAILED to verify",
    status: certOk ? "ok" : "fail",
    txn_id: null,
    detail: { binding_cert_bytes: b64d(resp.binding_cert).length },
    duration_us: null,
  });
  if (!certOk) throw new Error("switch binding certificate failed to verify");

  return { keyPair, deviceId, vpa, suiteId: resp.suite_id, fingerprint };
}

// --------------------------------------------------------------------------- //
// Payment
// --------------------------------------------------------------------------- //

export interface PaymentOptions {
  payee: string;
  amountPaise: number;
  attack?: Attack;
  /** Reused by the splice attack. */
  previousCredential?: string;
  /** A previously accepted request, resent verbatim by the replay attack. */
  previousRequest?: Record<string, unknown>;
}

export interface PaymentOutcome {
  request: Record<string, unknown>;
  response: import("./api").PayResponse | null;
  error: string | null;
  txnId: string;
  transcript: Uint8Array;
  signatureBytes: number;
  credentialBytes: number;
}

export async function makePayment(
  ctx: WalletContext,
  device: EnrolledDevice,
  opts: PaymentOptions,
  emit: EmitFn,
): Promise<PaymentOutcome> {
  const { provider, suite } = ctx;
  const attack = opts.attack ?? "none";

  // Replay resends a previously accepted request verbatim -- same txn_id, same
  // signature, still cryptographically valid. Building a fresh payment here
  // would test nothing, because the first send would legitimately succeed.
  if (attack === "replay" && opts.previousRequest) {
    const prior = opts.previousRequest;
    const priorTxn = String(prior.txn_id);
    emit({
      actor: "device",
      target: "switch",
      stage: "attack.inject",
      label: "ATTACK — resending a previously accepted, validly signed payment",
      status: "warn",
      txn_id: priorTxn,
      detail: { attack, txn_id: priorTxn },
      duration_us: null,
    });
    let response: import("./api").PayResponse | null = null;
    let error: string | null = null;
    try {
      response = await api.pay(prior);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    }
    return {
      request: prior,
      response,
      error,
      txnId: priorTxn,
      transcript: new Uint8Array(0),
      signatureBytes: b64d(String(prior.device_signature)).length,
      credentialBytes: b64d(String(prior.wrapped_credential)).length,
    };
  }

  const txnId = uid("txn-");

  // What the device actually signs.
  const signedAmount = opts.amountPaise;
  const signedPayee = opts.payee;
  const signedPayer = device.vpa;
  const ts = attack === "stale-timestamp" ? nowIso(-3600) : nowIso();

  const transcript = payCanonical(
    suite.suite_id,
    txnId,
    device.deviceId,
    attack === "wrong-payer" ? "carol@psp" : signedPayer,
    signedPayee,
    signedAmount,
    ts,
    DEFAULT_CAPS,
  );

  const wrapped = await step(
    emit,
    {
      stage: "device.wrap_credential",
      label: `hybrid-wrap the MPIN block (${suite.describe().kem})`,
      txnId,
      detail: {
        aad_bytes: transcript.length,
        note: "AES-256-GCM under a key derived from X25519 + ML-KEM",
      },
    },
    () =>
      wrapCredential(
        provider,
        ctx.switchKem,
        suite,
        DOMAIN.KEY_ESTABLISHMENT,
        new TextEncoder().encode("MPIN:1234"),
        transcript,
        transcript,
      ),
  );

  let signature = await step(
    emit,
    {
      stage: "device.sign_pay",
      label: "composite-sign the payment transcript",
      txnId,
      target: "switch",
      detail: {
        domain: DOMAIN.PAY,
        transcript_bytes: transcript.length,
        algorithms: suite.describe().sig,
      },
    },
    () => compositeSign(device.keyPair, suite, DOMAIN.PAY, transcript),
  );

  const request: Record<string, unknown> = {
    version: "UPI-PQ/2.0",
    suite_id: suite.suite_id,
    txn_id: txnId,
    device_id: device.deviceId,
    payer_vpa: attack === "wrong-payer" ? "carol@psp" : signedPayer,
    payee_vpa: signedPayee,
    amount_paise: signedAmount,
    ts,
    wrapped_credential: b64e(wrapped),
    device_signature: b64e(signature),
  };

  // ---- apply the selected tampering, after signing ----------------------- //
  if (attack !== "none") {
    const describe: Record<string, string> = {
      "tamper-amount": `rewriting amount ${signedAmount} -> 500000 after signing`,
      "tamper-payee": `rewriting payee ${signedPayee} -> mallory@psp after signing`,
      replay: "resending a previously accepted, validly signed payment",
      "wrong-payer": "debiting carol@psp from a device bound to " + device.vpa,
      "suite-downgrade": `claiming suite PQ-UPI-HYBRID-02 while bound to ${device.suiteId}`,
      "stale-timestamp": "presenting a payment signed an hour ago",
      "splice-credential": "pasting the MPIN block from a different payment",
      "strip-pq-signature": "zeroing the ML-DSA half of the composite signature",
    };
    emit({
      actor: "device",
      target: "switch",
      stage: "attack.inject",
      label: `ATTACK — ${describe[attack] ?? attack}`,
      status: "warn",
      txn_id: txnId,
      detail: { attack },
      duration_us: null,
    });
  }

  switch (attack) {
    case "tamper-amount":
      request.amount_paise = 500_000;
      break;
    case "tamper-payee":
      request.payee_vpa = "mallory@psp";
      break;
    case "suite-downgrade":
      request.suite_id = "PQ-UPI-HYBRID-02";
      break;
    case "splice-credential":
      if (opts.previousCredential) request.wrapped_credential = opts.previousCredential;
      break;
    case "strip-pq-signature": {
      // Keep the classical half intact and blank the post-quantum half. This is
      // precisely what an adversary with a CRQC would attempt.
      const stripped = stripPqHalf(signature);
      request.device_signature = b64e(stripped);
      signature = stripped;
      break;
    }
    default:
      break;
  }

  let response: import("./api").PayResponse | null = null;
  let error: string | null = null;
  try {
    response = await api.pay(request);
  } catch (e) {
    error = e instanceof Error ? e.message : String(e);
  }

  return {
    request,
    response,
    error,
    txnId,
    transcript,
    signatureBytes: signature.length,
    credentialBytes: wrapped.length,
  };
}

/** Replace the ML-DSA half of a composite signature with zeros of equal length. */
function stripPqHalf(signature: Uint8Array): Uint8Array {
  const view = new DataView(signature.buffer, signature.byteOffset, signature.byteLength);
  const ecLen = view.getUint32(0, false);
  const pqLen = view.getUint32(4 + ecLen, false);
  const out = new Uint8Array(signature);
  out.fill(0, 8 + ecLen, 8 + ecLen + pqLen);
  return out;
}

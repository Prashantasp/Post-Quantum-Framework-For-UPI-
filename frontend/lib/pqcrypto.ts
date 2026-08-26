// lib/pqcrypto.ts
//
// Browser-side implementation of the PQ-UPI v2 wire format. This is the
// counterpart to backend/pqcrypto.py and backend/canon.py: every canonical
// encoding, domain separator and suite binding must match byte for byte, or a
// signature produced here will not verify there.

import { ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa";
import { x25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { sha384 } from "@noble/hashes/sha512";
import { hkdf } from "@noble/hashes/hkdf";
import { randomBytes } from "@noble/hashes/utils";

export const PROTOCOL_VERSION = "UPI-PQ/2.0";

export const DOMAIN = {
  REG_TOKEN: "PQ-UPI/REG-TOKEN/v2",
  BIND: "PQ-UPI/BIND/v2",
  PAY: "PQ-UPI/PAY/v2",
  KEY_ESTABLISHMENT: "PQ-UPI/KEY-ESTABLISHMENT/v2",
  BANK_INSTRUCTION: "PQ-UPI/BANK-INSTRUCTION/v2",
  ACK: "PQ-UPI/ACK/v2",
} as const;

const MAX_FIELD_LEN = 1 << 20;

// ----------------------------- byte helpers ------------------------------ //

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function lp(b: Uint8Array): Uint8Array {
  if (b.length > MAX_FIELD_LEN) throw new Error("field exceeds maximum length");
  const out = new Uint8Array(4 + b.length);
  new DataView(out.buffer).setUint32(0, b.length, false);
  out.set(b, 4);
  return out;
}

function readLp(buf: Uint8Array, off: number): [Uint8Array, number] {
  if (off + 4 > buf.length) throw new Error("buffer too short to read length prefix");
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const n = view.getUint32(off, false);
  if (n > MAX_FIELD_LEN) throw new Error("declared field length exceeds maximum");
  off += 4;
  if (off + n > buf.length) throw new Error("buffer too short for payload");
  return [buf.slice(off, off + n), off + n];
}

/** Read exactly `count` fields and require the buffer to be fully consumed. */
function parseExact(buf: Uint8Array, count: number): Uint8Array[] {
  const out: Uint8Array[] = [];
  let off = 0;
  for (let i = 0; i < count; i++) {
    const [field, next] = readLp(buf, off);
    out.push(field);
    off = next;
  }
  if (off !== buf.length) throw new Error("trailing bytes after final field");
  return out;
}

const enc = (s: string) => new TextEncoder().encode(s);

/** WebCrypto wants a plain ArrayBuffer; hand it a tight copy. */
function buf(u: Uint8Array): ArrayBuffer {
  return u.slice().buffer as ArrayBuffer;
}

export function b64e(b: Uint8Array): string {
  let s = "";
  for (const byte of b) s += String.fromCharCode(byte);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_");
}

export function b64d(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toHex(b: Uint8Array, limit = Infinity): string {
  const slice = b.length > limit ? b.subarray(0, limit) : b;
  let s = "";
  for (const x of slice) s += x.toString(16).padStart(2, "0");
  return b.length > limit ? `${s}...` : s;
}

// ----------------------- crypto suites ------------------------------------ //

export interface SuiteAlgorithms {
  kem: typeof ml_kem768;
  dsa: typeof ml_dsa65;
  kemName: string;
  sigName: string;
}

export class CryptoSuite {
  constructor(
    public suite_id: string,
    public algs: SuiteAlgorithms,
    public is_legacy = false,
  ) {}

  /** Must mirror CryptoSuite.bind_signature_message in pqcrypto.py. */
  bindSignatureMessage(domain: string, transcript: Uint8Array): Uint8Array {
    if (this.is_legacy) return transcript;
    return concat(enc(`${this.suite_id}|${domain}|`), transcript);
  }

  /** Must mirror CryptoSuite.bind_hkdf_info in pqcrypto.py. */
  bindHkdfInfo(domain: string, transcript: Uint8Array): Uint8Array {
    if (this.is_legacy) return concat(enc("UPI-PQ-v1|"), transcript);
    return concat(enc(`${this.suite_id}|${domain}|`), transcript);
  }

  describe() {
    return {
      suite_id: this.suite_id,
      kem: `X25519 + ${this.algs.kemName}`,
      sig: `ECDSA-P256 + ${this.algs.sigName}`,
      kdf: "HKDF-SHA384",
      aead: "AES-256-GCM",
    };
  }
}

export const PQ_UPI_HYBRID_01 = new CryptoSuite("PQ-UPI-HYBRID-01", {
  kem: ml_kem768,
  dsa: ml_dsa65,
  kemName: "ML-KEM-768",
  sigName: "ML-DSA-65",
});

export const PQ_UPI_HYBRID_02 = new CryptoSuite("PQ-UPI-HYBRID-02", {
  kem: ml_kem1024 as unknown as typeof ml_kem768,
  dsa: ml_dsa87 as unknown as typeof ml_dsa65,
  kemName: "ML-KEM-1024",
  sigName: "ML-DSA-87",
});

const SUITES: Record<string, CryptoSuite> = {
  [PQ_UPI_HYBRID_01.suite_id]: PQ_UPI_HYBRID_01,
  [PQ_UPI_HYBRID_02.suite_id]: PQ_UPI_HYBRID_02,
};

export function getSuite(suite_id: string): CryptoSuite {
  const suite = SUITES[suite_id];
  if (!suite) throw new Error(`unsupported crypto suite: ${suite_id}`);
  return suite;
}

// ----------------------- provider ----------------------------------------- //

export interface CryptoProvider {
  x25519Generate(): { pub: Uint8Array; priv: Uint8Array };
  x25519Exchange(ephPriv: Uint8Array, peerPub: Uint8Array): Uint8Array;
  kemEncapsulate(suite: CryptoSuite, peerPub: Uint8Array): { ct: Uint8Array; ss: Uint8Array };
  ecdsaGenerate(): { pub: Uint8Array; priv: Uint8Array };
  ecdsaSign(priv: Uint8Array, message: Uint8Array): Uint8Array;
  ecdsaVerify(pub: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
  sigGenerate(suite: CryptoSuite): { pub: Uint8Array; priv: Uint8Array };
  sigSign(suite: CryptoSuite, priv: Uint8Array, message: Uint8Array): Uint8Array;
  sigVerify(suite: CryptoSuite, pub: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean;
}

export class NobleCryptoProvider implements CryptoProvider {
  readonly name = "noble";
  readonly isPostQuantum = true;

  x25519Generate() {
    const priv = x25519.utils.randomPrivateKey();
    return { pub: x25519.getPublicKey(priv), priv };
  }

  x25519Exchange(ephPriv: Uint8Array, peerPub: Uint8Array) {
    return x25519.getSharedSecret(ephPriv, peerPub);
  }

  kemEncapsulate(suite: CryptoSuite, peerPub: Uint8Array) {
    const { cipherText, sharedSecret } = suite.algs.kem.encapsulate(peerPub);
    return { ct: cipherText, ss: sharedSecret };
  }

  ecdsaGenerate() {
    const priv = p256.utils.randomPrivateKey();
    return { pub: p256.getPublicKey(priv, true), priv };
  }

  // The backend signs with `key.sign(message, ECDSA(SHA256))`, which hashes
  // internally. noble takes the digest, so hash here to match.
  ecdsaSign(priv: Uint8Array, message: Uint8Array) {
    return p256.sign(sha256(message), priv).toDERRawBytes();
  }

  ecdsaVerify(pub: Uint8Array, message: Uint8Array, signature: Uint8Array) {
    try {
      return p256.verify(signature, sha256(message), pub);
    } catch {
      return false;
    }
  }

  sigGenerate(suite: CryptoSuite) {
    const { publicKey, secretKey } = suite.algs.dsa.keygen(randomBytes(32));
    return { pub: publicKey, priv: secretKey };
  }

  sigSign(suite: CryptoSuite, priv: Uint8Array, message: Uint8Array) {
    return suite.algs.dsa.sign(priv, message);
  }

  sigVerify(suite: CryptoSuite, pub: Uint8Array, message: Uint8Array, sig: Uint8Array) {
    try {
      return suite.algs.dsa.verify(pub, message, sig);
    } catch {
      return false;
    }
  }
}

// ----------------------- canonical encodings ------------------------------ //
//
// Byte-for-byte mirrors of backend/canon.py. The suite id is the first field of
// every v2 statement, so a transcript signed under one suite cannot be
// reinterpreted under another.

function fields(...parts: Uint8Array[]): Uint8Array {
  return concat(...parts.map(lp));
}

export interface CapabilityFlags {
  classical: boolean;
  hybrid_kem: boolean;
  composite_sig: boolean;
}

export const DEFAULT_CAPS: CapabilityFlags = {
  classical: true,
  hybrid_kem: true,
  composite_sig: true,
};

function capsBytes(caps: CapabilityFlags): Uint8Array {
  return enc(`${+caps.classical}${+caps.hybrid_kem}${+caps.composite_sig}`);
}

export function bindStatement(
  suiteId: string,
  deviceId: string,
  vpa: string,
  deviceVerifyPub: Uint8Array,
  caps: CapabilityFlags = DEFAULT_CAPS,
): Uint8Array {
  return fields(
    enc(suiteId),
    enc(PROTOCOL_VERSION),
    enc(deviceId),
    enc(vpa),
    deviceVerifyPub,
    capsBytes(caps),
  );
}

export function payCanonical(
  suiteId: string,
  txnId: string,
  deviceId: string,
  payerVpa: string,
  payeeVpa: string,
  amountPaise: number,
  ts: string,
  caps: CapabilityFlags = DEFAULT_CAPS,
): Uint8Array {
  return fields(
    enc(suiteId),
    enc(PROTOCOL_VERSION),
    enc(txnId),
    enc(deviceId),
    enc(payerVpa),
    enc(payeeVpa),
    enc(String(amountPaise)),
    enc(ts),
    capsBytes(caps),
  );
}

// --------------------------- public keys ---------------------------------- //

export interface HybridKEMPublicKey {
  x25519: Uint8Array;
  mlkem: Uint8Array;
}

export interface CompositePublicKey {
  ecdsa: Uint8Array;
  mldsa: Uint8Array;
}

export function parseHybridKEMPublicKey(data: Uint8Array): HybridKEMPublicKey {
  const [x, m] = parseExact(data, 2);
  return { x25519: x, mlkem: m };
}

export function parseCompositePublicKey(data: Uint8Array): CompositePublicKey {
  const [e, m] = parseExact(data, 2);
  return { ecdsa: e, mldsa: m };
}

export function serializeCompositePublicKey(pub: CompositePublicKey): Uint8Array {
  return concat(lp(pub.ecdsa), lp(pub.mldsa));
}

// --------------------------- hybrid KEM ----------------------------------- //

export function hybridEncapsulate(
  provider: CryptoProvider,
  peer: HybridKEMPublicKey,
  suite: CryptoSuite,
  domain: string,
  transcript: Uint8Array,
): { encapsulation: Uint8Array; key: Uint8Array } {
  const { pub: ephPub, priv: ephPriv } = provider.x25519Generate();
  const ssClassical = provider.x25519Exchange(ephPriv, peer.x25519);
  const { ct, ss: ssPq } = provider.kemEncapsulate(suite, peer.mlkem);

  // The wrapping key depends on both shared secrets: breaking X25519 alone,
  // even retroactively with a quantum computer, does not recover it.
  const info = suite.bindHkdfInfo(domain, transcript);
  const key = hkdf(sha384, concat(ssClassical, ssPq), new Uint8Array(0), info, 32);

  return { encapsulation: concat(lp(ephPub), lp(ct)), key };
}

export async function wrapCredential(
  provider: CryptoProvider,
  peer: HybridKEMPublicKey,
  suite: CryptoSuite,
  domain: string,
  plaintext: Uint8Array,
  aad: Uint8Array,
  transcript: Uint8Array,
): Promise<Uint8Array> {
  const { encapsulation, key } = hybridEncapsulate(provider, peer, suite, domain, transcript);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const cryptoKey = await crypto.subtle.importKey("raw", buf(key), "AES-GCM", false, ["encrypt"]);
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad), tagLength: 128 },
    cryptoKey,
    buf(plaintext),
  );
  return concat(lp(encapsulation), lp(nonce), lp(new Uint8Array(ctBuf)));
}

// ------------------------- composite signing ------------------------------ //

export interface DeviceKeyPair {
  provider: CryptoProvider;
  suite: CryptoSuite;
  ecPriv: Uint8Array;
  ecPub: Uint8Array;
  mldsaPub: Uint8Array;
  mldsaSecret: Uint8Array;
  publicKey: CompositePublicKey;
}

export function generateDeviceKeyPair(
  provider: CryptoProvider,
  suite: CryptoSuite,
): DeviceKeyPair {
  const { pub: ecPub, priv: ecPriv } = provider.ecdsaGenerate();
  const { pub: mldsaPub, priv: mldsaSecret } = provider.sigGenerate(suite);
  return {
    provider,
    suite,
    ecPriv,
    ecPub,
    mldsaPub,
    mldsaSecret,
    publicKey: { ecdsa: ecPub, mldsa: mldsaPub },
  };
}

export function compositeSign(
  kp: DeviceKeyPair,
  suite: CryptoSuite,
  domain: string,
  message: Uint8Array,
): Uint8Array {
  const bound = suite.bindSignatureMessage(domain, message);
  const ecSig = kp.provider.ecdsaSign(kp.ecPriv, bound);
  const pqSig = kp.provider.sigSign(suite, kp.mldsaSecret, bound);
  return concat(lp(ecSig), lp(pqSig));
}

/** Both halves must verify. There is no PQ-optional path. */
export function compositeVerify(
  provider: CryptoProvider,
  pub: CompositePublicKey,
  suite: CryptoSuite,
  domain: string,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    const [ecSig, pqSig] = parseExact(signature, 2);
    const bound = suite.bindSignatureMessage(domain, message);
    const ecOk = provider.ecdsaVerify(pub.ecdsa, bound, ecSig);
    const pqOk = provider.sigVerify(suite, pub.mldsa, bound, pqSig);
    return ecOk && pqOk;
  } catch {
    return false;
  }
}

/** Short, stable fingerprint matching crypto_provider.key_fingerprint. */
export function keyFingerprint(...parts: Uint8Array[]): string {
  const framed = concat(...parts.map(lp));
  const digest = toHex(sha256(framed));
  return [0, 4, 8, 12].map((i) => digest.slice(i, i + 4)).join(":");
}

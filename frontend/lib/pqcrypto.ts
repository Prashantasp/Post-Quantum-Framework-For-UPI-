// lib/pqcrypto.ts
// Browser-side hybrid + composite crypto for the PQ-UPI PSP app.
// Wire-compatible with backend/pqcrypto.py:
//   * length prefix    = u32 big-endian
//   * hybrid KEM       = X25519 + ML-KEM-768, combined via HKDF-SHA384
//   * composite sig    = ECDSA-P256 (DER, SHA-256) + ML-DSA-65
//   * AEAD             = AES-256-GCM, 12-byte nonce, tag appended
//   * HKDF salt        = empty (matches Python salt=b"")
//
// API-version note: @noble/post-quantum has changed sign/verify argument order
// across releases. This file targets ml_dsa65.sign(secretKey, message). If you
// pin a different version, confirm the order.

import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa";
import { x25519 } from "@noble/curves/ed25519";
import { p256 } from "@noble/curves/p256";
import { sha256 } from "@noble/hashes/sha256";
import { sha384 } from "@noble/hashes/sha512";
import { hkdf } from "@noble/hashes/hkdf";

const HKDF_INFO_PREFIX = new TextEncoder().encode("UPI-PQ-v1|");

// ----------------------------- byte helpers ------------------------------ //

function concat(...parts: Uint8Array[]): Uint8Array {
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
  const len = new Uint8Array(4);
  new DataView(len.buffer).setUint32(0, b.length, false); // big-endian
  return concat(len, b);
}

function readLp(buf: Uint8Array, off: number): [Uint8Array, number] {
  const n = new DataView(buf.buffer, buf.byteOffset).getUint32(off, false);
  off += 4;
  return [buf.slice(off, off + n), off + n];
}

const enc = (s: string) => new TextEncoder().encode(s);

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

// ----------------------- canonical encodings ----------------------------- //
// Mirror backend/canon.py byte-for-byte.

const PROTOCOL_VERSION = "UPI-PQ/1.0";

function field(...parts: Uint8Array[]): Uint8Array {
  return concat(...parts.map(lp));
}

function capsBytes(): Uint8Array {
  return enc("111"); // classical, hybrid_kem, composite_sig all advertised
}

export function bindStatement(deviceId: string, vpa: string, deviceVerifyPub: Uint8Array): Uint8Array {
  return field(enc("BIND"), enc(PROTOCOL_VERSION), enc(deviceId), enc(vpa), deviceVerifyPub, capsBytes());
}

export function payCanonical(
  txnId: string, deviceId: string, payerVpa: string, payeeVpa: string,
  amountPaise: number, ts: string,
): Uint8Array {
  return field(
    enc("PAY"), enc(PROTOCOL_VERSION), enc(txnId), enc(deviceId),
    enc(payerVpa), enc(payeeVpa), enc(String(amountPaise)), enc(ts), capsBytes(),
  );
}

// --------------------------- public keys ---------------------------------- //

export interface HybridKEMPublicKey { x25519: Uint8Array; mlkem: Uint8Array; }
export interface CompositePublicKey { ecdsa: Uint8Array; mldsa: Uint8Array; }

export function parseHybridKEMPublicKey(data: Uint8Array): HybridKEMPublicKey {
  const [x, off] = readLp(data, 0);
  const [m] = readLp(data, off);
  return { x25519: x, mlkem: m };
}

export function parseCompositePublicKey(data: Uint8Array): CompositePublicKey {
  const [e, off] = readLp(data, 0);
  const [m] = readLp(data, off);
  return { ecdsa: e, mldsa: m };
}

// --------------------------- hybrid KEM ----------------------------------- //

function hybridCombine(ssClassical: Uint8Array, ssPq: Uint8Array, transcript: Uint8Array): Uint8Array {
  const info = concat(HKDF_INFO_PREFIX, transcript);
  return hkdf(sha384, concat(ssClassical, ssPq), new Uint8Array(0), info, 32);
}

export function hybridEncapsulate(peer: HybridKEMPublicKey, transcript: Uint8Array): {
  encapsulation: Uint8Array; key: Uint8Array;
} {
  const ephPriv = x25519.utils.randomPrivateKey();
  const ephPub = x25519.getPublicKey(ephPriv);
  const ssClassical = x25519.getSharedSecret(ephPriv, peer.x25519);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(peer.mlkem);
  const key = hybridCombine(ssClassical, sharedSecret, transcript);
  return { encapsulation: concat(lp(ephPub), lp(cipherText)), key };
}

export async function wrapCredential(
  peer: HybridKEMPublicKey, plaintext: Uint8Array, aad: Uint8Array, transcript: Uint8Array,
): Promise<Uint8Array> {
  const { encapsulation, key } = hybridEncapsulate(peer, transcript);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const cryptoKey = await crypto.subtle.importKey("raw", key, "AES-GCM", false, ["encrypt"]);
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, cryptoKey, plaintext,
  );
  return concat(lp(encapsulation), lp(nonce), lp(new Uint8Array(ctBuf)));
}

// ------------------------- composite signing ------------------------------ //

export interface DeviceKeyPair {
  ecPriv: Uint8Array; ecPub: Uint8Array;       // P-256 compressed (33 bytes)
  mldsaPub: Uint8Array; mldsaSecret: Uint8Array;
  publicKey: CompositePublicKey;
}

export function generateDeviceKeyPair(): DeviceKeyPair {
  const ecPriv = p256.utils.randomPrivateKey();
  const ecPub = p256.getPublicKey(ecPriv, true); // compressed
  const { publicKey: mldsaPub, secretKey: mldsaSecret } = ml_dsa65.keygen();
  return { ecPriv, ecPub, mldsaPub, mldsaSecret, publicKey: { ecdsa: ecPub, mldsa: mldsaPub } };
}

export function compositeSign(kp: DeviceKeyPair, message: Uint8Array): Uint8Array {
  const ecSig = p256.sign(sha256(message), kp.ecPriv).toDERRawBytes();
  const pqSig = ml_dsa65.sign(kp.mldsaSecret, message);
  return concat(lp(ecSig), lp(pqSig));
}

export function compositeVerify(pub: CompositePublicKey, message: Uint8Array, signature: Uint8Array): boolean {
  const [ecSig, off] = readLp(signature, 0);
  const [pqSig] = readLp(signature, off);
  const ecOk = p256.verify(ecSig, sha256(message), pub.ecdsa);
  const pqOk = ml_dsa65.verify(pub.mldsa, message, pqSig);
  return ecOk && pqOk;
}

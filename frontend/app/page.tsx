"use client";

import { useState } from "react";
import {
  b64d, b64e,
  parseHybridKEMPublicKey, parseCompositePublicKey,
  generateDeviceKeyPair, compositeSign, compositeVerify,
  wrapCredential, bindStatement, payCanonical,
  type DeviceKeyPair, type HybridKEMPublicKey, type CompositePublicKey,
} from "../lib/pqcrypto";

const SWITCH = "http://127.0.0.1:8100";
const uid = (p: string) => p + Math.random().toString(16).slice(2, 10);

interface SwitchKeys { kem: HybridKEMPublicKey; verify: CompositePublicKey; }

export default function Page() {
  const [log, setLog] = useState<string[]>([]);
  const [device, setDevice] = useState<DeviceKeyPair | null>(null);
  const [deviceId, setDeviceId] = useState("");
  const [keys, setKeys] = useState<SwitchKeys | null>(null);
  const [busy, setBusy] = useState(false);

  const payerVpa = "alice@psp";
  const payeeVpa = "bob@psp";

  const say = (m: string) => setLog((l) => [...l, m]);

  async function fetchKeys(): Promise<SwitchKeys> {
    if (keys) return keys;
    const r = await fetch(`${SWITCH}/switch/keys`).then((x) => x.json());
    const k = {
      kem: parseHybridKEMPublicKey(b64d(r.kem_public)),
      verify: parseCompositePublicKey(b64d(r.verify_public)),
    };
    setKeys(k);
    return k;
  }

  async function bind() {
    setBusy(true);
    try {
      const k = await fetchKeys();
      const dev = generateDeviceKeyPair();
      const id = uid("dev-");
      const statement = bindStatement(id, payerVpa, /* device pub */
        concatPub(dev.publicKey));
      const wrappedToken = await wrapCredential(
        k.kem, new TextEncoder().encode("REG:" + uid("")), statement, statement,
      );
      const req = {
        version: "UPI-PQ/1.0", device_id: id, vpa: payerVpa,
        device_verify_public: b64e(concatPub(dev.publicKey)),
        wrapped_token: b64e(wrappedToken),
        device_signature: b64e(compositeSign(dev, statement)),
        caps: { classical: true, hybrid_kem: true, composite_sig: true },
      };
      const resp = await fetch(`${SWITCH}/bind`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(req),
      }).then((x) => x.json());
      const ok = compositeVerify(k.verify, statement, b64d(resp.binding_cert));
      setDevice(dev); setDeviceId(id);
      say(`bound ${id} — switch attestation ${ok ? "verified" : "INVALID"}`);
    } catch (e) {
      say(`bind error: ${String(e)}`);
    } finally { setBusy(false); }
  }

  async function pay() {
    if (!device) { say("bind a device first"); return; }
    setBusy(true);
    try {
      const k = await fetchKeys();
      const txnId = uid("txn-");
      const ts = new Date().toISOString();
      const amount = 50000; // Rs 500.00 in paise
      const transcript = payCanonical(txnId, deviceId, payerVpa, payeeVpa, amount, ts);
      const wrappedCred = await wrapCredential(
        k.kem, new TextEncoder().encode("MPIN:1234"), transcript, transcript,
      );
      const req = {
        version: "UPI-PQ/1.0", txn_id: txnId, device_id: deviceId,
        payer_vpa: payerVpa, payee_vpa: payeeVpa, amount_paise: amount, ts,
        wrapped_credential: b64e(wrappedCred),
        device_signature: b64e(compositeSign(device, transcript)),
      };
      const resp = await fetch(`${SWITCH}/pay`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify(req),
      }).then((x) => x.json());
      say(`${txnId}: ${resp.status} ${resp.reason ?? ""}`.trim());
    } catch (e) {
      say(`pay error: ${String(e)}`);
    } finally { setBusy(false); }
  }

  return (
    <main style={{ maxWidth: 640, margin: "48px auto", fontFamily: "system-ui", padding: 16 }}>
      <h1 style={{ fontWeight: 500 }}>PQ-UPI · PSP app (PoC)</h1>
      <p style={{ color: "#666" }}>
        ML-DSA-65 device key · X25519+ML-KEM-768 hybrid wrap · composite signatures
      </p>
      <div style={{ display: "flex", gap: 12, margin: "20px 0" }}>
        <button onClick={bind} disabled={busy} style={btn}>Bind device</button>
        <button onClick={pay} disabled={busy || !device} style={btn}>Pay ₹500 → bob@psp</button>
      </div>
      <pre style={{ background: "#f4f4f2", padding: 16, borderRadius: 8, minHeight: 120, whiteSpace: "pre-wrap" }}>
        {log.length ? log.join("\n") : "Bind a device, then pay."}
      </pre>
    </main>
  );
}

// Re-serialize a CompositePublicKey to the length-prefixed wire form the
// backend expects (lp(ecdsa) + lp(mldsa)).
function concatPub(pub: CompositePublicKey): Uint8Array {
  const lp = (b: Uint8Array) => {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, b.length, false);
    const out = new Uint8Array(4 + b.length);
    out.set(len); out.set(b, 4);
    return out;
  };
  const a = lp(pub.ecdsa), b = lp(pub.mldsa);
  const out = new Uint8Array(a.length + b.length);
  out.set(a); out.set(b, a.length);
  return out;
}

const btn: React.CSSProperties = {
  padding: "10px 16px", borderRadius: 8, border: "1px solid #ccc",
  background: "#fff", cursor: "pointer", fontSize: 15,
};

"use client";

// On-device post-quantum crypto benchmark.
//
// Runs the customer/device cryptographic operations (ML-KEM / ML-DSA / X25519 /
// ECDSA-P256 and the composite + hybrid-KEM constructions) entirely in THIS
// browser, times them with the device's own monotonic clock (performance.now),
// and prints the medians on screen. It makes NO network calls, uploads nothing,
// and reads no data off the device beyond the crypto it runs and the browser's
// own user-agent string (shown here only so you can note which phone this is).
// Read the numbers off the screen; nothing is retrieved from the device.

import { useRef, useState } from "react";

import {
  DOMAIN,
  NobleCryptoProvider,
  PQ_UPI_HYBRID_01,
  PQ_UPI_HYBRID_02,
  compositeSign,
  compositeVerify,
  generateDeviceKeyPair,
  hybridEncapsulate,
  type CryptoSuite,
  type HybridKEMPublicKey,
} from "../../lib/pqcrypto";

type Stat = { median: number; p95: number; iters: number };
type Row = { suite: string; group: string; label: string; stat: Stat };

const SUITES: { suite: CryptoSuite; name: string }[] = [
  { suite: PQ_UPI_HYBRID_01, name: "Hybrid-768/65 (ML-KEM-768 · ML-DSA-65)" },
  { suite: PQ_UPI_HYBRID_02, name: "Hybrid-1024/87 (ML-KEM-1024 · ML-DSA-87)" },
];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Adaptive timing: calibrate an inner count so each timed batch is >= minMs,
 *  then report the median and p95 per-operation time over `reps` batches. This
 *  stays accurate even when performance.now() is coarsely clamped on mobile. */
function benchAdaptive(fn: () => void, reps = 15, minMs = 25): Stat {
  for (let i = 0; i < 3; i++) fn(); // warm-up
  let iters = 1;
  for (;;) {
    const t = performance.now();
    for (let i = 0; i < iters; i++) fn();
    if (performance.now() - t >= minMs || iters > 200000) break;
    iters *= 2;
  }
  const per: number[] = [];
  for (let r = 0; r < reps; r++) {
    const t = performance.now();
    for (let i = 0; i < iters; i++) fn();
    per.push((performance.now() - t) / iters);
  }
  per.sort((a, b) => a - b);
  const p95 = per[Math.min(per.length - 1, Math.ceil(0.95 * per.length) - 1)];
  return { median: per[Math.floor(per.length / 2)], p95, iters };
}

function buildOps(prov: NobleCryptoProvider, suite: CryptoSuite) {
  const msg = new TextEncoder().encode("PAY|txn-bench|alice@psp|bob@psp|50000");
  // one-time setup (not measured)
  const dev = generateDeviceKeyPair(prov, suite);
  const sig = prov.sigGenerate(suite);
  const sigSig = prov.sigSign(suite, sig.priv, msg);
  const kem = suite.algs.kem.keygen();
  const enc = suite.algs.kem.encapsulate(kem.publicKey);
  const x = prov.x25519Generate();
  const ec = prov.ecdsaGenerate();
  const ecSig = prov.ecdsaSign(ec.priv, msg);
  const devSig = compositeSign(dev, suite, DOMAIN.PAY, msg);
  const peer: HybridKEMPublicKey = { x25519: x.pub, mlkem: kem.publicKey };

  return [
    { group: "ML-KEM", label: "keygen", fn: () => suite.algs.kem.keygen() },
    { group: "ML-KEM", label: "encapsulate", fn: () => prov.kemEncapsulate(suite, kem.publicKey) },
    { group: "ML-KEM", label: "decapsulate", fn: () => suite.algs.kem.decapsulate(enc.cipherText, kem.secretKey) },
    { group: "ML-DSA", label: "keygen", fn: () => prov.sigGenerate(suite) },
    { group: "ML-DSA", label: "sign", fn: () => prov.sigSign(suite, sig.priv, msg) },
    { group: "ML-DSA", label: "verify", fn: () => prov.sigVerify(suite, sig.pub, msg, sigSig) },
    { group: "classical", label: "X25519 keygen+exchange", fn: () => { const a = prov.x25519Generate(); prov.x25519Exchange(a.priv, x.pub); } },
    { group: "classical", label: "ECDSA-P256 sign", fn: () => prov.ecdsaSign(ec.priv, msg) },
    { group: "classical", label: "ECDSA-P256 verify", fn: () => prov.ecdsaVerify(ec.pub, msg, ecSig) },
    { group: "per payment", label: "composite sign (device)", fn: () => compositeSign(dev, suite, DOMAIN.PAY, msg) },
    { group: "per payment", label: "composite verify", fn: () => compositeVerify(prov, dev.publicKey, suite, DOMAIN.PAY, msg, devSig) },
    { group: "per payment", label: "hybrid KEM encaps (wrap key)", fn: () => hybridEncapsulate(prov, peer, suite, DOMAIN.KEY_ESTABLISHMENT, msg) },
    { group: "setup", label: "device keypair gen (one-time)", fn: () => generateDeviceKeyPair(prov, suite) },
  ];
}

export default function BenchPage() {
  const [rows, setRows] = useState<Row[]>([]);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState("");
  const [env, setEnv] = useState<Record<string, unknown> | null>(null);
  const [copyMsg, setCopyMsg] = useState("");
  const taRef = useRef<HTMLTextAreaElement>(null);

  // navigator.clipboard only exists in a secure context (https / localhost). Over
  // a plain-http LAN origin it is undefined, so fall back to selecting the text
  // box and the legacy execCommand, and leave the box on screen to copy by hand.
  async function copyResults() {
    try {
      if (window.isSecureContext && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(payload);
        setCopyMsg("Copied ✓");
        return;
      }
    } catch {
      /* fall through */
    }
    const ta = taRef.current;
    if (ta) {
      ta.focus();
      ta.select();
      try {
        const ok = document.execCommand("copy");
        setCopyMsg(ok ? "Copied ✓" : "Select the box below and copy manually");
        return;
      } catch {
        /* fall through */
      }
    }
    setCopyMsg("Select the box below and copy manually");
  }

  async function run() {
    setRunning(true);
    setRows([]);
    const nav = typeof navigator !== "undefined" ? navigator : ({} as Navigator);
    setEnv({
      userAgent: nav.userAgent ?? "n/a",
      cores: (nav as Navigator & { hardwareConcurrency?: number }).hardwareConcurrency ?? "n/a",
      deviceMemoryGB: (nav as Navigator & { deviceMemory?: number }).deviceMemory ?? "n/a",
      measuredAt: new Date().toISOString(),
      clock: "performance.now() (monotonic, on-device)",
    });
    const prov = new NobleCryptoProvider();
    const out: Row[] = [];
    for (const { suite, name } of SUITES) {
      const ops = buildOps(prov, suite);
      for (const op of ops) {
        setProgress(`${name} · ${op.group} ${op.label}`);
        await sleep(0); // yield so the UI repaints and mobile doesn't kill the task
        const stat = benchAdaptive(op.fn);
        out.push({ suite: name, group: op.group, label: op.label, stat });
        setRows([...out]);
      }
    }
    setProgress("done");
    setRunning(false);
  }

  const payload = env ? JSON.stringify({ environment: env, results: rows }, null, 2) : "";

  return (
    <main style={{ maxWidth: 820, margin: "0 auto", padding: 16, fontFamily: "system-ui, sans-serif", color: "#e6e6e6", background: "#0b0e14", minHeight: "100vh" }}>
      <h1 style={{ fontSize: 20 }}>On-device post-quantum crypto benchmark</h1>
      <p style={{ fontSize: 13, opacity: 0.8, lineHeight: 1.5 }}>
        Runs ML-KEM / ML-DSA / X25519 / ECDSA in <b>this</b> browser and times them
        with the device&apos;s own clock. Nothing is sent anywhere and nothing is read
        off the device &mdash; just read the numbers below. On a phone, keep the
        screen on and the tab in the foreground while it runs.
      </p>
      <button
        onClick={run}
        disabled={running}
        style={{ fontSize: 16, padding: "10px 18px", borderRadius: 8, border: "none", background: running ? "#30363d" : "#2f81f7", color: "#fff", cursor: running ? "default" : "pointer" }}
      >
        {running ? "Running…" : "Run on-device benchmark"}
      </button>
      {progress && <span style={{ marginLeft: 12, fontSize: 12, opacity: 0.75 }}>{progress}</span>}

      {env && (
        <pre style={{ marginTop: 14, fontSize: 11, background: "#11161f", padding: 10, borderRadius: 8, overflowX: "auto", whiteSpace: "pre-wrap" }}>
          device: {String(env.userAgent)}{"\n"}cores: {String(env.cores)} · deviceMemoryGB: {String(env.deviceMemoryGB)} · {String(env.measuredAt)}
        </pre>
      )}

      {rows.length > 0 && (
        <table style={{ marginTop: 14, width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid #30363d" }}>
              <th style={{ padding: "6px 4px" }}>suite</th>
              <th>group</th>
              <th>operation</th>
              <th style={{ textAlign: "right" }}>median (ms)</th>
              <th style={{ textAlign: "right" }}>p95 (ms)</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i} style={{ borderBottom: "1px solid #1b2230" }}>
                <td style={{ padding: "4px", opacity: 0.6 }}>{r.suite.split(" ")[0]}</td>
                <td style={{ opacity: 0.8 }}>{r.group}</td>
                <td>{r.label}</td>
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums" }}>{r.stat.median.toFixed(3)}</td>
                <td style={{ textAlign: "right", fontVariantNumeric: "tabular-nums", opacity: 0.8 }}>{r.stat.p95.toFixed(3)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {!running && rows.length > 0 && (
        <>
          <div style={{ marginTop: 14, display: "flex", alignItems: "center", gap: 12 }}>
            <button
              onClick={copyResults}
              style={{ fontSize: 13, padding: "8px 14px", borderRadius: 8, border: "1px solid #30363d", background: "#11161f", color: "#e6e6e6" }}
            >
              Copy results as JSON
            </button>
            {copyMsg && <span style={{ fontSize: 12, opacity: 0.8 }}>{copyMsg}</span>}
          </div>
          <p style={{ fontSize: 11, opacity: 0.6, marginTop: 8 }}>
            If the button can&apos;t copy (plain-http page = no clipboard access), just tap the
            box below, Select all, and copy. Nothing is uploaded.
          </p>
          <textarea
            ref={taRef}
            readOnly
            value={payload}
            onFocus={(e) => e.currentTarget.select()}
            rows={10}
            style={{ marginTop: 8, width: "100%", fontSize: 11, fontFamily: "monospace", background: "#11161f", color: "#e6e6e6", border: "1px solid #30363d", borderRadius: 8, padding: 10 }}
          />
        </>
      )}
    </main>
  );
}

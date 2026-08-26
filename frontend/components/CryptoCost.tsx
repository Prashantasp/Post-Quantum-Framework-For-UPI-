"use client";

// "What does post-quantum actually cost?" -- stat tiles for the headline
// numbers and a one-axis bar comparison for the size blow-up. Deliberately not
// a dual-axis chart: bytes and microseconds are separate views.

import type { ProtocolEvent } from "../lib/api";

export interface CostSample {
  devicePublicKeyBytes: number;
  signatureBytes: number;
  credentialBytes: number;
  transcriptBytes: number;
  switchKemPublicBytes: number;
}

/** Classical-only baselines for the same roles, in bytes. */
const CLASSICAL = {
  publicKey: 33, // compressed P-256 point
  signature: 71, // typical DER ECDSA-P256
  encapsulation: 32, // X25519 ephemeral public key
};

function fmtBytes(n: number): string {
  return n >= 1024 ? `${(n / 1024).toFixed(1)}` : `${n}`;
}

function unitFor(n: number): string {
  return n >= 1024 ? "KiB" : "B";
}

export function CostTiles({
  sample,
  events,
}: {
  sample: CostSample | null;
  events: ProtocolEvent[];
}) {
  const verify = events.filter(
    (e) => e.stage === "pay.verify_signature" && e.duration_us != null,
  );
  const sign = events.filter(
    (e) => e.stage === "device.sign_pay" && e.duration_us != null,
  );
  const kem = events.filter(
    (e) => e.stage === "pay.unwrap_credential" && e.duration_us != null,
  );

  const avg = (rows: ProtocolEvent[]) =>
    rows.length ? rows.reduce((n, e) => n + (e.duration_us ?? 0), 0) / rows.length : null;

  const tiles: { label: string; value: string; unit: string; sub: string }[] = [
    {
      label: "Signature",
      value: sample ? fmtBytes(sample.signatureBytes) : "—",
      unit: sample ? unitFor(sample.signatureBytes) : "",
      sub: sample
        ? `${(sample.signatureBytes / CLASSICAL.signature).toFixed(0)}× ECDSA-P256`
        : "awaiting a payment",
    },
    {
      label: "Device pubkey",
      value: sample ? fmtBytes(sample.devicePublicKeyBytes) : "—",
      unit: sample ? unitFor(sample.devicePublicKeyBytes) : "",
      sub: sample
        ? `${(sample.devicePublicKeyBytes / CLASSICAL.publicKey).toFixed(0)}× P-256 point`
        : "awaiting enrolment",
    },
    {
      label: "Wrapped MPIN",
      value: sample ? fmtBytes(sample.credentialBytes) : "—",
      unit: sample ? unitFor(sample.credentialBytes) : "",
      sub: "hybrid encaps + AES-GCM",
    },
    {
      label: "Sign on device",
      value: fmtUs(avg(sign)),
      unit: avg(sign) != null ? "ms" : "",
      sub: sign.length ? `mean of ${sign.length}` : "no samples yet",
    },
    {
      label: "Verify at switch",
      value: fmtUs(avg(verify)),
      unit: avg(verify) != null ? "ms" : "",
      sub: verify.length ? `mean of ${verify.length}` : "no samples yet",
    },
    {
      label: "KEM decapsulate",
      value: fmtUs(avg(kem)),
      unit: avg(kem) != null ? "ms" : "",
      sub: kem.length ? `mean of ${kem.length}` : "no samples yet",
    },
  ];

  return (
    <div className="tiles">
      {tiles.map((t) => (
        <div className="tile" key={t.label}>
          <div className="tile-label">{t.label}</div>
          <div className="tile-value">
            {t.value}
            {t.unit ? <span className="tile-unit">{t.unit}</span> : null}
          </div>
          <div className="tile-sub">{t.sub}</div>
        </div>
      ))}
    </div>
  );
}

function fmtUs(us: number | null): string {
  if (us == null) return "—";
  return us >= 1000 ? (us / 1000).toFixed(2) : (us / 1000).toFixed(3);
}

export function SizeComparison({ sample }: { sample: CostSample | null }) {
  if (!sample) {
    return <div className="empty">Run a payment to measure the real payload sizes.</div>;
  }

  const rows = [
    { name: "ECDSA-P256 sig", value: CLASSICAL.signature, pq: false },
    { name: "Composite sig", value: sample.signatureBytes, pq: true },
    { name: "P-256 pubkey", value: CLASSICAL.publicKey, pq: false },
    { name: "Composite pubkey", value: sample.devicePublicKeyBytes, pq: true },
    { name: "X25519 encaps", value: CLASSICAL.encapsulation, pq: false },
    { name: "Hybrid KEM pubkey", value: sample.switchKemPublicBytes, pq: true },
  ];
  const max = Math.max(...rows.map((r) => r.value));

  return (
    <>
      <div className="bars">
        {rows.map((r) => (
          <div className="bar-row" key={r.name}>
            <span className="bar-name">{r.name}</span>
            <div className="bar-track">
              <div
                className="bar-fill"
                style={{
                  width: `${Math.max((r.value / max) * 100, 1.5)}%`,
                  background: r.pq ? "var(--device)" : "var(--text-muted)",
                }}
              />
            </div>
            <span className="bar-value">{r.value.toLocaleString()} B</span>
          </div>
        ))}
      </div>
      <p className="note">
        Post-quantum artefacts are shown in blue, their classical counterparts in
        grey. The blow-up is real and it is the main deployment cost — but it is
        bytes on a link, not a change to how UPI settles.
      </p>
    </>
  );
}

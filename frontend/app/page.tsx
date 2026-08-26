"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";

import FlowCanvas from "../components/FlowCanvas";
import Timeline from "../components/Timeline";
import AttackLab, { type AttackResult } from "../components/AttackLab";
import { CostTiles, SizeComparison, type CostSample } from "../components/CryptoCost";
import {
  ATTACKS,
  type Attack,
  type EnrolledDevice,
  type WalletContext,
  enrollDevice,
  loadContext,
  makePayment,
} from "../lib/wallet";
import {
  type Account,
  type ProtocolEvent,
  type SwitchKeysResponse,
  api,
  subscribeEvents,
} from "../lib/api";
import { b64d, serializeCompositePublicKey } from "../lib/pqcrypto";

const rupees = (paise: number) =>
  (paise / 100).toLocaleString("en-IN", { style: "currency", currency: "INR" });

export default function Page() {
  const [events, setEvents] = useState<ProtocolEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [ctx, setCtx] = useState<WalletContext | null>(null);
  const [keys, setKeys] = useState<SwitchKeysResponse | null>(null);
  const [device, setDevice] = useState<EnrolledDevice | null>(null);
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [prevAccounts, setPrevAccounts] = useState<Record<string, number>>({});
  const [sample, setSample] = useState<CostSample | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [attackBusy, setAttackBusy] = useState<Attack | null>(null);
  const [results, setResults] = useState<Partial<Record<Attack, AttackResult>>>({});
  const [error, setError] = useState<string | null>(null);

  const [payer, setPayer] = useState("alice@psp");
  const [payee, setPayee] = useState("bob@psp");
  const [amount, setAmount] = useState("500.00");

  const localSeq = useRef(0);
  const lastCredential = useRef<string | null>(null);
  const lastAccepted = useRef<Record<string, unknown> | null>(null);

  // Local (device-side) events share the timeline with the switch's stream.
  const emit = useCallback((event: Omit<ProtocolEvent, "seq" | "at" | "local">) => {
    localSeq.current += 1;
    setEvents((prev) => [
      ...prev,
      { ...event, seq: localSeq.current, at: new Date().toISOString(), local: true },
    ]);
  }, []);

  // ---- switch event stream ------------------------------------------- //
  useEffect(() => {
    const seen = new Set<number>();
    return subscribeEvents(
      (event) => {
        if (seen.has(event.seq)) return;
        seen.add(event.seq);
        setEvents((prev) => [...prev, event]);
      },
      setConnected,
    );
  }, []);

  const refreshAccounts = useCallback(async () => {
    try {
      const next = await api.accounts();
      setPrevAccounts(
        Object.fromEntries(accounts.map((a) => [`${a.bank}:${a.vpa}`, a.balance_paise])),
      );
      setAccounts(next);
    } catch {
      /* banks may not be up yet */
    }
  }, [accounts]);

  const connect = useCallback(async () => {
    setBusy("connect");
    setError(null);
    try {
      const loaded = await loadContext(emit);
      setCtx(loaded);
      setKeys(loaded.keys);
      setSample((prev) => ({
        devicePublicKeyBytes: prev?.devicePublicKeyBytes ?? 0,
        signatureBytes: prev?.signatureBytes ?? 0,
        credentialBytes: prev?.credentialBytes ?? 0,
        transcriptBytes: prev?.transcriptBytes ?? 0,
        switchKemPublicBytes: b64d(loaded.keys.kem_public).length,
      }));
      await refreshAccounts();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }, [emit, refreshAccounts]);

  useEffect(() => {
    void connect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // ---- enrolment ------------------------------------------------------ //
  const doEnroll = useCallback(async () => {
    if (!ctx) return;
    setBusy("enroll");
    setError(null);
    try {
      const enrolled = await enrollDevice(ctx, payer, emit);
      setDevice(enrolled);
      const pubBytes = serializeCompositePublicKey(enrolled.keyPair.publicKey).length;
      setSample((prev) => ({
        devicePublicKeyBytes: pubBytes,
        signatureBytes: prev?.signatureBytes ?? 0,
        credentialBytes: prev?.credentialBytes ?? 0,
        transcriptBytes: prev?.transcriptBytes ?? 0,
        switchKemPublicBytes: prev?.switchKemPublicBytes ?? 0,
      }));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }, [ctx, payer, emit]);

  // ---- payment -------------------------------------------------------- //
  const runPayment = useCallback(
    async (attack: Attack = "none") => {
      if (!ctx || !device) return null;
      const paise = Math.round(parseFloat(amount || "0") * 100);
      if (!Number.isFinite(paise) || paise <= 0) {
        setError("Enter a positive amount.");
        return null;
      }
      const outcome = await makePayment(
        ctx,
        device,
        {
          payee,
          amountPaise: attack === "none" ? paise : Math.min(paise, 100),
          attack,
          previousCredential: lastCredential.current ?? undefined,
          previousRequest: lastAccepted.current ?? undefined,
        },
        emit,
      );
      if (attack === "none" && outcome.response?.status === "SUCCESS") {
        lastCredential.current = String(outcome.request.wrapped_credential);
        lastAccepted.current = outcome.request;
      }
      setSample((prev) => ({
        devicePublicKeyBytes: prev?.devicePublicKeyBytes ?? 0,
        signatureBytes: outcome.signatureBytes,
        credentialBytes: outcome.credentialBytes,
        transcriptBytes: outcome.transcript.length,
        switchKemPublicBytes: prev?.switchKemPublicBytes ?? 0,
      }));
      await refreshAccounts();
      return outcome;
    },
    [ctx, device, amount, payee, emit, refreshAccounts],
  );

  const doPay = useCallback(async () => {
    setBusy("pay");
    setError(null);
    try {
      const outcome = await runPayment("none");
      if (outcome?.error) setError(outcome.error);
      else if (outcome?.response?.status === "FAILED") {
        setError(`Payment failed: ${outcome.response.reason}`);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }, [runPayment]);

  // ---- attack lab ------------------------------------------------------ //
  const runAttack = useCallback(
    async (attack: Attack) => {
      setAttackBusy(attack);
      setError(null);
      try {
        // Replay needs a genuinely accepted payment to resend.
        if (attack === "replay" && !lastAccepted.current) {
          await runPayment("none");
        }
        const outcome = await runPayment(attack);
        if (!outcome) return;

        // An attack counts as blocked when no money moved: either the request
        // was refused outright, or the switch answered FAILED.
        const blocked =
          outcome.error !== null || outcome.response?.status !== "SUCCESS";
        const detail =
          outcome.error ??
          (outcome.response
            ? outcome.response.status === "SUCCESS"
              ? "the switch settled the tampered payment"
              : outcome.response.reason || "refused by the switch"
            : "no response");
        setResults((prev) => ({ ...prev, [attack]: { blocked, detail } }));
      } catch (e) {
        setResults((prev) => ({
          ...prev,
          [attack]: {
            blocked: true,
            detail: e instanceof Error ? e.message : String(e),
          },
        }));
      } finally {
        setAttackBusy(null);
      }
    },
    [runPayment],
  );

  const runAllAttacks = useCallback(async () => {
    for (const a of ATTACKS) {
      await runAttack(a.id);
    }
  }, [runAttack]);

  const suiteInfo = useMemo(
    () => keys?.supported_suites.find((s) => s.suite_id === keys.suite_id),
    [keys],
  );

  const running = busy !== null || attackBusy !== null;

  return (
    <main className="shell">
      <header className="masthead">
        <div>
          <h1>PQ-UPI · post-quantum payment console</h1>
          <p>
            Hybrid X25519 + ML-KEM key establishment, composite ECDSA + ML-DSA
            signatures, rendered as it happens.
          </p>
        </div>
        <div className="masthead-meta">
          <span className={`chip ${connected ? "good" : "critical"}`}>
            <span className="dot" aria-hidden="true" />
            {connected ? "stream live" : "stream offline"}
          </span>
          {keys ? (
            <>
              <span className="chip">
                suite <strong>{keys.suite_id}</strong>
              </span>
              <span className={`chip ${keys.post_quantum ? "good" : "warning"}`}>
                <span aria-hidden="true">{keys.post_quantum ? "✓" : "⚠"}</span>
                {keys.post_quantum ? "post-quantum" : "simulated (not PQ)"}
              </span>
              <span className="chip">
                switch key <strong>{keys.verify_fingerprint}</strong>
              </span>
            </>
          ) : null}
        </div>
      </header>

      {keys && !keys.post_quantum ? (
        <div className="banner warning">
          <span aria-hidden="true">⚠</span>
          <span>
            <strong>Simulated provider.</strong> The switch is running without
            liboqs, so the ML-KEM and ML-DSA slots are filled by X25519 and
            Ed25519. The protocol, transcripts and every defence below are real;
            the quantum resistance is not. Install liboqs and restart with{" "}
            <code>PROVIDER_MODE=liboqs</code> for the genuine article.
          </span>
        </div>
      ) : null}

      {error ? (
        <div className="banner critical">
          <span aria-hidden="true">✕</span>
          <span>{error}</span>
        </div>
      ) : null}

      <div className="grid">
        <div className="stack">
          <div className="panel">
            <div className="panel-head">
              <h2>Transfer flow</h2>
              {device ? (
                <span className="chip">
                  device <strong>{device.deviceId}</strong> · {device.fingerprint}
                </span>
              ) : (
                <span className="chip">no device enrolled</span>
              )}
            </div>
            <FlowCanvas events={events} running={running} />
            <div className="panel-body" style={{ borderTop: "1px solid var(--border)" }}>
              <div className="controls">
                <div className="field">
                  <label htmlFor="payer">Payer VPA</label>
                  <input
                    id="payer"
                    value={payer}
                    onChange={(e) => setPayer(e.target.value)}
                    disabled={device !== null}
                  />
                </div>
                <div className="field">
                  <label htmlFor="payee">Payee VPA</label>
                  <input id="payee" value={payee} onChange={(e) => setPayee(e.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="amount">Amount (INR)</label>
                  <input
                    id="amount"
                    value={amount}
                    onChange={(e) => setAmount(e.target.value)}
                    inputMode="decimal"
                  />
                </div>
                <button
                  className="btn"
                  onClick={doEnroll}
                  disabled={!ctx || running || device !== null}
                >
                  {busy === "enroll" ? "Enrolling…" : device ? "Device enrolled" : "Enrol device"}
                </button>
                <button
                  className="btn primary"
                  onClick={doPay}
                  disabled={!device || running}
                >
                  {busy === "pay" ? "Paying…" : "Send payment"}
                </button>
                <button
                  className="btn"
                  onClick={() => {
                    setEvents([]);
                    setResults({});
                  }}
                  disabled={running}
                >
                  Clear log
                </button>
              </div>
            </div>
          </div>

          <div className="panel">
            <div className="panel-head">
              <h2>Cost of post-quantum protection</h2>
            </div>
            <CostTiles sample={sample} events={events} />
            <div className="panel-body" style={{ borderTop: "1px solid var(--border)" }}>
              <SizeComparison sample={sample} />
            </div>
          </div>

          <AttackLab
            results={results}
            busy={attackBusy}
            disabled={!device}
            onRun={(a) => void runAttack(a)}
            onRunAll={() => void runAllAttacks()}
          />
        </div>

        <div className="stack">
          <div className="panel">
            <div className="panel-head">
              <h2>Step timeline</h2>
              <span className="chip">{events.length} events</span>
            </div>
            <Timeline events={events} />
          </div>

          <div className="panel">
            <div className="panel-head">
              <h2>Balances</h2>
              <button className="btn" onClick={() => void refreshAccounts()} disabled={running}>
                Refresh
              </button>
            </div>
            <div className="accounts">
              {accounts.length ? (
                (["remitter", "beneficiary"] as const).map((bank) => {
                  const rows = accounts.filter((a) => a.bank === bank);
                  if (!rows.length) return null;
                  return (
                    <div key={bank}>
                      <div
                        className="account-row"
                        style={{
                          color: "var(--text-muted)",
                          fontSize: 10.5,
                          letterSpacing: "0.04em",
                          textTransform: "uppercase",
                          background: "var(--surface-2)",
                        }}
                      >
                        <span>{bank} bank ledger</span>
                      </div>
                      {rows.map((a) => {
                        const key = `${a.bank}:${a.vpa}`;
                        const before = prevAccounts[key];
                        const delta = before != null ? a.balance_paise - before : 0;
                        return (
                          <div className="account-row" key={key}>
                            <span>{a.vpa}</span>
                            <span>
                              {rupees(a.balance_paise)}
                              {delta !== 0 ? (
                                <span
                                  className="account-delta"
                                  style={{
                                    color: delta > 0 ? "var(--good)" : "var(--warning)",
                                  }}
                                >
                                  {delta > 0 ? "▲" : "▼"} {rupees(Math.abs(delta))}
                                </span>
                              ) : null}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  );
                })
              ) : (
                <div className="empty">No bank reachable.</div>
              )}
            </div>
          </div>

          <div className="panel">
            <div className="panel-head">
              <h2>Negotiated suite</h2>
            </div>
            <div className="panel-body">
              {suiteInfo ? (
                <dl className="kv">
                  <dt>suite</dt>
                  <dd>{suiteInfo.suite_id}</dd>
                  <dt>key exch.</dt>
                  <dd>{suiteInfo.kem}</dd>
                  <dt>signature</dt>
                  <dd>{suiteInfo.sig}</dd>
                  <dt>KDF</dt>
                  <dd>{suiteInfo.kdf}</dd>
                  <dt>AEAD</dt>
                  <dd>{suiteInfo.aead}</dd>
                  <dt>KEM key fp</dt>
                  <dd>{keys?.kem_fingerprint}</dd>
                  <dt>sign key fp</dt>
                  <dd>{keys?.verify_fingerprint}</dd>
                </dl>
              ) : (
                <div className="empty">Not connected.</div>
              )}
              <p className="note">
                The suite identifier is the first field of every signed
                transcript and is pinned to the device at enrolment, so a
                downgrade cannot be negotiated after the fact — not even by the
                legitimate device.
              </p>
            </div>
          </div>
        </div>
      </div>
    </main>
  );
}

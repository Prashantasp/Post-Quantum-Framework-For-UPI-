"use client";

// Runs each tampering scenario against the live switch and reports what
// actually happened. Verdicts pair a glyph and a label with the status colour,
// so the outcome never depends on hue alone.

import { ATTACKS, type Attack } from "../lib/wallet";

export interface AttackResult {
  blocked: boolean;
  detail: string;
}

export default function AttackLab({
  results,
  busy,
  disabled,
  onRun,
  onRunAll,
}: {
  results: Partial<Record<Attack, AttackResult>>;
  busy: Attack | null;
  disabled: boolean;
  onRun: (attack: Attack) => void;
  onRunAll: () => void;
}) {
  const ran = ATTACKS.filter((a) => results[a.id]);
  const blocked = ran.filter((a) => results[a.id]?.blocked).length;

  return (
    <div className="panel">
      <div className="panel-head">
        <h2>Attack lab</h2>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          {ran.length ? (
            <span
              className={`chip ${blocked === ran.length ? "good" : "critical"}`}
            >
              <span aria-hidden="true">{blocked === ran.length ? "✓" : "✕"}</span>
              {blocked}/{ran.length} blocked
            </span>
          ) : null}
          <button className="btn" onClick={onRunAll} disabled={disabled || busy !== null}>
            Run all
          </button>
        </div>
      </div>

      <div className="attacks">
        {ATTACKS.map((attack) => {
          const result = results[attack.id];
          return (
            <div className="attack" key={attack.id}>
              <div>
                <div className="attack-title">{attack.title}</div>
                <div className="attack-blurb">{attack.blurb}</div>
              </div>
              <button
                className="btn danger"
                onClick={() => onRun(attack.id)}
                disabled={disabled || busy !== null}
              >
                {busy === attack.id ? "Running…" : "Attempt"}
              </button>

              {result ? (
                <div
                  className="attack-verdict"
                  style={{
                    borderLeftColor: result.blocked ? "var(--good)" : "var(--critical)",
                    color: result.blocked ? "#8ede8e" : "#f0b3b3",
                  }}
                >
                  <span aria-hidden="true">{result.blocked ? "✓" : "✕"}</span>
                  <span>
                    <strong>{result.blocked ? "BLOCKED" : "NOT BLOCKED"}</strong>
                    {" — "}
                    {result.detail}
                    {result.blocked ? (
                      <>
                        <br />
                        <span style={{ color: "var(--text-muted)" }}>{attack.defence}</span>
                      </>
                    ) : null}
                  </span>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}

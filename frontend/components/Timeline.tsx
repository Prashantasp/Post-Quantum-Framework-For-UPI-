"use client";

// The textual view of the same flow the canvas animates -- this is the chart's
// table alternative, so nothing is conveyed by colour or motion alone.

import { useEffect, useRef } from "react";
import type { ProtocolEvent } from "../lib/api";

const GLYPH: Record<string, string> = {
  ok: "✓", // check
  fail: "✕", // cross
  warn: "⚠", // warning sign
  info: "·", // middle dot
};

const STATUS_COLOR: Record<string, string> = {
  ok: "var(--good)",
  fail: "var(--critical)",
  warn: "var(--warning)",
  info: "var(--text-muted)",
};

const ACTOR_COLOR: Record<string, string> = {
  device: "var(--device)",
  switch: "var(--switch)",
  remitter: "var(--bank)",
  beneficiary: "var(--bank)",
};

function formatDetail(detail: Record<string, unknown>): string {
  const parts: string[] = [];
  for (const [k, v] of Object.entries(detail)) {
    if (v === null || v === undefined || v === "") continue;
    if (typeof v === "object") continue;
    parts.push(`${k}=${v}`);
  }
  return parts.join("  ");
}

function formatDuration(us: number): string {
  return us >= 1000 ? `${(us / 1000).toFixed(1)} ms` : `${Math.round(us)} µs`;
}

export default function Timeline({ events }: { events: ProtocolEvent[] }) {
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [events.length]);

  if (!events.length) {
    return (
      <div className="empty">
        No protocol activity yet. Enrol a device to begin.
      </div>
    );
  }

  return (
    <div className="timeline">
      {events.map((e) => {
        const detail = formatDetail(e.detail ?? {});
        return (
          <div className="timeline-row" key={`${e.local ? "l" : "s"}:${e.seq}`}>
            <span
              className="timeline-glyph"
              style={{ color: STATUS_COLOR[e.status] ?? STATUS_COLOR.info }}
              aria-hidden="true"
            >
              {GLYPH[e.status] ?? GLYPH.info}
            </span>
            <div>
              <div className="timeline-label">
                <span className="sr-only">{e.status}: </span>
                {e.label}
              </div>
              {detail ? <div className="timeline-detail">{detail}</div> : null}
            </div>
            <div className="timeline-meta">
              <span
                className="timeline-actor"
                style={{ color: ACTOR_COLOR[e.actor] ?? "var(--text-muted)" }}
              >
                {e.actor}
                {e.target ? ` → ${e.target}` : ""}
              </span>
              {e.duration_us != null ? <span>{formatDuration(e.duration_us)}</span> : null}
            </div>
          </div>
        );
      })}
      <div ref={endRef} />
    </div>
  );
}

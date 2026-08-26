"use client";

// Animated topology of a PQ-UPI transfer.
//
// Nodes are direct-labelled, so identity never rests on hue. The two banks
// share the "bank" category colour on purpose: a four-hue set cannot clear the
// all-pairs colour-vision floor on this surface, and the banks are already
// distinguished by their labels and positions.

import { useEffect, useRef, useState } from "react";
import type { ProtocolEvent } from "../lib/api";

const W = 960;
const H = 380;

type ActorId = "device" | "switch" | "remitter" | "beneficiary";

interface NodeSpec {
  id: ActorId;
  x: number;
  y: number;
  title: string;
  sub: string;
  colorVar: string;
}

const NODES: NodeSpec[] = [
  { id: "device", x: 108, y: 190, title: "Device", sub: "PSP app", colorVar: "var(--device)" },
  { id: "switch", x: 452, y: 190, title: "Switch", sub: "UPI core", colorVar: "var(--switch)" },
  { id: "remitter", x: 820, y: 96, title: "Remitter bank", sub: "debit", colorVar: "var(--bank)" },
  { id: "beneficiary", x: 820, y: 284, title: "Beneficiary bank", sub: "credit", colorVar: "var(--bank)" },
];

const NODE_W = 168;
const NODE_H = 68;

const EDGES: [ActorId, ActorId][] = [
  ["device", "switch"],
  ["switch", "remitter"],
  ["switch", "beneficiary"],
];

const byId = (id: string) => NODES.find((n) => n.id === id);

const STATUS_COLOR: Record<string, string> = {
  ok: "var(--good)",
  warn: "var(--warning)",
  fail: "var(--critical)",
  info: "var(--text-secondary)",
};

/** Short caption for a packet, derived from the event stage. */
function packetLabel(event: ProtocolEvent): string {
  const map: Record<string, string> = {
    "keys.fetch": "switch keys",
    "device.sign_bind": "bind + PoP",
    "bind.request": "bind request",
    "bind.complete": "binding cert",
    "device.sign_pay": "signed payment",
    "pay.request": "payment",
    "pay.settled": "SUCCESS",
    "pay.reject": "REJECTED",
    "bank.instruct": "signed instruction",
    "bank.ack": "acknowledgement",
    "bank.reverse": "reversal",
    "bank.reversed": "reversed",
    "attack.inject": "tampered",
  };
  return map[event.stage] ?? event.stage.split(".").pop() ?? event.stage;
}

interface Packet {
  key: string;
  from: NodeSpec;
  to: NodeSpec;
  color: string;
  label: string;
}

const PACKET_MS = 900;

export default function FlowCanvas({
  events,
  running,
}: {
  events: ProtocolEvent[];
  running: boolean;
}) {
  const [packets, setPackets] = useState<Packet[]>([]);
  const [activeActor, setActiveActor] = useState<string | null>(null);
  const [hotEdges, setHotEdges] = useState<Set<string>>(new Set());
  const seenRef = useRef<Set<string>>(new Set());

  useEffect(() => {
    const fresh = events.filter((e) => {
      const key = `${e.local ? "l" : "s"}:${e.seq}`;
      if (seenRef.current.has(key)) return false;
      seenRef.current.add(key);
      return true;
    });
    if (!fresh.length) return;

    const last = fresh[fresh.length - 1];
    setActiveActor(last.actor);

    const added: Packet[] = [];
    for (const event of fresh) {
      if (!event.target) continue;
      const from = byId(event.actor);
      const to = byId(event.target);
      if (!from || !to) continue;
      added.push({
        key: `${event.local ? "l" : "s"}:${event.seq}`,
        from,
        to,
        color: STATUS_COLOR[event.status] ?? STATUS_COLOR.info,
        label: packetLabel(event),
      });
    }
    if (!added.length) return;

    setPackets((prev) => [...prev, ...added]);
    setHotEdges((prev) => {
      const next = new Set(prev);
      for (const p of added) next.add(edgeKey(p.from.id, p.to.id));
      return next;
    });

    const keys = new Set(added.map((p) => p.key));
    const timer = setTimeout(() => {
      setPackets((prev) => prev.filter((p) => !keys.has(p.key)));
    }, PACKET_MS + 120);
    return () => clearTimeout(timer);
  }, [events]);

  // Clear the trail when a new run starts.
  useEffect(() => {
    if (running) setHotEdges(new Set());
  }, [running]);

  return (
    <div className="canvas-wrap">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        width="100%"
        role="img"
        aria-label="Live topology of the payment. The step timeline below lists the same events as text."
      >
        <defs>
          <marker
            id="arrow"
            viewBox="0 0 8 8"
            refX="7"
            refY="4"
            markerWidth="6"
            markerHeight="6"
            orient="auto"
          >
            <path d="M0,0 L8,4 L0,8 z" fill="var(--border-strong)" />
          </marker>
        </defs>

        {EDGES.map(([a, b]) => {
          const from = byId(a)!;
          const to = byId(b)!;
          const hot = hotEdges.has(edgeKey(a, b)) || hotEdges.has(edgeKey(b, a));
          return (
            <line
              key={`${a}-${b}`}
              className={`edge${hot ? " hot" : ""}`}
              x1={from.x}
              y1={from.y}
              x2={to.x}
              y2={to.y}
            />
          );
        })}

        {NODES.map((node) => (
          <g
            key={node.id}
            className={`node-box${activeActor === node.id ? " active" : ""}`}
          >
            <rect
              className="node-rect"
              x={node.x - NODE_W / 2}
              y={node.y - NODE_H / 2}
              width={NODE_W}
              height={NODE_H}
              rx="9"
              stroke={node.colorVar}
            />
            <rect
              x={node.x - NODE_W / 2}
              y={node.y - NODE_H / 2}
              width="4"
              height={NODE_H}
              rx="2"
              fill={node.colorVar}
            />
            <text className="node-title" x={node.x - NODE_W / 2 + 18} y={node.y - 6}>
              {node.title}
            </text>
            <text className="node-sub" x={node.x - NODE_W / 2 + 18} y={node.y + 14}>
              {node.sub}
            </text>
          </g>
        ))}

        {packets.map((p) => {
          const path = `M ${p.from.x} ${p.from.y} L ${p.to.x} ${p.to.y}`;
          return (
            <g key={p.key}>
              <circle r="7" fill={p.color} opacity="0.95">
                <animateMotion dur={`${PACKET_MS}ms`} path={path} fill="freeze" />
              </circle>
              <circle r="13" fill={p.color} opacity="0.18">
                <animateMotion dur={`${PACKET_MS}ms`} path={path} fill="freeze" />
              </circle>
              <text className="packet-label" textAnchor="middle" dy="-20">
                {p.label}
                <animateMotion dur={`${PACKET_MS}ms`} path={path} fill="freeze" />
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}

function edgeKey(a: string, b: string) {
  return `${a}->${b}`;
}

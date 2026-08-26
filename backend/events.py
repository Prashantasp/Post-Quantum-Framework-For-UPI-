"""Protocol event bus.

Every security-relevant step -- a signature verified, a KEM decapsulated, a
downgrade refused, a debit reversed -- is published here. The switch exposes
the stream over Server-Sent Events so the UI can render the transfer as it
happens instead of only showing the final status.

The bus is a bounded, lock-protected ring buffer. Subscribers poll it with a
sequence cursor rather than holding a queue, which keeps it safe to emit from
both sync (threadpool) and async route handlers.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, AsyncIterator, Iterable

from config import MAX_EVENT_HISTORY

# Actors in the topology, in the order the UI lays them out.
ACTOR_DEVICE = "device"
ACTOR_SWITCH = "switch"
ACTOR_REMITTER = "remitter"
ACTOR_BENEFICIARY = "beneficiary"


class EventBus:
    def __init__(self, maxlen: int = MAX_EVENT_HISTORY) -> None:
        self._lock = threading.Lock()
        self._events: deque[dict] = deque(maxlen=maxlen)
        self._seq = 0

    def emit(
        self,
        *,
        stage: str,
        label: str,
        actor: str = ACTOR_SWITCH,
        target: str | None = None,
        status: str = "ok",
        txn_id: str | None = None,
        detail: dict[str, Any] | None = None,
        duration_us: float | None = None,
    ) -> dict:
        """Publish one protocol event.

        ``status`` is one of ``ok`` | ``fail`` | ``info`` | ``warn``.
        ``target`` names the peer when the event represents a message in flight,
        which is what the UI animates along an edge.
        """
        with self._lock:
            self._seq += 1
            event = {
                "seq": self._seq,
                "at": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "target": target,
                "stage": stage,
                "label": label,
                "status": status,
                "txn_id": txn_id,
                "detail": detail or {},
                "duration_us": round(duration_us, 1) if duration_us is not None else None,
            }
            self._events.append(event)
            return event

    def history(self, after_seq: int = 0, txn_id: str | None = None) -> list[dict]:
        with self._lock:
            events = list(self._events)
        out = [e for e in events if e["seq"] > after_seq]
        if txn_id is not None:
            out = [e for e in out if e["txn_id"] == txn_id]
        return out

    def latest_seq(self) -> int:
        with self._lock:
            return self._seq

    async def stream(self, after_seq: int = 0, poll: float = 0.08) -> AsyncIterator[str]:
        """Yield SSE frames forever, starting after ``after_seq``."""
        cursor = after_seq
        # Replay what already happened so a late subscriber sees the whole run.
        for event in self.history(after_seq=cursor):
            cursor = event["seq"]
            yield _sse(event)
        keepalive = 0.0
        while True:
            await asyncio.sleep(poll)
            batch = self.history(after_seq=cursor)
            if batch:
                keepalive = 0.0
                for event in batch:
                    cursor = event["seq"]
                    yield _sse(event)
            else:
                keepalive += poll
                if keepalive >= 15.0:
                    keepalive = 0.0
                    yield ": keepalive\n\n"


def _sse(event: dict) -> str:
    return f"event: protocol\ndata: {json.dumps(event, separators=(',', ':'))}\n\n"


class timed:
    """Context manager measuring elapsed microseconds.

    Used to attach real per-operation cost to events, which is what makes the
    "what does post-quantum actually cost" panel in the UI honest.
    """

    def __init__(self) -> None:
        self.us: float = 0.0

    def __enter__(self) -> "timed":
        self._t0 = time.perf_counter()
        return self

    def __exit__(self, *exc: object) -> None:
        self.us = (time.perf_counter() - self._t0) * 1e6


BUS = EventBus()

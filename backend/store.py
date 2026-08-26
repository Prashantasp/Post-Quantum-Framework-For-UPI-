"""Bounded, in-memory state.

Every collection here has a hard cap and an eviction policy. An unauthenticated
peer must not be able to grow switch or bank memory without limit, and a
transaction identifier must not be consumable by anyone who has not first
produced a valid signature.

Persistence is deliberately out of scope for the PoC, but every store is behind
a small interface so a durable backend can be substituted without touching the
protocol code.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Optional

import pqcrypto as pq
from config import MAX_DEVICES, MAX_REG_TOKENS, MAX_SEEN_TXN


class ConflictError(Exception):
    """The requested mutation contradicts existing state."""


class CapacityError(Exception):
    """The store is full."""


# --------------------------------------------------------------------------- #
# Replay protection
# --------------------------------------------------------------------------- #


class ReplayGuard:
    """Single-use identifier set with TTL and a hard capacity bound.

    ``reserve`` is only ever called *after* a request has been fully
    authenticated, so an attacker cannot burn a victim's transaction id by
    sending an unsigned request that names it.
    """

    def __init__(self, ttl_seconds: int = 900, capacity: int = MAX_SEEN_TXN) -> None:
        self._ttl = ttl_seconds
        self._capacity = capacity
        self._lock = threading.Lock()
        self._seen: dict[str, float] = {}

    def _evict(self, now: float) -> None:
        stale = [k for k, exp in self._seen.items() if exp <= now]
        for k in stale:
            del self._seen[k]
        # Bound growth even if nothing has expired yet: drop the oldest first.
        if len(self._seen) > self._capacity:
            for k, _ in sorted(self._seen.items(), key=lambda kv: kv[1])[
                : len(self._seen) - self._capacity
            ]:
                del self._seen[k]

    def reserve(self, key: str) -> bool:
        """Claim ``key``. Returns False if it was already claimed."""
        now = time.monotonic()
        with self._lock:
            self._evict(now)
            if key in self._seen:
                return False
            self._seen[key] = now + self._ttl
            # Evict again so the capacity bound holds after the insert, not
            # merely before it.
            self._evict(now)
            return True

    def seen(self, key: str) -> bool:
        with self._lock:
            exp = self._seen.get(key)
            return exp is not None and exp > time.monotonic()

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)


# --------------------------------------------------------------------------- #
# Registration tokens
# --------------------------------------------------------------------------- #


class RegTokenStore:
    """Single-use nonces for switch-issued registration tokens."""

    def __init__(self, capacity: int = MAX_REG_TOKENS) -> None:
        self._lock = threading.Lock()
        self._issued: dict[bytes, float] = {}
        self._capacity = capacity

    def issue(self, nonce: bytes, expires_at: float) -> None:
        with self._lock:
            now = time.time()
            for k in [k for k, exp in self._issued.items() if exp <= now]:
                del self._issued[k]
            if len(self._issued) >= self._capacity:
                raise CapacityError("registration token store is full")
            self._issued[nonce] = expires_at

    def consume(self, nonce: bytes) -> bool:
        """Redeem a nonce exactly once."""
        with self._lock:
            expires = self._issued.pop(nonce, None)
        return expires is not None and expires > time.time()


# --------------------------------------------------------------------------- #
# Device registry
# --------------------------------------------------------------------------- #


@dataclass
class DeviceRecord:
    device_id: str
    vpa: str
    verify_pub: "pq.CompositePublicKey"
    #: The suite pinned at bind time. Every later request from this device must
    #: use exactly this suite; that is what makes downgrade impossible rather
    #: than merely detectable.
    suite_id: str
    caps_classical: bool
    caps_hybrid_kem: bool
    caps_composite_sig: bool
    bound_at: str


class DeviceRegistry:
    def __init__(self, capacity: int = MAX_DEVICES) -> None:
        self._lock = threading.Lock()
        self._devices: dict[str, DeviceRecord] = {}
        self._capacity = capacity

    def get(self, device_id: str) -> Optional[DeviceRecord]:
        with self._lock:
            return self._devices.get(device_id)

    def bind(self, record: DeviceRecord) -> None:
        """Register a device.

        Re-binding the same device_id with the *same* public key is idempotent
        (a device re-running enrolment). Re-binding with a different key is a
        conflict, not an overwrite: otherwise anyone could take over an existing
        device_id by binding it to a key they control.
        """
        with self._lock:
            existing = self._devices.get(record.device_id)
            if existing is not None:
                if existing.verify_pub != record.verify_pub:
                    raise ConflictError(
                        "device_id is already bound to a different key"
                    )
                if existing.vpa != record.vpa:
                    raise ConflictError("device_id is already bound to a different vpa")
                return
            if len(self._devices) >= self._capacity:
                raise CapacityError("device registry is full")
            self._devices[record.device_id] = record

    def count(self) -> int:
        with self._lock:
            return len(self._devices)


# --------------------------------------------------------------------------- #
# Ledger
# --------------------------------------------------------------------------- #


@dataclass
class LedgerEntry:
    txn_id: str
    kind: str  # "debit" | "credit" | "reversal"
    amount_paise: int
    balance_after: int
    at: float = field(default_factory=time.time)


class Ledger:
    """Explicit-account ledger.

    Accounts must be provisioned. There is no default balance: an unknown VPA
    has no account, and an instruction naming one is declined rather than
    silently creating a funded account.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._balances: dict[str, int] = {}
        self._journal: dict[str, list[LedgerEntry]] = {}

    def provision(self, vpa: str, opening_paise: int) -> None:
        with self._lock:
            self._balances.setdefault(vpa, opening_paise)

    def exists(self, vpa: str) -> bool:
        with self._lock:
            return vpa in self._balances

    def balance(self, vpa: str) -> int:
        with self._lock:
            if vpa not in self._balances:
                raise KeyError(vpa)
            return self._balances[vpa]

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._balances)

    def debit(self, vpa: str, amount: int, txn_id: str) -> int:
        if amount <= 0:
            raise ValueError("debit amount must be positive")
        with self._lock:
            if vpa not in self._balances:
                raise KeyError(vpa)
            if self._balances[vpa] < amount:
                raise ValueError("insufficient funds")
            self._balances[vpa] -= amount
            self._record(vpa, txn_id, "debit", amount)
            return self._balances[vpa]

    def credit(self, vpa: str, amount: int, txn_id: str, kind: str = "credit") -> int:
        if amount <= 0:
            raise ValueError("credit amount must be positive")
        with self._lock:
            if vpa not in self._balances:
                raise KeyError(vpa)
            self._balances[vpa] += amount
            self._record(vpa, txn_id, kind, amount)
            return self._balances[vpa]

    def _record(self, vpa: str, txn_id: str, kind: str, amount: int) -> None:
        self._journal.setdefault(vpa, []).append(
            LedgerEntry(
                txn_id=txn_id,
                kind=kind,
                amount_paise=amount,
                balance_after=self._balances[vpa],
            )
        )

    def journal(self, vpa: str) -> list[LedgerEntry]:
        with self._lock:
            return list(self._journal.get(vpa, []))


# --------------------------------------------------------------------------- #
# Idempotent settlement records
# --------------------------------------------------------------------------- #


class SettlementLog:
    """Remembers the outcome of each settled txn_id so replays are idempotent.

    A bank that simply re-applies a validly signed instruction can be drained by
    replaying one captured message. Storing the original acknowledgement and
    returning it verbatim is the correct payments semantic: the caller sees the
    same answer, and the balance moves exactly once.
    """

    def __init__(self, capacity: int = MAX_SEEN_TXN) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, dict] = {}
        self._order: list[str] = []
        self._capacity = capacity

    def get(self, txn_id: str) -> Optional[dict]:
        with self._lock:
            return self._records.get(txn_id)

    def put(self, txn_id: str, record: dict) -> None:
        with self._lock:
            if txn_id not in self._records:
                self._order.append(txn_id)
            self._records[txn_id] = record
            while len(self._order) > self._capacity:
                del self._records[self._order.pop(0)]

    def mark_reversed(self, txn_id: str) -> bool:
        """Flag a settlement as reversed. Returns False if already reversed."""
        with self._lock:
            record = self._records.get(txn_id)
            if record is None or record.get("reversed"):
                return False
            record["reversed"] = True
            return True

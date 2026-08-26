"""Central protocol constants and security policy.

Everything that a reviewer needs to audit about "what is allowed" lives here,
rather than being scattered across route handlers as magic numbers.
"""

from __future__ import annotations

import os

PROTOCOL_VERSION = "UPI-PQ/2.0"

# --------------------------------------------------------------------------- #
# Domain separators
#
# Every signature and every KDF invocation is bound to exactly one of these.
# A signature produced for one domain must never verify under another.
# --------------------------------------------------------------------------- #

DOMAIN_REG_TOKEN = "PQ-UPI/REG-TOKEN/v2"
DOMAIN_BIND = "PQ-UPI/BIND/v2"
DOMAIN_PAY = "PQ-UPI/PAY/v2"
DOMAIN_KEY_ESTABLISHMENT = "PQ-UPI/KEY-ESTABLISHMENT/v2"
DOMAIN_BANK_INSTRUCTION = "PQ-UPI/BANK-INSTRUCTION/v2"
DOMAIN_ACK = "PQ-UPI/ACK/v2"
DOMAIN_REVERSAL = "PQ-UPI/REVERSAL/v2"

# --------------------------------------------------------------------------- #
# Value limits
# --------------------------------------------------------------------------- #

MIN_AMOUNT_PAISE = 1
MAX_AMOUNT_PAISE = 10_000_000  # Rs 1,00,000 -- mirrors the real UPI P2P cap

# Accepted clock skew for a request timestamp, in seconds. Requests outside the
# window are rejected before any state is mutated.
REPLAY_WINDOW_SECONDS = int(os.environ.get("REPLAY_WINDOW_SECONDS", "120"))

# Registration tokens are single-use and short-lived.
REG_TOKEN_TTL_SECONDS = int(os.environ.get("REG_TOKEN_TTL_SECONDS", "300"))

# --------------------------------------------------------------------------- #
# Resource bounds
#
# Every server-side collection is bounded. An unauthenticated peer must not be
# able to grow switch or bank memory without limit.
# --------------------------------------------------------------------------- #

MAX_SEEN_TXN = 100_000
MAX_DEVICES = 50_000
MAX_REG_TOKENS = 50_000
MAX_EVENT_HISTORY = 2_000

# Identifier hygiene: bounded lengths and a conservative charset.
MAX_ID_LEN = 64
MAX_VPA_LEN = 128
MAX_REASON_LEN = 256
VPA_PATTERN = r"^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]{1,63}$"
ID_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"

# --------------------------------------------------------------------------- #
# Provider selection
# --------------------------------------------------------------------------- #

#: "auto" (liboqs, else pure-Python), "liboqs", "pure", or "simulated".
#: Both auto targets are genuinely post-quantum; see crypto_provider.py.
PROVIDER_MODE = os.environ.get("PROVIDER_MODE", "auto")

# The simulated provider is a real asymmetric implementation, but it is *not*
# post-quantum. It exists so the protocol state machine can be exercised on
# machines without liboqs. Selecting it requires an explicit opt-in so it can
# never be reached by a stray environment variable in a deployment.
ALLOW_SIMULATED = os.environ.get("PQ_UPI_ALLOW_SIMULATED", "0") == "1"

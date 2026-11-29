"""Shared fixtures.

Tests run against the simulated provider so they work without liboqs. The
simulated provider is real asymmetric cryptography (X25519 KEM + Ed25519), so
every negative test below is a genuine unforgeability result, not an artefact
of a toy mock.
"""

from __future__ import annotations

import os
import pathlib
import sys

os.environ.setdefault("PROVIDER_MODE", "simulated")
os.environ.setdefault("PQ_UPI_ALLOW_SIMULATED", "1")
# Make the five fair-comparison suites resolvable in tests. This only registers
# extra named suites (RESEARCH-CLASSICAL / RESEARCH-PQ-ONLY-768 /
# RESEARCH-PQ-ONLY-1024); it changes no production negotiation behaviour, which
# is still gated by the same flag in a real deployment. Must be set before the
# first import of pqcrypto below, where the registry is built.
os.environ.setdefault("PQ_UPI_RESEARCH_SUITES", "1")

BACKEND = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

import pytest  # noqa: E402

import canon  # noqa: E402
import config  # noqa: E402
import pqcrypto as pq  # noqa: E402
from crypto_provider import build_provider  # noqa: E402
from messages import CapabilityFlags, b64d, b64e  # noqa: E402


@pytest.fixture(scope="session")
def provider():
    return build_provider("simulated", True)


@pytest.fixture(scope="session")
def suite():
    return pq.get_suite(pq.DEFAULT_SUITE_ID)


@pytest.fixture
def caps():
    return CapabilityFlags()


@pytest.fixture
def net():
    """A fresh switch + two banks for each test, with no state carried over."""
    from harness import Network

    return Network()

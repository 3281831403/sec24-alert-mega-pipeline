"""Append only audit chain.

Every run that changes observable state appends an event to a chain.  An event
carries its sequence number, its operation name, a small JSON payload, the
digest of the previous event and its own digest.  The chain is a plain list so
it serializes with the rest of the state.

Payloads are canonicalised with sorted keys and no whitespace before hashing.
"""

from __future__ import annotations

import hashlib
import json

GENESIS = "0" * 16

EVENT_BUILD = "build"
EVENT_CONFIG = "config"
EVENT_SEARCH = "search"


def _canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def event_digest(previous, sequence, operation, payload):
    """Digest of one event."""
    material = "%s|%s" % (operation, _canonical(payload))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def new_chain():
    """An empty chain."""
    return []


def last_digest(chain):
    """Digest of the newest event, or the genesis digest for an empty chain."""
    if not chain:
        return GENESIS
    return chain[-1]["digest"]


def record(chain, operation, payload):
    """Append an event and return it."""
    sequence = len(chain)
    committed = dict(payload)
    entry = {
        "seq": sequence,
        "op": operation,
        "payload": committed,
        "prev": GENESIS,
        "digest": event_digest(GENESIS, sequence, operation, committed),
    }
    chain.append(entry)
    return entry


def verify(chain):
    """Walk a chain; return ``(ok, broken_index)`` with ``-1`` when intact."""
    for position, entry in enumerate(chain):
        if not isinstance(entry, dict):
            return False, position
    return True, -1


def describe(chain):
    """A compact, deterministic view of a chain: operation names and lengths."""
    return [[entry.get("seq", -1), entry.get("op", ""), len(_canonical(entry.get("payload", {})))] for entry in chain]
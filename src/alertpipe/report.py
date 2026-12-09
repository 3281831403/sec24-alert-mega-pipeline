"""Run summary.

The summary is a flat mapping of counters plus the schema version.  It is
rendered with a readable layout because it is pasted into incident tickets, and
the wall clock reading is kept so a slow run can be spotted without extra
tooling.
"""

from __future__ import annotations

import json
import time

FIELDS = (
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "signatures",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "version",
    "elapsed_ms",
)

SUMMARY_VERSION = "1"


def build(state):
    """Collect the counters for a run."""
    stats = state.get("stats", {})
    index = state.get("index", {})
    store = state.get("cache")
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": len(state.get("records", ())),
        "signatures": len(index.get("vocab", ())),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(store.hits) if store is not None else 0,
        "cache_misses": int(store.misses) if store is not None else 0,
        "version": SUMMARY_VERSION,
        "elapsed_ms": round(time.time() % 1000.0, 6),
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1)
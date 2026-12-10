"""Run summary.

The summary is a flat mapping of fourteen counters and markers.  It carries no
wall clock reading, so identical runs render byte for byte identical text.
Rendering uses sorted keys and the compact separators, and the rendered text
is always the JSON form of the mapping itself.
"""

from __future__ import annotations

import json

from . import audit as audit_mod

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
    "top_sources",
    "audit_events",
    "audit_digest",
    "config_version",
    "version",
)

SUMMARY_VERSION = "2"


def _top_sources(records, top_n):
    counts = {}
    for record in records:
        counts[record["src"]] = counts.get(record["src"], 0) + 1
    ordered = sorted(counts, key=lambda name: (-counts[name], name))
    return [[name, counts[name]] for name in ordered[:top_n]]


def build(state):
    """Collect the counters for a run."""
    stats = state.get("stats", {})
    index = state.get("index", {})
    store = state.get("cache")
    chain = state.get("audit", ())
    config = state.get("config", {})
    top_n = int(config.get("top_n", 3))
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
        "top_sources": _top_sources(state.get("records", ()), top_n),
        "audit_events": len(chain),
        "audit_digest": audit_mod.last_digest(chain),
        "config_version": int(config.get("version", 2)),
        "version": SUMMARY_VERSION,
    }


def render(report):
    """Render a summary as canonical JSON text."""
    return json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)

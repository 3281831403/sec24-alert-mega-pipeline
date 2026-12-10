"""End to end wiring.

``build`` turns a batch of raw lines plus a configuration into the state every
later call works against; ``search`` answers one condition; ``summarize`` and
``text`` expose the run summary.

Every accepted condition is counted on the request path and leaves one audit
event and one journal entry behind.  A condition the query stage refuses is
reported back to the caller with a reason and changes nothing: no counter, no
audit event, no journal entry, no cache resident.
"""

from __future__ import annotations

from . import Meter
from . import audit as audit_mod
from . import cache as cache_mod
from . import config as config_mod
from . import index as index_mod
from . import ingest as ingest_mod
from . import normalize as normalize_mod
from . import query as query_mod
from . import replay as replay_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, config=None, meter=None):
    """Build the state for a batch of raw lines."""
    meter = meter if meter is not None else Meter()
    resolved, reason = config_mod.resolve(config_mod.defaults() if config is None else config)
    if resolved is None:
        raise ValueError("config:" + reason)

    rows, reasons = ingest_mod.parse_lines(lines, meter=meter)
    records, normalised = normalize_mod.normalize_rows(rows, meter=meter)
    for code, count in normalised.items():
        reasons[code] = reasons.get(code, 0) + count
    rejected = sum(reasons.values())

    index_obj = index_mod.build(records, meter=meter)

    chain = audit_mod.new_chain()
    audit_mod.record(chain, audit_mod.EVENT_CONFIG, {"version": resolved["version"]})
    audit_mod.record(chain, audit_mod.EVENT_BUILD, {"accepted": len(records), "rejected": rejected})

    return {
        "config": resolved,
        "records": records,
        "index": index_obj,
        "cache": cache_mod.Cache(resolved.get("capacity", DEFAULT_CAPACITY)),
        "meter": Meter(),
        "audit": chain,
        "journal": [],
        "stats": {
            "accepted": len(records),
            "rejected": rejected,
            "reject_reasons": dict(sorted(reasons.items())),
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition; ``{"ok": bool, "hits": [...]}``."""
    ok, reason = query_mod.validate(spec, state.get("config"))
    if not ok:
        return {"ok": False, "reason": reason}

    meter = state.get("meter")
    if meter is None:
        meter = Meter()
        state["meter"] = meter
    stats = state.setdefault("stats", {})
    stats.setdefault("requests", 0)
    stats.setdefault("hits", 0)
    chain = state.setdefault("audit", audit_mod.new_chain())

    hits = query_mod.run(state["index"], state["cache"], spec, meter=meter)
    stats["requests"] += 1
    stats["hits"] += len(hits)
    replay_mod.record(state, spec)
    audit_mod.record(
        chain,
        audit_mod.EVENT_SEARCH,
        {
            "signature": spec["signature"],
            "min_severity": spec["min_severity"],
            "limit": spec["limit"],
            "window": spec["window"],
            "hits": len(hits),
        },
    )
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))

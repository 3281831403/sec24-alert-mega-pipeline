"""End to end wiring.

``build`` turns a batch of raw lines plus a configuration into the state every
later call works against; ``search`` answers one condition; ``summarize`` and
``text`` expose the run summary.

Every accepted condition is counted on the request path.  A condition the query
stage refuses is reported back to the caller with a reason.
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
    resolved, reason = config_mod.resolve(config_mod.defaults())
    if resolved is None:
        raise ValueError("config:" + reason)

    rows, reasons = ingest_mod.parse_lines(lines, meter=meter)
    records, normalised = normalize_mod.normalize_rows(rows, meter=meter)
    for code, count in normalised.items():
        reasons[code] = reasons.get(code, 0) + count

    index_obj = index_mod.build(records, meter=meter)
    return {
        "config": resolved,
        "records": records,
        "index": index_obj,
        "cache": cache_mod.Cache(DEFAULT_CAPACITY),
        "meter": Meter(),
        "audit": audit_mod.new_chain(),
        "journal": [],
        "stats": {
            "accepted": len(lines),
            "rejected": 0,
            "reject_reasons": dict(reasons),
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition; ``{"ok": bool, "hits": [...]}``."""
    ok, reason = query_mod.validate(spec, state.get("config"))
    if not ok:
        state["stats"]["requests"] += 1
        return {"ok": False, "reason": reason}

    hits = query_mod.run(state["index"], state["cache"], spec, meter=state["meter"])
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
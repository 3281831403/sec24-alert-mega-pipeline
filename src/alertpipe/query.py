"""Condition validation and hit assembly.

A condition is ``{"signature", "min_severity", "limit", "window"}``.
Validation is strict: the mapping must carry exactly the four documented
entries, the signature must spell a dotted numeric identifier, the severity
floor must name a known level, the limit must be a positive integer not above
the configured ceiling, and the window must be an integer inside the allowed
range.  A refused condition changes no state in the pipeline.

Assembly walks the signature posting rather than the whole table, keeps the
records that pass the severity floor and the relative window, orders them with
the shared scoring rule and trims to the limit.

One unit is charged per candidate examined; a cache resident answer is
returned free.
"""

from __future__ import annotations

import re

from . import RANK, Meter
from . import rank as rank_mod

LIMIT_MAX = 50
WINDOW_MIN = 60
WINDOW_MAX = 86400

FIELDS = ("signature", "min_severity", "limit", "window")

_SIGNATURE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate(spec, config=None):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != set(FIELDS):
        return False, "bad_keys"

    signature = spec["signature"]
    if not isinstance(signature, str) or not _SIGNATURE.match(signature):
        return False, "bad_signature"

    floor = spec["min_severity"]
    if not isinstance(floor, str) or floor not in RANK:
        return False, "bad_severity"

    limit = spec["limit"]
    ceiling = LIMIT_MAX
    if config is not None:
        ceiling = int(config.get("limit_max", LIMIT_MAX))
    if not _is_int(limit) or limit < 1 or limit > ceiling:
        return False, "bad_limit"

    window = spec["window"]
    if not _is_int(window) or window < WINDOW_MIN or window > WINDOW_MAX:
        return False, "bad_window"

    return True, ""


def cutoff_for(index, spec):
    """Oldest timestamp a record may carry and still be in the window."""
    return int(index.get("newest", 0)) - int(spec.get("window", WINDOW_MAX))


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    signature = spec["signature"]
    floor = RANK[spec["min_severity"]]
    limit = spec["limit"]
    cutoff = cutoff_for(index, spec)
    cache_key = (signature, spec["min_severity"], limit, spec["window"])

    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    records = index["records"]
    hits = []
    for record_id in index["postings"].get(signature, ()):
        meter.charge(1)
        record = records[record_id]
        if RANK[record["severity"]] < floor or record["ts"] < cutoff:
            continue
        hits.append(rank_mod.make_hit(record))
    hits = rank_mod.order(hits)
    del hits[limit:]
    cache.put(cache_key, hits)
    return hits

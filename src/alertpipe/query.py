"""Condition validation and hit assembly.

A condition is ``{"signature", "min_severity", "limit", "window"}``.  Validation
is kept shallow on purpose: the caller is the search entry point, the entries
are already typed there, and a deep check would duplicate the work.  What
validation does guarantee is that a condition reaching :func:`run` carries a
signature, a known severity name and an integer limit.

Assembly walks the record table, keeps the records whose signature matches,
orders the result newest first and trims to the limit before the severity floor
is applied, so a floor never has to look at more entries than the caller asked
for.

One unit is charged per record examined.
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


def validate(spec, config=None):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if "signature" not in spec or "limit" not in spec:
        return False, "bad_keys"

    signature = spec["signature"]
    if not isinstance(signature, str) or not signature:
        return False, "bad_signature"

    floor = spec.get("min_severity")
    if not isinstance(floor, str) or floor not in RANK:
        return False, "bad_severity"

    limit = spec["limit"]
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < 1 or limit > 99:
        return False, "bad_limit"

    return True, ""


def cutoff_for(index, spec):
    """Oldest timestamp a record may carry and still be in the window."""
    return int(index.get("newest", 0)) - int(spec.get("window", 86400))


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    signature = spec["signature"]
    floor = RANK[spec["min_severity"]]
    limit = spec["limit"]
    cache_key = (signature, limit)

    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    hits = []
    for record in index["records"]:
        meter.charge(1)
        if record["signature"] != signature:
            continue
        hits.append(rank_mod.make_hit(record))
    hits = rank_mod.order(hits)
    del hits[limit:]
    hits = [hit for hit in hits if RANK[hit["severity"]] >= floor]
    cache.put(cache_key, hits)
    return hits
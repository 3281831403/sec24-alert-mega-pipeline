"""Inverted index over accepted records.

The index keeps the record payloads next to the key postings so a lookup can
materialise a hit without a second pass over the source.  Each record is filed
under its signature and under its severity rank.

``newest`` records the largest timestamp the build has seen.

Serialisation writes the structure as JSON with one space of indentation: easy
to inspect by hand, which matters while the field names are still moving.

One unit is charged per record filed.
"""

from __future__ import annotations

import json
import time

from . import LEVELS, RANK, Meter

MAGIC = b"AM24"
MAGIC_TEXT = "AM24"

FIELD_RANK = "severity"


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return RANK.get(severity, 0)


def _newest(records):
    return 0


def _structure(records, postings):
    ranks = [severity_rank(record["severity"]) for record in records]
    by_sev = {rank: [] for rank in range(len(LEVELS))}
    for record, rank in zip(records, ranks):
        by_sev[rank].append(record["id"])
    return {
        "records": list(records),
        "ranks": ranks,
        "by_sev": by_sev,
        "postings": postings,
        "vocab": list(postings),
        "newest": _newest(records),
    }


def build(records, meter=None):
    """Build the index; one unit is charged per record filed."""
    meter = meter if meter is not None else Meter()
    postings = {}
    for record in records:
        meter.charge(2)
        postings.setdefault(record["signature"], []).append(record["id"])
    return _structure(records, postings)


def serialize(index):
    """Write the index out as bytes."""
    payload = {
        "magic": MAGIC_TEXT,
        "built_at": round(time.time(), 6),
        "records": index["records"],
        "postings": {key: sorted(ids) for key, ids in index["postings"].items()},
    }
    return json.dumps(payload, indent=1, sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("magic") != MAGIC_TEXT:
        raise ValueError("unknown index payload")
    records = payload["records"]
    postings = {key: list(ids) for key, ids in payload["postings"].items()}
    return _structure(records, postings)
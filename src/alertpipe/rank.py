"""Hit scoring and ordering.

Every hit carries an integer ``score``.  The score combines the severity rank
with the record timestamp so a more severe event always outranks a milder one
regardless of time: ``rank * 10_000_000_000 + ts``.  Hits are ordered by
descending score with the record identifier as the tie breaker.  Keeping the
comparison in one place means a stage that wants to present hits never has to
repeat the reversed flags.
"""

from __future__ import annotations

from . import RANK

SEVERITY_SCALE = 10_000_000_000


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return RANK.get(severity, 0)


def score(record):
    """Score a record from its severity rank and timestamp."""
    return RANK.get(record["severity"], 0) * SEVERITY_SCALE + int(record["ts"])


def make_hit(record, value=None):
    """Project a record onto the hit shape used by every caller."""
    return {
        "id": record["id"],
        "ts": record["ts"],
        "signature": record["signature"],
        "severity": record["severity"],
        "src": record["src"],
        "score": score(record) if value is None else int(value),
    }


def order(hits):
    """Order hits by descending score, then ascending record identifier."""
    return sorted(hits, key=lambda item: (-item["score"], item["id"]))


def order_key(hit):
    """The comparison key behind :func:`order`, exposed for diagnostics."""
    return (-hit["score"], hit["id"])

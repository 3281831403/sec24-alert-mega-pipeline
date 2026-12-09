"""告警聚合检索 mega pipeline.

Stages talk to each other through plain dicts.  The shapes below are part of the
public contract and must stay stable:

    Record = {"id": int, "ts": int, "signature": str, "severity": str,
              "src": str, "dst": str, "summary": str}
    Hit    = {"id": int, "ts": int, "signature": str, "severity": str,
              "src": str, "score": int}
    Spec   = {"signature": str, "min_severity": str, "limit": int,
              "window": int}
    Config = {"capacity": int, "limit_max": int, "top_n": int,
              "window_default": int, "min_severity": str, "audit": bool,
              "version": int}
    State  = see :mod:`alertpipe.pipeline`

Severity names are low, medium, high and critical in increasing order.  A
timestamp is a ten digit epoch second between 1600000000 and 1900000000.  A
signature is a dotted numeric identifier such as ``1.4.2``.  Source and
destination addresses are dotted quads; the canonical spelling has no leading
zeros on any octet.

Work is accounted in abstract units.  Every stage charges a unit for each item
it touches (a line, a row, a record, a candidate, an emitted hit).  When a
caller supplies a meter the stage charges that one, otherwise it charges a
throw-away meter; that keeps the accounting free of module level state and
reproducible from run to run.
"""

__all__ = ["LEVELS", "RANK", "Meter", "__version__"]

__version__ = "1"

LEVELS = ("low", "medium", "high", "critical")
RANK = {name: position for position, name in enumerate(LEVELS)}


class Meter:
    """Accumulates abstract work units."""

    __slots__ = ("ops",)

    def __init__(self):
        self.ops = 0

    def charge(self, units=1):
        units = int(units)
        if units > 0:
            self.ops += units

    def reset(self):
        self.ops = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Meter(ops=%d)" % self.ops
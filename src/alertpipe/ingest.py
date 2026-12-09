"""Intake for raw 告警 segments.

The collector hands over one text line per event with six pipe separated fields:

    timestamp | signature | severity | source | destination | summary

Intake is the cheapest stage on purpose.  It splits the line and hands the
fields on as raw strings so the next stage can canonicalise and validate them
once, in one place.  A line that carries fewer than six fields is dropped with
the ``bad_fields`` reason; surplus trailing fields are ignored so a collector
that appends a free form comment does not cost the event.

Row order is acceptance order; the normalising stage assigns the record
identifiers from that order.

One unit is charged per line.
"""

from __future__ import annotations

from . import Meter

FIELD_COUNT = 6

FIELDS = ("ts", "signature", "severity", "src", "dst", "summary")


def split_line(line):
    """Return the six raw fields of a line, or ``None`` when it has too few."""
    if not isinstance(line, str):
        return None
    parts = line.split("|")
    if len(parts) < FIELD_COUNT:
        return None
    parts = parts[:FIELD_COUNT]
    return {
        "ts": parts[0],
        "signature": parts[1],
        "severity": parts[2],
        "src": parts[3],
        "dst": parts[4],
        "summary": parts[5],
    }


def parse_lines(lines, meter=None):
    """Split raw lines into rows.

    Returns ``(rows, reasons)``.  ``reasons`` maps a short code to the number of
    lines dropped for it.
    """
    meter = meter if meter is not None else Meter()
    rows = []
    reasons = {}
    for line in lines:
        meter.charge(4)
        row = split_line(line)
        if row is None:
            reasons["bad_fields"] = reasons.get("bad_fields", 0) + 1
            continue
        rows.append(row)
    return rows, reasons
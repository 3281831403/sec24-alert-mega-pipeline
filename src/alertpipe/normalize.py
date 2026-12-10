"""Field canonicalisation and validation.

A row arrives as six raw strings.  This stage turns it into a record or refuses
it with one reason code.  The checks are applied in a fixed order so a row that
violates several rules is counted under exactly one code:

    bad_ts, bad_signature, bad_severity, bad_source, bad_destination,
    empty_summary, long_summary

Severity spelling is folded to lower case and the collector shorthands
``warn``, ``crit``, ``err``, ``alert``, ``info`` and ``notice`` are mapped to
the canonical level names.  Addresses must be four decimal octets, each between
0 and 255; the canonical spelling strips leading zeros.  Summaries have their
whitespace collapsed and trimmed.

One unit is charged per row.
"""

from __future__ import annotations

import re

from . import LEVELS, RANK, Meter

TS_MIN = 1600000000
TS_MAX = 1900000000
SUMMARY_MAX = 100

_TS = re.compile(r"[0-9]{10}\Z")
_SIGNATURE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")
_OCTET = re.compile(r"[0-9]{1,3}\Z")
_WHITESPACE = re.compile(r"\s+")

SYNONYMS = {
    "warn": "medium",
    "crit": "critical",
    "err": "high",
    "alert": "high",
    "info": "low",
    "notice": "low",
}


def canonical_severity(text):
    """Fold a severity spelling; ``""`` when it names no known level."""
    if not isinstance(text, str):
        return ""
    name = text.strip().lower()
    name = SYNONYMS.get(name, name)
    return name if name in RANK else ""


def canonical_address(text):
    """Return the canonical dotted quad, or ``""`` when the text is not one."""
    if not isinstance(text, str):
        return ""
    parts = text.split(".")
    if len(parts) != 4:
        return ""
    out = []
    for part in parts:
        if not _OCTET.match(part):
            return ""
        value = int(part)
        if value > 255:
            return ""
        out.append(str(value))
    return ".".join(out)


def clean_summary(text):
    """Trim the ends and collapse interior whitespace of a summary."""
    if not isinstance(text, str):
        return ""
    return _WHITESPACE.sub(" ", text.strip())


def normalize_row(row):
    """Return ``(record_without_id, "")`` or ``(None, reason_code)``."""
    ts_text = row.get("ts", "")
    if not _TS.match(ts_text):
        return None, "bad_ts"
    stamp = int(ts_text)
    if stamp < TS_MIN or stamp > TS_MAX:
        return None, "bad_ts"

    signature = row.get("signature", "")
    if not _SIGNATURE.match(signature):
        return None, "bad_signature"

    severity = canonical_severity(row.get("severity", ""))
    if not severity:
        return None, "bad_severity"

    source = canonical_address(row.get("src", ""))
    if not source:
        return None, "bad_source"

    destination = canonical_address(row.get("dst", ""))
    if not destination:
        return None, "bad_destination"

    summary = clean_summary(row.get("summary", ""))
    if not summary:
        return None, "empty_summary"
    if len(summary) > SUMMARY_MAX:
        return None, "long_summary"

    return (
        {
            "ts": stamp,
            "signature": signature,
            "severity": severity,
            "src": source,
            "dst": destination,
            "summary": summary,
        },
        "",
    )


def normalize_rows(rows, meter=None):
    """Validate rows and assign identifiers in acceptance order."""
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    for row in rows:
        meter.charge(1)
        record, code = normalize_row(row)
        if record is None:
            reasons[code] = reasons.get(code, 0) + 1
            continue
        record["id"] = len(records)
        records.append(record)
    return records, reasons

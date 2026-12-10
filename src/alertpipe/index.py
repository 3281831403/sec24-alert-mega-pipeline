"""Inverted index over accepted records.

The index keeps the record payloads next to the key postings so a lookup can
materialise a hit without a second pass over the source.  Each record is filed
under its signature and under its severity rank.

``newest`` records the largest timestamp the build has seen; the relative
window of every query is measured from it.

Serialisation is a compact columnar binary form: the signature and source
strings live once in a shared string table and each record is a fixed width
block referencing that table.  There is no wall clock reading, so the same
batch produces byte identical output on every build and round trips back into
a structurally equal index.

One unit is charged per record filed.
"""

from __future__ import annotations

import struct

from . import LEVELS, RANK, Meter

MAGIC = b"AM24"
MAGIC_TEXT = "AM24"

FIELD_RANK = "severity"

# One record on the wire: timestamp, severity rank, signature table id and
# source table id.  The free form summary never reaches a query answer, so it
# stays out of the serialised form to keep the byte budget tight.
_RECORD = struct.Struct(">IBHH")


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return RANK.get(severity, 0)


def _newest(records):
    return max((record["ts"] for record in records), default=0)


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
        meter.charge(1)
        postings.setdefault(record["signature"], []).append(record["id"])
    return _structure(records, postings)


def serialize(index):
    """Write the index out as deterministic bytes."""
    records = index["records"]
    strings = sorted({record["signature"] for record in records} |
                     {record["src"] for record in records})
    table = {value: position for position, value in enumerate(strings)}

    parts = [MAGIC, struct.pack(">I", len(records))]
    parts.append(struct.pack(">H", len(strings)))
    for value in strings:
        encoded = value.encode("utf-8")
        parts.append(struct.pack(">B", len(encoded)))
        parts.append(encoded)

    for record in records:
        parts.append(
            _RECORD.pack(
                record["ts"],
                severity_rank(record["severity"]),
                table[record["signature"]],
                table[record["src"]],
            )
        )

    postings = index["postings"]
    parts.append(struct.pack(">H", len(postings)))
    for key in sorted(postings):
        ids = postings[key]
        parts.append(struct.pack(">HH", table[key], len(ids)))
        parts.extend(struct.pack(">I", record_id) for record_id in ids)
    return b"".join(parts)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    if data[:4] != MAGIC:
        raise ValueError("unknown index payload")
    position = 4
    (count,) = struct.unpack_from(">I", data, position)
    position += 4

    (string_count,) = struct.unpack_from(">H", data, position)
    position += 2
    strings = []
    for _ in range(string_count):
        length = data[position]
        position += 1
        strings.append(data[position:position + length].decode("utf-8"))
        position += length

    records = []
    for record_id in range(count):
        stamp, rank_value, signature_idx, source_idx = _RECORD.unpack_from(data, position)
        position += _RECORD.size
        records.append(
            {
                "id": record_id,
                "ts": stamp,
                "signature": strings[signature_idx],
                "severity": LEVELS[rank_value],
                "src": strings[source_idx],
                "dst": "",
                "summary": "",
            }
        )

    (key_count,) = struct.unpack_from(">H", data, position)
    position += 2
    postings = {}
    for _ in range(key_count):
        signature_idx, id_count = struct.unpack_from(">HH", data, position)
        position += 4
        ids = list(struct.unpack_from(">%dI" % id_count, data, position))
        position += id_count * 4
        postings[strings[signature_idx]] = ids
    return _structure(records, postings)

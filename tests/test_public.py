"""Public checks for the 告警聚合检索 mega pipeline.

The batch below is generated deterministically so a failure is reproducible.
Nothing here measures a budget; it pins the contract that the counted targets
are built on: what a batch reports about itself, what a hit looks like, how the
severity floor and the relative window narrow a result, that a malformed segment
never reaches the payload list, and which entries the run summary carries.
"""

from __future__ import annotations

import json
import random
import re

from alertpipe import pipeline

LEVELS = ("low", "medium", "high", "critical")
RANK = {name: position for position, name in enumerate(LEVELS)}

KEYS = ("1.4.2", "1.4.7", "2.1.9", "2.3.1", "3.9.4", "4.2.2", "5.7.1", "6.1.3")
E1S = ("10.0.1.5", "10.0.1.9", "10.0.2.7", "10.0.3.2", "10.0.4.8", "10.0.5.1")
E2S = ("192.168.1.10", "192.168.1.11", "192.168.2.20", "192.168.2.21")
MSGS = ("扫描", "暴力破解", "隧道", "木马", "横向移动", "反弹")
WEIGHTS = (0.42, 0.30, 0.19, 0.09)

TS_OK = 1700000000
E2_OK = "10.9.8.7"
SUMMARY_MAX = 100
SYNONYMS = {"warn": "medium", "crit": "critical", "err": "high", "notice": "low"}

TS_RE = re.compile(r"[0-9]{10}\Z")
SIG_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")
OCTET_RE = re.compile(r"[0-9]{1,3}\Z")


def row(ts, key, level, e1, e2, msg):
    return "%s|%s|%s|%s|%s|%s" % (ts, key, level, e1, e2, msg)


def make_lines(seed, n):
    """Deterministic batch with mixed case, shorthands and zero padded octets."""
    rng = random.Random(seed)
    stamp = TS_OK
    lines = []
    for _ in range(n):
        stamp += rng.randint(5, 60)
        level = rng.choices(LEVELS, weights=WEIGHTS)[0]
        roll = rng.random()
        if roll < 0.20:
            level = level.upper()
        elif roll < 0.32:
            level = rng.choice(("warn", "crit", "err"))
        key = rng.choice(KEYS)
        source = rng.choice(E1S)
        if rng.random() < 0.15:
            first, rest = source.split(".", 1)
            source = "%03d.%s" % (int(first), rest)
        lines.append(row(stamp, key, level, source, rng.choice(E2S), rng.choice(MSGS)))
    return lines


def canonical_severity(text):
    name = text.strip().lower()
    name = SYNONYMS.get(name, name)
    return name


def canonical_address(text):
    parts = text.split(".")
    if len(parts) != 4:
        return ""
    out = []
    for part in parts:
        if not OCTET_RE.match(part):
            return ""
        value = int(part)
        if value > 255:
            return ""
        out.append(str(value))
    return ".".join(out)


def parse_reference(lines):
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 6:
            continue
        ts_text, key, level, source, destination, message = parts
        if not TS_RE.match(ts_text):
            continue
        stamp = int(ts_text)
        if not 1600000000 <= stamp <= 1900000000:
            continue
        if not SIG_RE.match(key):
            continue
        level = canonical_severity(level)
        if level not in RANK:
            continue
        source = canonical_address(source)
        if not source:
            continue
        destination = canonical_address(destination)
        if not destination:
            continue
        message = " ".join(message.split())
        if not message or len(message) > SUMMARY_MAX:
            continue
        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "signature": key,
                "severity": level,
                "src": source,
                "dst": destination,
                "summary": message,
            }
        )
    return records


def reference_hits(records, spec):
    newest = max((record["ts"] for record in records), default=0)
    floor = RANK[spec["min_severity"]]
    hits = [
        {
            "id": record["id"],
            "ts": record["ts"],
            "signature": record["signature"],
            "severity": record["severity"],
            "src": record["src"],
            "score": RANK[record["severity"]] * 10_000_000_000 + record["ts"],
        }
        for record in records
        if record["signature"] == spec["signature"]
        and RANK[record["severity"]] >= floor
        and record["ts"] >= newest - spec["window"]
    ]
    hits.sort(key=lambda hit: (-hit["score"], hit["id"]))
    return hits[: spec["limit"]]


def bad_lines():
    good = row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text")
    return [
        "not-a-log-line",
        good.rsplit("|", 1)[0],
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, "1.4.2.3.4", LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], "fatal", E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], "256.1.1.1", E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], "999.1.1.1", "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "   "),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "x" * (SUMMARY_MAX + 1)),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "\t"),
    ]


def busiest_key(records):
    counts = {}
    for record in records:
        counts[record["signature"]] = counts.get(record["signature"], 0) + 1
    return max(sorted(counts), key=lambda name: counts[name])


def test_batch_counts_clean_and_malformed():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 10
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 10
    assert set(report["reject_reasons"]) <= {
        "bad_fields",
        "bad_ts",
        "bad_signature",
        "bad_severity",
        "bad_source",
        "bad_destination",
        "empty_summary",
        "long_summary",
    }


def test_hit_shape_and_order():
    lines = make_lines(12, 120)
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    spec = {
        "signature": busiest_key(reference),
        "min_severity": LEVELS[0],
        "limit": 5,
        "window": 86400,
    }
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list) and len(hits) == 5
    for hit in hits:
        assert set(hit) == {"id", "ts", "signature", "severity", "src", "score"}
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert hit["severity"] in RANK
        assert isinstance(hit["score"], int)
    order = [(-hit["score"], hit["id"]) for hit in hits]
    assert order == sorted(order)
    assert hits == reference_hits(reference, spec)


def test_severity_floor_and_window_narrow():
    lines = make_lines(13, 140)
    reference = parse_reference(lines)
    state = pipeline.build(lines)
    key = busiest_key(reference)
    for floor in ("high", "critical"):
        spec = {"signature": key, "min_severity": floor, "limit": 10, "window": 86400}
        got = pipeline.search(state, spec)["hits"]
        assert [hit["id"] for hit in got] == [hit["id"] for hit in reference_hits(reference, spec)]
        assert all(RANK[hit["severity"]] >= RANK[floor] for hit in got)
    narrow = {"signature": key, "min_severity": LEVELS[0], "limit": 50, "window": 120}
    assert pipeline.search(state, narrow)["hits"] == reference_hits(reference, narrow)


def test_malformed_segments_do_not_reach_payload():
    good = make_lines(14, 24)
    malformed = bad_lines() + bad_lines()
    lines = good[:12] + malformed + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == len(malformed)
    assert report["records"] == 24
    assert report["reject_reasons"] == {
        "bad_fields": 4,
        "bad_ts": 2,
        "bad_signature": 2,
        "bad_severity": 2,
        "bad_source": 2,
        "bad_destination": 2,
        "empty_summary": 4,
        "long_summary": 2,
    }
    assert set(report["reject_reasons"]) <= {
        "bad_fields",
        "bad_ts",
        "bad_signature",
        "bad_severity",
        "bad_source",
        "bad_destination",
        "empty_summary",
        "long_summary",
    }


def test_summary_schema_complete():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    for spec in (
        {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 5, "window": 86400},
        {"signature": KEYS[1], "min_severity": LEVELS[1], "limit": 3, "window": 3600},
    ):
        assert pipeline.search(state, spec)["ok"] is True
    report = pipeline.summarize(state)
    expected = {
        "accepted",
        "rejected",
        "reject_reasons",
        "records",
        "signatures",
        "requests",
        "hits",
        "cache_hits",
        "cache_misses",
        "top_sources",
        "audit_events",
        "audit_digest",
        "config_version",
        "version",
    }
    assert set(report) == expected
    assert report["version"] == "2"
    assert report["config_version"] == 2
    assert report["accepted"] == 40
    assert report["requests"] == 2
    assert isinstance(report["top_sources"], list) and len(report["top_sources"]) <= 3
    assert isinstance(report["audit_digest"], str) and len(report["audit_digest"]) == 16
    rendered = pipeline.text(state)
    assert json.loads(rendered) == report
    assert rendered == json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
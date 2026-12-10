"""Deterministic batch and condition generators shared by the extra checks."""

from __future__ import annotations

import random
import re

LEVELS = ("low", "medium", "high", "critical")
RANK = {name: position for position, name in enumerate(LEVELS)}

KEYS = (
    "1.4.2", "1.4.7", "2.1.9", "2.3.1", "3.9.4", "4.2.2", "5.7.1", "6.1.3",
    "1.4.9", "2.5.3", "4.8.6", "7.2.5", "8.3.1", "9.1.4", "1.7.8", "2.9.6",
)
E1S = (
    "10.0.1.5", "10.0.1.9", "10.0.2.7", "10.0.3.2", "10.0.4.8",
    "10.0.5.1", "10.0.6.3", "10.0.7.4", "10.0.8.6", "10.0.9.2",
)
E2S = (
    "192.168.1.10", "192.168.1.11", "192.168.2.20", "192.168.2.21",
    "192.168.3.30", "192.168.3.31", "192.168.4.40", "192.168.4.41",
    "192.168.5.50", "192.168.5.51",
)
MSGS = ("扫描", "暴力破解", "隧道", "木马", "横向移动", "反弹", "提权", "外联")
WEIGHTS = (0.42, 0.30, 0.19, 0.09)
KEY_WEIGHTS = (
    0.28, 0.19, 0.13, 0.09, 0.07, 0.05, 0.04, 0.03,
    0.025, 0.02, 0.015, 0.012, 0.01, 0.008, 0.006, 0.003,
)
SYNONYMS = ("warn", "crit", "err", "alert", "info")

TS_OK = 1700000000
E2_OK = "10.9.8.7"
SUMMARY_MAX = 100
KEY = "signature"
E1 = "src"

TS_RE = re.compile(r"[0-9]{10}\Z")
SIG_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")
OCTET_RE = re.compile(r"[0-9]{1,3}\Z")


def row(ts, key, level, e1, e2, msg):
    return "%s|%s|%s|%s|%s|%s" % (ts, key, level, e1, e2, msg)


def make_lines(seed, n):
    rng = random.Random(seed)
    stamp = TS_OK
    lines = []
    for _ in range(n):
        stamp += rng.randint(5, 60)
        level = rng.choices(LEVELS, weights=WEIGHTS)[0]
        roll = rng.random()
        if roll < 0.18:
            level = level.upper()
        elif roll < 0.30:
            level = rng.choice(SYNONYMS)
        key = rng.choices(KEYS, weights=KEY_WEIGHTS)[0]
        source = rng.choice(E1S)
        if rng.random() < 0.10:
            first, rest = source.split(".", 1)
            source = "%03d.%s" % (int(first), rest)
        lines.append(row(stamp, key, level, source, rng.choice(E2S),
                         "%s %s" % (rng.choice(MSGS), rng.choice(MSGS))))
    return lines


def canonical_severity(text):
    if not isinstance(text, str):
        return ""
    name = text.strip().lower()
    name = {
        "warn": "medium", "crit": "critical", "err": "high",
        "alert": "high", "notice": "low", "info": "low",
    }.get(name, name)
    return name if name in RANK else ""


def canonical_address(text):
    if not isinstance(text, str):
        return ""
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


def bad_lines():
    return [
        "not-a-log-line",
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text").rsplit("|", 1)[0],
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1950000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], "fatal", E1S[0], E2_OK, "clean text"),
        row(TS_OK, "1.4.2.3.4", LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], "256.1.1.1", E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], "999.1.1.1", "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "   "),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "x" * (SUMMARY_MAX + 1)),
    ]


def parse_reference(lines):
    records = []
    for line in lines:
        if not isinstance(line, str):
            continue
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
        if not level:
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
        records.append({
            "id": len(records), "ts": stamp, KEY: key, "severity": level,
            E1: source, "dst": destination, "summary": message,
        })
    return records


def reference_hits(records, spec):
    newest = max((record["ts"] for record in records), default=0)
    floor = RANK[spec["min_severity"]]
    hits = [
        {
            "id": record["id"], "ts": record["ts"], KEY: record[KEY],
            "severity": record["severity"], E1: record[E1],
            "score": RANK[record["severity"]] * 10_000_000_000 + record["ts"],
        }
        for record in records
        if record[KEY] == spec[KEY]
        and RANK[record["severity"]] >= floor
        and record["ts"] >= newest - spec["window"]
    ]
    hits.sort(key=lambda hit: (-hit["score"], hit["id"]))
    return hits[: spec["limit"]]


def make_specs(seed, n, limit=5):
    rng = random.Random(seed)
    return [
        {
            KEY: rng.choices(KEYS, weights=KEY_WEIGHTS)[0],
            "min_severity": rng.choice(LEVELS),
            "limit": limit,
            "window": rng.choice((120, 3600, 86400)),
        }
        for _ in range(n)
    ]

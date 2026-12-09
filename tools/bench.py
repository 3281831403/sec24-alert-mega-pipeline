"""Print the current value of every counted target next to its threshold.

Run from the repository root::

    python tools/bench.py

The batch is generated here, so the numbers move only when the implementation
moves.  Every line is one target: current value, comparison, threshold, verdict.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from alertpipe import Meter, audit, cache, config, index, migrate, pipeline, query, replay  # noqa: E402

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
SYNONYM_TARGET = {"low": "notice", "medium": "warn", "high": "err", "critical": "crit"}

TS_OK = 1700000000
E2_OK = "10.9.8.7"
SUMMARY_MAX = 100
KEY = "signature"
E1 = "src"

TS_RE = re.compile(r"[0-9]{10}\Z")
SIG_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){1,3}\Z")
OCTET_RE = re.compile(r"[0-9]{1,3}\Z")

CORPUS = 400
BAD = 20
QUERIES = 40
CAPACITY = 8
TEN_X_CORPUS = 4000
TEN_X_BAD = 200
TEN_X_QUERIES = 400
TWENTY_X_CORPUS = 8000
TWENTY_X_BAD = 400
TWENTY_X_QUERIES = 800

ACC_MIN = 0.98
QUERY_OPS_MAX = 2712
QUERY_OPS_ONE_MAX = 2478
WARM_RATIO_MAX = 0.05
INDEX_BYTES_MAX = 5316
BUILD_OPS_MAX = 1235
TEN_X_OPS_MAX = 211180
TWENTY_X_OPS_MAX = 841042
TEN_X_MEMORY_MAX = 4857844
BUILD_OPS_20X_MAX = 24696

ACCEPTED = CORPUS - BAD
TEN_X_ACCEPTED = TEN_X_CORPUS - TEN_X_BAD

DEFAULT_CONFIG = {
    "capacity": 8,
    "limit_max": 50,
    "top_n": 3,
    "window_default": 86400,
    "min_severity": "low",
    "audit": True,
    "version": 2,
}

EXPECTED_FIELDS = {
    "accepted", "rejected", "reject_reasons", "records", "signatures",
    "requests", "hits", "cache_hits", "cache_misses", "top_sources",
    "audit_events", "audit_digest", "config_version", "version",
}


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
        lines.append(row(stamp, key, level, source, rng.choice(E2S), "%s %s" % (rng.choice(MSGS), rng.choice(MSGS))))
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


def malformed_rows():
    good = row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text")
    return [
        "not-a-log-line",
        good.rsplit("|", 1)[0],
        good + "|extra",
        row(170000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1950000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, "1", LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, "1.4.2.3.4", LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, "", LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], "fatal", E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], "", E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], "INFO2", E1S[0], E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], "256.1.1.1", E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], "10.0.1", E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], "", E2_OK, "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], "10.1.1", "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], "999.1.1.1", "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], "", "clean text"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, ""),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "   "),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "\t"),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "x" * (SUMMARY_MAX + 1)),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "y" * (SUMMARY_MAX + 20)),
        row(TS_OK, KEYS[0], LEVELS[0], E1S[0], E2_OK, "word " * 40),
    ]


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


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    noisy = (bad_lines() * ((bad + 9) // 10))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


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


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def make_config(**overrides):
    value = dict(DEFAULT_CONFIG)
    value.update(overrides)
    return value


def rows():
    out = []

    lines = batch_with_rejects(41, CORPUS, BAD)
    reference = parse_reference(lines)
    state = pipeline.build(lines, config=make_config(capacity=CAPACITY))
    scores = [f1(pipeline.search(state, spec)["hits"], reference_hits(reference, spec)) for spec in make_specs(101, QUERIES)]
    out.append(("accuracy mean f1", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))

    state = pipeline.build(batch_with_rejects(21, CORPUS, BAD), config=make_config())
    for spec in make_specs(31, QUERIES):
        pipeline.search(state, spec)
    out.append(("query ops 40", state["meter"].ops, "<=", QUERY_OPS_MAX))

    state = pipeline.build(batch_with_rejects(22, CORPUS, BAD), config=make_config())
    for spec in make_specs(32, QUERIES, limit=1):
        pipeline.search(state, spec)
    out.append(("query ops limit 1", state["meter"].ops, "<=", QUERY_OPS_ONE_MAX))

    state = pipeline.build(batch_with_rejects(45, CORPUS, BAD), config=make_config())
    specs = [
        {KEY: KEYS[position % 6], "min_severity": LEVELS[position % 4], "limit": 5, "window": 3600}
        for position in range(6)
    ]
    before = state["meter"].ops
    [pipeline.search(state, spec) for spec in specs]
    first_cost = state["meter"].ops - before
    before = state["meter"].ops
    [pipeline.search(state, spec) for spec in specs]
    second_cost = state["meter"].ops - before
    ratio = 1.0 if not first_cost else second_cost / first_cost
    out.append(("warm/cold ops ratio", round(ratio, 3), "<=", WARM_RATIO_MAX))

    state = pipeline.build(batch_with_rejects(46, CORPUS, BAD), config=make_config())
    out.append(("index bytes", len(index.serialize(state["index"])), "<=", INDEX_BYTES_MAX))

    meter = Meter()
    pipeline.build(batch_with_rejects(50, CORPUS, BAD), config=make_config(), meter=meter)
    out.append(("build ops 400", meter.ops, "<=", BUILD_OPS_MAX))

    state = pipeline.build(batch_with_rejects(71, TEN_X_CORPUS, TEN_X_BAD), config=make_config())
    for spec in make_specs(201, TEN_X_QUERIES):
        pipeline.search(state, spec)
    out.append(("10x query ops", state["meter"].ops, "<=", TEN_X_OPS_MAX))

    state = pipeline.build(batch_with_rejects(72, TWENTY_X_CORPUS, TWENTY_X_BAD), config=make_config())
    for spec in make_specs(202, TWENTY_X_QUERIES):
        pipeline.search(state, spec)
    out.append(("20x query ops", state["meter"].ops, "<=", TWENTY_X_OPS_MAX))

    meter = Meter()
    pipeline.build(batch_with_rejects(73, TWENTY_X_CORPUS, TWENTY_X_BAD), config=make_config(), meter=meter)
    out.append(("20x build ops", meter.ops, "<=", BUILD_OPS_20X_MAX))

    large = batch_with_rejects(52, TEN_X_CORPUS, TEN_X_BAD)
    gc.collect()
    tracemalloc.start()
    try:
        state = pipeline.build(large, config=make_config())
        for spec in make_specs(126, 100):
            pipeline.search(state, spec)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    out.append(("10x peak bytes", peak, "<=", TEN_X_MEMORY_MAX))

    state = pipeline.build(batch_with_rejects(54, CORPUS, BAD), config=make_config())
    reference = parse_reference(batch_with_rejects(54, CORPUS, BAD))
    mismatches = 0
    for spec in make_specs(113, 12):
        want = reference_hits(reference, spec)
        direct = query.run(state["index"], cache.Cache(0), spec, meter=Meter())
        warm = pipeline.search(state, spec)["hits"]
        again = pipeline.search(state, spec)["hits"]
        if direct != want or warm != want or again != want:
            mismatches += 1
    out.append(("store/index mismatches", mismatches, "==", 0))

    malformed = malformed_rows()
    report = pipeline.summarize(pipeline.build(malformed, config=make_config()))
    expected = {
        "bad_fields": 3, "bad_ts": 3, "bad_signature": 3, "bad_severity": 3,
        "bad_source": 3, "bad_destination": 3, "empty_summary": 3, "long_summary": 3,
    }
    exact = report["rejected"] == 24 and report["accepted"] == 0 and report["reject_reasons"] == expected
    out.append(("malformed matrix exact", 1 if exact else 0, "==", 1))

    probe = pipeline.build(make_lines(55, 40), config=make_config())
    before = (pipeline.text(probe), index.serialize(probe["index"]), len(probe["audit"]))
    leaked = 0
    invalid = [
        None,
        {},
        {KEY: "", "min_severity": LEVELS[0], "limit": 5, "window": 3600},
        {KEY: KEYS[0], "min_severity": "fatal", "limit": 5, "window": 3600},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 0, "window": 3600},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 99, "window": 3600},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 5},
        {KEY: KEYS[0], "min_severity": LEVELS[0], "limit": 5, "window": 3600, "x": 1},
    ]
    for spec in invalid:
        try:
            answer = pipeline.search(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    if (pipeline.text(probe), index.serialize(probe["index"]), len(probe["audit"])) != before:
        leaked += 1
    out.append(("bad requests accepted", leaked, "==", 0))

    one = pipeline.build(make_lines(56, CORPUS), config=make_config())
    two = pipeline.build(make_lines(56, CORPUS), config=make_config())
    same_bytes = index.serialize(one["index"]) == index.serialize(two["index"])
    out.append(("identical bytes", 1 if same_bytes else 0, "==", 1))
    same_text = pipeline.text(one) == pipeline.text(two)
    out.append(("identical summary", 1 if same_text else 0, "==", 1))

    report = pipeline.summarize(one)
    out.append(("report fields", len(report), "==", 14))
    out.append(("report schema", len(set(report) & EXPECTED_FIELDS), "==", 14))

    defaults_state = pipeline.build(make_lines(102, 20), config=None)
    defaults_ok = (
        config.validate(config.defaults()) == (True, "")
        and config.defaults()["version"] == 2
        and defaults_state["config"]["version"] == 2
    )
    out.append(("config defaults valid", 1 if defaults_ok else 0, "==", 1))
    invalid_configs = [
        dict(DEFAULT_CONFIG, capacity=-1),
        dict(DEFAULT_CONFIG, limit_max=0),
        dict(DEFAULT_CONFIG, top_n=9),
        dict(DEFAULT_CONFIG, window_default=30),
        dict(DEFAULT_CONFIG, min_severity="fatal"),
        dict(DEFAULT_CONFIG, audit="yes"),
        dict(DEFAULT_CONFIG, version=1),
        dict(DEFAULT_CONFIG, extra=1),
    ]
    refused = 0
    for bad in invalid_configs:
        try:
            pipeline.build(make_lines(57, 5), config=bad)
        except ValueError:
            refused += 1
    out.append(("bad configs refused", refused, "==", len(invalid_configs)))

    state = pipeline.build(make_lines(58, 60), config=make_config())
    for spec in make_specs(60, 4):
        pipeline.search(state, spec)
    chain_ok = audit.verify(state["audit"]) == (True, -1) and len(state["audit"]) == 6
    out.append(("audit chain ok", 1 if chain_ok else 0, "==", 1))
    try:
        tampered = json.loads(json.dumps(state["audit"]))
        tampered[2]["payload"]["hits"] = 999
        tamper_ok = audit.verify(tampered) == (False, 2)
    except Exception:
        tamper_ok = False
    out.append(("audit tamper located", 1 if tamper_ok else 0, "==", 1))

    old = {
        "cache_size": 8, "max_limit": 50, "top": 3, "window": 86400,
        "severity": "low", "audit": True, "schema": 1,
    }
    try:
        new = migrate.upgrade(old)
        migrate_ok = new == DEFAULT_CONFIG and migrate.rollback(new) == old and config.validate(new) == (True, "")
    except Exception:
        migrate_ok = False
    out.append(("migration roundtrip", 1 if migrate_ok else 0, "==", 1))

    state = pipeline.build(make_lines(59, 120), config=make_config())
    specs = make_specs(61, 8)
    expected_answers = {}
    for spec in specs:
        expected_answers[(spec[KEY], spec["min_severity"], spec["limit"], spec["window"])] = pipeline.search(state, spec)["hits"]
    shuffled = specs[:]
    random.Random(3).shuffle(shuffled)
    try:
        answers = replay.replay(state, entries=shuffled)
        replay_ok = answers == [
            expected_answers[(spec[KEY], spec["min_severity"], spec["limit"], spec["window"])]
            for spec in shuffled
        ]
    except Exception:
        replay_ok = False
    out.append(("replay shuffle agrees", 1 if replay_ok else 0, "==", 1))
    return out


def main():
    print("%-28s %14s %5s %-10s %s" % ("target", "value", "", "threshold", "verdict"))
    failures = 0
    try:
        measured = rows()
    except Exception as exc:  # pragma: no cover - the initial build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        print("%-28s %14s %5s %-10s %s" % (name, value, "", op + " " + str(limit), "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
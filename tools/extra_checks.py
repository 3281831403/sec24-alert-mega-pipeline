"""Extra checks for the Chinese acceptance criteria not all pinned by bench."""

import copy
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from alertpipe import Meter, audit, cache, config, index, migrate, pipeline, query, replay  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))

from check_data import make_lines, make_specs, reference_hits, parse_reference, KEYS, LEVELS, RANK, bad_lines  # noqa: E402

failures = []


def _walk(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)
    else:
        yield value


def check(name, cond):
    print(("PASS" if cond else "FAIL"), name)
    if not cond:
        failures.append(name)


# 1. capacities 0/1/3/8: arrival order independence, same entries
for capacity in (0, 1, 3, 8):
    lines = make_lines(77, 300)
    reference = parse_reference(lines)
    specs = make_specs(88, 12)
    state = pipeline.build(lines, config=dict(config.defaults(), capacity=capacity))
    answers_a = [pipeline.search(state, spec)["hits"] for spec in specs]
    shuffled = specs[:]
    random.Random(5).shuffle(shuffled)
    state2 = pipeline.build(lines, config=dict(config.defaults(), capacity=capacity))
    answers_b = [pipeline.search(state2, spec)["hits"] for spec in shuffled]
    by_key_a = {tuple(sorted(s.items())): h for s, h in zip(specs, answers_a)}
    by_key_b = {tuple(sorted(s.items())): h for s, h in zip(shuffled, answers_b)}
    check("capacity %d order independent" % capacity, by_key_a == by_key_b)
    check("capacity %d matches reference" % capacity,
          all(h == reference_hits(reference, s) for s, h in zip(specs, answers_a)))

# 2. caller mutation of returned list does not affect later conclusions
state = pipeline.build(make_lines(78, 200), config=config.defaults())
spec = {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 5, "window": 86400}
first = pipeline.search(state, spec)["hits"]
snapshot = copy.deepcopy(first)
first.clear()
first.append({"id": -1})
second = pipeline.search(state, spec)["hits"]
check("returned list mutation isolated", second == snapshot and len(second) == len(snapshot) > 0)

# 3. rejected requests change nothing: summary, bytes, counts, chain
probe = pipeline.build(make_lines(90, 60), config=config.defaults())
for spec in make_specs(91, 4):
    pipeline.search(probe, spec)
before = (pipeline.text(probe), index.serialize(probe["index"]),
          len(probe["audit"]), probe["stats"].copy(), len(probe["journal"]),
          probe["cache"].stats())
invalid = [
    None, {},
    {"signature": "", "min_severity": LEVELS[0], "limit": 5, "window": 3600},
    {"signature": KEYS[0], "min_severity": "fatal", "limit": 5, "window": 3600},
    {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 0, "window": 3600},
    {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 99, "window": 3600},
    {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 5},
    {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 5, "window": 3600, "x": 1},
    {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": 5, "window": 10},
    {"signature": "bad", "min_severity": LEVELS[0], "limit": 5, "window": 3600},
    {"signature": KEYS[0], "min_severity": LEVELS[0], "limit": True, "window": 3600},
]
refused = 0
for spec in invalid:
    answer = pipeline.search(probe, spec)
    if not answer.get("ok"):
        refused += 1
after = (pipeline.text(probe), index.serialize(probe["index"]),
         len(probe["audit"]), probe["stats"].copy(), len(probe["journal"]),
         probe["cache"].stats())
check("all malformed conditions refused", refused == len(invalid))
check("refusal leaves state byte-identical", before == after)

# 4. serialize/deserialize round trip: 20 conditions identical, re-serialize identical
lines = make_lines(92, 400)
state = pipeline.build(lines, config=config.defaults())
specs = make_specs(93, 20)
blob = index.serialize(state["index"])
restored = index.deserialize(blob)
fresh_store = cache.Cache(8)
ok = True
for spec in specs:
    if query.run(restored, cache.Cache(8), spec, meter=Meter()) != \
       query.run(state["index"], cache.Cache(8), spec, meter=Meter()):
        ok = False
check("20 conditions survive byte round trip", ok)
check("re-serialize byte identical", index.serialize(restored) == blob)
check("serialize deterministic across builds",
      index.serialize(pipeline.build(lines, config=config.defaults())["index"]) == blob)

# 5. two builds: bytes, summary text, chain identical
one = pipeline.build(make_lines(94, 250), config=config.defaults())
two = pipeline.build(make_lines(94, 250), config=config.defaults())
check("two builds identical bytes", index.serialize(one["index"]) == index.serialize(two["index"]))
check("two builds identical summary", pipeline.text(one) == pipeline.text(two))
check("two builds identical chain", one["audit"] == two["audit"])

# 6. 400-line batch with 20 malformed: 380 accepted, 20 rejected, reasons sum
lines = make_lines(95, 380)
noisy = (bad_lines() * 2)[:20]
half = len(lines) // 2
batch = lines[:half] + noisy + lines[half:]
state = pipeline.build(batch, config=config.defaults())
report = pipeline.summarize(state)
check("380 accepted / 20 rejected",
      report["accepted"] == 380 and report["rejected"] == 20 and report["records"] == 380)
check("reject reasons sum to rejected", sum(report["reject_reasons"].values()) == 20)
check("14 summary columns", set(report) == {
    "accepted", "rejected", "reject_reasons", "records", "signatures",
    "requests", "hits", "cache_hits", "cache_misses", "top_sources",
    "audit_events", "audit_digest", "config_version", "version"})
check("no float in summary", all(not isinstance(v, float) for v in _walk(report)))

# 7. audit: tamper payload and tamper link both located; rejected request appends nothing
state = pipeline.build(make_lines(96, 80), config=config.defaults())
for spec in make_specs(97, 4):
    pipeline.search(state, spec)
check("audit verifies", audit.verify(state["audit"]) == (True, -1))
tampered = json.loads(json.dumps(state["audit"]))
tampered[2]["payload"]["hits"] = 999
ok_pos = audit.verify(tampered) == (False, 2)
tampered2 = json.loads(json.dumps(state["audit"]))
tampered2[3]["prev"] = "f" * 16
link_pos = audit.verify(tampered2) == (False, 3)
check("payload tamper located at 2", ok_pos)
check("link tamper located at 3", link_pos)
chain_len = len(state["audit"])
pipeline.search(state, {"signature": "bad"})
check("refused request appends no audit event", len(state["audit"]) == chain_len)

# 8. migration round trip field by field; migrated config carries a batch
old = {"cache_size": 8, "max_limit": 50, "top": 3, "window": 86400,
       "severity": "low", "audit": True, "schema": 1}
new = migrate.upgrade(old)
check("upgrade stamps version 2", new["version"] == 2 and config.validate(new) == (True, ""))
check("rollback field equal", migrate.rollback(new) == old)
carrier = pipeline.build(make_lines(98, 30), config=new)
check("migrated config carries a batch", carrier["config"] == new)
check("default config usable", config.validate(config.defaults()) == (True, ""))

# 9. replay: shuffled order gives same answers, replay mutates no state
state = pipeline.build(make_lines(99, 150), config=config.defaults())
specs = make_specs(100, 8)
expected = {}
for spec in specs:
    expected[tuple(sorted(spec.items()))] = pipeline.search(state, spec)["hits"]
snap = (state["stats"].copy(), state["cache"].stats(), len(state["audit"]),
        len(state["journal"]), state["meter"].ops)
shuffled = specs[:]
random.Random(9).shuffle(shuffled)
answers = replay.replay(state, entries=shuffled)
want = [expected[tuple(sorted(spec.items()))] for spec in shuffled]
check("shuffled replay agrees entry by entry", answers == want)
check("replay mutates no state",
      (state["stats"].copy(), state["cache"].stats(), len(state["audit"]),
       len(state["journal"]), state["meter"].ops) == snap)

# 10. eight out-of-range configs all refused
bad_configs = [
    dict(config.defaults(), capacity=-1),
    dict(config.defaults(), capacity=33),
    dict(config.defaults(), limit_max=0),
    dict(config.defaults(), top_n=9),
    dict(config.defaults(), window_default=30),
    dict(config.defaults(), min_severity="fatal"),
    dict(config.defaults(), audit="yes"),
    dict(config.defaults(), version=1),
    dict(config.defaults(), extra=1),
]
refused = 0
for bad in bad_configs:
    try:
        pipeline.build(make_lines(101, 5), config=bad)
    except ValueError:
        refused += 1
check("all out-of-range configs refused", refused == len(bad_configs))

# 11. second run cost <= 5% of first, same conclusions
state = pipeline.build(make_lines(103, 380), config=config.defaults())
specs = make_specs(104, 6)
before = state["meter"].ops
first = [pipeline.search(state, spec)["hits"] for spec in specs]
cold = state["meter"].ops - before
before = state["meter"].ops
second = [pipeline.search(state, spec)["hits"] for spec in specs]
warm = state["meter"].ops - before
check("warm cost within 5%% (cold=%d warm=%d)" % (cold, warm),
      warm <= cold * 0.05 and first == second)

# 12. malformed records never reach any conclusion
lines = make_lines(105, 24)
malformed = bad_lines() + bad_lines()[:4]
state = pipeline.build(lines[:12] + malformed + lines[12:], config=config.defaults())
report = pipeline.summarize(state)
check("malformed all rejected", report["accepted"] == 24 and report["rejected"] == len(malformed))
all_hits = []
for spec in make_specs(106, 30):
    all_hits.extend(pipeline.search(state, spec)["hits"])
check("rejected segments absent from every conclusion",
      all(hit["id"] < 24 for hit in all_hits))

print()
if failures:
    print("%d FAILURES: %s" % (len(failures), failures))
    sys.exit(1)
print("ALL EXTRA CHECKS PASSED")

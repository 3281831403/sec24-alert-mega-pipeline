"""Request journal and replay.

Every accepted condition is appended to a journal as a copy of its four
entries.  Replay walks a journal, or an explicitly supplied entry list, in the
order it is given and returns one answer per entry.  It answers against a
private store, so replaying a shuffled journal yields the same answers as the
original order without warming, reading or mutating any run level state.

One unit is charged per candidate examined; replay adds no charge of its own.
"""

from __future__ import annotations

from . import Meter
from . import cache as cache_mod
from . import query as query_mod

SPEC_FIELDS = ("signature", "min_severity", "limit", "window")


def canonical_spec(spec):
    """A copy of a condition with only the four contract entries."""
    return {name: spec[name] for name in SPEC_FIELDS}


def record(state, spec):
    """Append an accepted condition to the state journal."""
    journal = state.setdefault("journal", [])
    journal.append(canonical_spec(spec))
    return len(journal)


def journal(state):
    """The journal of the state."""
    return state.get("journal", [])


def count(state):
    """Number of conditions recorded so far."""
    return len(state.get("journal", ()))


def replay(state, entries=None, meter=None):
    """Answer every journal entry, in the order supplied."""
    meter = meter if meter is not None else Meter()
    source = journal(state) if entries is None else list(entries)
    private_store = cache_mod.Cache(0)
    answers = []
    for spec in source:
        answers.append(query_mod.run(state["index"], private_store, spec, meter=meter))
    return answers


def spec_keys(state):
    """List of ``(signature, floor, limit, window)`` tuples."""
    return [
        (entry["signature"], entry["min_severity"], entry["limit"], entry["window"])
        for entry in journal(state)
    ]

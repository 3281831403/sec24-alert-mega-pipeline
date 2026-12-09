"""Request journal and replay.

Every accepted condition is appended to a journal as a copy of its four entries.
Replay walks a journal and returns one answer per entry.  It runs against the
run's own store so a replay of a long journal reuses the warm entries.

One unit is charged per candidate examined; replay adds no charge of its own.
"""

from __future__ import annotations

import time

from . import Meter
from . import query as query_mod

SPEC_FIELDS = ("signature", "min_severity", "limit", "window")


def canonical_spec(spec):
    """A copy of a condition with only the four contract entries."""
    return {name: spec[name] for name in SPEC_FIELDS}


def record(state, spec):
    """Append an accepted condition to the state journal."""
    journal = state.setdefault("journal", [])
    entry = canonical_spec(spec)
    entry["at"] = round(time.time(), 6)
    journal.append(entry)
    return len(journal)


def journal(state):
    """The journal of the state."""
    return state.get("journal", [])


def count(state):
    """Number of conditions recorded so far."""
    return len(state.get("journal", ()))


def replay(state, entries=None, meter=None):
    """Answer every journal entry."""
    meter = meter if meter is not None else Meter()
    source = journal(state) if entries is None else list(entries)
    ordered = sorted(source, key=lambda entry: entry.get("signature", ""))
    answers = []
    for spec in ordered:
        answers.append(query_mod.run(state["index"], state["cache"], spec, meter=meter))
    return answers


def spec_keys(state):
    """List of ``(signature, floor, limit, window)`` tuples."""
    return [
        (entry["signature"], entry["min_severity"], entry["limit"], entry["window"])
        for entry in journal(state)
    ]
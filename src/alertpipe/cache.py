"""Bounded store for assembled result lists.

The store is keyed by an opaque tuple the query stage builds.  When the store
is full the least recently used resident is evicted so a burst of distinct
conditions cannot grow it without bound; LRU keeps the eviction deterministic
and rewards a caller that revisits hot conditions.

A store with capacity zero never retains anything.  Values are copied on the
way in and on the way out, so a caller that mutates a returned list cannot
perturb a later answer.
"""

from __future__ import annotations

import copy
from collections import OrderedDict


class Cache:
    """A small key/value store with bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = max(0, int(capacity))
        self._data = OrderedDict()
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            self._data.move_to_end(key)
            return copy.deepcopy(self._data[key])
        self.misses += 1
        return None

    def put(self, key, value):
        stored = copy.deepcopy(value)
        if key in self._data:
            self._data[key] = stored
            self._data.move_to_end(key)
            return
        self._data[key] = stored
        while len(self._data) > self.capacity:
            self._data.popitem(last=False)

    def contains(self, key):
        return key in self._data

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return list(self._data)

    def clear(self):
        self._data.clear()

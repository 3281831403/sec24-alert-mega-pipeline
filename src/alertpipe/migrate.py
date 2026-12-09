"""Configuration schema migration and rollback.

Version 1 named its entries after the modules that happened to read them:

    cache_size, max_limit, top, window, severity, audit, schema

Version 2 renamed all of them to describe what they control and moved the schema
marker to ``version``:

    capacity, limit_max, top_n, window_default, min_severity, audit, version

``rollback`` is the inverse of ``upgrade``: the legacy mapping it produces is
the mapping ``upgrade`` started from, entry for entry.
"""

from __future__ import annotations

from . import config as config_mod

SCHEMA_LEGACY = 1

LEGACY_FIELDS = (
    "cache_size",
    "max_limit",
    "top",
    "window",
    "severity",
    "audit",
    "schema",
)

LEGACY_TO_MODERN = {
    "cache_size": "capacity",
    "max_limit": "limit_max",
    "top": "top_n",
    "window": "window_default",
    "severity": "min_severity",
}

MODERN_TO_LEGACY = {modern: legacy for legacy, modern in LEGACY_TO_MODERN.items()}


def is_legacy(mapping):
    """True when a mapping claims the version 1 shape."""
    return isinstance(mapping, dict) and "schema" in mapping


def _modern_shape(mapping):
    return isinstance(mapping, dict) and set(mapping) == set(config_mod.FIELDS)


def upgrade(legacy):
    """Return the version 2 mapping for a version 1 mapping."""
    if not isinstance(legacy, dict):
        raise ValueError("legacy:bad_shape")
    if _modern_shape(legacy):
        return dict(legacy)
    if set(legacy) != set(LEGACY_FIELDS):
        raise ValueError("legacy:bad_keys")
    return {
        "capacity": legacy["cache_size"],
        "limit_max": legacy["max_limit"],
        "top_n": legacy["top"],
        "window_default": legacy["window"],
        "min_severity": legacy["severity"],
        "audit": legacy["audit"],
        "version": SCHEMA_LEGACY,
    }


def rollback(modern):
    """Return the version 1 mapping for a version 2 mapping."""
    if not isinstance(modern, dict):
        raise ValueError("modern:bad_shape")
    if is_legacy(modern):
        legacy = modern
    else:
        legacy = {
            "cache_size": modern.get("capacity", 0),
            "max_limit": modern.get("limit_max", 50),
            "top": modern.get("top_n", 3),
            "window": modern.get("window_default", 86400),
            "severity": modern.get("min_severity", "low"),
            "audit": modern.get("audit", True),
            "schema": SCHEMA_LEGACY,
        }
    return {name: legacy[name] for name in LEGACY_FIELDS}
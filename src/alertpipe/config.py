"""Run configuration: shape, ranges and defaults.

A configuration is a mapping with exactly seven entries.  Missing or extra
entries are refused so a partially written, or forward extended, file does not
silently load.  Every numeric entry is type checked (booleans are not
integers here) and range checked, the severity floor must name a known level
and the audit flag must be a bool.  Defaults live in one place and the default
object is copied on the way out.

The version entry identifies the schema.  The native schema is version 2;
version 1 mappings belong to the migration stage and are refused here.
"""

from __future__ import annotations

from . import RANK

SCHEMA_VERSION = 2

FIELDS = (
    "capacity",
    "limit_max",
    "top_n",
    "window_default",
    "min_severity",
    "audit",
    "version",
)

CAPACITY_MIN = 0
CAPACITY_MAX = 32
LIMIT_MAX_MIN = 1
LIMIT_MAX_MAX = 50
TOP_N_MIN = 1
TOP_N_MAX = 5
WINDOW_MIN = 60
WINDOW_MAX = 86400

DEFAULTS = {
    "capacity": 8,
    "limit_max": 50,
    "top_n": 3,
    "window_default": 86400,
    "min_severity": "low",
    "audit": True,
    "version": SCHEMA_VERSION,
}


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate(config):
    """Return ``(ok, reason)`` for a configuration mapping."""
    if not isinstance(config, dict):
        return False, "bad_config"
    if set(config) != set(FIELDS):
        return False, "bad_keys"

    if not _is_int(config["capacity"]) or not CAPACITY_MIN <= config["capacity"] <= CAPACITY_MAX:
        return False, "bad_capacity"
    if not _is_int(config["limit_max"]) or not LIMIT_MAX_MIN <= config["limit_max"] <= LIMIT_MAX_MAX:
        return False, "bad_limit_max"
    if not _is_int(config["top_n"]) or not TOP_N_MIN <= config["top_n"] <= TOP_N_MAX:
        return False, "bad_top_n"
    if not _is_int(config["window_default"]) or not WINDOW_MIN <= config["window_default"] <= WINDOW_MAX:
        return False, "bad_window"
    if config["min_severity"] not in RANK:
        return False, "bad_severity"
    if not isinstance(config["audit"], bool):
        return False, "bad_audit"
    if not _is_int(config["version"]) or config["version"] != SCHEMA_VERSION:
        return False, "bad_version"
    return True, ""


def defaults():
    """A fresh copy of the default configuration."""
    return dict(DEFAULTS)


def resolve(config=None):
    """Return ``(config, "")`` for a usable mapping, else ``(None, reason)``."""
    if config is None:
        return defaults(), ""
    ok, reason = validate(config)
    if not ok:
        return None, reason
    return dict(config), ""

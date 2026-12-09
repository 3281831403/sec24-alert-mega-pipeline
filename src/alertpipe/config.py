"""Run configuration: shape, ranges and defaults.

A configuration is a mapping with seven entries.  Missing entries are refused so
a partially written file does not silently fall back to defaults; extra entries
are tolerated so a file written for a newer release still loads.  Defaults live
in one place and the default object is copied on the way out.

The version entry identifies the schema.  Legacy configurations are version 1
and are handled by the migration stage; this stage accepts the mapping as long
as the documented entries are present.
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
    "version": 1,
}


def validate(config):
    """Return ``(ok, reason)`` for a configuration mapping."""
    if not isinstance(config, dict):
        return False, "bad_config"
    for name in FIELDS:
        if name not in config:
            return False, "bad_keys"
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
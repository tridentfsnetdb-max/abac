"""Caller context validation and host-generated environment facts."""

import json
from collections.abc import Mapping
from copy import deepcopy
from datetime import datetime, timezone


def caller_context(attrs=None):
    """Snapshot additional caller fields; reserved environment keys are forbidden."""
    if attrs is None:
        return {}
    if not isinstance(attrs, Mapping):
        raise ValueError("context_attrs must be a mapping")
    try:
        context = deepcopy(dict(attrs))
        json.dumps(context, allow_nan=False)
    except Exception as exc:
        raise ValueError("context_attrs must contain JSON-compatible values") from exc
    if "now" in context:
        raise ValueError("context key 'now' is reserved for automatic environment collection")
    return context


def environment_context():
    """Collect UTC time only when a fresh authorization is needed."""
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return {"now": {"__extn": {"fn": "datetime", "arg": now}}}

"""The publish-lifecycle status as the client reads it.

The gateway's engine and its wire format spell two states differently:
``submitted`` is the engine's post-submit state (already confirming from the
client's view) and ``permanent_failure`` is the engine spelling of ``failed``.
Every place that evaluates a status (the publish response, the status stream)
reads it through :func:`normalize_status`, so both spellings mean the same
thing everywhere.
"""

from __future__ import annotations

#: The terminal failure status, after normalisation.
STATUS_FAILED = "failed"


def normalize_status(status: str) -> str:
    """Collapse the engine spellings onto the wire lifecycle. Unknown values
    pass through for forward compatibility."""
    if status == "submitted":
        return "confirming"
    if status == "permanent_failure":
        return STATUS_FAILED
    return status


__all__ = ["STATUS_FAILED", "normalize_status"]

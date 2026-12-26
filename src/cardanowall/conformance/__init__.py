"""The conformance command: ``cardanowall-sdk-conformance <tx-hash>``, or
``python -m cardanowall.conformance <tx-hash>``."""

from __future__ import annotations

from .cli import run

__all__ = ["run"]

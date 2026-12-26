"""The clock of the recording egress in the hands of a test.

A limit that must pass, or must not, is then a matter of what the test says
the time is, and not of how busy the machine is. Only the clock is taken over:
the timers of the event loop stay real.
"""

from __future__ import annotations

import pytest

import cardanowall.fetch.egress as egress_module


class Clock:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real = egress_module._now_ms
        self._ahead_ms = 0.0
        monkeypatch.setattr(egress_module, "_now_ms", lambda: real() + self._ahead_ms)

    def advance(self, ms: float) -> None:
        """Let ``ms`` milliseconds pass at once."""
        self._ahead_ms += ms

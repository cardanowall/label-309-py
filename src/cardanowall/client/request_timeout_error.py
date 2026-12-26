"""Raised when a request does not finish (headers and body) within its time
limit.

The limit is kept by the client itself, so it holds for any
``httpx.AsyncClient`` the caller plugs in, whatever timeouts that client was
built with.

A timeout says nothing about whether the gateway acted on the request, so the
upload helpers treat it like a dropped connection and retry the calls that are
safe to repeat. It subclasses the built-in :class:`TimeoutError`, so code that
already handles timeouts generically handles this one too.
"""

from __future__ import annotations


class RequestTimeoutError(TimeoutError):
    #: The resource suffix the request went to, e.g. ``/poe/quote``.
    endpoint: str
    #: The limit that elapsed, in seconds.
    timeout_seconds: float

    def __init__(self, *, endpoint: str, timeout_seconds: float) -> None:
        super().__init__(f"request to {endpoint} did not finish within {timeout_seconds:g} s")
        self.endpoint = endpoint
        self.timeout_seconds = timeout_seconds


__all__ = ["RequestTimeoutError"]

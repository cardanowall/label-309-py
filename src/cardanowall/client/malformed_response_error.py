"""Raised when a gateway answers 2xx but the body is not an answer the client
can rely on: it is empty, it is not JSON, or it lacks a field the call needs (a
quote without an id, an upload entry that is neither stored, refused nor
accepted, ...).

Treating such a body as success would hand the caller ``None`` where a URI or
an id belongs, so the call fails here instead.

The error names the HTTP status and the endpoint path only. It never carries
the response body or the API key, so it is safe to log.
"""

from __future__ import annotations


class MalformedResponseError(Exception):
    #: The 2xx status the gateway answered with.
    http_status: int
    #: The resource suffix the request went to, e.g. ``/poe/quote``.
    endpoint: str

    def __init__(self, *, http_status: int, endpoint: str) -> None:
        super().__init__(
            f"the gateway answered {http_status} on {endpoint} with a body the client cannot use"
        )
        self.http_status = http_status
        self.endpoint = endpoint


__all__ = ["MalformedResponseError"]

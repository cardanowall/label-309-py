"""The Content-Range of an answer to a request for a range."""

from __future__ import annotations

import re
from dataclasses import dataclass

_CONTENT_RANGE = re.compile(
    r"bytes ([0-9]{1,15})-([0-9]{1,15})/([0-9]{1,15}|\*)", re.IGNORECASE | re.ASCII
)


@dataclass(frozen=True)
class ContentRange:
    #: The offset of the first byte of the body.
    start: int
    #: The offset of its last byte.
    end: int
    #: The size of the whole content, when the answer names it.
    total: int | None


def parse_content_range(header: str | None) -> ContentRange | None:
    """Reads ``bytes <start>-<end>/<total>``, where the total may be ``*``.

    Anything else is ``None``: another unit, a range that ends before it
    starts or beyond the total, the form an unsatisfied range is answered
    with.
    """
    # Spaces and tabs around a header value are not part of it.
    match = _CONTENT_RANGE.fullmatch((header or "").strip(" \t"))
    if match is None:
        return None
    start = int(match[1])
    end = int(match[2])
    total = None if match[3] == "*" else int(match[3])
    if end < start or (total is not None and end >= total):
        return None
    return ContentRange(start=start, end=end, total=total)


_UNSATISFIED_RANGE = re.compile(r"bytes \*/([0-9]{1,15})", re.IGNORECASE | re.ASCII)


def parse_unsatisfied_range(header: str | None) -> int | None:
    """Reads ``bytes */<size>``, which an answer of 416 carries: the size of
    the whole content, when no byte of it was asked for. Anything else is
    ``None``."""
    match = _UNSATISFIED_RANGE.fullmatch((header or "").strip(" \t"))
    return None if match is None else int(match[1])


__all__ = ["ContentRange", "parse_content_range", "parse_unsatisfied_range"]

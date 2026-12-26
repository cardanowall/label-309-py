"""The path of an ``ipfs://<cid>/<path>`` URI as it is sent to a gateway.

The CID commits to the whole DAG, so a path only chooses among bytes that are
already committed. That holds as long as the gateway reads the path the way
the URI means it: a segment a server could take for "one level up", a query,
or another separator would make it answer for a resource the CID does not
name. Such a path is declined; every other segment is percent-encoded on its
own.
"""

from __future__ import annotations

import re
from typing import Final

_HEX_PAIR: Final = re.compile(r"[0-9A-Fa-f]{2}")
# Characters a path segment may carry as they are (RFC 3986 pchar).
_KEPT: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@"
)


def _encode_segment(segment: str) -> str | None:
    out: list[str] = []
    # The segment with its valid escapes resolved, to see what a server would.
    decoded: list[str] = []
    i = 0
    while i < len(segment):
        character = segment[i]
        code_point = ord(character)
        if character == "%" and _HEX_PAIR.fullmatch(segment[i + 1 : i + 3]) is not None:
            byte = int(segment[i + 1 : i + 3], 16)
            # An escaped slash or backslash is a separator in disguise, an
            # escaped control character never belongs in a name.
            if byte in (0x2F, 0x5C, 0x7F) or byte <= 0x1F:
                return None
            out.append(segment[i : i + 3])
            decoded.append(chr(byte))
            i += 3
            continue
        if character in ("\\", "?", "#"):
            return None
        if code_point <= 0x1F or 0x7F <= code_point <= 0x9F:
            return None
        if character in _KEPT:
            out.append(character)
        else:
            # A lone surrogate has no UTF-8 form: it is sent as the
            # replacement character.
            sent = "\ufffd" if 0xD800 <= code_point <= 0xDFFF else character
            out.extend(f"%{byte:02X}" for byte in sent.encode())
        decoded.append(character)
        i += 1
    return None if "".join(decoded) in (".", "..") else "".join(out)


def ipfs_request_path(path: str) -> str | None:
    """The request path for the path component of an ``ipfs://`` URI (``""``
    when the URI has none, otherwise beginning with ``/``), or ``None`` when
    the path is declined."""
    if path == "":
        return ""
    segments: list[str] = []
    for segment in path[1:].split("/"):
        encoded = _encode_segment(segment)
        if encoded is None:
            return None
        segments.append(encoded)
    return "/" + "/".join(segments)


__all__ = ["ipfs_request_path"]

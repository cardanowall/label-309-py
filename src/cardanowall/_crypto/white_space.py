"""The characters with the Unicode ``White_Space`` property: the white space a
parser of pasted text tolerates.

The set has not changed since Unicode 4.1 and is the same in every language's
standard tables, unlike the classes the languages offer by default: Python's
``str.split()`` and ``str.strip()`` also take the separators U+001C to U+001F,
JavaScript's ``trim()`` also takes U+FEFF (the byte order mark) and leaves
U+0085. Parsers that must agree across languages name the set instead of
borrowing one of those.
"""

from __future__ import annotations

from typing import Final

WHITE_SPACE: Final[str] = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000"
)
_REMOVED: Final[dict[int, None]] = dict.fromkeys(map(ord, WHITE_SPACE))


def remove_white_space(text: str) -> str:
    """``text`` without any ``White_Space`` character."""
    return text.translate(_REMOVED)


def trim_white_space(text: str) -> str:
    """``text`` without its leading and trailing ``White_Space`` characters."""
    # One pass from each end. A pattern of a repeated class before an end
    # anchor would be retried from every position of an inner run, which is
    # quadratic in the length of pasted text.
    return text.strip(WHITE_SPACE)

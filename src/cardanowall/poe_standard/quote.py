"""Text that came from a record, a certificate or the network, made safe to
show inside a message.

A message is read in terminals, logs and web pages. Text this package did not
write could move the cursor, reorder the line or hide in it, so it is quoted,
its control and invisible characters are written as escapes, and it is cut to
a length that cannot bury the rest of the message.
"""

from __future__ import annotations

from typing import Final

_MAX_QUOTED_CODE_POINTS: Final = 200


def _is_escaped(code_point: int) -> bool:
    return (
        code_point <= 0x1F
        or 0x7F <= code_point <= 0x9F
        or code_point == 0x61C
        or 0x200B <= code_point <= 0x200F
        or 0x2028 <= code_point <= 0x202E
        or 0x2060 <= code_point <= 0x206F
        or code_point == 0xFEFF
        or 0xE0000 <= code_point <= 0xE007F
    )


def quote_for_message(text: str) -> str:
    """``text`` in double quotes: ``"`` and ``\\`` behind a backslash, control,
    bidi and invisible characters as ``\\u{hex}``, at most 200 code points of
    the text, with ``...`` after the closing quote when it was cut."""
    out = ['"']
    for character in text[:_MAX_QUOTED_CODE_POINTS]:
        if character in ('"', "\\"):
            out.append(f"\\{character}")
        elif _is_escaped(ord(character)):
            out.append(f"\\u{{{ord(character):x}}}")
        else:
            out.append(character)
    out.append('"...' if len(text) > _MAX_QUOTED_CODE_POINTS else '"')
    return "".join(out)


__all__ = ["quote_for_message"]

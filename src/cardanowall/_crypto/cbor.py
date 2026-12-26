"""The canonical CBOR codec: RFC 8949 §4.2.1 deterministic encoding, read strictly.

Every rule the profile sets exists so that one record has one byte string, and a
reader that lets any of them slide makes two different byte strings read as the
same record. A general-purpose CBOR library enforces almost none of them, and
Python's own ``dict`` treats the keys ``1`` and ``True`` as one, so both directions
are written out here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .cbor_walk import (
    MalformedTxCborError,
    ensure_single_item,
    item_spans,
    read_head,
    string_payload,
)

CanonicalCborValue = (
    None
    | bool
    | int
    | str
    | bytes
    | list["CanonicalCborValue"]
    | tuple["CanonicalCborValue", ...]
    | dict[Any, "CanonicalCborValue"]
)


# The deepest nesting of arrays and maps the canonical codec encodes or decodes.
# The top-level container is level 1. The bound is this implementation's, not the
# wire format's: the fields Label 309 defines nest fewer than ten levels, and only
# an extension value could go deeper. The TypeScript and Rust SDKs apply the same
# number, so all three give one answer for the same bytes.
MAX_NESTING_DEPTH = 64

_BYTE_ORDER_MARK = "\ufeff"


class CanonicalCborError(Exception):
    # Every violation collapses to this single public Label 309 taxonomy code:
    # indefinite-length items, duplicate or unsorted keys, non-minimal integers,
    # semantic tags, trailing bytes, excessive nesting, invalid UTF-8. The specific
    # cause survives in the human-readable message, not as a separate code.
    MALFORMED_CBOR = "MALFORMED_CBOR"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


@dataclass(frozen=True)
class EncodedMapKey:
    """A decoded map key other than an integer, a text string, or a byte string,
    held as its canonical encoding.

    A ``dict`` cannot hold the others as themselves: it treats ``True`` and ``1`` as
    one key, and a list or a map cannot be a key at all. Label 309 uses no such key;
    one can only come from an extension value.
    """

    encoded: bytes


def encode_canonical_cbor(value: CanonicalCborValue) -> bytes:
    """The canonical bytes of ``value``. Raises ``CanonicalCborError`` for anything
    ``decode_canonical_cbor`` would not read back as the same value: a float, an
    integer past 64 bits, a string that is not well-formed Unicode or starts with a
    byte-order mark, an object CBOR has no type for."""
    return _encode_item(value, 0)


def decode_canonical_cbor(data: bytes, *, max_items: int | None = None) -> object:
    """The value ``data`` encodes. A map becomes a ``dict``; for a key that is not an
    integer, a text string, or a byte string see ``EncodedMapKey``.

    ``max_items`` bounds how many items the arrays and maps hold in all. A decoded
    item takes far more memory than the one byte it may take in the input, so a
    reader of large documents says how many a document of that size can need."""
    data = bytes(data)
    value, end = _decode_item(data, 0, 0, _ItemBudget(max_items))
    if end != len(data):
        raise _malformed("trailing bytes after the top-level item")
    return value


def decode_cbor_any_encoding(data: bytes) -> object:
    """Decode one CBOR item written in any encoding: longer-than-needed integers and
    lengths, indefinite lengths, and map keys in any order.

    Only the encoding is free. The values are held to what ``decode_canonical_cbor``
    admits, so there are no tags, no floats, and no duplicate map keys at any depth.
    A COSE protected header is read this way: it is signed as the bytes the signer
    produced, and wallets and hardware signers do not all produce canonical ones.
    """
    data = bytes(data)
    try:
        ensure_single_item(data)
        canonical = _canonical_item(data, 0, 0)
    except MalformedTxCborError as cause:
        raise _malformed(str(cause)) from cause
    return decode_canonical_cbor(canonical)


def _malformed(detail: str) -> CanonicalCborError:
    return CanonicalCborError(CanonicalCborError.MALFORMED_CBOR, f"cbor decode failed: {detail}")


def _unencodable(detail: str) -> CanonicalCborError:
    return CanonicalCborError(CanonicalCborError.MALFORMED_CBOR, f"cbor encode failed: {detail}")


_TOO_DEEP = f"arrays and maps nest deeper than {MAX_NESTING_DEPTH} levels"


# =============================================================================
# Encoding
# =============================================================================


def _encode_head(major: int, argument: int) -> bytes:
    if argument < 24:
        return bytes([major << 5 | argument])
    for additional, (size, _) in _SHORTEST_FORM_FLOOR.items():
        if argument < 1 << (8 * size):
            return bytes([major << 5 | additional]) + argument.to_bytes(size, "big")
    raise _unencodable("an integer does not fit in 64 bits")


def _encode_string(major: int, payload: bytes) -> bytes:
    return _encode_head(major, len(payload)) + payload


def _encode_array(items: list[bytes]) -> bytes:
    return _encode_head(4, len(items)) + b"".join(items)


def _encode_map(entries: list[tuple[bytes, bytes]]) -> bytes:
    by_key = dict(entries)
    if len(by_key) != len(entries):
        raise _unencodable("a map holds the same key twice")
    return _encode_head(5, len(by_key)) + b"".join(key + by_key[key] for key in sorted(by_key))


def _encode_item(value: object, depth: int) -> bytes:
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return _encode_head(1, -1 - value) if value < 0 else _encode_head(0, value)
    if isinstance(value, str):
        if value.startswith(_BYTE_ORDER_MARK):
            raise _unencodable("a text string starts with a byte-order mark")
        try:
            return _encode_string(3, value.encode())
        except UnicodeEncodeError as cause:
            raise _unencodable("a text string is not well-formed Unicode") from cause
    if isinstance(value, (bytes, bytearray)):
        return _encode_string(2, bytes(value))
    if not isinstance(value, (list, tuple, dict)):
        raise _unencodable(f"a {type(value).__name__} has no canonical CBOR encoding")
    if depth == MAX_NESTING_DEPTH:
        raise _unencodable(_TOO_DEEP)
    if isinstance(value, dict):
        return _encode_map(
            [
                (_encode_key(key, depth + 1), _encode_item(item, depth + 1))
                for key, item in value.items()
            ]
        )
    return _encode_array([_encode_item(item, depth + 1) for item in value])


def _encode_key(key: object, depth: int) -> bytes:
    if not isinstance(key, EncodedMapKey):
        return _encode_item(key, depth)
    decoded, end = _decode_item(key.encoded, 0, depth, _ItemBudget(None))
    if end != len(key.encoded):
        raise _unencodable("an encoded map key is not exactly one item")
    # A key the decoder gives as itself would come back under another name.
    if isinstance(decoded, (int, str, bytes)) and not isinstance(decoded, bool):
        raise _unencodable("an integer, text or byte-string map key is given as itself")
    return key.encoded


# =============================================================================
# Decoding
# =============================================================================


class _ItemBudget:
    """How many items the arrays and maps of one document may still hold."""

    __slots__ = ("_left", "_most")

    def __init__(self, most: int | None) -> None:
        self._most = most
        self._left = most

    def spend(self, items: int) -> None:
        if self._left is None:
            return
        self._left -= items
        if self._left < 0:
            raise _malformed(f"the arrays and maps hold more than {self._most} items")


def _decode_item(data: bytes, pos: int, depth: int, budget: _ItemBudget) -> tuple[object, int]:
    """The value of the item at ``pos`` and the offset past it. ``depth`` is how many
    arrays and maps enclose the item."""
    if pos >= len(data):
        raise _malformed("unexpected end of input")
    major = data[pos] >> 5
    additional = data[pos] & 0x1F
    pos += 1
    if additional == 31:
        raise _malformed("indefinite-length items are not permitted in canonical CBOR")
    if major == 7:
        # Of the whole major-type-7 surface a record carries only false, true, and
        # null. A float holding an integral value (1.0) would otherwise compare
        # equal to the integer 1 and slip past a schema check.
        if additional not in _SIMPLE_VALUES:
            raise _malformed(
                "floats, undefined, and simple values other than false, true, and null "
                "are not permitted"
            )
        return _SIMPLE_VALUES[additional], pos
    if major == 6:
        raise _malformed("semantic tags are not permitted in canonical CBOR")

    argument, pos = _read_shortest_argument(data, pos, additional)
    if major == 0:
        return argument, pos
    if major == 1:
        return -1 - argument, pos
    # A string of n bytes takes n more bytes; an array of n items or a map of n
    # entries takes at least n or 2n. A count the input cannot hold is refused
    # before anything loops over it.
    needed = argument * 2 if major == 5 else argument
    if needed > len(data) - pos:
        raise _malformed("truncated item")
    if major == 2:
        return data[pos : pos + argument], pos + argument
    if major == 3:
        return _decode_text(data[pos : pos + argument]), pos + argument
    if depth == MAX_NESTING_DEPTH:
        raise _malformed(_TOO_DEEP)
    budget.spend(needed)
    if major == 4:
        items: list[object] = []
        for _ in range(argument):
            item, pos = _decode_item(data, pos, depth + 1, budget)
            items.append(item)
        return items, pos

    entries: dict[object, object] = {}
    previous_key: bytes | None = None
    for _ in range(argument):
        key_start = pos
        key, pos = _decode_item(data, pos, depth + 1, budget)
        encoded_key = data[key_start:pos]
        # Keys must strictly increase by their encoded bytes: a smaller key is out
        # of order, an equal one is a duplicate.
        if previous_key is not None and encoded_key <= previous_key:
            raise _malformed("map keys are not in canonical order or contain duplicates")
        previous_key = encoded_key
        if isinstance(key, bool) or not isinstance(key, (int, str, bytes)):
            key = EncodedMapKey(encoded_key)
        entries[key], pos = _decode_item(data, pos, depth + 1, budget)
    return entries, pos


_SIMPLE_VALUES = {20: False, 21: True, 22: None}


def _decode_text(payload: bytes) -> str:
    try:
        text = payload.decode()
    except UnicodeDecodeError as cause:
        raise _malformed(f"invalid UTF-8 in a text string: {cause}") from cause
    # U+FEFF is a byte-order mark only as the first character of a string; anywhere
    # else it is an ordinary character.
    if text.startswith(_BYTE_ORDER_MARK):
        raise _malformed("a text string starts with a byte-order mark")
    return text


# For each multi-byte form: its size, and the smallest argument it may carry
# (anything below has a shorter encoding).
_SHORTEST_FORM_FLOOR = {24: (1, 24), 25: (2, 1 << 8), 26: (4, 1 << 16), 27: (8, 1 << 32)}


def _read_shortest_argument(data: bytes, pos: int, additional: int) -> tuple[int, int]:
    if additional < 24:
        return additional, pos
    if additional not in _SHORTEST_FORM_FLOOR:
        raise _malformed("reserved additional-information value")
    size, floor = _SHORTEST_FORM_FLOOR[additional]
    end = pos + size
    if end > len(data):
        raise _malformed("unexpected end of input")
    argument = int.from_bytes(data[pos:end], "big")
    if argument < floor:
        raise _malformed("an integer or length is not in its shortest form")
    return argument, end


def _canonical_item(data: bytes, pos: int, depth: int) -> bytes:
    """The canonical encoding of the well-formed item at ``pos``."""
    head = read_head(data, pos)
    if head.mt in (0, 1):
        return _encode_head(head.mt, head.argument)
    if head.mt in (2, 3):
        return _encode_string(head.mt, string_payload(data, pos))
    if head.mt == 6:
        raise _malformed("semantic tags are not permitted")
    if head.mt == 7:
        # false, true, and null are one byte each and have no other encoding.
        if data[pos] & 0x1F not in _SIMPLE_VALUES:
            raise _malformed(
                "floats, undefined, and simple values other than false, true, and null "
                "are not permitted"
            )
        return data[pos : pos + 1]
    if depth == MAX_NESTING_DEPTH:
        raise _malformed(_TOO_DEEP)
    items = [_canonical_item(data, span.start, depth + 1) for span in item_spans(data, head)]
    if head.mt == 4:
        return _encode_array(items)
    return _encode_map(list(zip(items[::2], items[1::2], strict=True)))

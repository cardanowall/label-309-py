"""Position-aware walking of CBOR in any encoding.

Every function here reads the bytes as they are and reports positions in them;
nothing is decoded into values and re-encoded. Indefinite lengths,
longer-than-needed integers, unordered map keys, and nesting of any depth are all
accepted: those are the ledger's to allow. The rules for a record body live in the
canonical codec.
"""

from __future__ import annotations

from dataclasses import dataclass


class MalformedTxCborError(ValueError):
    """Raised on a structural CBOR violation while walking raw tx bytes.

    Carries the ``MALFORMED_CBOR`` code so the verifier surfaces it under the
    ``MALFORMED_CBOR`` issue."""

    def __init__(self, message: str) -> None:
        super().__init__(f"MALFORMED_CBOR: {message}")
        self.code: str = "MALFORMED_CBOR"


@dataclass(frozen=True)
class CborHead:
    """A decoded CBOR head. An indefinite-length string, array, or map carries no
    length: its ``argument`` is zero."""

    mt: int
    payload_start: int
    argument: int
    indefinite: bool


@dataclass(frozen=True)
class MapEntry:
    """One entry of a map: the key's head, and the span of the value under it."""

    key: CborHead
    value: slice


_AI_INDEFINITE = 31
# The byte that ends an indefinite-length string, array, or map.
_BREAK = 0xFF
_ARGUMENT_SIZE = {24: 1, 25: 2, 26: 4, 27: 8}


def read_head(data: bytes, pos: int) -> CborHead:
    """Read one CBOR head at ``pos``."""
    if pos >= len(data):
        raise MalformedTxCborError("truncated input (no head byte)")
    mt = data[pos] >> 5
    ai = data[pos] & 0x1F
    start = pos + 1
    if ai < 24:
        return CborHead(mt=mt, payload_start=start, argument=ai, indefinite=False)
    if ai == _AI_INDEFINITE:
        if 2 <= mt <= 5:
            return CborHead(mt=mt, payload_start=start, argument=0, indefinite=True)
        if mt == 7:
            raise MalformedTxCborError("break outside an indefinite-length item")
    if ai not in _ARGUMENT_SIZE:
        raise MalformedTxCborError(f"reserved additional info ai={ai} for major type {mt}")
    end = start + _ARGUMENT_SIZE[ai]
    if end > len(data):
        raise MalformedTxCborError(f"truncated {_ARGUMENT_SIZE[ai]}-byte argument")
    argument = int.from_bytes(data[start:end], "big")
    if mt == 7 and ai == 24 and argument < 32:
        raise MalformedTxCborError("a simple value below 32 takes the one-byte form")
    return CborHead(mt=mt, payload_start=end, argument=argument, indefinite=False)


def _is_break(data: bytes, pos: int) -> bool:
    return pos < len(data) and data[pos] == _BREAK


def _skip_string(data: bytes, head: CborHead) -> int:
    """The byte offset past a byte or text string whose head is ``head``."""
    if not head.indefinite:
        end = head.payload_start + head.argument
        if end > len(data):
            kind = "byte" if head.mt == 2 else "text"
            raise MalformedTxCborError(f"truncated {kind} string payload")
        return end
    pos = head.payload_start
    while not _is_break(data, pos):
        chunk = read_head(data, pos)
        if chunk.mt != head.mt or chunk.indefinite:
            raise MalformedTxCborError(
                "an indefinite-length string holds something other than definite-length "
                "strings of its own type"
            )
        pos = _skip_string(data, chunk)
    return pos + 1


def _definite_item_count(data: bytes, head: CborHead) -> int:
    """The number of items a definite-length array or map holds, a map entry
    counting as two. Every item takes at least one byte, so a count the input
    cannot hold is refused before anything loops over it."""
    items = head.argument * 2 if head.mt == 5 else head.argument
    if items > len(data) - head.payload_start:
        raise MalformedTxCborError("truncated array or map")
    return items


@dataclass
class _OpenContainer:
    """An array or map ``_skip_cbor_item`` has entered and not yet left. ``items``
    counts down what a definite-length container is still owed, and counts up what
    an indefinite-length one has yielded."""

    items: int
    indefinite: bool
    is_map: bool


def _skip_cbor_item(data: bytes, pos: int) -> int:
    """The byte offset immediately past the CBOR item that begins at ``pos``.

    The open containers live on the heap, never on the call stack: the bytes come
    from a provider and are not hash-bound yet, and a transaction may legitimately
    carry Plutus data nested far deeper than a recursive walk could survive.
    """
    open_containers: list[_OpenContainer] = []
    while True:
        # Step over one head. ``continue`` means the item it starts is not over yet.
        container = open_containers[-1] if open_containers else None
        if container is not None and container.indefinite and _is_break(data, pos):
            if container.is_map and container.items % 2 != 0:
                raise MalformedTxCborError("map key without a value")
            open_containers.pop()
            pos += 1
        else:
            head = read_head(data, pos)
            # A tag is a prefix of the item it tags.
            while head.mt == 6:
                head = read_head(data, head.payload_start)
            if head.mt in (2, 3):
                pos = _skip_string(data, head)
            else:
                pos = head.payload_start
                if head.mt in (4, 5):
                    items = 0 if head.indefinite else _definite_item_count(data, head)
                    if head.indefinite or items > 0:
                        open_containers.append(
                            _OpenContainer(
                                items=items, indefinite=head.indefinite, is_map=head.mt == 5
                            )
                        )
                        continue
                # Integers, simple values, and floats are their head alone.
        # An item ended at ``pos``. Credit it to its container, which may complete
        # that container and so on outwards.
        while open_containers:
            parent = open_containers[-1]
            if parent.indefinite:
                parent.items += 1
                break
            parent.items -= 1
            if parent.items > 0:
                break
            open_containers.pop()
        if not open_containers:
            return pos


def item_spans(data: bytes, head: CborHead, *, at_most: int | None = None) -> list[slice]:
    """The byte span of every item directly inside the array or map whose head is
    ``head``; a map yields its keys and values alternately. Both length forms are
    accepted. A container of more than ``at_most`` items is refused without
    collecting the rest."""
    spans: list[slice] = []
    pos = head.payload_start
    left = None if head.indefinite else _definite_item_count(data, head)
    while not _is_break(data, pos) if left is None else len(spans) < left:
        if len(spans) == at_most:
            raise MalformedTxCborError(f"the container holds more than {at_most} items")
        end = _skip_cbor_item(data, pos)
        spans.append(slice(pos, end))
        pos = end
    if head.mt == 5 and len(spans) % 2 != 0:
        raise MalformedTxCborError("map key without a value")
    return spans


def ensure_single_item(data: bytes) -> None:
    """Require ``data`` to be exactly one CBOR item, with nothing after it."""
    if _skip_cbor_item(data, 0) != len(data):
        raise MalformedTxCborError("trailing bytes after the CBOR item")


def map_entries(data: bytes, head: CborHead) -> list[MapEntry]:
    """The entries of the map whose head is ``head``, in the order they are encoded."""
    spans = item_spans(data, head)
    return [
        MapEntry(key=read_head(data, key.start), value=value)
        for key, value in zip(spans[::2], spans[1::2], strict=True)
    ]


def string_payload(data: bytes, pos: int) -> bytes:
    """The payload of the byte or text string at ``pos``, the chunks of an
    indefinite-length one joined."""
    head = read_head(data, pos)
    if not head.indefinite:
        return data[head.payload_start : _skip_string(data, head)]
    chunks: list[bytes] = []
    pos = head.payload_start
    while not _is_break(data, pos):
        chunk = read_head(data, pos)
        pos = _skip_string(data, chunk)
        payload = data[chunk.payload_start : pos]
        if head.mt == 3:
            # Each chunk of a text string is a text string of its own: a character
            # may not be split between two of them.
            try:
                payload.decode()
            except UnicodeDecodeError as cause:
                raise MalformedTxCborError(f"invalid UTF-8 in a text string: {cause}") from cause
        chunks.append(payload)
    return b"".join(chunks)


__all__ = [
    "CborHead",
    "MalformedTxCborError",
    "MapEntry",
    "ensure_single_item",
    "item_spans",
    "map_entries",
    "read_head",
    "string_payload",
]

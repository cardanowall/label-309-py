"""The body of a sealed item as a stream, shared by both key paths (the KEM
slots pair in ``stream_seal.py`` and the passphrase pair in ``passphrase.py``).

What a stream promises, in both directions and on both key paths:

Opening. The plaintext is handed out chunk by chunk as it authenticates, and
it is TENTATIVE until the iterator ends. The iterator ends normally only when
every chunk authenticated, the last one was marked last, and the whole
plaintext matched the item's ``hashes``. In every other case the iteration
raises: a ``SealedStreamError`` naming the reason when the item did not open,
or the source's own error when reading the ciphertext failed. "Tentative"
means: write the chunks to a private temporary file and rename it into place
only after the iteration finished without an error; delete it otherwise.
Nothing read before the end has been confirmed to be the content the record
names.

Sealing. The ciphertext stream is complete only if the plaintext matched
``hashes``: the last sealed chunk is held back until the whole input has been
hashed, and a mismatch raises ``CONTENT_HASH_MISMATCH`` in its place. What was
emitted before is a ciphertext without an end, which no reader accepts.

Stopping. A stream is stopped by not asking for its next chunk, and it is
given up with ``close()``, which closes the source it was reading, whether or
not a chunk was ever asked for. Every ending above closes the source too. A
stream that is only dropped is not closed: call ``close()`` when stopping
early.

The source's read boundaries are NOT the STREAM chunk boundaries: an iterable
may hand over bytes in any sizes. Both directions therefore re-chunk with a
one-block lookahead: a full-size block is kept pending and only marked final
once the next read proves end-of-input, because the STREAM final flag lives in
the nonce and a final chunk may itself be full size. An exact multiple of the
chunk size has no trailing empty chunk; only a truly empty input is the single
empty-final case.

Memory. An element of the source is read where it lies and never copied whole,
so a stream holds a few blocks of its own however large the elements are.
"""

from __future__ import annotations

from collections.abc import Callable, Generator, Iterable, Iterator, Mapping

from cardanowall._crypto.stream import (
    CHUNK_SIZE,
    SEALED_CHUNK_SIZE,
    TAG_SIZE,
    StreamOpener,
    StreamSealer,
    StreamTamperedError,
)

from .content_hashes import ContentHashCheck
from .errors import UNWRAP_REASON_CONTENT_HASH_MISMATCH, EciesSealedPoeError, SealedStreamError

# What a source may hand over as one element.
SourceElement = bytes | bytearray | memoryview


class SealedPoeStream(Iterator[bytes]):
    """One direction of a sealed item as a stream: the ciphertext of a seal or
    the plaintext of an open, chunk by chunk.

    The stream owns the source it reads from the moment it is created, and
    closes it however it ends: at its end, on an error, or by :meth:`close`,
    which also works on a stream no chunk was ever asked from.
    """

    def __init__(
        self, source: Iterable[bytes], body: Callable[[Iterator[bytes]], Iterator[bytes]]
    ) -> None:
        self._source = iter(source)
        self._source_closed = False
        self._chunks = self._read(body)

    # The body is entered on the first chunk asked for, so the source must be
    # closed from outside it as well: closing a generator that has not started
    # runs none of its code.
    def _read(
        self, body: Callable[[Iterator[bytes]], Iterator[bytes]]
    ) -> Generator[bytes, None, None]:
        try:
            yield from body(self._source)
        finally:
            self._close_source()

    def _close_source(self) -> None:
        if self._source_closed:
            return
        self._source_closed = True
        close = getattr(self._source, "close", None)
        if callable(close):
            close()

    def __iter__(self) -> SealedPoeStream:
        return self

    def __next__(self) -> bytes:
        return next(self._chunks)

    def close(self) -> None:
        """Give the stream up and close its source. Nothing more comes out of
        it; closing twice, or after the end, does nothing."""
        self._chunks.close()
        self._close_source()


def _blocks(
    source: Iterator[SourceElement], size: int, *, last_floor: int = 1
) -> Iterator[tuple[bytes, bool]]:
    """``source`` cut into blocks of exactly ``size`` bytes, each with whether it
    is the last. A trailing shorter block is the last one; without one, the last
    full block is. An empty source yields nothing.

    A trailing block shorter than ``last_floor`` cannot be a sealed chunk: it is
    refused before the block held back ahead of it is handed on."""
    # The bytes short of a block that one element leaves for the next. Nothing
    # else is gathered: a block lying whole inside an element is cut out of it
    # where it lies, so an element of any size costs one block, not itself again.
    partial = bytearray()
    # A completed full block awaiting its verdict: it is not the last one
    # exactly when another block follows.
    pending: bytes | None = None
    for piece in source:
        with memoryview(piece) as view:
            cursor = 0
            if partial:
                cursor = min(size - len(partial), len(view))
                partial += view[:cursor]
                if len(partial) < size:
                    continue
                if pending is not None:
                    yield pending, False
                pending = bytes(partial)
                partial.clear()
            while len(view) - cursor >= size:
                if pending is not None:
                    yield pending, False
                pending = bytes(view[cursor : cursor + size])
                cursor += size
            partial += view[cursor:]
    if len(partial) > 0:
        if len(partial) < last_floor:
            raise StreamTamperedError("trailing bytes cannot form a well-formed final chunk")
        if pending is not None:
            yield pending, False
        yield bytes(partial), True
    elif pending is not None:
        yield pending, True


def split_head(
    source: Iterator[SourceElement], length: int
) -> tuple[bytes, Iterator[SourceElement]]:
    """The first ``length`` bytes of ``source``, and everything after them.

    Only the head is copied: what the element that completed it holds beyond
    is read where it lies. A source that ends first gives the shorter head it
    had, and nothing after it."""
    head = bytearray()
    for piece in source:
        view = memoryview(piece)
        lacking = length - len(head)
        head += view[:lacking]
        if len(head) == length:
            return bytes(head), _rest_then_source(view[lacking:], source)
    return bytes(head), iter(())


def _rest_then_source(rest: memoryview, source: Iterator[SourceElement]) -> Iterator[SourceElement]:
    yield rest
    # The element behind `rest` is let go once it has been read.
    del rest
    # A plain loop: `yield from` would hand a close of this generator on to
    # the source, which is closed by its owner, once.
    for piece in source:  # noqa: UP028
        yield piece


def seal_body(
    payload_key: bytes, plaintext: Iterator[SourceElement], hashes: Mapping[str, bytes]
) -> Iterator[bytes]:
    """The sealed body of ``plaintext`` under ``payload_key``: one sealed chunk
    per CHUNK_SIZE of input, the last one emitted only after the whole input
    matched ``hashes``."""
    sealer = StreamSealer(payload_key)
    check = ContentHashCheck(hashes)
    sealed_any = False
    for chunk, final in _blocks(plaintext, CHUNK_SIZE):
        check.update(chunk)
        if final:
            _assert_sealed_content(check)
        yield sealer.seal_chunk(chunk, final=final)
        sealed_any = True
    if not sealed_any:
        # The empty plaintext is exactly one empty final chunk (a lone tag).
        _assert_sealed_content(check)
        yield sealer.seal_chunk(b"", final=True)


def _assert_sealed_content(check: ContentHashCheck) -> None:
    if not check.matches():
        raise EciesSealedPoeError(
            EciesSealedPoeError.CONTENT_HASH_MISMATCH,
            "plaintext does not match the digests in hashes",
        )


def open_body(
    payload_key: bytes, ciphertext: Iterator[SourceElement], hashes: Mapping[str, bytes]
) -> Iterator[bytes]:
    """The plaintext of a sealed body under ``payload_key``, chunk by chunk, with
    the endings every stream has: a chunk that fails its tag, a body that is cut
    or runs on past its last chunk, and a plaintext that is not the one
    ``hashes`` names each raise a ``SealedStreamError``. The last chunk is
    handed out only after the hashes matched."""
    opener = StreamOpener(payload_key)
    check = ContentHashCheck(hashes)
    opened_any = False
    try:
        for chunk, final in _blocks(ciphertext, SEALED_CHUNK_SIZE, last_floor=TAG_SIZE):
            plaintext = opener.open_chunk(chunk, final=final)
            check.update(plaintext)
            if final and not check.matches():
                raise SealedStreamError(
                    UNWRAP_REASON_CONTENT_HASH_MISMATCH,
                    "the plaintext authenticated but does not match the digests in hashes",
                )
            yield plaintext
            opened_any = True
        if not opened_any:
            raise StreamTamperedError(
                f"ciphertext is shorter than the {TAG_SIZE}-byte STREAM floor"
            )
    except StreamTamperedError as tampered:
        raise SealedStreamError(tampered.code, str(tampered)) from tampered

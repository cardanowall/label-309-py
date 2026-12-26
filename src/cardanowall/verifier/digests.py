"""The two ways a claim takes a copy of its bytes.

Content of any size is never held: both registered digests are computed in
one pass while the bytes arrive (also when they arrive over several requests,
as a download does it), and they answer both questions a copy is asked: does
it have the digests the record commits to, and is it what its address names.
A leaves list and a ciphertext are documents that must be parsed or opened
whole, so those are collected in memory, where the byte ceiling of the fetch
bounds them.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import AsyncIterable, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Final, Generic, TypeVar

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall.fetch.body import collect_body

from .cid import ContentAddress, bytes_are_at
from .off_loop import off_loop_when_large

_T = TypeVar("_T")

#: Every registered content digest of one copy, by the name a record gives it:
#: ``sha2-256`` and ``blake2b-256``.
ContentDigests = Mapping[str, bytes]

#: The names of the registered content digests, all of which are computed.
CONTENT_DIGEST_NAMES: Final = ("sha2-256", "blake2b-256")

#: The length of every registered content digest.
CONTENT_DIGEST_LENGTH: Final = 32

# A piece larger than this is hashed in slices, with a turn for the other
# tasks of the caller in between.
_SLICE_BYTES: Final = 1024 * 1024


class DigestsInProgress:
    """The digests of bytes that are fed piece by piece."""

    def __init__(self) -> None:
        self._sha2_256 = hashlib.sha256()
        self._blake2b_256 = hashlib.blake2b(digest_size=CONTENT_DIGEST_LENGTH)

    async def update(self, piece: bytes) -> None:
        if len(piece) <= _SLICE_BYTES:
            self._sha2_256.update(piece)
            self._blake2b_256.update(piece)
            return
        view = memoryview(piece)
        for start in range(0, len(piece), _SLICE_BYTES):
            part = view[start : start + _SLICE_BYTES]
            self._sha2_256.update(part)
            self._blake2b_256.update(part)
            await asyncio.sleep(0)

    def finish(self) -> ContentDigests:
        """The digests of everything fed. Call once, after the last piece."""
        return {
            "sha2-256": self._sha2_256.digest(),
            "blake2b-256": self._blake2b_256.digest(),
        }


def start_digests() -> DigestsInProgress:
    return DigestsInProgress()


async def digests_of(body: AsyncIterable[bytes]) -> ContentDigests:
    """The digests of a body, computed while it is read. The body is not kept."""
    digests = start_digests()
    async for piece in body:
        await digests.update(piece)
    return digests.finish()


def digests_match_hashes(digests: ContentDigests, hashes: Mapping[str, bytes]) -> bool:
    """Whether a copy has every digest of an item's ``hashes``. The structural
    validator admits registered algorithms only, so an unknown name here
    certifies nothing rather than passing, and neither does an empty map."""
    if len(hashes) == 0:
        return False
    return all(
        alg in digests and compare_ct(digests[alg], expected) for alg, expected in hashes.items()
    )


@dataclass(frozen=True)
class Taking(Generic[_T]):
    """How a claim takes one copy of its bytes, and how that copy is checked
    against an address."""

    #: Reads the copy to its end and keeps what the claim needs of it.
    take: Callable[[AsyncIterable[bytes]], Awaitable[_T]]
    #: The same for a copy the caller already holds whole.
    take_held: Callable[[bytes], Awaitable[_T]]
    #: Whether the copy is the content an address names.
    is_at: Callable[[_T, ContentAddress], Awaitable[bool]]


async def _digests_of_held(data: bytes) -> ContentDigests:
    digests = start_digests()
    await digests.update(data)
    return digests.finish()


def digests_are_at(digests: ContentDigests, address: ContentAddress) -> bool:
    """Whether a copy with these digests is the content an address names."""
    return compare_ct(digests[address.alg], address.digest)


async def _digests_are_at(digests: ContentDigests, address: ContentAddress) -> bool:
    return digests_are_at(digests, address)


async def _held(data: bytes) -> bytes:
    return data


async def _held_is_at(data: bytes, address: ContentAddress) -> bool:
    return await off_loop_when_large(len(data), lambda: bytes_are_at(data, address))


#: Content of any size: only its digests are kept.
as_digests: Final[Taking[ContentDigests]] = Taking(
    take=digests_of, take_held=_digests_of_held, is_at=_digests_are_at
)

#: A document that is needed whole.
in_memory: Final[Taking[bytes]] = Taking(take=collect_body, take_held=_held, is_at=_held_is_at)


__all__ = [
    "CONTENT_DIGEST_LENGTH",
    "CONTENT_DIGEST_NAMES",
    "ContentDigests",
    "DigestsInProgress",
    "Taking",
    "as_digests",
    "digests_are_at",
    "digests_match_hashes",
    "digests_of",
    "in_memory",
    "start_digests",
]

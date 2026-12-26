"""The content-hash registry as the sealed-PoE construction needs it: which
names an item's ``hashes`` may carry, how long each digest is, and whether a
plaintext is the one those digests name.

A sealed item commits to its plaintext only through ``hashes``. So the map is
judged before any key is touched, on both sides: a name outside the registry
or a digest of the wrong length is an error of the call, never something to
seal over or to open past. And a plaintext counts as opened only when it
matches every digest the map carries.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from typing import Final, Protocol

from cardanowall._crypto.compare_ct import compare_ct

from .errors import EciesSealedPoeError


class _IncrementalHash(Protocol):
    def update(self, data: bytes, /) -> None: ...
    def digest(self) -> bytes: ...


# Registered content-hash algorithm -> (digest length, a fresh incremental hash).
_CONTENT_HASH_ALGORITHMS: Final[dict[str, tuple[int, Callable[[], _IncrementalHash]]]] = {
    "sha2-256": (32, hashlib.sha256),
    "blake2b-256": (32, lambda: hashlib.blake2b(digest_size=32)),
}


def assert_item_hashes(hashes: Mapping[str, bytes]) -> None:
    """Refuse a ``hashes`` map a sealed item cannot stand on.

    Every name is judged before any digest length, and both before the empty
    map, so one map always gives the same code whatever order its keys come in:

    1. a name outside the registry     ``UNSUPPORTED_HASH_ALG``
    2. a digest of the wrong length    ``HASH_DIGEST_LENGTH_MISMATCH``
    3. no entry at all                 ``ENC_REQUIRES_CONTENT_HASH``
    """
    for name in hashes:
        if name not in _CONTENT_HASH_ALGORITHMS:
            raise EciesSealedPoeError(
                EciesSealedPoeError.UNSUPPORTED_HASH_ALG,
                f'hashes names "{name}", which is not a registered content-hash algorithm',
            )
    for name, digest in hashes.items():
        expected = _CONTENT_HASH_ALGORITHMS[name][0]
        if not isinstance(digest, (bytes, bytearray)) or len(digest) != expected:
            raise EciesSealedPoeError(
                EciesSealedPoeError.HASH_DIGEST_LENGTH_MISMATCH,
                f'hashes["{name}"] MUST be exactly {expected} bytes',
            )
    if len(hashes) == 0:
        raise EciesSealedPoeError(
            EciesSealedPoeError.ENC_REQUIRES_CONTENT_HASH,
            "hashes MUST carry at least one content-hash entry",
        )


class ContentHashCheck:
    """Hashes a plaintext as it passes by, under every algorithm of a judged
    ``hashes`` map, and says at the end whether it is the plaintext the map
    names."""

    def __init__(self, hashes: Mapping[str, bytes]) -> None:
        assert_item_hashes(hashes)
        self._expected: list[tuple[_IncrementalHash, bytes]] = [
            (_CONTENT_HASH_ALGORITHMS[name][1](), bytes(digest)) for name, digest in hashes.items()
        ]

    def update(self, chunk: bytes) -> None:
        for running, _ in self._expected:
            running.update(chunk)

    def matches(self) -> bool:
        """Call once, after the last chunk. Every digest is compared, with no
        early exit."""
        ok = 1
        for running, digest in self._expected:
            ok &= int(compare_ct(running.digest(), digest))
        return ok == 1


def content_matches_hashes(hashes: Mapping[str, bytes], content: bytes) -> bool:
    """Whether ``content`` is the plaintext ``hashes`` names: it must match the
    digest of every algorithm the map carries.

    Raises the typed error of :func:`assert_item_hashes` for a map no content
    can be checked against.
    """
    check = ContentHashCheck(hashes)
    check.update(content)
    return check.matches()

"""The value rules of certificate fields. The reader, the builder and the CBOR
encoders all ask here, so a file the builder writes is a file the reader
accepts, and no rule is spelled twice.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Final, TypeGuard

from cardanowall.verifier.input import MAX_BLOCK_TIME, MAX_SAFE_INTEGER, is_integer_in

#: The on-chain ``leaf_count`` ceiling, and the largest tree the proof fold is
#: exact for.
MAX_TREE_SIZE: Final = 0xFFFF_FFFF

#: The largest block height, slot or number of confirmations: what a JSON
#: number carries exactly in every implementation.
MAX_COUNT: Final = MAX_SAFE_INTEGER

_TRANSACTION_HASH: Final = re.compile(r"[0-9a-f]{64}", re.ASCII)
_DIGEST_HEX: Final = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)


def is_block_time(value: object) -> TypeGuard[int]:
    """POSIX seconds of the years 1970 to 9999: past them the ISO rendering
    grows a digit."""
    return is_integer_in(value, 0, MAX_BLOCK_TIME)


def is_count(value: object) -> TypeGuard[int]:
    return is_integer_in(value, 0, MAX_COUNT)


def block_time_iso(block_time: int) -> str:
    """The one rendering of a block time a certificate may carry:
    ``YYYY-MM-DDTHH:MM:SS.000Z``."""
    # Counted from the epoch, so that the last year reads the same on a
    # platform whose own clock functions stop before it.
    moment = _EPOCH + timedelta(seconds=block_time)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def is_transaction_hash(text: object) -> TypeGuard[str]:
    """A Cardano transaction id as a certificate spells it: 64 lowercase hex
    characters."""
    return isinstance(text, str) and _TRANSACTION_HASH.fullmatch(text) is not None


def digest_from_hex(text: object) -> bytes | None:
    """The 32 bytes a ``root``, ``leaf`` or ``proof[]`` text stands for, or
    ``None`` when it is anything but 64 hex characters. Either letter case
    reads the same; white space, a ``0x`` prefix and odd lengths do not read
    at all."""
    if not isinstance(text, str) or _DIGEST_HEX.fullmatch(text) is None:
        return None
    return bytes.fromhex(text)


__all__ = [
    "MAX_BLOCK_TIME",
    "MAX_COUNT",
    "MAX_TREE_SIZE",
    "block_time_iso",
    "digest_from_hex",
    "is_block_time",
    "is_count",
    "is_transaction_hash",
]

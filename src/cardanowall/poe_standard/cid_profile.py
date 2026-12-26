"""The Label 309 CID profile: which CIDs an ``ipfs://`` URI may carry.

The profile is closed, so a CID has exactly one of these forms:

- CIDv0: 46 characters of base58btc holding a sha2-256 multihash;
- CIDv1: a multibase prefix (``b``, ``B``, ``f``, ``F``, ``z``), then version 1,
  a multicodec (raw, dag-pb, dag-cbor), and a multihash (sha2-256 or
  blake2b-256).

Every encoding rule is held strictly: one case per multibase prefix, no padding,
zero trailing bits, varints in their shortest form, and nothing after the digest.
Two verifiers can then never disagree about the same URI, and one content address
has one spelling per multibase.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, kw_only=True)
class ParsedCid:
    """A CID inside the Label 309 profile."""

    version: int
    codec: int
    """Multicodec: 0x55 (raw), 0x70 (dag-pb), or 0x71 (dag-cbor)."""
    multihash_code: int
    """Multihash function: 0x12 (sha2-256) or 0xb220 (blake2b-256)."""
    digest: bytes


_DIGEST_LENGTH: Final[int] = 32
_CODEC_DAG_PB: Final[int] = 0x70
# Every codec of the profile is below 0x80, so its varint is the byte itself.
_CODECS: Final[frozenset[int]] = frozenset({0x55, _CODEC_DAG_PB, 0x71})

# Each multihash function with its varint code and length exactly as they stand
# before the digest.
_SHA2_256: Final[int] = 0x12
_SHA2_256_HEADER: Final[bytes] = bytes([0x12, _DIGEST_LENGTH])
_BLAKE2B_256: Final[int] = 0xB220
_BLAKE2B_256_HEADER: Final[bytes] = bytes([0xA0, 0xE4, 0x02, _DIGEST_LENGTH])

_CIDV0_LENGTH: Final[int] = 46
# base16 of the longest CIDv1, behind its prefix. Nothing longer is decoded.
_MAX_CID_LENGTH: Final[int] = 1 + 2 * (2 + len(_BLAKE2B_256_HEADER) + _DIGEST_LENGTH)

_BASE32: Final[str] = "abcdefghijklmnopqrstuvwxyz234567"
_BASE16: Final[str] = "0123456789abcdef"
_BASE58: Final[str] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def parse_cid(cid: str) -> ParsedCid | None:
    """Decode a CID, or return ``None`` when it is outside the Label 309 profile."""
    if len(cid) > _MAX_CID_LENGTH:
        return None
    if cid.startswith("Qm"):
        multihash = _decode_base58btc(cid) if len(cid) == _CIDV0_LENGTH else None
        digest = None if multihash is None else _digest_after(multihash, _SHA2_256_HEADER)
        if digest is None:
            return None
        return ParsedCid(version=0, codec=_CODEC_DAG_PB, multihash_code=_SHA2_256, digest=digest)
    data = _decode_multibase(cid)
    if data is None or len(data) < 2 or data[0] != 1 or data[1] not in _CODECS:
        return None
    for code, header in ((_SHA2_256, _SHA2_256_HEADER), (_BLAKE2B_256, _BLAKE2B_256_HEADER)):
        digest = _digest_after(data[2:], header)
        if digest is not None:
            return ParsedCid(version=1, codec=data[1], multihash_code=code, digest=digest)
    return None


def validate_cid_profile(cid: str) -> bool:
    """Whether a CID is inside the Label 309 profile."""
    return parse_cid(cid) is not None


def _digest_after(multihash: bytes, header: bytes) -> bytes | None:
    if len(multihash) != len(header) + _DIGEST_LENGTH or not multihash.startswith(header):
        return None
    return multihash[len(header) :]


def _decode_multibase(cid: str) -> bytes | None:
    # The body is read in the case its prefix names and never folded into it.
    prefix, body = cid[:1], cid[1:]
    if prefix == "b":
        return _decode_power_of_two(body, _BASE32, 5)
    if prefix == "B":
        return _decode_power_of_two(body, _BASE32.upper(), 5)
    if prefix == "f":
        return _decode_power_of_two(body, _BASE16, 4)
    if prefix == "F":
        return _decode_power_of_two(body, _BASE16.upper(), 4)
    if prefix == "z":
        return _decode_base58btc(body)
    return None


def _decode_power_of_two(body: str, alphabet: str, bits_per_char: int) -> bytes | None:
    value = 0
    for ch in body:
        index = alphabet.find(ch)
        if index < 0:
            return None
        value = value << bits_per_char | index
    length, spare_bits = divmod(len(body) * bits_per_char, 8)
    # A whole unused character, or a set bit after the last byte, is an encoding
    # no byte string produces.
    if spare_bits >= bits_per_char or value & ((1 << spare_bits) - 1):
        return None
    return (value >> spare_bits).to_bytes(length, "big")


def _decode_base58btc(body: str) -> bytes | None:
    value = 0
    for ch in body:
        index = _BASE58.find(ch)
        if index < 0:
            return None
        value = value * 58 + index
    # Each leading '1' stands for a leading zero byte.
    zeros = len(body) - len(body.lstrip("1"))
    return bytes(zeros) + value.to_bytes((value.bit_length() + 7) // 8, "big")


__all__ = ["ParsedCid", "parse_cid", "validate_cid_profile"]

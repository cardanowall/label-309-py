"""The digest an ``ipfs://`` address names over the bytes themselves.

Both fetch schemes are content addressed, so fetched bytes can in principle
be checked against the URI, whichever gateway served them. Whether they can
decides what a mismatch means: bytes that are provably the ones the address
names and fail a commitment of the record condemn the record
(URI_INTEGRITY_MISMATCH); bytes that cannot be attributed speak against the
gateway only (URI_PROVIDER_INTEGRITY_MISMATCH).

A plain hash of the bytes proves the address in one case: a CIDv1 with the
raw codec and no path, whose multihash is taken over the content directly.
Every other form commits to something a path gateway does not return: a DAG
CID (every CIDv0 included) to encoded blocks, a path to a walk through a DAG,
and ``ar://`` to the chunk tree of an Arweave transaction. Bytes fetched for
those stay unattributed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall._crypto.hash import blake2b_256, sha256
from cardanowall.poe_standard import parse_cid

_CODEC_RAW: Final = 0x55
_MULTIHASH_SHA2_256: Final = 0x12


@dataclass(frozen=True)
class ContentAddress:
    """A digest that an address names over the content itself."""

    alg: Literal["sha2-256", "blake2b-256"]
    digest: bytes


def content_address_of(cid: str, path: str) -> ContentAddress | None:
    """What ``ipfs://<cid><path>`` names over the bytes themselves, or
    ``None`` when bytes cannot be checked against the address by hashing
    them. A CID outside the Label 309 profile is ``None`` too: the structural
    validator has already refused the record that carries one."""
    if path != "":
        return None
    parsed = parse_cid(cid)
    if parsed is None or parsed.version != 1 or parsed.codec != _CODEC_RAW:
        return None
    return ContentAddress(
        "sha2-256" if parsed.multihash_code == _MULTIHASH_SHA2_256 else "blake2b-256",
        parsed.digest,
    )


def bytes_are_at(data: bytes, address: ContentAddress) -> bool:
    """Whether ``data`` is the content ``address`` names."""
    computed = sha256(data) if address.alg == "sha2-256" else blake2b_256(data)
    return compare_ct(computed, address.digest)


CidBindingOutcome = Literal["verified", "failed", "unsupported"]


def verify_ipfs_cid_binding(*, cid: str, path: str, data: bytes) -> CidBindingOutcome:
    """Check fetched bytes against the address they were fetched for. ``path``
    is empty when the URI carries none. ``unsupported`` means the address
    cannot be checked by hashing the bytes: they stay unattributed, and a
    mismatch speaks against the gateway, never the record."""
    address = content_address_of(cid, path)
    if address is None:
        return "unsupported"
    return "verified" if bytes_are_at(data, address) else "failed"


__all__ = [
    "CidBindingOutcome",
    "ContentAddress",
    "bytes_are_at",
    "content_address_of",
    "verify_ipfs_cid_binding",
]

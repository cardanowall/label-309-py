"""Recomputing a Label 309 inclusion certificate from the file alone.

:func:`verify_inclusion_certificate` reads the file and folds every item's
proof to the root, with no network call. That settles the *inclusion* claim:
each leaf sits at its stated index of a tree with the embedded root. It does
not and cannot settle the *anchoring* claim, that ``merkle.root`` is in the
Label 309 record of ``anchor.tx_hash`` on chain: the anchor comes back as
``anchor_claim``, the file's word, and :func:`confirm_inclusion_certificate`
is the step that checks it.
"""

from __future__ import annotations

from dataclasses import dataclass

from cardanowall._crypto.merkle_sha2_256 import merkle_sha2_256_verify_inclusion
from cardanowall.verifier.input import is_integer_in

from .field_rules import MAX_TREE_SIZE, digest_from_hex
from .read import read_inclusion_certificate
from .types import (
    CertificateAnchor,
    InclusionCertificateAnchor,
    InclusionCertificateItem,
    InclusionCertificateItemReason,
    InclusionCertificateItemVerdict,
    InclusionCertificateRejection,
    InclusionCertificateV1,
    InclusionCertificateVerifyResult,
)


def verify_inclusion_certificate(input: object) -> InclusionCertificateVerifyResult:
    """Verify the inclusion math of a certificate.

    ``input`` is the parsed JSON of a certificate file, or anything else:
    reading is part of verifying, every value gets an answer, and nothing is
    raised.

    A value that is not a readable certificate is answered with ``rejection``
    (the first defect and where it is). A readable certificate gets one verdict
    per item; the ``verified`` and ``error`` members stored in the file never
    decide one. ``ok`` is true only when every item's proof folds to
    ``merkle.root``.
    """
    reading = read_inclusion_certificate(input)
    if isinstance(reading, InclusionCertificateRejection):
        return InclusionCertificateVerifyResult(
            ok=False, items=(), anchor_claim=None, rejection=reading
        )
    return verify_certificate_math(reading)


def verify_certificate_math(
    certificate: InclusionCertificateV1,
) -> InclusionCertificateVerifyResult:
    """The math of a certificate the reader has already accepted."""
    merkle = certificate["merkle"]
    # The reader accepts a root only as 64 hex characters, in either case.
    root = bytes.fromhex(merkle["root"])
    items = tuple(
        _item_verdict(item, recompute_item(item, merkle["tree_size"], root))
        for item in certificate["items"]
    )
    return InclusionCertificateVerifyResult(
        ok=all(verdict.verified for verdict in items),
        items=items,
        anchor_claim=_anchor_claim_of(certificate["anchor"]),
    )


@dataclass(frozen=True)
class ProvenItem:
    """An item that folds to the root, with its decoded parts."""

    leaf: bytes
    proof: tuple[bytes, ...]


def recompute_item(
    item: InclusionCertificateItem, tree_size: int, root: bytes
) -> ProvenItem | InclusionCertificateItemReason:
    """Recompute one item against a root, from its ``index``, ``leaf`` and
    ``proof`` alone: its decoded parts when it holds, the reason when it does
    not. The first thing that stands in the way is the reason, in that order.
    """
    index = item["index"]
    # No index lies in a tree whose size is not one a tree can have.
    if not is_integer_in(tree_size, 1, MAX_TREE_SIZE) or not is_integer_in(index, 0, tree_size - 1):
        return _failed(item, "INDEX_OUT_OF_RANGE")
    leaf = digest_from_hex(item["leaf"])
    if leaf is None:
        return _failed(item, "INVALID_LEAF")
    proof: list[bytes] = []
    for text in item["proof"]:
        sibling = digest_from_hex(text)
        if sibling is None:
            return _failed(item, "INVALID_PROOF")
        proof.append(sibling)
    if not merkle_sha2_256_verify_inclusion(leaf, index, tree_size, proof, root):
        return _failed(item, "ROOT_MISMATCH")
    return ProvenItem(leaf=leaf, proof=tuple(proof))


def _failed(
    item: InclusionCertificateItem, reason: InclusionCertificateItemReason
) -> InclusionCertificateItemReason:
    # A producer that could not find a target writes the item down anyway, as
    # ``verified`` False with an ``error`` and no proof. When the recomputation
    # agrees that nothing is proven, the verdict says what happened: the leaf
    # is not in the tree. The stored members only choose the wording of a
    # failure; an item of this shape that does fold to the root is verified
    # like any other.
    recorded_miss = (
        not item["verified"] and item.get("error") is not None and len(item["proof"]) == 0
    )
    return "NOT_IN_TREE" if recorded_miss else reason


def _item_verdict(
    item: InclusionCertificateItem, recomputed: ProvenItem | InclusionCertificateItemReason
) -> InclusionCertificateItemVerdict:
    if isinstance(recomputed, ProvenItem):
        return InclusionCertificateItemVerdict(
            index=item["index"], leaf=item["leaf"], verified=True
        )
    return InclusionCertificateItemVerdict(
        index=item["index"], leaf=item["leaf"], verified=False, reason=recomputed
    )


def _anchor_claim_of(anchor: InclusionCertificateAnchor) -> CertificateAnchor:
    explorer_urls = anchor.get("explorer_urls")
    return CertificateAnchor(
        chain=anchor["chain"],
        network=anchor["network"],
        tx_hash=anchor["tx_hash"],
        metadata_label=anchor["metadata_label"],
        block_time=anchor["block_time"],
        block_height=anchor.get("block_height"),
        slot=anchor.get("slot"),
        confirmations_at_generation=anchor.get("confirmations_at_generation"),
        explorer_urls=tuple(explorer_urls) if explorer_urls is not None else None,
    )


__all__ = [
    "ProvenItem",
    "recompute_item",
    "verify_certificate_math",
    "verify_inclusion_certificate",
]

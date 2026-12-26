"""A certificate held against its anchor transaction: does the chain carry
what the file says?

The file's math proves that a leaf belongs to a tree with a certain root.
That the root was published, in which transaction and when, is only the
file's word until the transaction has been read from the chain. This module
holds the comparison itself, as a pure function over what a run already read;
:func:`confirm_inclusion_certificate` does the reading.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall.poe_standard import MerkleCommit
from cardanowall.verifier.types import CardanoNetwork

from .types import InclusionCertificateV1

#: The label 309 record of the anchor transaction, as far as it could be read
#: from the transaction's own bytes: no label 309 metadata at all
#: (``"absent"``), metadata that is not a valid record (``"invalid"``), or a
#: valid record's list commitments (an empty list for a record without
#: ``merkle``).
AnchorRecord = Literal["absent", "invalid"] | Sequence[MerkleCommit]


@dataclass(frozen=True, kw_only=True)
class AnchorTransaction:
    """What a run established about the transaction a certificate names."""

    #: The network the transaction was found on.
    network: CardanoNetwork
    record: AnchorRecord
    #: POSIX seconds UTC, as the chain has it.
    block_time: int
    #: Depth in blocks; a transaction in the tip block has depth 1.
    confirmation_depth: int


AnchorReason = Literal[
    "NETWORK_MISMATCH",
    "METADATA_NOT_FOUND",
    "RECORD_INVALID",
    "ROOT_NOT_IN_RECORD",
    "TREE_SIZE_MISMATCH",
    "BLOCK_TIME_MISMATCH",
    "INSUFFICIENT_CONFIRMATIONS",
]


@dataclass(frozen=True)
class AnchorComparison:
    """The outcome of holding a certificate against its anchor transaction.
    ``merkle_index`` is there once the commitment the file proves against was
    found: the position in the record's ``merkle[]`` whose algorithm, root and
    leaf count are the file's."""

    state: Literal["confirmed", "unconfirmed", "rejected"]
    reason: AnchorReason | None = None
    merkle_index: int | None = None


def compare_certificate_with_chain(
    certificate: InclusionCertificateV1,
    transaction: AnchorTransaction,
    confirmation_depth_threshold: int,
) -> AnchorComparison:
    """Hold a certificate the reader accepted against its anchor transaction.

    The checks run from what the transaction's bytes fix forever to what still
    depends on the chain settling:

    1. the network, the record and its commitment (root, then tree size) are
       bound by the transaction hash, so a contradiction there is final at any
       depth and rejects the file;
    2. below ``confirmation_depth_threshold`` the block, and with it the block
       time, can still be replaced, so nothing more is said: unconfirmed;
    3. at depth, a block time other than the file's rejects the file.
    """
    if certificate["anchor"]["network"] != transaction.network:
        return AnchorComparison("rejected", "NETWORK_MISMATCH")
    if transaction.record == "absent":
        return AnchorComparison("rejected", "METADATA_NOT_FOUND")
    if isinstance(transaction.record, str):
        return AnchorComparison("rejected", "RECORD_INVALID")

    merkle = certificate["merkle"]
    # The reader accepts a root only as 64 hex characters, in either case.
    root = bytes.fromhex(merkle["root"])

    def same_tree(commit: MerkleCommit) -> bool:
        return commit["alg"] == merkle["tree_alg"] and compare_ct(commit["root"], root)

    commits = transaction.record
    merkle_index = next(
        (
            index
            for index, commit in enumerate(commits)
            if same_tree(commit) and commit["leaf_count"] == merkle["tree_size"]
        ),
        None,
    )
    if merkle_index is None:
        return AnchorComparison(
            "rejected",
            "TREE_SIZE_MISMATCH" if any(map(same_tree, commits)) else "ROOT_NOT_IN_RECORD",
        )

    if transaction.confirmation_depth < confirmation_depth_threshold:
        return AnchorComparison("unconfirmed", "INSUFFICIENT_CONFIRMATIONS", merkle_index)
    if transaction.block_time != certificate["anchor"]["block_time"]:
        return AnchorComparison("rejected", "BLOCK_TIME_MISMATCH", merkle_index)
    return AnchorComparison("confirmed", None, merkle_index)


__all__ = [
    "AnchorComparison",
    "AnchorReason",
    "AnchorRecord",
    "AnchorTransaction",
    "compare_certificate_with_chain",
]

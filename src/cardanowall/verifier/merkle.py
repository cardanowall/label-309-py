"""The claim of a Merkle commitment: the leaves-list document its URIs point
to (or the one the caller supplied) folds to the root on chain, with the leaf
count on chain.

The document is the canonical-CBOR leaves list and nothing else. What a
document that fails means follows the rule for all claim bytes: an
attributable one is held against the record, any other against the gateway
that served it.

A commitment whose document cannot be obtained is MERKLE_LEAVES_UNAVAILABLE.
Its severity depends on the rest of the record (a warning beside another
verified content commitment, an error when it leaves the record with none),
so it is returned to the caller, who knows the whole picture.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall._crypto.merkle_leaves_list import MerkleLeavesListError, decode_leaves_list
from cardanowall.poe_standard import ErrorCode, MerkleCommit

from .content import (
    Accept,
    Accepted,
    Claim,
    ClaimContext,
    Condemned,
    Judgement,
    Reject,
    Unavailable,
    limit_message,
    walk_claim,
)
from .digests import in_memory
from .issues import IssuePath
from .off_loop import off_loop_when_large
from .types import ContentCheck

_MERKLE_ALG: Final = "rfc9162-sha256"


@dataclass(frozen=True)
class MerkleCommitOutcome:
    content_check: ContentCheck
    #: The path of a commitment whose leaves list could not be obtained.
    unavailable: IssuePath | None = None


_MALFORMED: Final[tuple[ErrorCode, str]] = (
    "SCHEMA_MERKLE_LEAVES_MALFORMED",
    "the bytes are not a well-formed leaves list",
)
# What the decoder refuses a document for, by the code it names.
_DOCUMENT_FAULT: Final[Mapping[str, tuple[ErrorCode, str]]] = {
    "SCHEMA_MERKLE_LEAVES_FORMAT_UNSUPPORTED": (
        "SCHEMA_MERKLE_LEAVES_FORMAT_UNSUPPORTED",
        "the leaves list declares a format this verifier does not read",
    ),
    "SCHEMA_MERKLE_LEAVES_MALFORMED": _MALFORMED,
    "SCHEMA_MERKLE_LEAF_COUNT_MISMATCH": (
        "SCHEMA_MERKLE_LEAF_COUNT_MISMATCH",
        "the leaves list holds another number of leaves than it declares",
    ),
    "MERKLE_ROOT_MISMATCH": (
        "MERKLE_ROOT_MISMATCH",
        "the leaves of the list do not fold to the root the list declares",
    ),
}

_TREE_SIZE: Final = re.compile(r"0|[1-9][0-9]*", re.ASCII)
_ROOT_HASH: Final = re.compile(r"[A-Za-z0-9+/]{43}=", re.ASCII)


# A checkpoint of a tiled log is text: an origin line, the tree size in
# decimal, the root hash in base64. A producer of a very large tree may point
# a commitment at one instead of a leaves list; this verifier does not read
# tiles, and says so rather than calling the document malformed.
def _looks_like_checkpoint(data: bytes) -> bool:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    lines = text.split("\n")
    return (
        len(lines) >= 4
        and lines[0] != ""
        and _TREE_SIZE.fullmatch(lines[1]) is not None
        and _ROOT_HASH.fullmatch(lines[2]) is not None
    )


def _judge_leaves_list(data: bytes, commit: MerkleCommit) -> Judgement[bool, bool]:
    try:
        decoded = decode_leaves_list(data)
    except Exception as fault:
        # Whatever else reading foreign bytes fails with, they are no leaves list.
        code, message = (
            _DOCUMENT_FAULT.get(fault.code, _MALFORMED)
            if isinstance(fault, MerkleLeavesListError)
            else _MALFORMED
        )
        if code == "SCHEMA_MERKLE_LEAVES_MALFORMED" and _looks_like_checkpoint(data):
            return Reject(
                "MERKLE_UNSUPPORTED",
                "the commitment points at a checkpoint of a tiled log, which this verifier "
                "does not read",
            )
        return Reject(code, message)
    # The decoder has folded the leaves to the root the document declares;
    # what is left is to compare the document with the chain, count first.
    if decoded["leaf_count"] != commit["leaf_count"]:
        return Reject(
            "SCHEMA_MERKLE_LEAF_COUNT_MISMATCH",
            f"the leaves list holds {decoded['leaf_count']} leaves and the commitment on chain "
            f"declares {commit['leaf_count']}",
        )
    if not compare_ct(decoded["root"], commit["root"]):
        return Reject(
            "MERKLE_ROOT_MISMATCH",
            "the leaves list folds to another root than the commitment on chain",
        )
    return Accept(True)


async def check_merkle_commit(
    *,
    commit: MerkleCommit,
    commit_index: int,
    supplied: bytes | None,
    record_has_items: bool,
    ctx: ClaimContext,
) -> MerkleCommitOutcome:
    """``supplied`` is a leaves list the caller supplied for this commitment;
    ``record_has_items`` tells whether the record also makes an ``items[]``
    content claim."""
    base_path: IssuePath = ("merkle", commit_index)

    # Not being able to check a commitment is no fault of a record that makes
    # another content claim; it is one of a record that makes no other.
    def unsupported(message: str) -> MerkleCommitOutcome:
        if record_has_items:
            ctx.issues.add("MERKLE_UNSUPPORTED", base_path, message)
        else:
            ctx.issues.add(
                "MERKLE_UNSUPPORTED", base_path, message, severity="error", issue_class="record"
            )
        return MerkleCommitOutcome("not_checked")

    if commit["alg"] != _MERKLE_ALG:
        return unsupported("the commitment uses an algorithm this verifier does not implement")

    # A list of many leaves takes a while to fold.
    async def judge(data: bytes) -> Judgement[bool, bool]:
        return await off_loop_when_large(len(data), lambda: _judge_leaves_list(data, commit))

    outcome = await walk_claim(
        ctx=ctx,
        claim=Claim("merkle", commit_index),
        uris=commit.get("uris") or [],
        supplied=supplied,
        what="leaves list",
        taking=in_memory,
        judge=judge,
    )
    if isinstance(outcome, Accepted):
        return MerkleCommitOutcome("checked")
    if isinstance(outcome, Condemned):
        if outcome.code == "MERKLE_UNSUPPORTED":
            return unsupported(outcome.message)
        ctx.issues.add(outcome.code, base_path, outcome.message)
        return MerkleCommitOutcome("mismatched")
    if isinstance(outcome, Unavailable):
        if outcome.limit is None:
            return MerkleCommitOutcome("not_checked", unavailable=base_path)
        ctx.issues.add(
            "CONTENT_FETCH_LIMIT_EXCEEDED", base_path, limit_message("leaves list", outcome.limit)
        )
    # Otherwise fetching is off and nothing was supplied: the claim was not
    # looked at.
    return MerkleCommitOutcome("not_checked")


__all__ = ["MerkleCommitOutcome", "check_merkle_commit"]

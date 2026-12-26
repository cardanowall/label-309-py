"""The content claim of a plain item (one without ``enc``): the bytes its
URIs point to must have every digest of its ``hashes``.

The content is never held: its digests are computed while it arrives, so an
item of any size is checked in constant memory, and the byte ceiling of a
fetch can be raised to whatever a deployment is willing to read.

An item that names no URI has nothing to fetch: its claim is ``not_checked``
and nothing is reported, because nothing was expected. A sealed item never
comes here: its URIs hold ciphertext, and its claim is about the plaintext.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

from cardanowall.poe_standard import Item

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
from .digests import ContentDigests, as_digests, digests_match_hashes
from .issues import IssuePath
from .types import ContentCheck


async def check_item_content(*, item: Item, item_index: int, ctx: ClaimContext) -> ContentCheck:
    uris = item.get("uris") or []
    if len(uris) == 0:
        return "not_checked"

    hashes = cast("Mapping[str, bytes]", item["hashes"])

    async def judge(digests: ContentDigests) -> Judgement[bool, bool]:
        if digests_match_hashes(digests, hashes):
            return Accept(True)
        return Reject(
            "URI_INTEGRITY_MISMATCH",
            "bytes that are provably the ones a URI of the item names do not have the "
            "digests the item commits to",
        )

    base_path: IssuePath = ("items", item_index)
    outcome = await walk_claim(
        ctx=ctx,
        claim=Claim("items", item_index),
        uris=uris,
        supplied=None,
        what="content",
        taking=as_digests,
        judge=judge,
    )
    if isinstance(outcome, Accepted):
        return "checked"
    if isinstance(outcome, Condemned):
        ctx.issues.add(outcome.code, base_path, outcome.message)
        return "mismatched"
    if isinstance(outcome, Unavailable):
        if outcome.limit is not None:
            ctx.issues.add(
                "CONTENT_FETCH_LIMIT_EXCEEDED", base_path, limit_message("content", outcome.limit)
            )
        else:
            ctx.issues.add(
                "CONTENT_UNAVAILABLE",
                base_path,
                "no URI of the item yielded bytes with the digests the item commits to; "
                "the claim is unchecked",
            )
    # Otherwise fetching is off: the claim was not looked at, and nothing failed.
    return "not_checked"


__all__ = ["check_item_content"]

"""``client.records.*`` — open-standard indexer read surface.

Wraps the canonical record routes (suffixes appended to the configured
versioned ``base_url``):

* ``GET  /records``                   → :meth:`RecordsNamespace.list`
* ``GET  /records/{tx_hash}``         → :meth:`RecordsNamespace.get`

The ``poe`` namespace owns the mutation methods (``uploads``, ``publish``,
``publish_batch`` + the high-level ``publish_content`` / ``publish_sealed``
/ ``publish_merkle`` helpers); reads live here under Records — same tag
grouping the OpenAPI registry uses.

Verification is a client-side concern: run the ``cardanowall.verifier``
module against fetched chain data. The SDK does not call any hosted verify
endpoint.

Auth is optional: chain data is public. When an API key is configured the
SDK forwards it as ``Authorization: Bearer …`` so owner-only fields
(``account_id``, ``id``) surface for the caller's own rows.

The feed is the same for every caller. The gateway does not know who a sealed
record is addressed to, so no filter here means "addressed to me": finding the
sealed records one can open is done on the client, by trying one's own keys.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import cast

from .transport import GatewayReply, ResolvedConfig, request
from .types import (
    RecordResource,
    RecordsCountInput,
    RecordsCountResponse,
    RecordsFilter,
    RecordsListInput,
    RecordsListResponse,
)

# A publisher's Ed25519 verification key on the wire: 64 lowercase-hex
# characters. The gateway rejects anything else, so the SDK validates client-side
# to fail fast with a clear message rather than on an opaque 422.
_SIGNER_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def _derive_tip_block_height(records: list[RecordResource]) -> int | None:
    """Derive the chain tip from a record page as
    ``max(block_height + num_confirmations - 1)`` over the rows that carry a
    block height. Returns ``None`` for an empty page or one with no anchored
    rows.
    """
    tip: int | None = None
    for record in records:
        block_height = record.get("block_height")
        if block_height is None:
            continue
        candidate = block_height + record.get("num_confirmations", 0) - 1
        tip = candidate if tip is None else max(tip, candidate)
    return tip


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_record(reply: GatewayReply, value: object) -> None:
    """A row of the feed, as far as the client itself reads it: the anchoring
    transaction (absent while the record is still being submitted) and the two
    numbers the chain tip is derived from."""
    row = reply.as_object(value)
    if "tx_hash" not in row or "block_height" not in row:
        raise reply.malformed()
    tx_hash = row["tx_hash"]
    block_height = row["block_height"]
    if tx_hash is not None and not isinstance(tx_hash, str):
        raise reply.malformed()
    if block_height is not None and not _is_number(block_height):
        raise reply.malformed()
    if not _is_number(row.get("num_confirmations")):
        raise reply.malformed()


def _filter_params(
    filters: RecordsFilter, signer: str | None, params: dict[str, str | int]
) -> None:
    """Append the narrowing filters the list and the count share, under the
    wire names both routes use."""
    if signer is not None:
        params["signer"] = signer
    scheme = filters.get("scheme")
    if scheme is not None:
        params["scheme"] = scheme
    # The filter only ever narrows: without it every scheme is listed.
    if filters.get("sealed") is True:
        params["sealed"] = "true"
    for name in ("from_block", "to_block"):
        block = filters.get(name)
        if block is not None:
            params[name] = cast("int", block)
    for name in ("from_time", "to_time"):
        moment = filters.get(name)
        if moment is not None:
            params[name] = cast("str", moment)


class RecordsNamespace:
    """``GET /records``, ``GET /records/count`` and ``GET /records/{tx_hash}``."""

    def __init__(self, config: ResolvedConfig) -> None:
        self._config = config

    async def list(self, input: RecordsListInput | None = None) -> RecordsListResponse:
        """List records as a paginated :class:`RecordsListResponse` whose
        ``data[]`` entries are the same :class:`RecordResource` projection
        :meth:`get` returns.

        The page can be narrowed by what is public about a record: ``signer``
        (one publisher's key), ``scheme``, ``sealed``, ``from_block`` /
        ``to_block``, ``from_time`` / ``to_time``. ``{"sealed": True}`` means
        "sealed records" (scheme other than 0), whoever they are addressed to:
        the gateway cannot tell which of them the caller can open. Page with
        ``{"cursor": previous["next_cursor"]}`` until ``has_more`` is false. An
        answer that does not say whether more pages follow, or says so without
        naming the next one, is a :class:`MalformedResponseError`: the first
        would end a scan early, the second would start it over.

        A record the caller published through this gateway is listed before a
        transaction carries it; such a row has ``tx_hash`` ``None``.
        """
        params: dict[str, str | int] = {}
        if input is not None:
            _filter_params(input, input.get("signer"), params)
            limit = input.get("limit")
            if limit is not None:
                params["limit"] = limit
            cursor = input.get("cursor")
            if cursor is not None:
                params["cursor"] = cursor
        reply = await request(self._config, "GET", "/records", params=params)
        root = reply.root()
        for row in reply.array(root, "data"):
            _check_record(reply, row)
        if not isinstance(root.get("has_more"), bool):
            raise reply.malformed()
        if root["has_more"] and not reply.string(root, "next_cursor"):
            raise reply.malformed()
        page = cast("RecordsListResponse", root)
        # A gateway that reports ``tip_block_height`` populates confirmation
        # data directly; otherwise derive it from the page rows so a
        # sealed-record sync has a tip to compute confirmation depth against.
        if not _is_number(page.get("tip_block_height")):
            page["tip_block_height"] = _derive_tip_block_height(page["data"])
        return page

    async def get(self, tx_hash: str) -> RecordResource:
        """Fetch a record by Cardano transaction hash.

        Returns the canonical JSON :class:`RecordResource` projection — the
        same shape every entry of :meth:`list` returns inside ``data[]``.

        404 (:class:`RecordNotFoundError`) on tx_hashes the indexer has not
        seen, OR on un-anchored rows when the caller is not their owner
        (oracle-safe indistinguishable response per the route's privacy
        invariant).
        """
        # Escaped as one path segment, so a value with a slash, a query or a
        # fragment in it cannot address another route.
        reply = await request(
            self._config, "GET", f"/records/{urllib.parse.quote(tx_hash, safe='')}"
        )
        return cast("RecordResource", reply.root())

    async def count(self, input: RecordsCountInput) -> RecordsCountResponse:
        """Return the exact count of records matching a filter.

        The counting counterpart to :meth:`list` — the paginated feed never
        carries a total, so a consumer that needs "how many records match this
        filter" (a public profile's proof count, an explorer facet) asks here.

        ``signer`` is REQUIRED (64 lowercase-hex characters): a count's cost is
        the cardinality of the matching set, and only a publisher key bounds it,
        so the gateway 422s a count without one. The remaining fields (``scheme``,
        ``sealed``, ``from_block`` / ``to_block``, ``from_time`` / ``to_time``)
        are optional narrowers on top of the signer scope, the same ones
        :meth:`list` takes.

        Returns ``{"object": "count", "count": <int>, "url": <str>}``.
        """
        signer = input["signer"]
        if not _SIGNER_HEX_RE.match(signer):
            raise ValueError(
                "records.count requires `signer` to be 64 lowercase-hex characters "
                "(a count is always scoped to one publisher's records)"
            )
        params: dict[str, str | int] = {}
        _filter_params(input, signer, params)
        reply = await request(self._config, "GET", "/records/count", params=params)
        root = reply.root()
        reply.count(root, "count")
        return cast("RecordsCountResponse", root)


__all__ = ["RecordsNamespace"]

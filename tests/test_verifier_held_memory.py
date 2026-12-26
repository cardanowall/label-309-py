"""What a run keeps of content it has read: nothing. Every piece of a body is
newly allocated here, so a piece that anything still refers to stays in
memory, and the most that was ever allocated at one time tells how many did.
"""

from __future__ import annotations

import asyncio
import hashlib
import tracemalloc
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import TypeVar

from cardanowall.fetch import (
    EgressAnswer,
    EgressRequest,
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifyLimits,
    wrap_fetch_outbound,
)
from cardanowall.verifier import (
    VerifyItemEntry,
    VerifyReport,
    VerifyResolvedInput,
    verify_resolved,
)

from ._local_server import Exchange, start_server
from ._records import AR_TXID, carry

_T = TypeVar("_T")

MIB = 1024 * 1024
PIECE_BYTES = 64 * 1024
BODY_BYTES = 64 * MIB
PIECES = BODY_BYTES // PIECE_BYTES
# Far below the 64 MiB of the body.
KEPT_AT_MOST = 8 * MIB


def peak_of(run: Callable[[], Awaitable[_T]]) -> tuple[_T, int]:
    """What ``run`` returns, and the most memory that was allocated at one
    time while it ran."""

    async def main() -> tuple[_T, int]:
        tracemalloc.start()
        try:
            result = await run()
            return result, tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    return asyncio.run(main())


def test_a_body_is_not_held_by_the_egress_that_reads_and_counts_it() -> None:
    async def body() -> AsyncIterator[bytes]:
        for index in range(PIECES):
            yield bytes([index % 251]) * PIECE_BYTES

    async def transport(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return FetchOutboundResult(status=200, body=body())

    async def count(answer: EgressAnswer) -> int:
        read = 0
        async for piece in answer.body:
            read += len(piece)
        return read

    egress = wrap_fetch_outbound(transport, [], limits=VerifyLimits(max_fetch_bytes=BODY_BYTES))
    read, peak = peak_of(
        lambda: egress(
            "https://gateway.example/content", EgressRequest(method="GET", purpose="arweave"), count
        )
    )
    assert read == BODY_BYTES
    assert peak < KEPT_AT_MOST


def test_a_body_is_not_held_on_its_way_from_a_server_into_the_digests() -> None:
    piece = b"\x61" * PIECE_BYTES
    digest = hashlib.sha256()
    for _ in range(PIECES):
        digest.update(piece)
    record = carry(
        {"items": [{"hashes": {"sha2-256": digest.digest()}, "uris": [f"ar://{AR_TXID}"]}]}
    )

    # The server writes as fast as the client reads and no faster, so what it
    # has not sent yet does not pile up in this process either.
    async def handler(exchange: Exchange) -> None:
        await exchange.head(200, {"content-type": "application/octet-stream"})
        for _ in range(PIECES):
            await exchange.write(piece)
        exchange.finished = True

    async def run() -> VerifyReport:
        server = await start_server(handler)
        try:
            return await verify_resolved(
                VerifyResolvedInput(
                    tx_hash=record.tx_hash,
                    metadata_cbor=record.metadata_cbor,
                    confirmation_depth=50,
                    block_time=1700000000,
                    arweave_gateway_chain=[server.url],
                    limits=VerifyLimits(max_fetch_bytes=BODY_BYTES),
                )
            )
        finally:
            await server.close()

    report, peak = peak_of(run)
    assert report.verdict == "valid"
    assert report.items == (VerifyItemEntry(content_check="checked"),)
    assert [(call.status, call.bytes) for call in report.audit_trail] == [(200, BODY_BYTES)]
    assert peak < KEPT_AT_MOST

"""Every run ends within its limits, whatever the servers do. Most of these
tests use the default transport against a local server that never answers,
answers a byte at a time, or never finishes a body. Where a limit must pass at
an exact moment, or must not pass at all, the clock is in the hands of the
test instead."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, TypeVar

import pytest

from cardanowall._crypto.hash import sha256
from cardanowall._crypto.sealed_poe import Argon2idParams, passphrase_sealed_poe_seal
from cardanowall.verifier import (
    DecryptionOutcome,
    DecryptionPassphrase,
    FetchOutboundOptions,
    FetchOutboundResult,
    ResolvedTx,
    VerifyItemEntry,
    VerifyLimits,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxInput,
    resolve_cardano_tx,
    verify_resolved,
    verify_tx,
)

from ._clock import Clock
from ._local_server import (
    PATIENCE_S,
    Handler,
    LocalServer,
    break_off_after,
    drip,
    endless_bytes,
    silent,
    start_server,
)
from ._records import (
    AR_TXID,
    ARWEAVE,
    carry,
    codes_at,
    koios,
    network,
    passphrase_enc,
    raw_cid,
    utf8,
)

_T = TypeVar("_T")

CARRIED = carry({"items": [{"hashes": {"sha2-256": sha256(b"")}, "uris": [f"ar://{AR_TXID}"]}]})
STATED: dict[str, Any] = {
    "tx_hash": CARRIED.tx_hash,
    "metadata_cbor": CARRIED.metadata_cbor,
    "confirmation_depth": 50,
    "block_time": 1700000000,
}


def against(handlers: list[Handler], run: Callable[[list[LocalServer]], Awaitable[_T]]) -> _T:
    """What ``run`` makes of servers that answer with ``handlers``. It must
    end (a run without limits would take forever, and a busy machine is given
    its time), and leave no task and no thread behind."""

    async def main() -> _T:
        threads = threading.active_count()
        servers = [await start_server(handler) for handler in handlers]
        try:
            started = time.monotonic()
            result = await run(servers)
            assert time.monotonic() - started < PATIENCE_S
            return result
        finally:
            for server in servers:
                await server.close()
            assert asyncio.all_tasks() == {asyncio.current_task()}
            assert threading.active_count() == threads

    return asyncio.run(main())


def codes(report: VerifyReport) -> list[str]:
    return [issue.code for issue in report.issues]


# -- an explorer that misbehaves ---------------------------------------------------


def test_an_explorer_that_never_answers_leaves_the_run_unverifiable_at_its_limit() -> None:
    report = against(
        [silent],
        lambda servers: verify_tx(
            VerifyTxInput(
                tx_hash=CARRIED.tx_hash,
                cardano_gateway_chain=[servers[0].url],
                limits=VerifyLimits(explorer_timeout_ms=150),
            )
        ),
    )
    assert report.verdict == "unverifiable"
    assert codes(report) == ["PROVIDER_UNAVAILABLE"]
    assert [(call.status, call.purpose) for call in report.audit_trail] == [(None, "cardano")]


def test_an_explorer_that_answers_a_byte_at_a_time_is_in_time_with_each_byte_and_not_at_all() -> (
    None
):
    # No single byte is late: only the whole answer has a limit that can pass.
    report = against(
        [drip(pieces=10_000, piece_bytes=1, every_ms=20)],
        lambda servers: verify_tx(
            VerifyTxInput(
                tx_hash=CARRIED.tx_hash,
                cardano_gateway_chain=[servers[0].url],
                limits=VerifyLimits(explorer_timeout_ms=200),
            )
        ),
    )
    assert report.verdict == "unverifiable"
    assert codes(report) == ["PROVIDER_UNAVAILABLE"]


def test_a_second_explorer_is_asked_after_the_first_ran_out_of_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock(monkeypatch)
    first = "https://first.example"
    second = "https://second.example"
    good = network(koios(CARRIED, base=second))

    async def stalling() -> AsyncIterator[bytes]:
        # The time of this explorer is up when its first byte arrives, and it
        # sends nothing more.
        clock.advance(1001)
        yield b"["
        await asyncio.Event().wait()

    async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        if url.startswith(first):
            return FetchOutboundResult(status=200, body=stalling())
        return await good.transport(url, options)

    outcome = asyncio.run(
        resolve_cardano_tx(
            tx_hash=CARRIED.tx_hash,
            cardano_gateway_chain=[first, second],
            limits=VerifyLimits(explorer_timeout_ms=1000),
            fetch_outbound=transport,
        )
    )
    assert isinstance(outcome, ResolvedTx)
    assert outcome.confirmation_depth == 50
    assert [source.url for source in outcome.sources] == [second]


def test_the_whole_run_has_a_deadline_of_its_own_whatever_the_single_limits_allow() -> None:
    report = against(
        [silent, silent, silent],
        lambda servers: verify_tx(
            VerifyTxInput(
                tx_hash=CARRIED.tx_hash,
                cardano_gateway_chain=[server.url for server in servers],
                limits=VerifyLimits(explorer_timeout_ms=60_000, run_timeout_ms=200),
            )
        ),
    )
    assert report.verdict == "unverifiable"
    assert codes(report) == ["PROVIDER_UNAVAILABLE"]
    # The deadline ends the run: the explorers after the first are not asked.
    assert len(report.audit_trail) == 1


# -- a content gateway that misbehaves ---------------------------------------------


def resolved(servers: list[LocalServer], **limits: int) -> Awaitable[VerifyReport]:
    return verify_resolved(
        VerifyResolvedInput(
            **STATED,
            arweave_gateway_chain=[servers[0].url],
            limits=VerifyLimits(**limits),
        )
    )


def test_a_gateway_that_never_answers_fails_the_source_once_its_limits_have_passed() -> None:
    report = against(
        [silent], lambda servers: resolved(servers, connect_timeout_ms=100, idle_timeout_ms=100)
    )
    assert report.verdict == "unverifiable"
    assert codes(report) == ["CONTENT_UNAVAILABLE", "URI_FETCH_FAILED"]


def test_a_gateway_that_stops_in_the_middle_of_a_body_fails_the_source_at_the_idle_limit() -> None:
    report = against(
        [drip(pieces=3, piece_bytes=16, every_ms=5, finish=False)],
        lambda servers: resolved(servers, idle_timeout_ms=150),
    )
    assert report.verdict == "unverifiable"
    assert codes(report) == ["CONTENT_UNAVAILABLE", "URI_FETCH_FAILED"]


def test_a_body_that_never_finishes_ends_the_claim_on_the_deadline_of_the_run() -> None:
    report = against([endless_bytes(10)], lambda servers: resolved(servers, run_timeout_ms=200))
    assert report.verdict == "unverifiable"
    assert codes(report) == ["CONTENT_FETCH_LIMIT_EXCEEDED"]


def test_a_large_download_that_is_slow_but_steady_succeeds_though_it_outlasts_every_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock(monkeypatch)
    pieces = 40
    piece = b"\x5a" * (64 * 1024)
    large = carry(
        {"items": [{"hashes": {"sha2-256": sha256(piece * pieces)}, "uris": [f"ar://{AR_TXID}"]}]}
    )

    async def steady() -> AsyncIterator[bytes]:
        for _ in range(pieces):
            clock.advance(900)
            # A limit that had passed would take effect here.
            await asyncio.sleep(0)
            yield piece

    async def transport(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return FetchOutboundResult(status=200, body=steady())

    report = asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=large.tx_hash,
                metadata_cbor=large.metadata_cbor,
                confirmation_depth=50,
                block_time=1700000000,
                arweave_gateway_chain=[ARWEAVE],
                limits=VerifyLimits(connect_timeout_ms=1000, idle_timeout_ms=1000),
                fetch_outbound=transport,
            )
        )
    )
    # Thirty-six seconds in all, while no limit of the call is above two: the
    # limits bound a silence, not the length of a download.
    assert report.verdict == "valid"
    assert report.items == (VerifyItemEntry(content_check="checked"),)


# -- a gateway that keeps breaking off ---------------------------------------------


def test_every_broken_download_is_counted_until_the_byte_limit_of_the_run_stops_the_run() -> None:
    many = carry(
        {
            "items": [
                {
                    "hashes": {"sha2-256": sha256(b"")},
                    "uris": [f"ar://{letter * 43}" for letter in "CDEFG"],
                }
            ]
        }
    )
    asked: list[list[str]] = []

    async def run(servers: list[LocalServer]) -> VerifyReport:
        asked.append(servers[0].requests)
        return await verify_resolved(
            VerifyResolvedInput(
                tx_hash=many.tx_hash,
                metadata_cbor=many.metadata_cbor,
                confirmation_depth=50,
                block_time=1700000000,
                arweave_gateway_chain=[servers[0].url],
                limits=VerifyLimits(max_fetch_bytes=2000, max_total_fetch_bytes=2500),
            )
        )

    # Each answer announces 1500 bytes, sends 1000 and drops the connection.
    report = against([break_off_after(1000, 1500)], run)
    # Two downloads of 1000 bytes leave 500, which the third answer crosses
    # with its 501st byte.
    # Uncounted, all five addresses would have been asked.
    assert len(asked[0]) == 3
    assert [(call.status, call.bytes) for call in report.audit_trail] == [
        (None, 1000),
        (None, 1000),
        (None, 501),
    ]
    assert report.verdict == "unverifiable"
    assert report.items == (VerifyItemEntry(content_check="not_checked"),)
    assert codes_at(report) == [
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0",
        "URI_FETCH_FAILED warning items.0.uris.0",
        "URI_FETCH_FAILED warning items.0.uris.1",
    ]


# -- key derivations and the time of the run ---------------------------------------

PLAINTEXT = utf8("sealed to a passphrase")
HASHES = {"sha2-256": sha256(PLAINTEXT)}
ON_THE_LIMIT = VerifyItemEntry(
    content_check="not_checked",
    decryption=DecryptionOutcome(decrypted=False, code="CONTENT_FETCH_LIMIT_EXCEEDED"),
)


@pytest.fixture(scope="module")
def sealed() -> Any:
    return passphrase_sealed_poe_seal(
        plaintext=PLAINTEXT,
        hashes=HASHES,
        passphrase="the passphrase",
        params=Argon2idParams(m=65536, t=3, p=1),
    )


# One derivation takes a good part of a second on a busy machine: the outcome,
# not a stopwatch, shows that no second one began.
def test_a_record_that_asks_for_many_key_derivations_gets_none_after_the_time_is_up(
    sealed: Any,
) -> None:
    items = 6
    record = carry({"items": [{"hashes": HASHES, "enc": passphrase_enc(sealed.envelope)}] * items})
    # The right passphrase comes last: a run without a limit would derive
    # three keys for each of the six items and open them all.
    report = asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=record.tx_hash,
                metadata_cbor=record.metadata_cbor,
                confirmation_depth=50,
                block_time=1700000000,
                decryption=[
                    DecryptionPassphrase(passphrase="wrong"),
                    DecryptionPassphrase(passphrase="wrong too"),
                    DecryptionPassphrase(passphrase="the passphrase"),
                ],
                ciphertext_bytes=dict.fromkeys(range(items), sealed.ciphertext),
                limits=VerifyLimits(run_timeout_ms=20),
            )
        )
    )
    assert report.verdict == "unverifiable"
    assert report.items == (ON_THE_LIMIT,) * items
    assert codes_at(report) == [
        f"CONTENT_FETCH_LIMIT_EXCEEDED error items.{index}" for index in range(items)
    ]


def test_no_key_is_derived_when_the_time_is_up_at_the_moment_a_ciphertext_has_arrived(
    sealed: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The first address is one this run declines: it has no IPFS gateway.
    record = carry(
        {
            "items": [
                {
                    "hashes": HASHES,
                    "uris": [f"ipfs://{raw_cid(sealed.ciphertext)}", f"ar://{AR_TXID}"],
                    "enc": passphrase_enc(sealed.envelope),
                }
            ]
        }
    )

    clock = Clock(monkeypatch)

    async def body() -> AsyncIterator[bytes]:
        yield sealed.ciphertext
        clock.advance(60_000)

    async def transport(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return FetchOutboundResult(status=200, body=body())

    opened: list[int] = []
    report = asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=record.tx_hash,
                metadata_cbor=record.metadata_cbor,
                confirmation_depth=50,
                block_time=1700000000,
                arweave_gateway_chain=[ARWEAVE],
                decryption=[DecryptionPassphrase(passphrase="the passphrase")],
                limits=VerifyLimits(run_timeout_ms=30_000),
                on_plaintext=lambda index, _plaintext: opened.append(index),
                fetch_outbound=transport,
            )
        )
    )

    # The ciphertext arrived whole, and the right passphrase was not used.
    assert [(call.status, call.bytes) for call in report.audit_trail] == [
        (200, len(sealed.ciphertext))
    ]
    assert opened == []
    assert report.verdict == "unverifiable"
    assert report.items == (ON_THE_LIMIT,)
    # The address that was passed over is still reported.
    assert codes_at(report) == [
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0",
        "URI_TARGET_FORBIDDEN error items.0.uris.0",
    ]


# -- the caller gives up -----------------------------------------------------------


def test_a_run_against_a_silent_server_that_is_cancelled_ends_as_cancelled() -> None:
    async def run(servers: list[LocalServer]) -> None:
        task = asyncio.ensure_future(
            verify_tx(
                VerifyTxInput(tx_hash=CARRIED.tx_hash, cardano_gateway_chain=[servers[0].url])
            )
        )
        await servers[0].received()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The connection of the request was closed with the run.
        assert await servers[0].went_away()

    against([silent], run)

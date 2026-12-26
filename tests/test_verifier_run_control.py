"""Stopping a run and following it: a cancelled run ends as cancelled and
never with a report, the progress callback hears of every piece of content
the run reads, and neither changes what a run reports."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from cardanowall._crypto.hash import sha256
from cardanowall._crypto.kem import x25519_public_key
from cardanowall._crypto.merkle_leaves_list import encode_leaves_list
from cardanowall._crypto.merkle_sha2_256 import merkle_sha2_256_root
from cardanowall._crypto.sealed_poe import (
    Argon2idParams,
    ecies_sealed_poe_wrap,
    passphrase_sealed_poe_seal,
)
from cardanowall.verifier import (
    DecryptionPassphrase,
    DecryptionRecipient,
    FetchOutbound,
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifyProgress,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxInput,
    resolve_cardano_tx,
    verify_report_to_dict,
    verify_resolved,
    verify_tx,
)

from ._cancelled import cancelled
from ._records import (
    AR_TXID,
    AR_TXID_2,
    ARWEAVE,
    Carried,
    answer,
    carry,
    koios,
    network,
    passphrase_enc,
    seed,
    slots_enc,
    utf8,
)

CONTENT = utf8("0123456789")
HASHES = {"sha2-256": sha256(CONTENT)}
AR_URL = f"{ARWEAVE}/{AR_TXID}"
ITEM = carry({"items": [{"hashes": HASHES, "uris": [f"ar://{AR_TXID}"]}]})

RECIPIENT = seed(71)


def sealed_item(text: str) -> tuple[dict[str, Any], bytes]:
    plaintext = utf8(text)
    hashes = {"sha2-256": sha256(plaintext)}
    sealed = ecies_sealed_poe_wrap(
        plaintext=plaintext,
        hashes=hashes,
        recipient_public_keys=[x25519_public_key(RECIPIENT)],
        kem="x25519",
    )
    return {"hashes": hashes, "enc": slots_enc(sealed.envelope)}, sealed.ciphertext


class InPieces:
    """A body that arrives in pieces of ``size`` bytes. ``between_pieces``
    runs before each piece after the first, ``break_after`` pieces in the body
    fails."""

    def __init__(
        self,
        data: bytes,
        size: int,
        *,
        break_after: int | None = None,
        between_pieces: Callable[[], object] | None = None,
    ) -> None:
        self._data = data
        self._size = size
        self._break_after = break_after
        self._between_pieces = between_pieces
        self._sent = 0
        self.closed = False

    def __aiter__(self) -> InPieces:
        return self

    async def __anext__(self) -> bytes:
        if self._sent > 0 and self._between_pieces is not None:
            self._between_pieces()
        # A transport hears of a cancel where it waits for the network.
        await asyncio.sleep(0)
        if self._sent == self._break_after:
            raise ConnectionResetError("the connection was reset")
        piece = self._data[self._sent * self._size : (self._sent + 1) * self._size]
        if len(piece) == 0:
            raise StopAsyncIteration
        self._sent += 1
        return piece

    async def aclose(self) -> None:
        self.closed = True


def served(body: InPieces, *, announce: int | None = None) -> FetchOutboundResult:
    return FetchOutboundResult(status=200, body=body, content_length=announce)


def resolved_input(
    carried: Carried, transport: FetchOutbound, **options: Any
) -> VerifyResolvedInput:
    members: dict[str, Any] = {
        "tx_hash": carried.tx_hash,
        "metadata_cbor": carried.metadata_cbor,
        "confirmation_depth": 50,
        "block_time": 1700000000,
        "arweave_gateway_chain": [ARWEAVE],
        "fetch_outbound": transport,
        **options,
    }
    return VerifyResolvedInput(**members)


def run(carried: Carried, transport: FetchOutbound, **options: Any) -> VerifyReport:
    return asyncio.run(verify_resolved(resolved_input(carried, transport, **options)))


# -- the progress callback ---------------------------------------------------------


def test_progress_hears_of_every_piece_of_a_content_body_with_the_announced_size() -> None:
    seen: list[VerifyProgress] = []

    async def transport(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return served(InPieces(CONTENT, 4), announce=10)

    report = run(ITEM, transport, on_progress=seen.append)
    assert report.verdict == "valid"
    assert seen == [
        VerifyProgress(claim="items", index=0, total=10, gateway=ARWEAVE, received=received)
        for received in (4, 8, 10)
    ]


def test_progress_starts_again_from_nothing_when_another_source_is_read() -> None:
    one = "https://one.example"
    two = "https://two.example"
    seen: list[tuple[str, int, int | None]] = []

    async def transport(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return served(InPieces(CONTENT, 4, break_after=2 if url.startswith(one) else None))

    report = run(
        ITEM,
        transport,
        arweave_gateway_chain=[one, two],
        on_progress=lambda progress: seen.append(
            (progress.gateway, progress.received, progress.total)
        ),
    )
    assert report.verdict == "valid"
    assert seen == [(one, 4, None), (one, 8, None), (two, 4, None), (two, 8, None), (two, 10, None)]


def test_progress_names_the_claim_the_bytes_belong_to() -> None:
    # An item, the ciphertext of a sealed one, a leaves list.
    recipient = seed(70)
    plaintext = utf8("sealed")
    sealed_hashes = {"sha2-256": sha256(plaintext)}
    sealed = ecies_sealed_poe_wrap(
        plaintext=plaintext,
        hashes=sealed_hashes,
        recipient_public_keys=[x25519_public_key(recipient)],
        kem="x25519",
    )
    leaves = [sha256(utf8("a")), sha256(utf8("b"))]
    root = merkle_sha2_256_root(leaves)
    leaves_txid = "L" * 43
    record = carry(
        {
            "items": [
                {"hashes": HASHES, "uris": [f"ar://{AR_TXID}"]},
                {
                    "hashes": sealed_hashes,
                    "uris": [f"ar://{AR_TXID_2}"],
                    "enc": slots_enc(sealed.envelope),
                },
            ],
            "merkle": [
                {
                    "alg": "rfc9162-sha256",
                    "root": root,
                    "leaf_count": len(leaves),
                    "uris": [f"ar://{leaves_txid}"],
                }
            ],
        }
    )
    bodies = {
        AR_URL: CONTENT,
        f"{ARWEAVE}/{AR_TXID_2}": sealed.ciphertext,
        f"{ARWEAVE}/{leaves_txid}": encode_leaves_list(leaves=leaves, root=root),
    }
    seen: list[str] = []

    async def transport(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return served(InPieces(bodies[url], 1 << 20))

    report = run(
        record,
        transport,
        decryption=[DecryptionRecipient(recipient_secret_key=recipient)],
        on_progress=lambda progress: seen.append(f"{progress.claim} {progress.index}"),
    )
    assert report.verdict == "valid"
    assert seen == ["items 0", "items 1", "merkle 0"]


def test_progress_hears_nothing_of_explorer_answers_redirects_and_supplied_bytes() -> None:
    leaves = [sha256(utf8("a"))]
    root = merkle_sha2_256_root(leaves)
    record = carry(
        {
            "items": [{"hashes": HASHES, "uris": [f"ar://{AR_TXID}"]}],
            "merkle": [{"alg": "rfc9162-sha256", "root": root, "leaf_count": 1}],
        }
    )
    sandbox = f"https://sandbox.arweave.net/{AR_TXID}"
    explorer = network(koios(record)).transport
    seen: list[VerifyProgress] = []

    async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        if url == AR_URL:
            return FetchOutboundResult(status=302, body=utf8("moved"), location=sandbox)
        if url == sandbox:
            return served(InPieces(CONTENT, 10))
        return await explorer(url, options)

    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                tx_hash=record.tx_hash,
                arweave_gateway_chain=[ARWEAVE],
                merkle_leaves={0: encode_leaves_list(leaves=leaves, root=root)},
                fetch_outbound=transport,
                on_progress=seen.append,
            )
        )
    )
    assert report.verdict == "valid"
    assert [entry.content_check for entry in report.merkle] == ["checked"]
    assert seen == [VerifyProgress(claim="items", index=0, received=10, gateway=ARWEAVE)]


def test_a_progress_callback_that_raises_ends_the_run_with_its_error_and_closes_the_body() -> None:
    error = RuntimeError("the window was closed")
    two = carry(
        {
            "items": [
                {"hashes": HASHES, "uris": [f"ar://{AR_TXID}"]},
                {"hashes": HASHES, "uris": [f"ar://{AR_TXID_2}"]},
            ]
        }
    )
    asked: list[str] = []
    bodies: list[InPieces] = []

    async def transport(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        asked.append(url)
        bodies.append(InPieces(CONTENT, 4))
        return served(bodies[-1])

    def fails(_progress: VerifyProgress) -> None:
        raise error

    with pytest.raises(RuntimeError) as raised:
        run(two, transport, on_progress=fails)
    assert raised.value is error
    assert bodies[0].closed
    # The run stopped: the second item was not asked for.
    assert asked == [AR_URL]


def test_the_progress_callback_leaves_the_report_as_it_is_without_it() -> None:
    async def transport(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return served(InPieces(CONTENT, 4), announce=10)

    def written(report: VerifyReport) -> dict[str, Any]:
        shown = verify_report_to_dict(report)
        # The time a call took is the one thing that differs between two runs.
        for row in shown["auditTrail"]:
            del row["durationMs"]
        return shown

    plain = run(ITEM, transport)
    followed = run(ITEM, transport, on_progress=lambda _progress: None)
    assert written(followed) == written(plain)


# -- a run that is cancelled -------------------------------------------------------


def test_a_cancel_between_two_pieces_of_a_body_closes_the_body_and_asks_nobody_else() -> None:
    asked: list[str] = []
    bodies: list[InPieces] = []

    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        async def transport(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
            asked.append(url)
            bodies.append(InPieces(CONTENT, 4, between_pieces=cancel))
            return served(bodies[-1])

        return verify_resolved(
            resolved_input(ITEM, transport, arweave_gateway_chain=[ARWEAVE, "https://two.example"])
        )

    cancelled(start)
    assert bodies[0].closed
    assert asked == [AR_URL]


@pytest.mark.parametrize("entry", ["verify_tx", "resolve_cardano_tx"])
def test_a_cancel_while_an_explorer_is_asked_ends_the_run_without_a_verdict(entry: str) -> None:
    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        async def transport(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
            # The answer is there all the same: the run must not make a
            # report of it.
            cancel()
            return answer(utf8("[]"))

        if entry == "verify_tx":
            return verify_tx(VerifyTxInput(tx_hash=ITEM.tx_hash, fetch_outbound=transport))
        return resolve_cardano_tx(tx_hash=ITEM.tx_hash, fetch_outbound=transport)

    cancelled(start)


def test_a_cancel_between_two_claims_ends_the_run_before_bytes_of_the_next_are_used() -> None:
    first_item, first_ciphertext = sealed_item("first")
    second_item, second_ciphertext = sealed_item("second")
    record = carry({"items": [first_item, second_item]})
    opened: list[int] = []

    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        def on_plaintext(index: int, _plaintext: bytes) -> None:
            opened.append(index)
            cancel()

        return verify_resolved(
            resolved_input(
                record,
                network().transport,
                decryption=[DecryptionRecipient(recipient_secret_key=RECIPIENT)],
                ciphertext_bytes={0: first_ciphertext, 1: second_ciphertext},
                on_plaintext=on_plaintext,
            )
        )

    cancelled(start)
    assert opened == [0]


def test_a_cancel_wins_over_the_error_of_a_callback_it_made_fail() -> None:
    item, ciphertext = sealed_item("first")

    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        async def on_plaintext(_index: int, _plaintext: bytes) -> None:
            cancel()
            raise OSError("the file was closed")

        return verify_resolved(
            resolved_input(
                carry({"items": [item]}),
                network().transport,
                decryption=[DecryptionRecipient(recipient_secret_key=RECIPIENT)],
                ciphertext_bytes={0: ciphertext},
                on_plaintext=on_plaintext,
            )
        )

    cancelled(start)


def test_a_cancel_from_the_last_callback_of_a_run_ends_it_without_a_report() -> None:
    # Nothing is awaited after the callback, so the report would be returned
    # before the cancel is delivered.
    item, ciphertext = sealed_item("only")

    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        return verify_resolved(
            resolved_input(
                carry({"items": [item]}),
                network().transport,
                decryption=[DecryptionRecipient(recipient_secret_key=RECIPIENT)],
                ciphertext_bytes={0: ciphertext},
                on_plaintext=lambda _index, _plaintext: cancel(),
            )
        )

    cancelled(start)


def test_a_cancel_while_a_key_is_derived_ends_the_run_and_leaves_no_thread_behind() -> None:
    plaintext = utf8("under a passphrase")
    hashes = {"sha2-256": sha256(plaintext)}
    sealed = passphrase_sealed_poe_seal(
        plaintext=plaintext,
        passphrase="correct horse",
        hashes=hashes,
        params=Argon2idParams(m=65536, t=3, p=1),
    )
    record = carry({"items": [{"hashes": hashes, "enc": passphrase_enc(sealed.envelope)}]})
    opened: list[int] = []

    async def main() -> None:
        threads = threading.active_count()
        task = asyncio.ensure_future(
            verify_resolved(
                resolved_input(
                    record,
                    network().transport,
                    decryption=[DecryptionPassphrase(passphrase="correct horse")],
                    ciphertext_bytes={0: sealed.ciphertext},
                    on_plaintext=lambda index, _plaintext: opened.append(index),
                )
            )
        )
        # The derivation runs beside the event loop, which stays free.
        while threading.active_count() == threads:
            await asyncio.sleep(0.001)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # The derivation that was running has ended with the run, and its key
        # opened nothing.
        assert threading.active_count() == threads
        assert asyncio.all_tasks() == {asyncio.current_task()}
        assert opened == []

    asyncio.run(main())


def test_a_cancel_the_caller_took_back_before_the_run_does_not_end_the_run() -> None:
    async def main() -> VerifyReport:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        try:
            await asyncio.sleep(0)
        except asyncio.CancelledError:
            task.uncancel()
        return await verify_resolved(resolved_input(ITEM, network().transport, fetch_content=False))

    assert asyncio.run(main()).verdict == "valid"

"""``download_content`` beyond the shared vectors: what only this language
can show (the arguments it refuses, callbacks that are plain or ``async``, a
target that blocks, a body that goes silent, a call that is given up), one
download over a real connection into a real file, and one of more bytes than
may be held."""

from __future__ import annotations

import asyncio
import threading
import tracemalloc
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from cardanowall._crypto.hash import blake2b_256, sha256
from cardanowall.verifier import (
    ARWEAVE_GATEWAY_DEFAULTS,
    DownloadProgress,
    DownloadResult,
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifierInputError,
    VerifyLimits,
    download_content,
)

from ._cancelled import cancelled
from ._download import MemoryTarget
from ._local_server import PATIENCE_S, Exchange, start_server
from ._records import AR_TXID, utf8
from ._streamed import MIB, PIECE_BYTES, Streamed, sha256_of_streamed

CONTENT = utf8("alpha beta gamma delta")
GATEWAY = "https://gw.example"
URI = f"ar://{AR_TXID}"
AT_GATEWAY = f"{GATEWAY}/{AR_TXID}"

Answer = Callable[[], FetchOutboundResult]


def hashes_of(data: bytes) -> dict[str, bytes]:
    return {"sha2-256": sha256(data), "blake2b-256": blake2b_256(data)}


class Gateway:
    """A gateway whose answers are given one per request, in order. A request
    beyond the last answer finds no connection."""

    def __init__(self, *answers: Answer) -> None:
        self._answers = answers
        #: Every request: its address, and its range when it asked for one.
        self.asked: list[str] = []

    async def transport(self, url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        requested = (options.headers or {}).get("range")
        made = len(self.asked)
        self.asked.append(url if requested is None else f"{url} {requested}")
        if made >= len(self._answers):
            raise ConnectionError("no connection")
        return self._answers[made]()


def whole() -> FetchOutboundResult:
    return FetchOutboundResult(status=200, body=CONTENT)


def the_rest_from(start: int) -> Answer:
    return lambda: FetchOutboundResult(
        status=206,
        content_range=f"bytes {start}-{len(CONTENT) - 1}/{len(CONTENT)}",
        body=CONTENT[start:],
    )


async def in_pieces(*pieces: bytes, then: Exception | None = None) -> AsyncIterator[bytes]:
    """A body that arrives in ``pieces`` and then ends, or fails with ``then``."""
    for piece in pieces:
        yield piece
    if then is not None:
        raise then


def call(gateway: Gateway, **options: Any) -> Awaitable[DownloadResult]:
    """A download of ``CONTENT`` from one gateway into memory, with whatever
    ``options`` say otherwise."""
    given: dict[str, Any] = {
        "uris": [URI],
        "arweave_gateway_chain": [GATEWAY],
        "target": MemoryTarget(),
        "fetch_outbound": gateway.transport,
    }
    if "judge" not in options:
        given["hashes"] = hashes_of(CONTENT)
    return download_content(**{**given, **options})


class WithoutRead:
    def write(self, piece: bytes, position: int) -> None:
        raise AssertionError("not reached")

    def truncate(self, length: int) -> None:
        raise AssertionError("not reached")


@pytest.mark.parametrize(
    ("field", "wrong"),
    [
        ("uris", {"uris": "ar://x"}),
        ("uris", {"uris": [URI, 7]}),
        ("hashes", {"hashes": None}),
        ("hashes", {"hashes": hashes_of(CONTENT), "judge": lambda content, length: True}),
        ("hashes", {"hashes": "abc"}),
        ("hashes.blake2b-256", {"hashes": {"blake2b-256": "ab" * 32}}),
        ("judge", {"judge": "yes"}),
        ("target.write", {"target": object()}),
        ("target.read", {"target": WithoutRead()}),
        ("resume_from", {"resume_from": -1}),
        ("resume_from", {"resume_from": 1.5}),
        ("resume_from", {"resume_from": True}),
        ("resume_from", {"resume_from": 11, "limits": VerifyLimits(max_fetch_bytes=10)}),
        ("arweave_gateway_chain[0]", {"arweave_gateway_chain": ["gw.example"]}),
        ("ipfs_gateway_chain", {"ipfs_gateway_chain": "https://ipfs.example"}),
        ("deny_hosts", {"deny_hosts": "localhost"}),
        ("limits.max_fetch_bytes", {"limits": VerifyLimits(max_fetch_bytes=0)}),
        ("on_progress", {"on_progress": "log"}),
        ("fetch_outbound", {"fetch_outbound": "fetch"}),
    ],
)
def test_refuses_an_argument_before_anything_else_happens(
    field: str, wrong: dict[str, Any]
) -> None:
    async def main() -> None:
        gateway = Gateway(whole)
        held = MemoryTarget(b"what the target held")
        with pytest.raises(VerifierInputError) as refused:
            await call(gateway, **{"target": held, **wrong})
        assert refused.value.field == field
        assert gateway.asked == []
        assert bytes(held.held) == b"what the target held"

    asyncio.run(main())


def test_asks_the_gateways_the_verifier_asks_when_none_are_named() -> None:
    async def main() -> None:
        gateway = Gateway(whole)
        result = await download_content(
            uris=[URI],
            hashes=hashes_of(CONTENT),
            target=MemoryTarget(),
            fetch_outbound=gateway.transport,
        )
        assert result.outcome == "complete"
        assert gateway.asked == [f"{ARWEAVE_GATEWAY_DEFAULTS[0]}/{AR_TXID}"]

    asyncio.run(main())


def test_continues_a_body_that_goes_silent_as_one_that_broke_off() -> None:
    async def silence() -> AsyncIterator[bytes]:
        yield CONTENT[:6]
        await asyncio.Event().wait()

    async def main() -> None:
        gateway = Gateway(lambda: FetchOutboundResult(status=200, body=silence()), the_rest_from(6))
        target = MemoryTarget()
        result = await call(gateway, target=target, limits=VerifyLimits(idle_timeout_ms=40))
        assert result.outcome == "complete"
        assert gateway.asked == [AT_GATEWAY, f"{AT_GATEWAY} bytes=6-"]
        assert bytes(target.held) == CONTENT

    asyncio.run(main())


def test_ends_with_what_the_progress_callback_raises_and_asks_nothing_further() -> None:
    class Broken(Exception):
        pass

    async def main() -> None:
        gateway = Gateway(
            lambda: FetchOutboundResult(
                status=200, body=in_pieces(CONTENT[:6], CONTENT[6:11], CONTENT[11:])
            )
        )
        target = MemoryTarget()
        broken = Broken("the progress bar is gone")
        told: list[DownloadProgress] = []

        def on_progress(step: DownloadProgress) -> None:
            told.append(step)
            if len(told) == 2:
                raise broken

        with pytest.raises(Broken) as raised:
            await call(
                gateway,
                target=target,
                arweave_gateway_chain=[GATEWAY, "https://other.example"],
                on_progress=on_progress,
            )
        assert raised.value is broken
        assert gateway.asked == [AT_GATEWAY]
        # The piece the callback was told about is in the target.
        assert told[-1].received == 11
        assert bytes(target.held) == CONTENT[:11]

    asyncio.run(main())


def test_leaves_no_task_and_no_thread_behind() -> None:
    async def main() -> None:
        threads = threading.active_count()
        result = await call(Gateway(whole))
        assert result.outcome == "complete"
        assert asyncio.all_tasks() == {asyncio.current_task()}
        assert threading.active_count() == threads

    asyncio.run(main())


def test_refuses_a_judge_that_answers_neither_yes_nor_no() -> None:
    async def main() -> None:
        with pytest.raises(VerifierInputError) as refused:
            await call(Gateway(whole), judge=lambda content, length: "fine")
        assert refused.value.field == "judge"

    asyncio.run(main())


def test_a_judge_reads_the_content_piece_by_piece_and_is_told_its_length() -> None:
    seen: list[tuple[bytes, int]] = []

    async def judge(content: AsyncIterator[bytes], length: int) -> bool:
        seen.append((b"".join([piece async for piece in content]), length))
        return True

    async def main() -> None:
        result = await call(Gateway(whole), judge=judge)
        assert result.outcome == "complete"
        assert seen == [(CONTENT, 22)]

    asyncio.run(main())


def test_a_judge_may_answer_at_once() -> None:
    async def main() -> None:
        accepted = await call(Gateway(whole), judge=lambda content, length: length == 22)
        assert accepted.outcome == "complete"
        refused = await call(Gateway(whole), judge=lambda content, length: length == 23)
        assert (refused.outcome, [failure.reason for failure in refused.failures]) == (
            "unavailable",
            ["refused"],
        )

    asyncio.run(main())


def test_reports_a_target_that_does_not_hand_back_what_was_written_to_it() -> None:
    class Forgetful(MemoryTarget):
        def read(self, position: int, length: int) -> bytes:
            return b""

    async def judge(content: AsyncIterator[bytes], length: int) -> bool:
        async for _ in content:
            pass
        return True

    async def main() -> None:
        with pytest.raises(VerifierInputError) as refused:
            await call(Gateway(whole), target=Forgetful(), judge=judge)
        assert refused.value.field == "target"

    asyncio.run(main())


def test_has_no_outcome_when_it_is_given_up_while_the_judge_decides() -> None:
    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        def judge(content: AsyncIterator[bytes], length: int) -> bool:
            cancel()
            return True

        return call(Gateway(whole), judge=judge)

    cancelled(start)


def test_ends_as_given_up_when_that_made_the_judge_fail() -> None:
    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        async def judge(content: AsyncIterator[bytes], length: int) -> bool:
            cancel()
            raise RuntimeError("the judge was interrupted")

        return call(Gateway(whole), judge=judge)

    cancelled(start)


def test_a_target_that_blocks_does_not_hold_up_the_other_tasks_of_the_caller() -> None:
    async def main() -> None:
        loop = asyncio.get_running_loop()
        answered = threading.Event()

        class Blocking(MemoryTarget):
            def write(self, piece: bytes, position: int) -> None:
                # The event loop answers while the write waits. It could not
                # if the write ran where the download runs.
                loop.call_soon_threadsafe(answered.set)
                assert answered.wait(PATIENCE_S), "the event loop stood still during the write"
                super().write(piece, position)

        target = Blocking()
        result = await call(Gateway(whole), target=target)
        assert result.outcome == "complete"
        assert bytes(target.held) == CONTENT

    asyncio.run(main())


def test_a_call_that_is_given_up_ends_when_the_write_it_was_in_has_ended() -> None:
    async def main() -> None:
        threads = threading.active_count()
        started = threading.Event()
        finish = threading.Event()

        class Slow(MemoryTarget):
            def write(self, piece: bytes, position: int) -> None:
                started.set()
                assert finish.wait(PATIENCE_S)
                super().write(piece, position)

        target = Slow()
        task = asyncio.ensure_future(call(Gateway(whole), target=target))
        deadline = asyncio.get_running_loop().time() + PATIENCE_S
        while not started.is_set():
            assert asyncio.get_running_loop().time() < deadline, "the write did not start"
            await asyncio.sleep(0.001)
        task.cancel()
        # The write goes on in its thread: the call waits for it, so that the
        # caller can take the target back once the call has ended.
        for _ in range(10):
            await asyncio.sleep(0)
        assert not task.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert bytes(target.held) == CONTENT
        assert threading.active_count() == threads

    asyncio.run(main())


def test_reads_back_the_bytes_of_an_earlier_call_in_pieces_and_hashes_them() -> None:
    earlier = bytes(range(256)) * (10 * 1024) + b"and a little more"
    content = earlier + b", then the rest"

    class Recalled(MemoryTarget):
        """Hands out a part of what it is asked for, as a file may."""

        def __init__(self, initial: bytes) -> None:
            super().__init__(initial)
            self.asked: list[int] = []

        def read(self, position: int, length: int) -> bytes:
            self.asked.append(length)
            return super().read(position, min(length, 300_000))

    async def main() -> None:
        gateway = Gateway(
            lambda: FetchOutboundResult(
                status=206,
                content_range=f"bytes {len(earlier)}-{len(content) - 1}/{len(content)}",
                body=content[len(earlier) :],
            )
        )
        target = Recalled(earlier + b"what a later write of the earlier call left")
        result = await call(
            gateway, target=target, hashes=hashes_of(content), resume_from=len(earlier)
        )
        assert result.outcome == "complete"
        assert gateway.asked == [f"{AT_GATEWAY} bytes={len(earlier)}-"]
        assert bytes(target.held) == content
        assert max(target.asked) <= MIB

    asyncio.run(main())


def test_records_every_request_also_the_one_it_refused_to_make() -> None:
    async def main() -> None:
        gateway = Gateway(
            lambda: FetchOutboundResult(
                status=200,
                body=in_pieces(CONTENT[:6], then=ConnectionError("the connection was lost")),
            ),
            the_rest_from(6),
        )
        result = await call(
            gateway,
            arweave_gateway_chain=["https://denied.example", GATEWAY],
            deny_hosts=["denied.example"],
        )
        assert result.outcome == "complete"
        assert [(row.url, row.status, row.bytes, row.purpose) for row in result.audit_trail] == [
            (f"https://denied.example/{AR_TXID}", None, 0, "arweave"),
            (AT_GATEWAY, None, 6, "arweave"),
            (AT_GATEWAY, 206, 16, "arweave"),
        ]

    asyncio.run(main())


# -- a real connection and a real file ---------------------------------------------

# 300 000 bytes with no period a wrong offset could hide in.
FILE_CONTENT = bytes((i * 31 + (i >> 8)) & 0xFF for i in range(300_000))


class FileTarget:
    """A file as a target: plain calls that block."""

    def __init__(self, path: Path) -> None:
        self._file = open(path, "w+b", buffering=0)

    def write(self, piece: bytes, position: int) -> None:
        self._file.seek(position)
        # A write may take a part of the piece: the rest is given again.
        rest = memoryview(piece)
        while len(rest) > 0:
            rest = rest[self._file.write(rest) :]

    def truncate(self, length: int) -> None:
        self._file.truncate(length)

    def read(self, position: int, length: int) -> bytes:
        self._file.seek(position)
        return self._file.read(length)

    def close(self) -> None:
        self._file.close()


class FlakyGateway:
    """A gateway that drops the connection in the middle of its first answer
    and serves ranges afterwards, unless ``ranges_fail`` says otherwise."""

    def __init__(self) -> None:
        self.ranges_fail = False
        #: The Range and Accept-Encoding headers of every request.
        self.asked: list[tuple[str | None, str | None]] = []

    async def answer(self, exchange: Exchange) -> None:
        requested = exchange.headers.get("range")
        self.asked.append((requested, exchange.headers.get("accept-encoding")))
        if requested is None:
            await exchange.head(200, {"content-length": str(len(FILE_CONTENT))})
            await exchange.write(FILE_CONTENT[:100_000])
            return
        if self.ranges_fail:
            await exchange.answer(b"", 503)
            return
        start = int(requested.removeprefix("bytes=").removesuffix("-"))
        last = len(FILE_CONTENT) - 1
        await exchange.answer(
            FILE_CONTENT[start:], 206, {"content-range": f"bytes {start}-{last}/{last + 1}"}
        )


def test_continues_a_dropped_connection_and_writes_the_file_once_in_order(
    tmp_path: Path,
) -> None:
    async def main() -> None:
        gateway = FlakyGateway()
        server = await start_server(gateway.answer)
        path = tmp_path / "content.bin"
        target = FileTarget(path)
        try:
            result = await download_content(
                uris=[URI],
                arweave_gateway_chain=[server.url],
                hashes=hashes_of(FILE_CONTENT),
                target=target,
            )
        finally:
            target.close()
            await server.close()

        assert (result.outcome, result.received) == ("complete", len(FILE_CONTENT))
        assert path.read_bytes() == FILE_CONTENT
        assert len(gateway.asked) == 2
        continued, encoding = gateway.asked[1]
        assert continued is not None
        assert 0 < int(continued.removeprefix("bytes=").removesuffix("-")) <= 100_000
        # A body that was compressed on the way could not be continued by offset.
        assert encoding == "identity"

    asyncio.run(main())


def test_goes_on_in_a_later_call_from_the_bytes_an_earlier_one_left_in_the_file(
    tmp_path: Path,
) -> None:
    async def main() -> None:
        gateway = FlakyGateway()
        gateway.ranges_fail = True
        server = await start_server(gateway.answer)
        path = tmp_path / "content.bin"
        target = FileTarget(path)

        def download(resume_from: int) -> Awaitable[DownloadResult]:
            return download_content(
                uris=[URI],
                arweave_gateway_chain=[server.url],
                hashes=hashes_of(FILE_CONTENT),
                target=target,
                resume_from=resume_from,
            )

        try:
            first = await download(0)
            assert first.outcome == "unavailable"
            assert first.received > 0
            assert path.stat().st_size == first.received

            gateway.ranges_fail = False
            second = await download(first.received)
        finally:
            target.close()
            await server.close()
        assert second.outcome == "complete"
        assert path.read_bytes() == FILE_CONTENT
        # The later call asked for the rest only.
        assert gateway.asked[-1][0] == f"bytes={first.received}-"

    asyncio.run(main())


# -- more bytes than may be held ---------------------------------------------------

PIECES_200_MIB = 200 * MIB // PIECE_BYTES


class Passing:
    """A target that keeps nothing: it counts what it is given, and sums it."""

    def __init__(self) -> None:
        self.length = 0
        self.sum = 0

    def write(self, piece: bytes, position: int) -> None:
        assert position == self.length
        self.sum = zlib.crc32(piece, self.sum)
        self.length += len(piece)

    def truncate(self, length: int) -> None:
        assert length == self.length

    def read(self, position: int, length: int) -> bytes:
        raise AssertionError("nothing is read back when hashes decide")


def test_200_mib_go_through_to_the_target_and_are_never_in_memory() -> None:
    expected_sum = 0
    for index in range(PIECES_200_MIB):
        expected_sum = zlib.crc32(bytes([index % 251]) * PIECE_BYTES, expected_sum)
    hashes = {"sha2-256": sha256_of_streamed(PIECES_200_MIB)}

    async def main() -> None:
        gateway = Streamed(PIECES_200_MIB)
        target = Passing()
        tracemalloc.start()
        try:
            result = await download_content(
                uris=[URI],
                arweave_gateway_chain=[GATEWAY],
                hashes=hashes,
                target=target,
                limits=VerifyLimits(max_fetch_bytes=256 * MIB, max_total_fetch_bytes=None),
                fetch_outbound=gateway.transport,
            )
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert (result.outcome, result.received) == ("complete", 200 * MIB)
        assert (target.length, target.sum) == (200 * MIB, expected_sum)
        assert [(row.status, row.bytes) for row in result.audit_trail] == [(200, 200 * MIB)]
        # All that the call allocated while 200 MiB went through it.
        assert peak < 8 * MIB

    asyncio.run(main())

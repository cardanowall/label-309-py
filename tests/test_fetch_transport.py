"""The default transport, alone and under the recording egress, against a
local server that misbehaves in time."""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import time
import tracemalloc
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any, TypeVar

import pytest

from cardanowall.fetch import (
    BodyTooLargeError,
    Egress,
    EgressAnswer,
    EgressRequest,
    FetchOutboundOptions,
    HttpCallRecord,
    OutboundFailedError,
    OutboundTimeoutError,
    RunLimitError,
    VerifyLimits,
    collect_body,
    default_fetch_outbound,
    wrap_fetch_outbound,
)

from ._local_server import (
    PATIENCE_S,
    Exchange,
    Handler,
    LocalServer,
    break_off_after,
    drip,
    endless_bytes,
    silent,
    start_server,
)

_T = TypeVar("_T")

OPTIONS = FetchOutboundOptions(method="GET", purpose="arweave")
GET = EgressRequest(method="GET", purpose="arweave")
TIP = EgressRequest(method="GET", purpose="cardano")


def served(handler: Handler, test: Callable[[LocalServer], Awaitable[None]]) -> None:
    """Run ``test`` against a server that answers with ``handler``."""

    async def main() -> None:
        server = await start_server(handler)
        try:
            await test(server)
        finally:
            await server.close()

    asyncio.run(main())


async def whole(got: EgressAnswer) -> bytes:
    return await collect_body(got.body)


async def status_of(got: EgressAnswer) -> int:
    return got.status


def stream_of(body: AsyncIterator[bytes] | bytes) -> AsyncIterator[bytes]:
    assert not isinstance(body, bytes)
    return body


def egress(audit: list[HttpCallRecord] | None = None, **limits: int | None) -> Egress:
    return wrap_fetch_outbound(
        default_fetch_outbound,
        audit if audit is not None else [],
        limits=VerifyLimits(**limits),  # type: ignore[arg-type]
    )


# -- the default transport ---------------------------------------------------------


def test_hands_out_a_piece_of_the_body_before_the_rest_has_been_sent() -> None:
    first_was_read = asyncio.Event()

    async def handler(exchange: Exchange) -> None:
        await exchange.head(200)
        await exchange.write(b"a" * 10)
        # The rest follows when the client has the first piece in hand.
        await first_was_read.wait()
        await exchange.write(b"b" * 20)
        exchange.finished = True

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        assert result.status == 200
        body = stream_of(result.body)
        assert await body.__anext__() == b"a" * 10
        first_was_read.set()
        assert b"".join([piece async for piece in body]) == b"b" * 20

    served(handler, test)


def test_reports_a_redirect_with_its_location_and_does_not_follow_it() -> None:
    async def handler(exchange: Exchange) -> None:
        if exchange.path == "/start":
            await exchange.answer(b"", 302, {"location": "/elsewhere"})
        else:
            await exchange.answer(b"followed")

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/start", OPTIONS)
        assert (result.status, result.location) == (302, "/elsewhere")
        await collect_body(stream_of(result.body))
        assert server.requests == ["/start"]

    served(handler, test)


def test_sends_the_headers_of_the_request_and_reports_the_range_of_the_answer() -> None:
    asked: list[tuple[str | None, str | None]] = []

    async def handler(exchange: Exchange) -> None:
        asked.append((exchange.headers.get("range"), exchange.headers.get("accept-encoding")))
        await exchange.answer(b"cde", 206, {"content-range": "bytes 2-4/5"})

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(
            f"{server.url}/x",
            FetchOutboundOptions(
                method="GET",
                purpose="arweave",
                headers={"range": "bytes=2-", "Accept-Encoding": "br"},
            ),
        )
        assert (result.status, result.content_range) == (206, "bytes 2-4/5")
        assert await collect_body(stream_of(result.body)) == b"cde"
        await collect_body(
            stream_of((await default_fetch_outbound(f"{server.url}/x", OPTIONS)).body)
        )
        # The content is asked for as it is, with a range or without one,
        # whatever a caller put in the headers.
        assert asked == [("bytes=2-", "identity"), (None, "identity")]

    served(handler, test)


def test_sends_the_body_of_a_post() -> None:
    received: list[str] = []

    async def test(server: LocalServer) -> None:
        async def post(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").lower()
            length = int(head.split("content-length:")[1].split("\r\n")[0])
            received.append((await reader.readexactly(length)).decode("utf-8"))
            writer.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n[]")
            await writer.drain()
            writer.close()

        listening = await asyncio.start_server(post, "127.0.0.1", 0)
        port = listening.sockets[0].getsockname()[1]
        try:
            result = await default_fetch_outbound(
                f"http://127.0.0.1:{port}/tx_cbor",
                FetchOutboundOptions(method="POST", purpose="cardano", body='{"a":["é"]}'),
            )
            assert await collect_body(stream_of(result.body)) == b"[]"
        finally:
            listening.close()
            await listening.wait_closed()
        assert received == ['{"a":["é"]}']

    served(silent, test)


def test_reports_the_size_an_answer_announces_unless_the_body_is_compressed() -> None:
    async def handler(exchange: Exchange) -> None:
        if exchange.path == "/plain":
            await exchange.answer(b"hello")
        else:
            # The announced size is the one of the compressed bytes, which is
            # not the size of the body the caller receives.
            await exchange.answer(gzip.compress(b"hello"), 200, {"content-encoding": "gzip"})

    async def test(server: LocalServer) -> None:
        plain = await default_fetch_outbound(f"{server.url}/plain", OPTIONS)
        assert plain.content_length == 5
        await collect_body(stream_of(plain.body))
        compressed = await default_fetch_outbound(f"{server.url}/gzip", OPTIONS)
        assert compressed.content_length is None
        assert await collect_body(stream_of(compressed.body)) == b"hello"

    served(handler, test)


# -- an answer that is compressed although nobody asked for that -------------------

# Compresses well and is no single repeated byte, so a decoder that lost its
# place would show.
_CONTENT = b"".join(b"%07d " % number for number in range(400_000))


def _compressed(content: bytes, encoding: str) -> bytes:
    if encoding == "raw deflate":
        packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        return packer.compress(content) + packer.flush()
    return gzip.compress(content) if "gzip" in encoding else zlib.compress(content)


@pytest.mark.parametrize(
    ("stated", "encoding"),
    [
        ("gzip", "gzip"),
        ("X-GZip", "gzip"),
        ("identity, gzip", "gzip"),
        ("deflate", "deflate"),
        ("deflate", "raw deflate"),
    ],
)
def test_decodes_one_layer_of_compression_in_pieces_of_bounded_size(
    stated: str, encoding: str
) -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(_compressed(_CONTENT, encoding), 200, {"content-encoding": stated})

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        pieces = [piece async for piece in stream_of(result.body)]
        assert b"".join(pieces) == _CONTENT
        assert max(len(piece) for piece in pieces) <= 64 * 1024

    served(handler, test)


def test_cuts_a_small_compressed_body_that_grows_far_beyond_the_ceiling() -> None:
    # 32 MiB of zeros in a few tens of kilobytes on the wire: one chunk of the
    # answer, which a decoder without a bound would turn into all of it.
    grown = 32 * 1024 * 1024
    packer = zlib.compressobj(level=1, wbits=16 + zlib.MAX_WBITS)
    bomb = b"".join(packer.compress(bytes(1024 * 1024)) for _ in range(32)) + packer.flush()
    assert len(bomb) < grown // 100
    ceiling = 256 * 1024

    async def handler(exchange: Exchange) -> None:
        await exchange.answer(bomb, 200, {"content-encoding": "gzip"})

    async def test(server: LocalServer) -> None:
        audit: list[HttpCallRecord] = []
        tracemalloc.start()
        try:
            with pytest.raises(BodyTooLargeError):
                await egress(audit, max_fetch_bytes=ceiling)(f"{server.url}/x", GET, whole)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        # The body was left at the ceiling, and not much more than that was
        # ever held.
        assert [(call.status, call.bytes) for call in audit] == [(None, ceiling + 1)]
        assert peak < grown // 8

    served(handler, test)


@pytest.mark.parametrize("stated", ["gzip, gzip", "br", "gzip, deflate", "zstd"])
def test_fails_the_read_of_a_body_in_a_coding_it_does_not_read(stated: str) -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(
            gzip.compress(gzip.compress(b"hello")), 200, {"content-encoding": stated}
        )

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        assert (result.status, result.content_length) == (200, None)
        with pytest.raises(OutboundFailedError) as refused:
            await collect_body(stream_of(result.body))
        assert f'"{stated}"' in str(refused.value)
        audit: list[HttpCallRecord] = []
        with pytest.raises(OutboundFailedError):
            await egress(audit)(f"{server.url}/x", GET, whole)
        assert [(call.status, call.bytes) for call in audit] == [(None, 0)]

    served(handler, test)


@pytest.mark.parametrize(
    "body",
    [
        gzip.compress(_CONTENT)[:-9],
        gzip.compress(_CONTENT)[:1],
        gzip.compress(_CONTENT) + b"more",
        b"this is no gzip stream at all",
    ],
    ids=["cut before its end", "cut inside its header", "followed by more", "no stream"],
)
def test_a_compressed_body_that_is_not_whole_is_a_failed_body_and_not_a_short_one(
    body: bytes,
) -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(body, 200, {"content-encoding": "gzip"})

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        with pytest.raises(OutboundFailedError):
            await collect_body(stream_of(result.body))

    served(handler, test)


def test_an_answer_without_a_body_is_empty_whatever_coding_it_states() -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(b"", 302, {"content-encoding": "gzip", "location": "/elsewhere"})

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        assert (result.status, result.location) == (302, "/elsewhere")
        assert await collect_body(stream_of(result.body)) == b""

    served(handler, test)


def test_a_coding_it_does_not_read_hides_neither_the_status_nor_the_location() -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(
            b"explained", 302, {"content-encoding": "br", "location": "/elsewhere"}
        )

    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        assert (result.status, result.location) == (302, "/elsewhere")
        await stream_of(result.body).aclose()  # type: ignore[attr-defined]

    served(handler, test)


def test_a_redirect_to_a_host_that_is_no_host_name_is_a_failed_request() -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(b"", 302, {"location": "http://xn--a.example/"})

    async def test(server: LocalServer) -> None:
        with pytest.raises(OutboundFailedError):
            await default_fetch_outbound(f"{server.url}/x", OPTIONS)

    served(handler, test)


def test_closes_the_connection_when_the_rest_of_the_body_is_not_wanted() -> None:
    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        body = stream_of(result.body)
        await body.__anext__()
        await body.aclose()  # type: ignore[attr-defined]
        assert await server.went_away()

    served(endless_bytes(5), test)


def test_fails_when_nobody_listens_at_the_address() -> None:
    async def main() -> None:
        server = await start_server(silent)
        await server.close()
        with pytest.raises(OutboundFailedError) as failed:
            await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        assert failed.value.code == "OUTBOUND_FAILED"

    asyncio.run(main())


def test_fails_the_read_of_a_body_whose_connection_breaks() -> None:
    async def test(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        body = stream_of(result.body)
        try:
            with pytest.raises(OutboundFailedError):
                await collect_body(body)
        finally:
            await body.aclose()  # type: ignore[attr-defined]

    served(break_off_after(1000), test)


def test_a_cancelled_request_ends_as_cancelled_before_and_after_the_answer() -> None:
    async def waiting(server: LocalServer) -> None:
        call = asyncio.ensure_future(default_fetch_outbound(f"{server.url}/x", OPTIONS))
        await server.received()
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        assert await server.went_away()

    served(silent, waiting)

    async def reading(server: LocalServer) -> None:
        result = await default_fetch_outbound(f"{server.url}/x", OPTIONS)
        body = stream_of(result.body)
        read = asyncio.ensure_future(collect_body(body))
        await asyncio.sleep(0.03)
        read.cancel()
        try:
            with pytest.raises(asyncio.CancelledError):
                await read
        finally:
            await body.aclose()  # type: ignore[attr-defined]
        assert await server.went_away()

    served(endless_bytes(5), reading)


# -- the recording egress over the default transport -------------------------------


def test_gives_up_on_a_server_that_accepts_the_request_and_never_answers() -> None:
    async def test(server: LocalServer) -> None:
        started = time.monotonic()
        with pytest.raises(OutboundTimeoutError) as timed_out:
            await egress(connect_timeout_ms=40, idle_timeout_ms=60)(f"{server.url}/x", GET, whole)
        assert timed_out.value.limit == "connect_timeout_ms"
        assert 0.09 <= time.monotonic() - started < PATIENCE_S
        assert await server.went_away()

    served(silent, test)


def test_gives_up_on_a_body_that_stops_arriving_and_records_what_had_arrived() -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.head(200)
        await exchange.write(bytes(30))
        await asyncio.Event().wait()

    async def test(server: LocalServer) -> None:
        audit: list[HttpCallRecord] = []
        # The silence must outlast the limit, and what came before it must
        # not: the limit is far above the time a busy machine takes to read
        # thirty bytes that are already there.
        with pytest.raises(OutboundTimeoutError) as timed_out:
            await egress(audit, idle_timeout_ms=700)(f"{server.url}/x", GET, whole)
        assert timed_out.value.limit == "idle_timeout_ms"
        assert [(row.status, row.bytes) for row in audit] == [(None, 30)]
        assert await server.went_away()

    served(handler, test)


def test_records_what_it_had_read_when_the_connection_breaks() -> None:
    async def test(server: LocalServer) -> None:
        audit: list[HttpCallRecord] = []
        with pytest.raises(OutboundFailedError):
            await egress(audit)(f"{server.url}/x", GET, whole)
        assert [(row.status, row.bytes) for row in audit] == [(None, 1000)]

    served(break_off_after(1000), test)


def test_stops_reading_at_the_ceiling_and_closes_the_connection() -> None:
    async def test(server: LocalServer) -> None:
        with pytest.raises(BodyTooLargeError) as cut:
            await egress(max_fetch_bytes=4096)(f"{server.url}/x", GET, whole)
        assert cut.value.limit_bytes == 4096
        assert await server.went_away()

    served(drip(pieces=1000, piece_bytes=1024, every_ms=2), test)


def test_accepts_a_body_of_exactly_the_ceiling() -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.answer(b"\x01" * 4096)

    async def test(server: LocalServer) -> None:
        assert len(await egress(max_fetch_bytes=4096)(f"{server.url}/x", GET, whole)) == 4096

    served(handler, test)


def test_closes_the_connection_of_an_answer_whose_body_is_not_read() -> None:
    async def handler(exchange: Exchange) -> None:
        await exchange.head(404)
        while True:
            await exchange.write(b"no such thing ")
            await asyncio.sleep(0.005)

    async def test(server: LocalServer) -> None:
        audit: list[HttpCallRecord] = []
        assert await egress(audit)(f"{server.url}/x", GET, status_of) == 404
        assert [(row.status, row.bytes) for row in audit] == [(404, 0)]
        assert await server.went_away()

    served(handler, test)


def test_closes_the_connection_when_the_caller_cancels_in_the_middle_of_a_body() -> None:
    async def test(server: LocalServer) -> None:
        reading = asyncio.Event()

        async def read(got: EgressAnswer) -> bytes:
            async for _piece in got.body:
                reading.set()
            return b""

        call = asyncio.ensure_future(egress()(f"{server.url}/x", GET, read))
        await asyncio.wait_for(reading.wait(), PATIENCE_S)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        assert await server.went_away()

    served(endless_bytes(5), test)


def test_ends_a_body_that_never_finishes_when_the_time_of_the_run_is_up() -> None:
    async def test(server: LocalServer) -> None:
        audit: list[HttpCallRecord] = []
        started = time.monotonic()
        # No single byte is late: only the run has a limit that can pass.
        with pytest.raises(RunLimitError) as stopped:
            await egress(audit, run_timeout_ms=150)(f"{server.url}/x", GET, whole)
        assert stopped.value.limit == "run_timeout_ms"
        assert time.monotonic() - started < PATIENCE_S
        assert [(row.status, row.purpose) for row in audit] == [(None, "arweave")]
        assert await server.went_away()

    served(endless_bytes(5), test)


def test_ends_an_explorer_answer_that_arrives_a_byte_at_a_time() -> None:
    async def test(server: LocalServer) -> None:
        started = time.monotonic()
        # No single byte is late: only the whole answer has a limit that can
        # pass.
        with pytest.raises(OutboundTimeoutError) as timed_out:
            await egress(explorer_timeout_ms=120)(f"{server.url}/tip", TIP, whole)
        assert timed_out.value.limit == "explorer_timeout_ms"
        assert time.monotonic() - started < PATIENCE_S

    served(endless_bytes(5), test)


def test_makes_no_further_request_once_the_time_of_the_run_is_up() -> None:
    async def test(server: LocalServer) -> None:
        fetch = egress(run_timeout_ms=60)
        with pytest.raises(RunLimitError):
            await fetch(f"{server.url}/first", GET, whole)
        with pytest.raises(RunLimitError) as stopped:
            await fetch(f"{server.url}/second", GET, whole)
        assert stopped.value.limit == "run_timeout_ms"
        # Whether the first one arrived before the time was up is the
        # machine's affair; the second was never sent.
        assert await server.went_away()
        assert "/second" not in server.requests

    served(silent, test)


# -- a proxy named by the environment ----------------------------------------------

_LOOPBACK_HOSTS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "client" / "loopback-hosts.json").read_text(
        encoding="utf-8"
    )
)["vectors"]


_ANSWER_EVERYWHERE = ("127.0.0.1", "localhost")


def test_this_machine_is_asked_directly_whatever_proxy_the_environment_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def ok(exchange: Exchange) -> None:
        await exchange.answer(b"{}")

    async def main() -> tuple[list[str], list[str]]:
        gateway, proxy = await start_server(ok), await start_server(ok)
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(name, proxy.url)
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        port = gateway.url.rsplit(":", 1)[1]
        try:
            for index, vector in enumerate(_LOOPBACK_HOSTS):
                # A request that goes to the proxy is answered at once, and so
                # are the two names every machine answers to: they get all the
                # time a busy machine may need. The other addresses of this
                # machine answer on some systems and nowhere on others, so
                # they are not waited for.
                waited_for = not vector["direct"] or vector["host"] in _ANSWER_EVERYWHERE
                limit_ms = int(PATIENCE_S * 1000) if waited_for else 100
                # How a request ends is not looked at here; the listeners tell
                # where it arrived.
                with contextlib.suppress(Exception):
                    await egress(connect_timeout_ms=limit_ms, idle_timeout_ms=limit_ms)(
                        f"http://{vector['host']}:{port}/host/{index}", GET, whole
                    )
        finally:
            await gateway.close()
            await proxy.close()
        return gateway.requests, proxy.requests

    at_gateway, at_proxy = asyncio.run(main())

    # The proxy was asked for exactly the hosts that are not this machine,
    # each once, in order: it is asked for the whole address, a gateway for
    # the path alone.
    assert [int(url.rsplit("/", 1)[1]) for url in at_proxy] == [
        index for index, vector in enumerate(_LOOPBACK_HOSTS) if not vector["direct"]
    ]
    assert all(url.startswith("http://") for url in at_proxy)
    for reached in _ANSWER_EVERYWHERE:
        index = next(i for i, vector in enumerate(_LOOPBACK_HOSTS) if vector["host"] == reached)
        assert f"/host/{index}" in at_gateway

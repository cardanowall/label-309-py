"""The recording egress over a scripted transport: what it refuses, what it
follows, how it reads a body, what it counts and what it writes down."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, TypeVar

import pytest

from cardanowall.fetch import (
    BodyProgress,
    BodyTooLargeError,
    DenyHostError,
    EgressAnswer,
    EgressRequest,
    FetchOutboundOptions,
    FetchOutboundResult,
    HttpCallRecord,
    OutboundTimeoutError,
    RedirectRefusedError,
    RunLimitError,
    UnsupportedTargetError,
    VerifyLimits,
    collect_body,
    wrap_fetch_outbound,
)

from ._clock import Clock
from ._local_server import PATIENCE_S

_T = TypeVar("_T")

GET = EgressRequest(method="GET", purpose="arweave")
TIP = EgressRequest(method="GET", purpose="cardano")
URL = "https://gw.example/abc"


@dataclass
class Scripted:
    """A transport that answers each address from a table and remembers what
    it was asked."""

    answers: dict[str, FetchOutboundResult]
    sent: list[tuple[str, FetchOutboundOptions]] = field(default_factory=list)

    async def __call__(self, url: str, opts: FetchOutboundOptions) -> FetchOutboundResult:
        self.sent.append((url, opts))
        if url not in self.answers:
            raise RuntimeError(f"unexpected request to {url}")
        return self.answers[url]


class Pieces:
    """A body that arrives in pieces of the given sizes and then ends, fails
    or goes silent. It remembers whether it was closed."""

    def __init__(self, sizes: list[int], after: str | Exception = "end") -> None:
        self._sizes = sizes
        self._after = after
        self.handed_out = 0
        self.closed = False

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        if self.handed_out < len(self._sizes):
            self.handed_out += 1
            return bytes(self._sizes[self.handed_out - 1])
        if self._after == "silence":
            await asyncio.Event().wait()
        if isinstance(self._after, Exception):
            raise self._after
        raise StopAsyncIteration

    async def aclose(self) -> None:
        self.closed = True


def answer(body: AsyncIterator[bytes] | bytes = b"", **members: Any) -> FetchOutboundResult:
    return FetchOutboundResult(status=members.pop("status", 200), body=body, **members)


async def never(_url: str, _opts: FetchOutboundOptions) -> FetchOutboundResult:
    await asyncio.Event().wait()
    raise AssertionError("unreachable")


async def whole(got: EgressAnswer) -> bytes:
    return await collect_body(got.body)


async def status_of(got: EgressAnswer) -> int:
    return got.status


def rows(audit: list[HttpCallRecord]) -> list[tuple[int | None, int]]:
    return [(row.status, row.bytes) for row in audit]


def run(main: Callable[[], Awaitable[_T]]) -> _T:
    async def runner() -> _T:
        return await main()

    return asyncio.run(runner())


def test_refuses_a_denied_host_before_anything_is_sent() -> None:
    async def main() -> None:
        transport = Scripted({})
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(transport, audit, deny_hosts=["*.operator.example"])
        with pytest.raises(DenyHostError) as refused:
            await egress("https://api.operator.example/x", GET, whole)
        assert refused.value.code == "SERVICE_INDEPENDENCE_VIOLATION"
        assert refused.value.host == "api.operator.example"
        assert transport.sent == []
        assert [(row.url, row.method, row.status, row.bytes, row.purpose) for row in audit] == [
            ("https://api.operator.example/x", "GET", None, 0, "arweave")
        ]

    run(main)


@pytest.mark.parametrize(
    "url",
    ["file:///etc/hosts", "gw.example/abc", "https://gw.example\\@evil.example/", "https://a b/"],
)
def test_refuses_an_address_that_is_not_one_http_or_https_address(url: str) -> None:
    async def main() -> None:
        transport = Scripted({})
        audit: list[HttpCallRecord] = []
        with pytest.raises(UnsupportedTargetError) as refused:
            await wrap_fetch_outbound(transport, audit)(url, GET, whole)
        assert refused.value.code == "URI_TARGET_FORBIDDEN"
        assert transport.sent == []
        assert rows(audit) == [(None, 0)]

    run(main)


def test_asks_the_transport_for_the_request_alone_and_records_what_it_read() -> None:
    async def main() -> None:
        transport = Scripted({URL: answer(Pieces([3, 4]), content_range="bytes 5-11/12")})
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(transport, audit, limits=VerifyLimits(max_fetch_bytes=1000))

        async def read(got: EgressAnswer) -> tuple[int, str | None, int]:
            return got.status, got.content_range, len(await collect_body(got.body))

        seen = await egress(
            URL, EgressRequest(method="GET", purpose="arweave", headers={"range": "bytes=5-"}), read
        )
        assert seen == (200, "bytes 5-11/12", 7)
        # No limit travels to the transport: the egress enforces them all.
        assert transport.sent == [
            (
                URL,
                FetchOutboundOptions(
                    method="GET", purpose="arweave", headers={"range": "bytes=5-"}
                ),
            )
        ]
        assert [(row.url, row.status, row.bytes) for row in audit] == [(URL, 200, 7)]

    run(main)


def test_reads_a_body_that_a_transport_hands_out_in_one_piece() -> None:
    async def main() -> None:
        audit: list[HttpCallRecord] = []
        got = await wrap_fetch_outbound(Scripted({URL: answer(bytes(9))}), audit)(URL, GET, whole)
        assert len(got) == 9
        assert rows(audit) == [(200, 9)]

    run(main)


def test_cuts_a_recorded_address_to_2048_characters() -> None:
    async def main() -> None:
        url = f"https://gw.example/{'a' * 5000}"
        audit: list[HttpCallRecord] = []
        await wrap_fetch_outbound(Scripted({url: answer()}), audit)(url, GET, whole)
        assert audit[0].url == url[:2048]

    run(main)


# -- the body ----------------------------------------------------------------------


def test_stops_at_the_byte_ceiling_and_hands_out_nothing_above_it() -> None:
    async def main() -> None:
        body = Pieces([6, 5, 1000])
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(body)}), audit, limits=VerifyLimits(max_fetch_bytes=10)
        )
        received: list[int] = []

        async def read(got: EgressAnswer) -> None:
            async for piece in got.body:
                received.append(len(piece))

        with pytest.raises(BodyTooLargeError) as cut:
            await egress(URL, GET, read)
        assert cut.value.limit_bytes == 10
        assert received == [6]
        assert (body.handed_out, body.closed) == (2, True)
        # What arrived is written down, though the call has no answer.
        assert rows(audit) == [(None, 11)]

    run(main)


def test_accepts_a_body_of_exactly_the_ceiling() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(Pieces([4, 6]))}), [], limits=VerifyLimits(max_fetch_bytes=10)
        )
        assert len(await egress(URL, GET, whole)) == 10

    run(main)


def test_fails_the_call_with_the_failure_of_the_stream_and_counts_what_arrived() -> None:
    async def main() -> None:
        reset = ConnectionError("the connection was reset")
        body = Pieces([30], reset)
        audit: list[HttpCallRecord] = []
        with pytest.raises(ConnectionError) as failed:
            await wrap_fetch_outbound(Scripted({URL: answer(body)}), audit)(URL, GET, whole)
        assert failed.value is reset
        assert body.closed
        assert rows(audit) == [(None, 30)]

    run(main)


def test_fails_the_call_even_when_its_reader_swallows_the_failure_of_the_stream() -> None:
    async def main() -> None:
        async def forgiving(got: EgressAnswer) -> str:
            try:
                await whole(got)
            except ConnectionError:
                pass
            return "fine"

        egress = wrap_fetch_outbound(
            Scripted({URL: answer(Pieces([30], ConnectionError("reset")))}), []
        )
        with pytest.raises(ConnectionError, match="reset"):
            await egress(URL, GET, forgiving)

    run(main)


def test_ends_a_body_that_goes_silent_for_longer_than_the_idle_limit() -> None:
    async def main() -> None:
        body = Pieces([8], "silence")
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(body)}), audit, limits=VerifyLimits(idle_timeout_ms=40)
        )
        started = time.monotonic()
        with pytest.raises(OutboundTimeoutError) as timed_out:
            await egress(URL, GET, whole)
        assert timed_out.value.limit == "idle_timeout_ms"
        assert time.monotonic() - started < PATIENCE_S
        assert body.closed
        assert rows(audit) == [(None, 8)]

    run(main)


def test_does_not_cut_a_body_whose_pieces_each_arrive_in_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock(monkeypatch)

    async def slow() -> AsyncIterator[bytes]:
        for _ in range(8):
            clock.advance(900)
            # A limit that had passed would take effect here.
            await asyncio.sleep(0)
            yield bytes(5)

    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(slow())}),
            [],
            limits=VerifyLimits(connect_timeout_ms=1000, idle_timeout_ms=1000),
        )
        # More than seven seconds in all, while no limit of the call is above
        # two: the limits bound a silence, not the length of a download.
        assert len(await egress(URL, GET, whole)) == 40

    run(main)


def test_does_not_hold_the_time_its_reader_takes_against_the_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = Clock(monkeypatch)

    async def prompt() -> AsyncIterator[bytes]:
        for _ in range(3):
            # A limit that had passed would take effect here.
            await asyncio.sleep(0)
            yield bytes(5)

    async def read(got: EgressAnswer) -> int:
        size = 0
        async for piece in got.body:
            size += len(piece)
            # Hashing it, or deriving a key, takes the reader a while.
            clock.advance(5000)
        return size

    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(prompt())}), [], limits=VerifyLimits(idle_timeout_ms=1000)
        )
        # The time for a piece counts from the moment it is asked for.
        assert await egress(URL, GET, read) == 15

    run(main)


def test_closes_a_body_its_reader_did_not_want_and_records_the_answer() -> None:
    async def main() -> None:
        body = Pieces([100])
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(Scripted({URL: answer(body, status=404)}), audit)
        assert await egress(URL, GET, status_of) == 404
        assert (body.handed_out, body.closed) == (0, True)
        assert rows(audit) == [(404, 0)]

    run(main)


def test_closes_a_body_its_reader_stopped_reading() -> None:
    async def main() -> None:
        body = Pieces([10, 10, 10])
        audit: list[HttpCallRecord] = []

        async def first_piece(got: EgressAnswer) -> None:
            async for _ in got.body:
                break

        await wrap_fetch_outbound(Scripted({URL: answer(body)}), audit)(URL, GET, first_piece)
        assert (body.handed_out, body.closed) == (1, True)
        assert rows(audit) == [(200, 10)]

    run(main)


def test_closes_the_body_when_its_reader_fails_for_a_reason_of_its_own() -> None:
    async def main() -> None:
        body = Pieces([10, 10])
        audit: list[HttpCallRecord] = []

        async def failing(got: EgressAnswer) -> None:
            async for _ in got.body:
                raise OSError("the disk is full")

        with pytest.raises(OSError, match="the disk is full"):
            await wrap_fetch_outbound(Scripted({URL: answer(body)}), audit)(URL, GET, failing)
        assert body.closed
        assert rows(audit) == [(200, 10)]

    run(main)


def test_tells_of_every_piece_it_read_and_of_none_that_crossed_the_ceiling() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(Pieces([4, 4, 4]))}),
            [],
            limits=VerifyLimits(max_fetch_bytes=10),
        )
        heard: list[BodyProgress] = []
        with pytest.raises(BodyTooLargeError):
            await egress(
                URL, EgressRequest(method="GET", purpose="arweave", on_piece=heard.append), whole
            )
        assert heard == [BodyProgress(received=4), BodyProgress(received=8)]

    run(main)


def test_reads_nothing_of_a_body_that_announces_more_than_the_ceiling() -> None:
    async def main() -> None:
        body = Pieces([4, 4, 4])
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(body, content_length=12)}),
            audit,
            limits=VerifyLimits(max_fetch_bytes=10),
        )
        with pytest.raises(BodyTooLargeError):
            await egress(URL, EgressRequest(method="GET", purpose="arweave"), whole)
        assert (body.handed_out, body.closed) == (0, True)
        assert [(row.status, row.bytes) for row in audit] == [(None, 0)]

    run(main)


def test_reads_what_is_left_of_the_bytes_of_the_run_whatever_the_answer_announces() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(Pieces([4, 4, 4]), content_length=12)}),
            [],
            limits=VerifyLimits(max_total_fetch_bytes=10),
        )
        heard: list[BodyProgress] = []
        with pytest.raises(RunLimitError):
            await egress(
                URL, EgressRequest(method="GET", purpose="arweave", on_piece=heard.append), whole
            )
        assert heard == [
            BodyProgress(received=4, total=12),
            BodyProgress(received=8, total=12),
        ]

    run(main)


@pytest.mark.parametrize("sizes", [[1000], [11, 989], [10, 1, 989]], ids=str)
def test_counts_one_byte_beyond_the_ceiling_however_large_the_piece(sizes: list[int]) -> None:
    async def main() -> None:
        audit: list[HttpCallRecord] = []
        next_url = f"{URL}-next"
        # What the first answer left of the budget is the same each time.
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(Pieces(sizes)), next_url: answer(Pieces([9]))}),
            audit,
            limits=VerifyLimits(max_fetch_bytes=10, max_total_fetch_bytes=20),
        )
        with pytest.raises(BodyTooLargeError):
            await egress(URL, EgressRequest(method="GET", purpose="arweave"), whole)
        await egress(next_url, EgressRequest(method="GET", purpose="arweave"), whole)
        assert [row.bytes for row in audit] == [11, 9]

    run(main)


def test_fails_the_call_with_what_a_listener_to_its_pieces_raises() -> None:
    async def main() -> None:
        broke = ValueError("the progress bar broke")
        body = Pieces([4, 4])
        audit: list[HttpCallRecord] = []

        def on_piece(_progress: BodyProgress) -> None:
            raise broke

        with pytest.raises(ValueError) as failed:
            await wrap_fetch_outbound(Scripted({URL: answer(body)}), audit)(
                URL, EgressRequest(method="GET", purpose="arweave", on_piece=on_piece), whole
            )
        assert failed.value is broke
        assert (body.handed_out, body.closed) == (1, True)
        assert rows(audit) == [(None, 4)]

    run(main)


def test_leaves_a_body_that_was_read_to_its_end_alone() -> None:
    async def main() -> None:
        body = Pieces([10])
        await wrap_fetch_outbound(Scripted({URL: answer(body)}), [])(URL, GET, whole)
        assert not body.closed

    run(main)


# -- redirects ---------------------------------------------------------------------

SANDBOX = "https://sandbox.gw.example/abc"


def test_follows_an_arweave_gateway_to_its_sandbox_subdomain_one_row_per_request() -> None:
    async def main() -> None:
        first = Pieces([50])
        transport = Scripted(
            {URL: answer(first, status=302, location=SANDBOX), SANDBOX: answer(bytes(3))}
        )
        audit: list[HttpCallRecord] = []
        got = await wrap_fetch_outbound(transport, audit)(
            URL,
            EgressRequest(method="GET", purpose="arweave", headers={"authorization": "secret"}),
            whole,
        )
        assert len(got) == 3
        assert [(row.url, row.status, row.bytes) for row in audit] == [
            (URL, 302, 0),
            (SANDBOX, 200, 3),
        ]
        # The body of the redirect itself is not read, and is closed.
        assert (first.handed_out, first.closed) == (0, True)
        # Headers stay with the host they were meant for.
        assert [opts.headers for _, opts in transport.sent] == [{"authorization": "secret"}, None]

    run(main)


def test_asks_every_hop_for_the_same_range() -> None:
    async def main() -> None:
        transport = Scripted(
            {
                URL: answer(status=302, location=SANDBOX),
                SANDBOX: answer(bytes(3), status=206, content_range="bytes 5-7/8"),
            }
        )

        async def read(got: EgressAnswer) -> tuple[int, int]:
            return got.status, len(await collect_body(got.body))

        seen = await wrap_fetch_outbound(transport, [])(
            URL,
            EgressRequest(
                method="GET",
                purpose="arweave",
                headers={"authorization": "secret"},
                range_from=5,
            ),
            read,
        )
        assert seen == (206, 3)
        # The range says which bytes are wanted, so it travels where the other
        # headers do not.
        assert [opts.headers for _, opts in transport.sent] == [
            {"authorization": "secret", "range": "bytes=5-"},
            {"range": "bytes=5-"},
        ]

    run(main)


def test_refuses_a_redirect_to_another_host_and_records_the_hop_it_did_not_make() -> None:
    async def main() -> None:
        transport = Scripted({URL: answer(status=302, location="https://evil.example/abc")})
        audit: list[HttpCallRecord] = []
        with pytest.raises(RedirectRefusedError) as refused:
            await wrap_fetch_outbound(transport, audit)(URL, GET, whole)
        assert refused.value.code == "OUTBOUND_REDIRECT_REFUSED"
        assert len(transport.sent) == 1
        assert [(row.url, row.status) for row in audit] == [
            (URL, 302),
            ("https://evil.example/abc", None),
        ]

    run(main)


@pytest.mark.parametrize(
    "host",
    ["9" * 5000, "0x" + "f" * 5000, "0" + "7" * 5000, "1.2.3." + "9" * 5000],
    ids=["decimal", "hexadecimal", "octal", "last part"],
)
def test_refuses_a_redirect_whose_host_is_a_number_of_thousands_of_digits(host: str) -> None:
    async def main() -> None:
        target = f"https://{host}/abc"
        transport = Scripted({URL: answer(status=302, location=target)})
        audit: list[HttpCallRecord] = []
        # A number no address can hold is a name like any other, and a
        # redirect to another name is refused.
        with pytest.raises(RedirectRefusedError):
            await wrap_fetch_outbound(transport, audit)(URL, GET, whole)
        assert len(transport.sent) == 1
        assert [row.status for row in audit] == [302, None]

    run(main)


def test_reads_a_number_with_leading_zeros_as_the_address_it_is() -> None:
    async def main() -> None:
        # Zeros in front add nothing to a number, however many there are.
        loopback = f"https://0x{'0' * 5000}7f000001/abc"
        with pytest.raises(DenyHostError) as denied:
            await wrap_fetch_outbound(Scripted({}), [], deny_hosts=["127.0.0.1"])(
                loopback, GET, whole
            )
        assert denied.value.host == "127.0.0.1"

    run(main)


def test_follows_five_redirects_and_refuses_the_sixth() -> None:
    async def main() -> None:
        transport = Scripted(
            {
                f"https://gw.example/{hop}": answer(
                    status=302, location=f"https://gw.example/{hop + 1}"
                )
                for hop in range(7)
            }
        )
        with pytest.raises(RedirectRefusedError):
            await wrap_fetch_outbound(transport, [])("https://gw.example/0", GET, whole)
        assert [url for url, _ in transport.sent] == [
            f"https://gw.example/{hop}" for hop in range(6)
        ]

    run(main)


@pytest.mark.parametrize("purpose", ["ipfs", "cardano"])
def test_hands_a_redirect_to_another_purpose_back_as_its_answer(purpose: Any) -> None:
    async def main() -> None:
        transport = Scripted({URL: answer(status=302, location="https://gw.example/other")})
        status = await wrap_fetch_outbound(transport, [])(
            URL, EgressRequest(method="GET", purpose=purpose), status_of
        )
        assert status == 302
        assert len(transport.sent) == 1

    run(main)


# -- limits of the run -------------------------------------------------------------


def test_stops_content_requests_at_the_attempt_limit_redirect_hops_included() -> None:
    async def main() -> None:
        transport = Scripted(
            {
                "https://gw.example/a": answer(status=302, location="https://gw.example/b"),
                "https://gw.example/b": answer(),
                "https://gw.example/c": answer(),
                "https://koios.example/tip": answer(),
            }
        )
        egress = wrap_fetch_outbound(transport, [], limits=VerifyLimits(max_fetch_attempts=2))
        assert egress.content_requests_left() == 2
        await egress("https://gw.example/a", GET, whole)
        assert egress.content_requests_left() == 0
        with pytest.raises(RunLimitError) as stopped:
            await egress("https://gw.example/c", GET, whole)
        assert (stopped.value.limit, stopped.value.value) == ("max_fetch_attempts", 2)
        assert [url for url, _ in transport.sent] == [
            "https://gw.example/a",
            "https://gw.example/b",
        ]
        # An explorer call is not a content request.
        assert await egress("https://koios.example/tip", TIP, status_of) == 200
        assert egress.content_requests_left() == 0

    run(main)


def test_counts_no_content_requests_when_their_limit_is_switched_off() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({URL: answer()}), [], limits=VerifyLimits(max_fetch_attempts=None)
        )
        await egress(URL, GET, whole)
        assert egress.content_requests_left() is None

    run(main)


def test_lets_a_fetch_read_no_more_than_what_is_left_of_the_bytes_of_the_run() -> None:
    async def main() -> None:
        second = Pieces([30, 11, 500])
        transport = Scripted(
            {
                "https://gw.example/a": answer(bytes(60)),
                "https://gw.example/b": answer(second),
                "https://gw.example/c": answer(),
            }
        )
        egress = wrap_fetch_outbound(
            transport, [], limits=VerifyLimits(max_fetch_bytes=80, max_total_fetch_bytes=100)
        )
        await egress("https://gw.example/a", GET, whole)
        with pytest.raises(RunLimitError) as stopped:
            await egress("https://gw.example/b", GET, whole)
        assert stopped.value.limit == "max_total_fetch_bytes"
        # 40 were left: reading stopped with the piece that crossed them.
        assert (second.handed_out, second.closed) == (2, True)
        # The budget is spent: the next request is not sent at all.
        with pytest.raises(RunLimitError) as spent:
            await egress("https://gw.example/c", GET, whole)
        assert spent.value.limit == "max_total_fetch_bytes"
        assert len(transport.sent) == 2

    run(main)


def test_counts_what_a_failed_fetch_had_read() -> None:
    async def main() -> None:
        sent: list[str] = []

        async def transport(url: str, _opts: FetchOutboundOptions) -> FetchOutboundResult:
            sent.append(url)
            return answer(Pieces([30], ConnectionError("the connection was reset")))

        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(
            transport, audit, limits=VerifyLimits(max_fetch_bytes=80, max_total_fetch_bytes=90)
        )
        for name in ("a", "b", "c"):
            with pytest.raises(ConnectionError):
                await egress(f"https://gw.example/{name}", GET, whole)
        # Three failures of 30 bytes each have used up the 90.
        with pytest.raises(RunLimitError) as stopped:
            await egress("https://gw.example/d", GET, whole)
        assert stopped.value.limit == "max_total_fetch_bytes"
        assert len(sent) == 3
        assert rows(audit) == [(None, 30), (None, 30), (None, 30), (None, 0)]

    run(main)


def test_counts_a_request_that_got_no_answer_as_an_attempt_and_no_bytes() -> None:
    async def main() -> None:
        async def transport(_url: str, _opts: FetchOutboundOptions) -> FetchOutboundResult:
            raise ConnectionError("nobody listens")

        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(
            transport,
            audit,
            limits=VerifyLimits(max_fetch_bytes=10, max_total_fetch_bytes=10, max_fetch_attempts=2),
        )
        for name in ("a", "b"):
            with pytest.raises(ConnectionError):
                await egress(f"https://gw.example/{name}", GET, whole)
        with pytest.raises(RunLimitError) as stopped:
            await egress("https://gw.example/c", GET, whole)
        assert stopped.value.limit == "max_fetch_attempts"
        assert rows(audit) == [(None, 0), (None, 0), (None, 0)]

    run(main)


def test_does_not_count_the_bytes_of_an_explorer_answer_against_the_content_bytes() -> None:
    async def main() -> None:
        async def transport(_url: str, _opts: FetchOutboundOptions) -> FetchOutboundResult:
            return answer(bytes(10))

        egress = wrap_fetch_outbound(
            transport, [], limits=VerifyLimits(max_fetch_bytes=10, max_total_fetch_bytes=10)
        )
        assert len(await egress("https://koios.example/tip", TIP, whole)) == 10
        assert len(await egress(URL, GET, whole)) == 10

    run(main)


def test_says_whether_the_run_may_go_on(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock(monkeypatch)

    async def main() -> None:
        await wrap_fetch_outbound(never, []).check_run()
        timed = wrap_fetch_outbound(never, [], limits=VerifyLimits(run_timeout_ms=60_000))
        await timed.check_run()
        clock.advance(60_000)
        with pytest.raises(RunLimitError) as stopped:
            await timed.check_run()
        assert stopped.value.limit == "run_timeout_ms"

    run(main)


def test_ends_a_call_when_the_time_of_the_run_is_up_though_the_transport_never_answers() -> None:
    async def main() -> None:
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(never, audit, limits=VerifyLimits(run_timeout_ms=40))
        started = time.monotonic()
        with pytest.raises(RunLimitError) as stopped:
            await egress(URL, GET, whole)
        assert stopped.value.limit == "run_timeout_ms"
        assert time.monotonic() - started < PATIENCE_S
        # No later request is sent either.
        with pytest.raises(RunLimitError):
            await egress(URL, GET, whole)
        assert rows(audit) == [(None, 0), (None, 0)]

    run(main)


def test_ends_a_body_that_never_finishes_when_the_time_of_the_run_is_up() -> None:
    async def main() -> None:
        body = Pieces([5], "silence")
        audit: list[HttpCallRecord] = []
        # Long enough for the first piece, which is there at once, to be read
        # on a machine that is busy with other work.
        egress = wrap_fetch_outbound(
            Scripted({URL: answer(body)}), audit, limits=VerifyLimits(run_timeout_ms=300)
        )
        with pytest.raises(RunLimitError) as stopped:
            await egress(URL, GET, whole)
        assert stopped.value.limit == "run_timeout_ms"
        assert body.closed
        assert rows(audit) == [(None, 5)]

    run(main)


def test_gives_up_on_a_transport_that_does_not_answer_within_connect_plus_idle() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(
            never, [], limits=VerifyLimits(connect_timeout_ms=20, idle_timeout_ms=30)
        )
        started = time.monotonic()
        with pytest.raises(OutboundTimeoutError) as timed_out:
            await egress(URL, GET, whole)
        assert timed_out.value.limit == "connect_timeout_ms"
        assert time.monotonic() - started >= 0.045

    run(main)


def test_ends_an_explorer_call_at_its_own_limit_and_leaves_a_content_call_alone() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(never, [], limits=VerifyLimits(explorer_timeout_ms=30))
        with pytest.raises(OutboundTimeoutError) as timed_out:
            await egress("https://koios.example/tip", TIP, whole)
        assert timed_out.value.limit == "explorer_timeout_ms"
        # A content call waits on, several times as long as an explorer may
        # take.
        content = asyncio.ensure_future(egress(URL, GET, whole))
        await asyncio.sleep(0.1)
        assert not content.done()
        content.cancel()
        with pytest.raises(asyncio.CancelledError):
            await content

    run(main)


def test_lets_one_call_have_a_lower_ceiling_than_the_run_allows_a_fetch() -> None:
    async def main() -> None:
        egress = wrap_fetch_outbound(
            Scripted({"https://koios.example/tip": answer(Pieces([4096, 1]))}), []
        )
        with pytest.raises(BodyTooLargeError) as cut:
            await egress(
                "https://koios.example/tip",
                EgressRequest(method="GET", purpose="cardano", max_bytes=4096),
                whole,
            )
        assert cut.value.limit_bytes == 4096

    run(main)


# -- cancelling --------------------------------------------------------------------


def test_a_cancelled_call_ends_as_cancelled_and_closes_the_body_it_was_reading() -> None:
    async def main() -> None:
        body = Pieces([5], "silence")
        audit: list[HttpCallRecord] = []
        egress = wrap_fetch_outbound(Scripted({URL: answer(body)}), audit)
        call = asyncio.ensure_future(egress(URL, GET, whole))
        await asyncio.sleep(0.02)
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        assert body.closed
        assert rows(audit) == [(None, 5)]

    run(main)


def test_a_cancel_asked_for_while_a_body_is_handed_out_ends_the_call_at_the_next_piece() -> None:
    class Cancelling(Pieces):
        async def __anext__(self) -> bytes:
            if self.handed_out == 1:
                task = asyncio.current_task()
                assert task is not None
                task.cancel()
            return await super().__anext__()

    async def main() -> None:
        body = Cancelling([4, 4, 4])
        egress = wrap_fetch_outbound(Scripted({URL: answer(body)}), [])
        call = asyncio.ensure_future(egress(URL, GET, whole))
        with pytest.raises(asyncio.CancelledError):
            await call
        # The piece that was on its way when the cancel came is the last one.
        assert (body.handed_out, body.closed) == (2, True)

    run(main)


def test_a_cancel_that_is_pending_keeps_every_later_request_from_being_sent() -> None:
    async def main() -> None:
        transport = Scripted({URL: answer()})
        egress = wrap_fetch_outbound(transport, [])

        async def two_calls() -> None:
            task = asyncio.current_task()
            assert task is not None
            task.cancel()
            await egress(URL, GET, whole)

        with pytest.raises(asyncio.CancelledError):
            await asyncio.ensure_future(two_calls())
        assert transport.sent == []

    run(main)

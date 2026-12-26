"""Behaviour tests for ``PoeNamespace.wait`` — the SSE status wait.

A streaming :class:`httpx.MockTransport` serves scripted SSE frames, covering
the full matrix: target resolution (including the initial ``state`` frame),
raw-status normalisation (``submitted`` → ``confirming``,
``permanent_failure`` → ``failed``), the terminal-failure and timeout error
paths, keepalive ``ping`` frames, the reconnect-with-``last-event-id`` resume,
the oversized-line framing guard, the backoff after a passing refusal, the
silence limit of one connection, the failures that are reported at once, a
stream that answers for another record, and task cancellation.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from typing import Any

import httpx
import pytest

from cardanowall.client import poe_events
from cardanowall.client.label309_client import Label309Client
from cardanowall.client.malformed_response_error import MalformedResponseError
from cardanowall.client.not_found_error import NotFoundError
from cardanowall.client.poe_failed_error import PoeFailedError
from cardanowall.client.poe_wait_timeout_error import PoeWaitTimeoutError

API_KEY = "opaque-bearer-fixture-token"
BASE = "http://test.example/api/v1"
POE_ID = "poe_06bqrjg0csvqfanaqexvqexvqc"


class _FrameStream(httpx.AsyncByteStream):
    """Serve scripted byte frames as a streaming response body, ``gap``
    seconds apart."""

    def __init__(self, frames: list[bytes], *, hang_after: bool = False, gap: float = 0.0) -> None:
        self._frames = frames
        self._hang_after = hang_after
        self._gap = gap

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for frame in self._frames:
            if self._gap:
                await asyncio.sleep(self._gap)
            yield frame
        if self._hang_after:
            # An idle-but-open stream (a gateway between status changes);
            # only cancellation or the caller's deadline ends it.
            await asyncio.Event().wait()

    async def aclose(self) -> None:
        return None


def _snap(status: str, **overrides: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "id": POE_ID,
        "status": status,
        "tx_hash": None,
        "block_height": None,
        "block_time": None,
        "num_confirmations": 0,
        "request_id": "req-fixture",
    }
    payload.update(overrides)
    return payload


def _frame(event: str, data: dict[str, object], event_id: int | None = None) -> bytes:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append(f"data: {json.dumps(data)}")
    return ("\n".join(lines) + "\n\n").encode()


def _ping() -> bytes:
    return b"event: ping\ndata: {}\n\n"


def _sse_response(
    frames: list[bytes], *, hang_after: bool = False, gap: float = 0.0
) -> httpx.Response:
    return httpx.Response(
        200,
        stream=_FrameStream(frames, hang_after=hang_after, gap=gap),
        headers={"content-type": "text/event-stream"},
    )


def _sequential_client(
    responses: Sequence[httpx.Response | Exception],
) -> tuple[Label309Client, list[httpx.Request]]:
    """A client whose transport serves ``responses`` in order (an exception is
    raised as a broken exchange), recording every request for header/path
    assertions."""
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        answer = responses[len(requests) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    transport = httpx.MockTransport(handler)
    client = Label309Client(
        api_key=API_KEY,
        base_url=BASE,
        http_client=httpx.AsyncClient(transport=transport),
    )
    return client, requests


def _instant_sleep(record: list[float]) -> Callable[[float], Awaitable[None]]:
    async def sleeper(seconds: float) -> None:
        record.append(seconds)

    return sleeper


# ---------------------------------------------------------------------------
# Target resolution + normalisation
# ---------------------------------------------------------------------------


def test_wait_confirmed_happy_path_streams_to_confirmed() -> None:
    async def run() -> None:
        client, requests = _sequential_client(
            [
                _sse_response(
                    [
                        _frame("state", _snap("submitting"), event_id=1),
                        _ping(),
                        _frame(
                            "poe_status_changed",
                            _snap("confirming", tx_hash="ab" * 32),
                            event_id=2,
                        ),
                        _frame(
                            "poe_status_changed",
                            _snap(
                                "confirmed",
                                tx_hash="ab" * 32,
                                block_height=1200,
                                block_time="2026-07-03T12:00:00Z",
                                num_confirmations=3,
                            ),
                            event_id=3,
                        ),
                    ]
                )
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID, target="confirmed")
        assert out["status"] == "confirmed"
        assert out["tx_hash"] == "ab" * 32
        assert out["block_height"] == 1200
        assert out["num_confirmations"] == 3
        # One connection was enough; it carried the SSE accept + bearer auth
        # and hit the record's events resource.
        assert len(requests) == 1
        assert requests[0].url.path == "/api/v1/poe/events/" + POE_ID
        assert requests[0].headers["accept"] == "text/event-stream"
        assert requests[0].headers["authorization"] == f"Bearer {API_KEY}"
        assert "last-event-id" not in requests[0].headers

    asyncio.run(run())


def test_wait_returns_instantly_when_state_already_confirmed() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [_sse_response([_frame("state", _snap("confirmed", num_confirmations=12))])]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        assert out["num_confirmations"] == 12

    asyncio.run(run())


def test_wait_target_submitted_resolves_on_confirming() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [
                _sse_response(
                    [
                        _frame("state", _snap("submitting")),
                        _frame("poe_status_changed", _snap("confirming")),
                    ]
                )
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID, target="submitted")
        assert out["status"] == "confirming"

    asyncio.run(run())


def test_wait_raw_submitted_normalizes_and_satisfies_target_submitted() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [_sse_response([_frame("state", _snap("submitted"))])]
        )
        async with client:
            out = await client.poe.wait(POE_ID, target="submitted")
        # The raw engine status is normalised in the returned snapshot.
        assert out["status"] == "confirming"

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Terminal failure
# ---------------------------------------------------------------------------


def test_wait_failed_raises_with_snapshot() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [
                _sse_response(
                    [
                        _frame("state", _snap("submitting")),
                        _frame("poe_status_changed", _snap("failed")),
                    ]
                )
            ]
        )
        async with client:
            with pytest.raises(PoeFailedError) as excinfo:
                await client.poe.wait(POE_ID)
        assert excinfo.value.snapshot["status"] == "failed"
        assert excinfo.value.snapshot["id"] == POE_ID

    asyncio.run(run())


def test_wait_submission_failed_event_normalizes_permanent_failure() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [
                _sse_response(
                    [
                        _frame("state", _snap("submitting")),
                        _frame("cardano_submission_failed", _snap("permanent_failure")),
                    ]
                )
            ]
        )
        async with client:
            with pytest.raises(PoeFailedError) as excinfo:
                await client.poe.wait(POE_ID)
        assert excinfo.value.snapshot["status"] == "failed"

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Reconnect / framing limits / backoff
# ---------------------------------------------------------------------------


def test_wait_reconnect_resumes_with_last_event_id(monkeypatch: pytest.MonkeyPatch) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        client, requests = _sequential_client(
            [
                # First connection: the state frame arrives (id 5), then the
                # stream ends without the target.
                _sse_response([_frame("state", _snap("submitting"), event_id=5)]),
                _sse_response([_frame("state", _snap("confirmed"), event_id=6)]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        assert len(requests) == 2
        assert "last-event-id" not in requests[0].headers
        assert requests[1].headers["last-event-id"] == "5"

    asyncio.run(run())
    # One backoff wait between the two connections, on the first ladder step
    # (1 s ± 20% jitter) since the first connection delivered a frame.
    assert len(delays) == 1
    assert 0.8 <= delays[0] <= 1.2


def test_wait_does_not_resume_from_uncommitted_frame_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An ``id:`` from a frame the stream cut off before the terminating blank
    line must not become the resume point: the frame was never dispatched, and
    resuming past it would skip its replay. The reconnect must carry NO
    ``last-event-id``, and the cut-off ``confirmed`` payload must not have
    resolved the wait."""
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    truncated = (
        f"id: 42\nevent: poe_status_changed\ndata: {json.dumps(_snap('confirmed'))}\n"
    ).encode()  # no terminating blank line

    async def run() -> None:
        client, requests = _sequential_client(
            [
                _sse_response([truncated]),
                _sse_response([_frame("state", _snap("confirmed"), event_id=43)]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        assert len(requests) == 2
        assert "last-event-id" not in requests[1].headers

    asyncio.run(run())


def test_wait_oversized_line_drops_connection_and_reconnects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        oversized = b"data: " + b"a" * 70_000 + b"\n\n"
        client, requests = _sequential_client(
            [
                _sse_response([_frame("state", _snap("submitting"), event_id=1), oversized]),
                _sse_response([_frame("state", _snap("confirmed"), event_id=2)]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        # The oversized line was not buffered or delivered — the connection
        # was recycled and the wait resumed from the last complete frame.
        assert len(requests) == 2
        assert requests[1].headers["last-event-id"] == "1"

    asyncio.run(run())
    assert len(delays) == 1


def test_wait_429_waits_out_retry_after_then_retries(monkeypatch: pytest.MonkeyPatch) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        client, requests = _sequential_client(
            [
                httpx.Response(
                    429,
                    headers={"retry-after": "7"},
                    json={"code": "rate-limited", "title": "concurrent stream cap"},
                ),
                _sse_response([_frame("state", _snap("confirmed"))]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        assert len(requests) == 2

    asyncio.run(run())
    # The wait honoured the server's retry-after (7 s > the 1 s ladder step).
    assert delays == [7.0]


@pytest.mark.parametrize("status", [408, 500, 502, 503])
def test_wait_comes_back_after_a_passing_refusal(
    status: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        client, requests = _sequential_client(
            [
                httpx.Response(status, json={"code": "service-unavailable", "title": "later"}),
                _sse_response([_frame("state", _snap("confirmed"))]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        assert len(requests) == 2

    asyncio.run(run())
    # No Retry-After: the first ladder step (1 s ± 20% jitter).
    assert len(delays) == 1
    assert 0.8 <= delays[0] <= 1.2


@pytest.mark.parametrize(
    ("header", "floor"),
    [
        # A plain count of seconds is honoured; the longest wait a gateway can
        # ask for is five minutes.
        ("45", 45.0),
        ("300", 300.0),
        ("301", 300.0),
        ("999999999", 300.0),
        # Anything else is not a delay and is ignored.
        ("0", None),
        ("1.5", None),
        ("-3", None),
        ("soon", None),
        ("1234567890", None),
    ],
)
def test_wait_reads_retry_after_as_every_other_request_does(
    header: str, floor: float | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        client, _requests = _sequential_client(
            [
                httpx.Response(503, headers={"retry-after": header}, json={"code": "busy"}),
                _sse_response([_frame("state", _snap("confirmed"))]),
            ]
        )
        async with client:
            await client.poe.wait(POE_ID)

    asyncio.run(run())
    assert len(delays) == 1
    if floor is None:
        assert 0.8 <= delays[0] <= 1.2
    else:
        assert delays[0] == floor


def test_wait_reconnects_after_a_broken_exchange(monkeypatch: pytest.MonkeyPatch) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        client, requests = _sequential_client(
            [
                httpx.ConnectError("connection refused"),
                _sse_response([_frame("state", _snap("confirmed"))]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID)
        assert out["status"] == "confirmed"
        assert len(requests) == 2

    asyncio.run(run())
    assert len(delays) == 1


def _rejected_certificate() -> httpx.ConnectError:
    error = httpx.ConnectError("certificate verify failed")
    error.__cause__ = ssl.SSLCertVerificationError("self-signed certificate")
    return error


@pytest.mark.parametrize(
    "failure",
    [_rejected_certificate(), httpx.UnsupportedProtocol("no scheme in the URL")],
    ids=["rejected certificate", "unusable url"],
)
def test_wait_reports_a_failure_that_repeating_cannot_fix_at_once(
    failure: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))

    async def run() -> None:
        client, requests = _sequential_client([failure])
        async with client:
            with pytest.raises(type(failure)) as excinfo:
                await client.poe.wait(POE_ID)
        assert excinfo.value is failure
        # One attempt, no backoff: the deadline is not waited out.
        assert len(requests) == 1

    asyncio.run(run())
    assert delays == []


# ---------------------------------------------------------------------------
# A connection that says nothing
# ---------------------------------------------------------------------------


def test_wait_reconnects_a_stream_that_went_silent(monkeypatch: pytest.MonkeyPatch) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))
    monkeypatch.setattr(poe_events, "_SILENCE_SECONDS", 0.05)

    async def run() -> None:
        client, requests = _sequential_client(
            [
                # One frame, then the connection stays open and says nothing:
                # not even the keepalive a healthy gateway sends.
                _sse_response([_frame("state", _snap("submitting"), event_id=7)], hang_after=True),
                _sse_response([_frame("state", _snap("confirmed"), event_id=8)]),
            ]
        )
        async with client:
            out = await client.poe.wait(POE_ID, timeout=5)
        assert out["status"] == "confirmed"
        # The silent connection was dropped and the wait resumed where it was.
        assert len(requests) == 2
        assert requests[1].headers["last-event-id"] == "7"

    asyncio.run(run())


def test_wait_reconnects_when_the_gateway_never_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))
    monkeypatch.setattr(poe_events, "_SILENCE_SECONDS", 0.05)

    async def run() -> None:
        requests: list[httpx.Request] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if len(requests) == 1:
                # The connection is accepted; no response headers ever come.
                await asyncio.Event().wait()
            return _sse_response([_frame("state", _snap("confirmed"))])

        client = Label309Client(
            api_key=API_KEY,
            base_url=BASE,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=None),  # noqa: S113
        )
        async with client:
            out = await client.poe.wait(POE_ID, timeout=5)
        assert out["status"] == "confirmed"
        assert len(requests) == 2

    asyncio.run(run())


def test_wait_keepalives_hold_a_quiet_connection_open(monkeypatch: pytest.MonkeyPatch) -> None:
    delays: list[float] = []
    monkeypatch.setattr(poe_events, "_sleep", _instant_sleep(delays))
    monkeypatch.setattr(poe_events, "_SILENCE_SECONDS", 0.3)

    async def run() -> None:
        # Nothing happens to the record for longer than the silence limit, but
        # the gateway keeps sending keepalives: the connection is healthy.
        frames = [_ping() for _ in range(10)] + [_frame("state", _snap("confirmed"))]
        client, requests = _sequential_client([_sse_response(frames, gap=0.05)])
        async with client:
            out = await client.poe.wait(POE_ID, timeout=5)
        assert out["status"] == "confirmed"
        assert len(requests) == 1

    asyncio.run(run())
    assert delays == []


# ---------------------------------------------------------------------------
# A stream that answers for another record
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("stream_id", ["poe_someone_elses_record", None, 7])
def test_wait_refuses_a_snapshot_that_is_not_about_the_record_asked_for(
    stream_id: object,
) -> None:
    async def run() -> None:
        snapshot = _snap("confirmed")
        if stream_id is None:
            del snapshot["id"]
        else:
            snapshot["id"] = stream_id
        client, requests = _sequential_client([_sse_response([_frame("state", snapshot)])])
        async with client:
            with pytest.raises(MalformedResponseError) as excinfo:
                await client.poe.wait(POE_ID)
        assert excinfo.value.http_status == 200
        assert excinfo.value.endpoint == f"/poe/events/{POE_ID}"
        # It is not taken for the answer, and not asked for again either.
        assert len(requests) == 1

    asyncio.run(run())


def test_wait_definitive_http_error_raises_typed() -> None:
    async def run() -> None:
        client, requests = _sequential_client(
            [
                httpx.Response(
                    404,
                    json={
                        "type": "https://cardanowall.com/problems/not-found",
                        "title": "not found",
                        "status": 404,
                        "code": "not-found",
                        "detail": "no such record",
                    },
                )
            ]
        )
        async with client:
            with pytest.raises(NotFoundError):
                await client.poe.wait(POE_ID)
        # A definitive rejection is not retried.
        assert len(requests) == 1

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Deadline + cancellation
# ---------------------------------------------------------------------------


def test_wait_has_a_deadline_when_the_caller_gives_none() -> None:
    """A wait is never open-ended: left alone it gives up after thirty
    minutes, on the namespace and on the function under it."""
    client = Label309Client(api_key=API_KEY, base_url=BASE)
    for wait in (client.poe.wait, poe_events.wait_for_poe):
        default = inspect.signature(wait).parameters["timeout"].default
        assert default == 30 * 60


def test_wait_timeout_raises_with_last_snapshot() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [_sse_response([_frame("state", _snap("submitting"))], hang_after=True)]
        )
        async with client:
            with pytest.raises(PoeWaitTimeoutError) as excinfo:
                await client.poe.wait(POE_ID, timeout=0.05)
        last = excinfo.value.last_snapshot
        assert last is not None
        assert last["status"] == "submitting"

    asyncio.run(run())


@pytest.mark.parametrize("timeout", [30 * 24 * 3600.0, float("inf")])
def test_wait_does_not_end_at_once_under_a_very_long_deadline(timeout: float) -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [_sse_response([_frame("state", _snap("submitting"))], hang_after=True)]
        )
        async with client:
            waiting = asyncio.create_task(client.poe.wait(POE_ID, timeout=timeout))
            done, _ = await asyncio.wait([waiting], timeout=0.05)
            assert not done
            waiting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiting

    asyncio.run(run())


def test_wait_cancellation_propagates() -> None:
    async def run() -> None:
        client, _requests = _sequential_client(
            [_sse_response([_frame("state", _snap("submitting"))], hang_after=True)]
        )
        async with client:
            task: asyncio.Task[Any] = asyncio.create_task(client.poe.wait(POE_ID))
            await asyncio.sleep(0.02)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(run())

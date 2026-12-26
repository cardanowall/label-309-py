"""Behaviour tests for the upload driver against a stub gateway.

The stub models both ingress paths: the single multipart request, and the
session lifecycle (create, chunk PUT, complete, status, abandon) with the
attempt poll they share. Each route can be scripted to fail, so the tests
assert what the driver does on the wire: which requests it repeats and after
how long, which it never repeats, and what becomes of a session when an upload
does not reach its end.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
from typing import Any

import httpx
import pytest

from cardanowall.client.http_error import Label309HttpError
from cardanowall.client.label309_client import Label309Client
from cardanowall.client.malformed_response_error import MalformedResponseError
from cardanowall.client.partial_upload_error import PartialUploadError
from cardanowall.client.request_timeout_error import RequestTimeoutError
from cardanowall.client.resumable_upload import (
    RESUMABLE_THRESHOLD_BYTES,
    ResumableUploadError,
    UploadCancelledError,
    session_left_by,
)
from cardanowall.client.transport import ClientTimeouts
from cardanowall.client.types import UploadProgress

from ._gateway_stub import (
    API_KEY,
    ASSEMBLED_URI,
    BASE,
    DEDUPED_URI,
    HANG,
    PASS,
    SESSIONS,
    SINGLE_SHOT_URI,
    UPLOADS,
    StubGateway,
    accepted_upload,
    client_for,
    multipart_file,
    problem,
    refused_upload,
)

# Three chunks of 16, 16 and 8 bytes on the stub's 16-byte grid.
DATA = bytes((i * 3) & 0xFF for i in range(40))


# ---------------------------------------------------------------------------
# Single-request path (file <= threshold).
# ---------------------------------------------------------------------------


def test_small_file_uses_single_shot_uploads() -> None:
    async def run() -> None:
        gw = StubGateway()
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=b"hello")
        assert result["mode"] == "single-shot"
        assert result["uri"] == SINGLE_SHOT_URI
        assert result["deduplicated"] is False
        # One multipart request, not a session, and no key the caller did not give.
        assert gw.calls == [("POST", UPLOADS)]
        assert gw.idempotency_keys == [("uploads", None)]

    asyncio.run(run())


def test_a_refused_file_raises_partial_upload_error_without_a_second_request(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [refused_upload("provider-rejected")]
        async with client_for(gw) as client:
            with pytest.raises(PartialUploadError) as exc:
                await client.poe.upload_resumable(source=b"hello")
        assert exc.value.failed[0]["error"]["code"] == "provider-rejected"
        # A real refusal is a verdict: asking again would only repeat it.
        assert gw.count("uploads") == 1
        assert waits == []

    asyncio.run(run())


def test_a_backend_that_is_momentarily_unavailable_is_asked_again(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [refused_upload("service-unavailable")]
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=b"hello")
        assert result["uri"] == SINGLE_SHOT_URI
        # The same request twice, after the first step of the ladder, and
        # neither carries a key: storage is addressed by the content's hash.
        assert gw.calls == [("POST", UPLOADS)] * 2
        assert gw.idempotency_keys == [("uploads", None), ("uploads", None)]
        assert waits == [0.25]

    asyncio.run(run())


def test_the_callers_idempotency_key_rides_on_every_send_of_the_single_request(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [problem(503, "service-unavailable")]
        async with client_for(gw) as client:
            await client.poe.upload_resumable(source=b"hello", idempotency_key="caller-key")
        assert gw.idempotency_keys == [("uploads", "caller-key"), ("uploads", "caller-key")]

    asyncio.run(run())


def test_a_single_request_that_keeps_failing_stops_after_the_retries(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [problem(503, "service-unavailable") for _ in range(9)]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=b"hello")
        assert exc.value.http_status == 503
        # One send and four retries, waited out on the full ladder.
        assert gw.count("uploads") == 5
        assert waits == [0.25, 0.5, 1.0, 2.0]

    asyncio.run(run())


def test_max_retries_zero_sends_the_single_request_once(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [problem(503, "service-unavailable")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError):
                await client.poe.upload_resumable(source=b"hello", max_retries=0)
        assert gw.count("uploads") == 1
        assert waits == []

    asyncio.run(run())


def test_bytes_already_being_stored_are_followed_to_their_uri(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [accepted_upload(gw.attempt_id)]
        gw.attempt_states = ["reserved", "committed"]
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=b"hello")
        assert result["uri"] == ASSEMBLED_URI
        assert result["mode"] == "single-shot"
        # Polled while reserved, then read as committed; nothing uploaded twice.
        assert gw.calls == [
            ("POST", UPLOADS),
            ("GET", f"/api/v1/poe/uploads/attempts/{gw.attempt_id}"),
            ("GET", f"/api/v1/poe/uploads/attempts/{gw.attempt_id}"),
        ]
        assert waits == [1.0]

    asyncio.run(run())


def test_bytes_the_gateway_gave_up_storing_surface_as_attempt_failed(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [accepted_upload(gw.attempt_id)]
        gw.attempt_states = ["reserved", "released"]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=b"hello")
        assert exc.value.code == "ATTEMPT_FAILED"
        assert exc.value.attempt_id == gw.attempt_id
        assert exc.value.session_id is None
        assert gw.count("attempt") == 2

    asyncio.run(run())


def test_an_attempt_poll_that_fails_for_a_passing_reason_is_repeated(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [accepted_upload(gw.attempt_id)]
        gw.script["attempt"] = [httpx.ConnectError("connection reset")]
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=b"hello")
        assert result["uri"] == ASSEMBLED_URI
        assert gw.count("uploads") == 1
        assert gw.count("attempt") == 2
        assert waits == [0.25]

    asyncio.run(run())


def test_an_attempt_in_a_state_the_client_does_not_know_stops_the_upload(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [accepted_upload(gw.attempt_id)]
        gw.attempt_states = ["archived"]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=b"hello")
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.attempt_id == gw.attempt_id
        assert isinstance(exc.value.cause, MalformedResponseError)
        # An answer that cannot be relied on is not waited out.
        assert gw.count("attempt") == 1

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Chunked session path: create -> PUT each missing chunk -> complete.
# ---------------------------------------------------------------------------


def test_an_awaitable_session_callback_is_awaited_before_a_byte_is_sent() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        received_while_saving: list[set[int]] = []

        async def save(session_id: str) -> None:
            await asyncio.sleep(0.005)
            received_while_saving.append(set(gw.received))
            if len(received_while_saving) == 2:
                raise OSError("the disk is full")

        async with client_for(gw) as client:
            upload = functools.partial(
                client.poe.upload_resumable, source=DATA, threshold=8, on_session_created=save
            )
            await upload()
            assert received_while_saving == [set()]

            gw.received.clear()
            with pytest.raises(ResumableUploadError) as caught:
                await upload()
        assert caught.value.code == ResumableUploadError.INTERRUPTED
        assert caught.value.session_id == gw.session_id
        assert isinstance(caught.value.__cause__, OSError)
        assert gw.received == set()

    asyncio.run(run())


def test_a_session_callback_that_passes_on_a_refusal_of_another_request_keeps_the_session() -> None:
    """A caller may save the id through this very client. What the gateway says
    about that request says nothing about the upload."""

    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        elsewhere = Label309HttpError(
            problem={
                "type": "about:blank",
                "title": "not found",
                "status": 404,
                "detail": "no such thing",
                "code": "not-found",
                "trace_id": "01977c00-0000-7000-8000-000000000000",
            }
        )

        def save(_session_id: str) -> None:
            raise elsewhere

        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8, on_session_created=save)
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.session_id == gw.session_id
        assert exc.value.cause is elsewhere
        assert gw.kinds == ["create"]

    asyncio.run(run())


def test_large_file_chunked_session_full_flow() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        progress: list[UploadProgress] = []
        created_ids: list[str] = []

        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA,
                threshold=8,  # force the chunked path
                on_progress=progress.append,
                on_session_created=created_ids.append,
            )
        assert result["mode"] == "chunked"
        assert result["uri"] == ASSEMBLED_URI
        # All three chunks were PUT, each with a valid Digest header.
        assert gw.received == {0, 1, 2}
        assert len(gw.digests) == 3
        # on_session_created fired with the session id before any chunk PUT.
        assert created_ids == [gw.session_id]
        # Progress fired once per chunk.
        assert len(progress) == 3
        assert progress[-1]["chunks_total"] == 3
        assert progress[-1]["bytes_sent"] == 40
        # The lifecycle hit create, three chunk PUTs, and complete, once each.
        assert gw.count("create") == 1
        assert gw.put_count == 3
        assert gw.count("complete") == 1
        # The session is finished, not thrown away.
        assert gw.abandoned is False

    asyncio.run(run())


def test_the_driver_sends_no_idempotency_key_of_its_own() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        async with client_for(gw) as client:
            await client.poe.upload_resumable(source=DATA, threshold=8)
        assert all(key is None for (_kind, key) in gw.idempotency_keys)

    asyncio.run(run())


def test_the_callers_idempotency_key_rides_on_the_completion_only() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        async with client_for(gw) as client:
            await client.poe.upload_resumable(
                source=DATA, threshold=8, idempotency_key="caller-key"
            )
        with_key = [kind for (kind, key) in gw.idempotency_keys if key is not None]
        assert with_key == ["complete"]
        assert ("complete", "caller-key") in gw.idempotency_keys

    asyncio.run(run())


def test_chunk_digest_header_is_per_chunk_sha256_base64() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        data = bytes(range(16)) + bytes(range(16, 24))  # 24 bytes → 2 chunks (16 + 8)
        async with client_for(gw) as client:
            await client.poe.upload_resumable(source=data, threshold=8)
        # Chunk 0 is bytes[0:16], chunk 1 is bytes[16:24]; verify the stored
        # Digest headers match the per-chunk SHA-256.
        c0 = "sha-256=" + base64.b64encode(hashlib.sha256(data[0:16]).digest()).decode()
        c1 = "sha-256=" + base64.b64encode(hashlib.sha256(data[16:24]).digest()).decode()
        assert gw.digests[0] == c0
        assert gw.digests[1] == c1

    asyncio.run(run())


def test_complete_accepted_polls_attempt_to_committed(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16, complete_mode="accepted")
        gw.attempt_states = ["reserved", "reserved", "committed"]
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=b"x" * 20, threshold=8)
        assert result["uri"] == ASSEMBLED_URI
        assert result["mode"] == "chunked"
        assert gw.count("attempt") == 3
        assert gw.count("complete") == 1

    asyncio.run(run())


def test_attempt_released_after_a_completion_discards_the_session(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16, complete_mode="accepted")
        gw.attempt_states = ["released"]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=b"q" * 20, threshold=8)
        assert exc.value.code == "ATTEMPT_FAILED"
        assert exc.value.attempt_id == gw.attempt_id
        # The gateway gave up on these bytes: the session cannot be resumed,
        # so it is deleted and the error does not offer it.
        assert exc.value.session_id is None
        assert gw.abandoned is True

    asyncio.run(run())


def test_create_time_dedup_short_circuits_without_chunks() -> None:
    async def run() -> None:
        gw = StubGateway(dedup_at_create=True)
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=b"y" * 40, threshold=8)
        assert result["deduplicated"] is True
        assert result.get("charged_usd_micros") == 0
        assert result["uri"] == DEDUPED_URI
        assert gw.calls == [("POST", SESSIONS)]

    asyncio.run(run())


def test_creating_a_session_is_never_repeated(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["create"] = [problem(503, "service-unavailable")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8)
        assert exc.value.http_status == 503
        # A second create could open a second session for the same bytes.
        assert gw.calls == [("POST", SESSIONS)]
        assert waits == []

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Requests that fail for a passing reason are sent again.
# ---------------------------------------------------------------------------


def test_a_chunk_is_resent_after_a_network_error_a_timeout_and_a_429(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=64)
        gw.script["chunk"] = [
            httpx.ConnectError("connection reset"),
            HANG,
            problem(429, "rate-limited", **{"retry-after": "3"}),
        ]
        # A short limit so the hanging PUT runs out of time quickly; the limit
        # is the client's own, so it holds over the caller-supplied HTTP client.
        async with client_for(gw, timeouts=ClientTimeouts(request_seconds=0.05)) as client:
            result = await client.poe.upload_resumable(source=DATA, threshold=8)
        assert result["uri"] == ASSEMBLED_URI
        # One chunk, sent four times; the session was created and completed once.
        assert gw.put_indices() == [0, 0, 0, 0]
        assert gw.count("create") == 1
        assert gw.count("complete") == 1
        # Two steps of the ladder, then the three seconds the gateway asked
        # for in place of the shorter third step.
        assert waits == [0.25, 0.5, 3.0]
        assert gw.abandoned is False

    asyncio.run(run())


def test_a_502_on_complete_is_asked_again_without_resending_chunks(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["complete"] = [problem(502, "bad-gateway")]
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=DATA, threshold=8)
        assert result["uri"] == ASSEMBLED_URI
        assert gw.count("complete") == 2
        assert gw.put_count == 3
        assert waits == [0.25]

    asyncio.run(run())


def test_a_chunk_that_keeps_failing_leaves_the_session_and_names_it(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [problem(503, "service-unavailable") for _ in range(5)]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8, parallelism=1)
            # One send and four retries of the first chunk; no other chunk started.
            assert gw.put_indices() == [0, 0, 0, 0, 0]
            assert waits == [0.25, 0.5, 1.0, 2.0]
            # One code for every stop that keeps the session; the cause says
            # what failed.
            assert exc.value.code == "INTERRUPTED"
            assert exc.value.session_id == gw.session_id
            assert isinstance(exc.value.cause, Label309HttpError)
            assert exc.value.cause.http_status == 503
            # The session can still be finished, so it was not deleted.
            assert gw.abandoned is False

            # A later call with the session id sends what is missing and ends
            # in the same stored file, without creating a second session.
            result = await client.poe.upload_resumable(
                source=DATA, threshold=8, session_id=exc.value.session_id
            )
        assert result["uri"] == ASSEMBLED_URI
        assert gw.count("create") == 1
        assert gw.received == {0, 1, 2}

    asyncio.run(run())


def test_a_completion_that_keeps_failing_leaves_the_session_and_names_it(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["complete"] = [problem(502, "bad-gateway") for _ in range(5)]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8)
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.session_id == gw.session_id
        assert isinstance(exc.value.cause, Label309HttpError)
        assert gw.count("complete") == 5
        assert gw.abandoned is False

    asyncio.run(run())


def test_max_retries_bounds_every_repeated_request(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [problem(503, "service-unavailable") for _ in range(5)]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError):
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, parallelism=1, max_retries=1
                )
        assert gw.put_indices() == [0, 0]
        assert waits == [0.25]

    asyncio.run(run())


# ---------------------------------------------------------------------------
# A session that can serve no later call is deleted; the first error stands.
# ---------------------------------------------------------------------------


# The answers with which the gateway says the session itself is over.
SESSION_OVER = [
    (400, "sha256-mismatch"),
    (422, "storage-rejected"),
    (410, "session-expired"),
    (404, "not-found"),
]


@pytest.mark.parametrize(("status", "code"), SESSION_OVER)
@pytest.mark.parametrize("route", ["chunk", "complete"])
def test_an_answer_that_ends_the_session_deletes_it(
    status: int, code: str, route: str, waits: list[float]
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script[route] = [problem(status, code)]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8, parallelism=1)
        # The typed HTTP error itself, not a wrapper, and not repeated.
        assert (exc.value.http_status, exc.value.code) == (status, code)
        assert gw.count(route) == 1
        assert waits == []
        assert gw.abandoned is True
        assert session_left_by(exc.value) is None

    asyncio.run(run())


def test_a_failing_delete_does_not_hide_the_refusal_that_caused_it() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [problem(410, "session-expired")]
        gw.script["delete"] = [problem(500, "internal-error")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8, parallelism=1)
        assert exc.value.http_status == 410
        assert gw.count("delete") == 1

    asyncio.run(run())


def test_a_delete_that_cannot_reach_the_gateway_does_not_hide_the_refusal() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [problem(404, "not-found")]
        gw.script["delete"] = [httpx.ConnectError("connection reset")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8, parallelism=1)
        assert exc.value.http_status == 404

    asyncio.run(run())


# ---------------------------------------------------------------------------
# A refusal that is not about the session (the key, the balance, the scope, a
# reused idempotency key, one malformed chunk) leaves the session in place.
# ---------------------------------------------------------------------------

SESSION_KEEPING = [
    (401, "unauthorized"),
    (402, "insufficient-funds"),
    (403, "insufficient-scope"),
    (409, "idempotency-key-conflict"),
    (422, "validation-failed"),
]


def test_a_404_that_is_not_the_gateways_own_does_not_end_the_session() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [httpx.Response(404, text="<html>no such page</html>")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8, parallelism=1)
        assert exc.value.http_status == 404
        assert gw.abandoned is False
        assert session_left_by(exc.value) == gw.session_id

    asyncio.run(run())


def test_an_attempt_the_gateway_does_not_know_says_nothing_against_the_session() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16, complete_mode="accepted")
        gw.script["attempt"] = [problem(404, "not-found")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8)
        assert exc.value.code == "not-found"
        assert gw.abandoned is False
        assert session_left_by(exc.value) == gw.session_id

    asyncio.run(run())


@pytest.mark.parametrize(("status", "code"), SESSION_KEEPING)
@pytest.mark.parametrize("route", ["chunk", "complete", "attempt"])
def test_a_refusal_of_the_request_is_raised_at_once_and_keeps_the_session(
    status: int, code: str, route: str, waits: list[float]
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16, complete_mode="accepted" if route == "attempt" else "ok")
        # The first chunk lands; the refusal meets the request after it.
        refusal = problem(status, code)
        gw.script[route] = [PASS, refusal] if route == "chunk" else [refusal]
        created: list[str] = []
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, parallelism=1, on_session_created=created.append
                )
            # The typed error itself, after one send of the refused request.
            assert (exc.value.http_status, exc.value.code) == (status, code)
            assert gw.count(route) == (2 if route == "chunk" else 1)
            assert waits == []
            # Nothing is wrong with the session: it is still there, and the
            # error says which one it is.
            assert gw.abandoned is False
            assert session_left_by(exc.value) == created[0]
            stored = set(gw.received)
            puts_before = gw.put_count

            # The request is put right; the same session is continued.
            gw.attempt_states = ["committed"]
            result = await client.poe.upload_resumable(
                source=DATA, threshold=8, parallelism=1, session_id=created[0]
            )
        assert result["uri"] == ASSEMBLED_URI
        assert gw.count("create") == 1
        # Only what the gateway did not hold yet was sent.
        resent = gw.put_indices()[puts_before:]
        assert set(resent).isdisjoint(stored)
        assert gw.received == {0, 1, 2}

    asyncio.run(run())


@pytest.mark.parametrize(("status", "code"), SESSION_KEEPING)
def test_a_refusal_of_the_status_read_on_resume_leaves_the_session_alone(
    status: int, code: str
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0})
        gw.script["status"] = [problem(status, code)]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, session_id=gw.session_id
                )
        assert exc.value.http_status == status
        assert gw.calls == [("GET", f"{SESSIONS}/{gw.session_id}")]
        assert session_left_by(exc.value) == gw.session_id

    asyncio.run(run())


def test_one_failing_lane_stops_the_others() -> None:
    async def run() -> None:
        # Six chunks over two lanes. Chunk 1 hangs in flight while chunk 0 is
        # refused for good: nothing further may be started or reported.
        gw = StubGateway(chunk_bytes=8)
        data = bytes(range(48))
        started: list[int] = []
        release_refusal = asyncio.Event()

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "PUT":
                index = int(request.url.path.rsplit("/", 1)[1])
                started.append(index)
                if index == 0:
                    # Hold the refusal until the sibling lane is in flight.
                    await release_refusal.wait()
                    return problem(422, "validation-failed")
                if index == 1:
                    release_refusal.set()
                    await asyncio.Event().wait()
            return await gw(request)

        progress: list[UploadProgress] = []
        async with client_for(handler) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(
                    source=data, threshold=8, parallelism=2, on_progress=progress.append
                )
        assert exc.value.http_status == 422
        assert sorted(started) == [0, 1]
        assert progress == []
        assert gw.count("complete") == 0
        # One refused chunk is no verdict on the session.
        assert gw.abandoned is False

    asyncio.run(run())


def test_a_progress_callback_that_raises_leaves_the_session_in_place() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)

        def explode(_progress: UploadProgress) -> None:
            raise RuntimeError("the caller's handler broke")

        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, parallelism=1, on_progress=explode
                )
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.session_id == gw.session_id
        assert isinstance(exc.value.cause, RuntimeError)
        # The first chunk is stored; nothing says the session is unusable.
        assert gw.put_indices() == [0]
        assert gw.abandoned is False

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Resume: pass session_id; only missing chunks are sent, nothing is re-hashed.
# ---------------------------------------------------------------------------


def test_resume_sends_only_missing_chunks() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        # Chunks 0 and 1 already landed; only chunk 2 is missing.
        gw.seed_session(total_bytes=40, received={0, 1})
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA, threshold=8, session_id=gw.session_id
            )
        assert result["uri"] == ASSEMBLED_URI
        assert gw.put_indices() == [2]
        # Resume starts with a status read, never a create.
        assert gw.calls[0] == ("GET", f"{SESSIONS}/{gw.session_id}")
        assert gw.count("create") == 0

    asyncio.run(run())


def test_resume_with_a_source_of_another_size_sends_nothing() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0})
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=DATA + b"\x00", threshold=8, session_id=gw.session_id
                )
        assert exc.value.code == "SOURCE_MISMATCH"
        # Only the status was read: no chunk, no completion, and the session
        # stays for the right source.
        assert gw.calls == [("GET", f"{SESSIONS}/{gw.session_id}")]
        assert exc.value.session_id == gw.session_id

    asyncio.run(run())


def test_resume_refuses_a_session_of_other_content_of_the_same_size() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        # The session was created for other bytes of the same length.
        gw.seed_session(total_bytes=40, received={0})
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=DATA,
                    threshold=8,
                    session_id=gw.session_id,
                    expected_sha256=hashlib.sha256(DATA).hexdigest(),
                )
        assert exc.value.code == "SOURCE_MISMATCH"
        assert exc.value.session_id == gw.session_id
        # Only the status was read: no chunk went into it and it was not completed.
        assert gw.calls == [("GET", f"{SESSIONS}/{gw.session_id}")]

    asyncio.run(run())


def test_resume_goes_on_when_the_digest_is_the_sessions_own() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0, 1})
        gw.declared_sha256 = hashlib.sha256(DATA).hexdigest()
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA,
                threshold=8,
                session_id=gw.session_id,
                expected_sha256=gw.declared_sha256.upper(),
            )
        assert result["uri"] == ASSEMBLED_URI
        assert gw.put_indices() == [2]

    asyncio.run(run())


@pytest.mark.parametrize("threshold", [64, 8], ids=["one request", "a session"])
def test_a_new_upload_refuses_a_file_that_changed_since_it_was_hashed(threshold: int) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=bytes(len(DATA)),
                    threshold=threshold,
                    expected_sha256=hashlib.sha256(DATA).hexdigest(),
                )
        assert exc.value.code == "SOURCE_MISMATCH"
        assert session_left_by(exc.value) is None
        assert gw.calls == []

    asyncio.run(run())


def test_a_new_upload_takes_the_digest_in_either_letter_case() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA,
                threshold=8,
                expected_sha256=hashlib.sha256(DATA).hexdigest().upper(),
            )
        assert result["uri"] == ASSEMBLED_URI
        assert gw.put_indices() == [0, 1, 2]

    asyncio.run(run())


@pytest.mark.parametrize("repeats", [True, False], ids=["repeats itself", "refuses"])
def test_resume_of_a_finished_session_returns_its_file_without_sending(repeats: bool) -> None:
    """The gateway has the file already. What storing it cost stands in the
    answer to the completion only, so that is asked for again."""

    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0, 1, 2})
        gw.session_state = "completed"
        gw.session_uri = ASSEMBLED_URI
        if not repeats:
            gw.script["complete"] = [problem(409, "conflict")]
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA, threshold=8, session_id=gw.session_id
            )
        assert result["uri"] == ASSEMBLED_URI
        assert result.get("charged_usd_micros") == (12345 if repeats else None)
        assert gw.kinds == ["status", "complete"]

    asyncio.run(run())


def test_resume_of_a_session_being_assembled_only_asks_for_its_completion() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0, 1, 2})
        gw.session_state = "assembling"
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA, threshold=8, session_id=gw.session_id
            )
        assert result["uri"] == ASSEMBLED_URI
        assert gw.put_count == 0
        assert gw.count("complete") == 1

    asyncio.run(run())


def test_resume_of_a_session_the_gateway_does_not_know_raises_its_refusal() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["status"] = [problem(404, "not-found")]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, session_id=gw.session_id
                )
        assert exc.value.http_status == 404
        # Nothing of the caller's is known to exist there: nothing is deleted.
        assert gw.calls == [("GET", f"{SESSIONS}/{gw.session_id}")]

    asyncio.run(run())


@pytest.mark.parametrize("state", ["failed", "expired"])
def test_resume_of_a_dead_session_reports_session_failed(state: str) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0})
        gw.session_state = state
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, session_id=gw.session_id
                )
        assert exc.value.code == "SESSION_FAILED"
        # Nothing to resume, so the error does not offer the session.
        assert exc.value.session_id is None
        assert gw.put_count == 0

    asyncio.run(run())


def test_a_status_read_that_keeps_failing_on_resume_names_the_session(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.seed_session(total_bytes=40, received={0})
        gw.script["status"] = [httpx.ConnectError("connection reset") for _ in range(5)]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, session_id=gw.session_id
                )
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.session_id == gw.session_id
        assert isinstance(exc.value.cause, httpx.ConnectError)
        assert gw.count("status") == 5
        assert gw.abandoned is False

    asyncio.run(run())


# ---------------------------------------------------------------------------
# 409 incomplete-upload at /complete → resend the gap → retry.
# ---------------------------------------------------------------------------


def test_incomplete_upload_resends_dropped_chunks() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.drop_on_first_complete = {1}  # server forgets chunk 1 after the first complete
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=DATA, threshold=8)
        assert result["uri"] == ASSEMBLED_URI
        # Chunk 1 was PUT twice (initial + resend); 4 PUTs total.
        assert sorted(gw.put_indices()) == [0, 1, 1, 2]
        # Two complete attempts (the first 409'd).
        assert gw.count("complete") == 2

    asyncio.run(run())


def test_progress_is_monotonic_across_a_409_resend() -> None:
    async def run() -> None:
        # The first /complete 409s (server dropped chunk 1), so the driver resends
        # the gap and retries. Progress must NEVER regress: a single accumulating
        # byte count spans the initial upload AND the resend. The resent chunk
        # adds to the running total rather than restarting it at one chunk.
        gw = StubGateway(chunk_bytes=16)
        gw.drop_on_first_complete = {1}
        progress: list[UploadProgress] = []
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(
                source=DATA,
                threshold=8,
                parallelism=1,  # deterministic order for the byte-count assertion
                on_progress=progress.append,
            )
        assert result["uri"] == ASSEMBLED_URI
        sent = [p["bytes_sent"] for p in progress]
        # 4 chunk PUTs total → 4 progress callbacks (3 initial + 1 resend of chunk 1).
        assert len(sent) == 4
        # Strictly non-decreasing: the resend continued forward, never dropping
        # back to a single-chunk count.
        assert sent == sorted(sent), sent
        # Initial pass reaches the full 40 bytes; the resend keeps climbing past it.
        assert sent[2] == 40
        assert sent[-1] == 40 + 16  # the resent 16-byte chunk 1 adds on top
        assert all(p["total_bytes"] == 40 and p["chunks_total"] == 3 for p in progress)

    asyncio.run(run())


def test_a_session_that_stays_incomplete_ends_in_the_gateways_own_refusal() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["complete"] = [problem(409, "incomplete-upload") for _ in range(3)]
        async with client_for(gw) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8)
        assert exc.value.code == "incomplete-upload"
        # Asked three times (the first, then once after each of two re-reads).
        assert gw.count("complete") == 3
        assert gw.count("status") == 2

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Abandon (DELETE) — explicit + idempotent 404/410.
# ---------------------------------------------------------------------------


def test_abandon_upload_session_issues_delete() -> None:
    async def run() -> None:
        gw = StubGateway()
        async with client_for(gw) as client:
            await client.poe.abandon_upload_session(gw.session_id)
        assert gw.calls == [("DELETE", f"{SESSIONS}/{gw.session_id}")]

    asyncio.run(run())


@pytest.mark.parametrize("status", [404, 410])
def test_abandon_is_idempotent_on_already_gone(status: int) -> None:
    async def run() -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return problem(status, "not-found")

        async with client_for(handler) as client:
            # No exception: an already-reclaimed session is success.
            await client.poe.abandon_upload_session("44444444-4444-4444-4444-444444444444")

    asyncio.run(run())


def test_abandon_reports_a_gateway_that_could_not_delete() -> None:
    async def run() -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return problem(500, "internal-error")

        async with client_for(handler) as client:
            with pytest.raises(Label309HttpError) as exc:
                await client.poe.abandon_upload_session("44444444-4444-4444-4444-444444444444")
        assert exc.value.http_status == 500

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Cancel → the session is deleted, UploadCancelledError is raised.
# ---------------------------------------------------------------------------


def test_cooperative_cancel_abandons_session_and_raises() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)

        # Cancel only AFTER the session exists (so an abandon DELETE is issued):
        # return False until the session-created callback fires.
        state = {"session_created": False}

        def cancel() -> bool:
            return state["session_created"]

        async with client_for(gw) as client:
            with pytest.raises(UploadCancelledError) as exc:
                await client.poe.upload_resumable(
                    source=b"z" * 40,
                    threshold=8,
                    cancel=cancel,
                    on_session_created=lambda _sid: state.__setitem__("session_created", True),
                )
        # The session was abandoned (DELETE issued) on cancel, so there is
        # nothing left for the caller to clean up.
        assert gw.abandoned is True
        assert exc.value.session_id is None
        assert gw.put_count == 0

    asyncio.run(run())


def test_cancel_before_session_raises_without_delete() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        async with client_for(gw) as client:
            with pytest.raises(UploadCancelledError):
                await client.poe.upload_resumable(
                    source=b"z" * 40, threshold=8, cancel=lambda: True
                )
        # Cancelled before any session existed → nothing was sent at all.
        assert gw.calls == []

    asyncio.run(run())


def test_cancel_during_a_retry_wait_deletes_the_session(waits: list[float]) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [problem(503, "service-unavailable") for _ in range(5)]

        # The caller cancels while the driver waits before its first retry.
        def cancel() -> bool:
            return len(waits) > 0

        async with client_for(gw) as client:
            with pytest.raises(UploadCancelledError):
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, parallelism=1, cancel=cancel
                )
        assert gw.put_indices() == [0]
        assert gw.abandoned is True

    asyncio.run(run())


def test_task_cancellation_deletes_the_session_and_stays_a_cancellation() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [HANG, HANG, HANG]
        async with client_for(gw) as client:
            task = asyncio.ensure_future(client.poe.upload_resumable(source=DATA, threshold=8))
            while gw.put_count == 0:
                await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert gw.abandoned is True

    asyncio.run(run())


def test_task_cancellation_stays_a_cancellation_when_deleting_the_session_fails() -> None:
    async def run() -> None:
        # The cancellation lands while a chunk PUT is in flight, and the DELETE
        # fails. Whoever cancelled the task still gets the cancellation back;
        # the id of the session that stayed is known from its creation.
        created: list[str] = []
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [HANG, HANG, HANG]
        gw.script["delete"] = [problem(500, "internal-error")]
        async with client_for(gw) as client:
            task = asyncio.ensure_future(
                client.poe.upload_resumable(
                    source=DATA, threshold=8, on_session_created=created.append
                )
            )
            while gw.put_count == 0:
                await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        assert created == [gw.session_id]

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Answers the driver cannot rely on.
# ---------------------------------------------------------------------------


def test_a_create_answer_without_a_chunk_grid_is_malformed() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["create"] = [httpx.Response(201, json={"session_id": gw.session_id})]
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(source=DATA, threshold=8)
        # The session is there, so the caller learns which one.
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.session_id == gw.session_id
        cause = exc.value.cause
        assert isinstance(cause, MalformedResponseError)
        assert (cause.http_status, cause.endpoint) == (201, "/poe/uploads/sessions")
        assert gw.put_count == 0

    asyncio.run(run())


def test_a_chunk_answer_that_is_not_the_gateways_is_not_a_stored_chunk(
    waits: list[float],
) -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [httpx.Response(200, text="<html>ok</html>")]
        progress: list[UploadProgress] = []
        async with client_for(gw) as client:
            with pytest.raises(ResumableUploadError) as exc:
                await client.poe.upload_resumable(
                    source=DATA, threshold=8, parallelism=1, on_progress=progress.append
                )
        assert exc.value.code == "INTERRUPTED"
        assert exc.value.session_id == gw.session_id
        assert isinstance(exc.value.cause, MalformedResponseError)
        assert progress == []
        assert gw.abandoned is False

    asyncio.run(run())


def test_a_single_request_answer_without_an_entry_is_malformed() -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["uploads"] = [httpx.Response(200, json={"uploads": []})]
        async with client_for(gw) as client:
            with pytest.raises(MalformedResponseError):
                await client.poe.upload_resumable(source=b"hello")

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Time limits.
# ---------------------------------------------------------------------------


def test_a_request_that_outlives_its_limit_fails_as_a_timeout() -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["delete"] = [HANG]
        # The caller's HTTP client has no timeout of its own: the limit must
        # still hold.
        http_client = httpx.AsyncClient(transport=httpx.MockTransport(gw), timeout=None)  # noqa: S113
        client = Label309Client(
            api_key=API_KEY,
            base_url=BASE,
            http_client=http_client,
            timeouts=ClientTimeouts(request_seconds=0.05),
        )
        async with client:
            with pytest.raises(RequestTimeoutError) as exc:
                await client.poe.abandon_upload_session(gw.session_id)
        assert exc.value.endpoint == f"/poe/uploads/sessions/{gw.session_id}"
        assert exc.value.timeout_seconds == 0.05
        await http_client.aclose()

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Source adapters: bytes, path, file-like all upload identically.
# ---------------------------------------------------------------------------


class _ReusedBufferSource:
    """A source that hands out the buffer it keeps writing to, the way a caller
    that recycles one read buffer does."""

    def __init__(self, data: bytes) -> None:
        self.buffer = bytearray(data)

    @property
    def size(self) -> int:
        return len(self.buffer)

    async def slice(self, start: int, end: int) -> bytes:
        if start == 0 and end == len(self.buffer):
            return self.buffer  # type: ignore[return-value]
        return self.buffer[start:end]  # type: ignore[return-value]

    async def stream(self) -> Any:
        yield bytes(self.buffer)


def test_a_repeated_single_request_carries_the_bytes_of_the_first_attempt(
    waits: list[float],
) -> None:
    async def run() -> None:
        source = _ReusedBufferSource(b"first-content")
        gw = StubGateway()

        async def gateway(request: httpx.Request) -> httpx.Response:
            first = gw.count("uploads") == 0
            response = await gw(request)
            if first:
                # The caller reuses its buffer while the first attempt fails.
                source.buffer[:] = b"other-content"
            return response

        gw.script["uploads"] = [problem(503, "service-unavailable")]
        async with client_for(gateway) as client:
            result = await client.poe.upload_resumable(source=source)
        sent = [multipart_file(request.content) for request in gw.of("uploads")]
        assert sent == [b"first-content", b"first-content"]
        assert result["sha256"] == hashlib.sha256(b"first-content").hexdigest()

    asyncio.run(run())


def test_the_charge_the_gateway_names_is_carried_in_the_result() -> None:
    async def run() -> None:
        gw = StubGateway(chunk_bytes=16)
        gw.script["uploads"] = [
            PASS,
            httpx.Response(
                200,
                json={
                    "uploads": [
                        {
                            "idx": 0,
                            "ok": True,
                            "uri": SINGLE_SHOT_URI,
                            "sha256": hashlib.sha256(b"hello").hexdigest(),
                            "bytes": 5,
                        }
                    ]
                },
            ),
        ]
        async with client_for(gw) as client:
            small = await client.poe.upload_resumable(source=b"hello")
            unnamed = await client.poe.upload_resumable(source=b"hello")
            chunked = await client.poe.upload_resumable(source=DATA, threshold=8)
        assert small["charged_usd_micros"] == 7
        # A file that matched stored bytes before it was sent names no charge.
        assert "charged_usd_micros" not in unnamed
        assert chunked["charged_usd_micros"] == 12345

    asyncio.run(run())


def test_path_source_uploads_same_as_bytes(tmp_path: Any) -> None:
    async def run() -> None:
        data = bytes((i * 7) & 0xFF for i in range(40))
        file_path = tmp_path / "blob.bin"
        file_path.write_bytes(data)

        gw = StubGateway(chunk_bytes=16)
        async with client_for(gw) as client:
            result = await client.poe.upload_resumable(source=str(file_path), threshold=8)
        assert result["uri"] == ASSEMBLED_URI
        # The declared whole-file digest the gateway received matches the file.
        assert gw.declared_sha256 == hashlib.sha256(data).hexdigest()
        assert gw.received == {0, 1, 2}

    asyncio.run(run())


def test_threshold_constant_is_48_mib() -> None:
    assert RESUMABLE_THRESHOLD_BYTES == 50_331_648

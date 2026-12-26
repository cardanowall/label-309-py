"""Pins the client against the shared cross-SDK vectors in
``tests/fixtures/client/``: how a ``Retry-After`` header is read, how long each
kind of request is given, and what the client makes of a gateway's 2xx answers.
The Rust and TypeScript SDKs assert the same files, so the three read the same
gateway the same way.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from cardanowall.client import resumable_upload
from cardanowall.client.invalid_client_config_error import InvalidClientConfigError
from cardanowall.client.label309_client import Label309Client
from cardanowall.client.malformed_response_error import MalformedResponseError
from cardanowall.client.partial_upload_error import PartialUploadError
from cardanowall.client.poe_failed_error import PoeFailedError
from cardanowall.client.rate_limited_error import RateLimitedError
from cardanowall.client.resumable_upload import ResumableUploadError
from cardanowall.client.transport import (
    ClientTimeouts,
    chunk_put_timeout_ms,
    complete_timeout_ms,
    parse_retry_after,
    single_shot_timeout_ms,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "client"
BASE = "http://test.example/api/v1"


def _load(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))
    return loaded


RETRY_AFTER = _load("retry-after.json")["vectors"]
TIMEOUTS = _load("timeouts.json")["vectors"]
RESPONSES = _load("responses.json")
HEADER_VALUES = _load("header-values.json")["vectors"]


def _cases(section: str) -> list[Any]:
    return [pytest.param(case, id=case["name"]) for case in RESPONSES[section]]


def _answering(case: dict[str, Any]) -> tuple[Label309Client, list[httpx.Request]]:
    """A client whose gateway gives the case's raw body to every request."""
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            case.get("http_status", 200),
            content=case["body"].encode("utf-8"),
            headers={"content-type": "application/json"},
        )

    client = Label309Client(
        api_key="opaque-bearer-fixture-token",
        base_url=BASE,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    return client, requests


def _expect_malformed(
    case: dict[str, Any], call: Callable[[Label309Client], Awaitable[Any]], endpoint: str
) -> None:
    async def run() -> None:
        client, requests = _answering(case)
        async with client:
            with pytest.raises(MalformedResponseError) as exc:
                await call(client)
        # The error says which answer could not be relied on, and the request
        # is not sent a second time in the hope of a better one.
        assert exc.value.http_status == case.get("http_status", 200)
        assert exc.value.endpoint == endpoint
        assert len(requests) == 1

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Retry-After
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("vector", RETRY_AFTER, ids=[repr(v["header"]) for v in RETRY_AFTER])
def test_retry_after_header_is_read_as_the_vector_says(vector: dict[str, Any]) -> None:
    assert parse_retry_after(vector["header"]) == vector["seconds"]


def test_an_absent_retry_after_header_reads_as_none() -> None:
    assert parse_retry_after(None) is None


# The vectors a header can carry over the wire unchanged: an HTTP stack trims
# surrounding whitespace and cannot send a non-ASCII digit, so those forms
# reach only the parser, which the test above covers.
_ON_THE_WIRE = [
    v for v in RETRY_AFTER if v["header"].isascii() and v["header"] == v["header"].strip()
]


@pytest.mark.parametrize("vector", _ON_THE_WIRE, ids=[repr(v["header"]) for v in _ON_THE_WIRE])
def test_a_typed_http_error_carries_the_header_as_the_vector_reads_it(
    vector: dict[str, Any],
) -> None:
    async def run() -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                429,
                headers={"retry-after": vector["header"]},
                json={"code": "rate-limited", "title": "Too Many Requests", "status": 429},
            )

        async with Label309Client(
            base_url=BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        ) as client:
            with pytest.raises(RateLimitedError) as exc:
                await client.account.balance()
        assert exc.value.retry_after_seconds == vector["seconds"]

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Time limits
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("vector", TIMEOUTS, ids=[str(v["bytes"]) for v in TIMEOUTS])
def test_request_time_limits_match_the_vector(vector: dict[str, Any]) -> None:
    defaults = ClientTimeouts()
    assert chunk_put_timeout_ms(defaults, vector["bytes"]) == vector["chunk_put_ms"]
    assert single_shot_timeout_ms(defaults, vector["bytes"]) == vector["single_shot_ms"]
    assert complete_timeout_ms(defaults, vector["bytes"]) == vector["complete_ms"]


def test_the_default_limits_are_the_ones_the_vectors_assume() -> None:
    defaults = ClientTimeouts()
    assert defaults.request_ms == 60_000
    assert defaults.upload_ms == 330_000


# ---------------------------------------------------------------------------
# POST /poe/uploads
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases("uploads"))
def test_uploads_answer(case: dict[str, Any]) -> None:
    async def uploads(client: Label309Client) -> Any:
        return await client.poe.uploads(target="arweave", data=[b"hello"])

    if case["expect"] == "malformed":
        _expect_malformed(case, uploads, "/poe/uploads")
        return

    async def run() -> None:
        client, requests = _answering(case)
        async with client:
            out = await uploads(client)
        # The raw call hands the entries over as the gateway gave them.
        assert out == json.loads(case["body"])
        entry = out["uploads"][0]
        kind = {"ok": "ok", "failure": "ok", "accepted": "accepted"}[case["expect"]]
        assert entry.get(kind) is (case["expect"] != "failure")
        assert len(requests) == 1

    asyncio.run(run())


# ---------------------------------------------------------------------------
# POST /poe/publish
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases("publish"))
def test_publish_answer(case: dict[str, Any]) -> None:
    async def publish(client: Label309Client) -> Any:
        return await client.poe.publish(record="aa", quote_id="q")

    if case["expect"] == "malformed":
        _expect_malformed(case, publish, "/poe/publish")
        return

    async def run() -> None:
        client, _requests = _answering(case)
        async with client:
            if case["expect"] == "failed":
                with pytest.raises(PoeFailedError) as exc:
                    await publish(client)
                assert exc.value.snapshot["id"] == json.loads(case["body"])["id"]
                assert exc.value.snapshot["status"] == "failed"
                return
            out = await publish(client)
        body = json.loads(case["body"])
        assert out["id"] == body["id"]
        # A status this client does not know is passed through, not refused.
        assert out["status"] == body["status"]
        assert out["dedup_hit"] is case["dedup_hit"]

    asyncio.run(run())


# ---------------------------------------------------------------------------
# POST /poe/quote
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases("quote"))
def test_quote_answer(case: dict[str, Any]) -> None:
    async def quote(client: Label309Client) -> Any:
        return await client.poe.quote(record_bytes=1, recipient_count=0, file_sizes=[])

    if case["expect"] == "malformed":
        _expect_malformed(case, quote, "/poe/quote")
        return

    async def run() -> None:
        client, _requests = _answering(case)
        async with client:
            assert await quote(client) == json.loads(case["body"])

    asyncio.run(run())


# ---------------------------------------------------------------------------
# What the upload helper makes of an upload answer
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases("uploads"))
def test_the_upload_helper_acts_on_an_uploads_answer(
    case: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    file = b"\x01\x02\x03"
    requests: list[str] = []

    async def no_wait(_seconds: float) -> None:
        return None

    monkeypatch.setattr(resumable_upload, "sleep", no_wait)

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request.url.path.removeprefix("/api/v1"))
        if "/attempts/" in request.url.path:
            stored = {
                "sha256": hashlib.sha256(file).hexdigest(),
                "bytes": len(file),
                "uri": "ar://" + "Q" * 43,
            }
            return httpx.Response(
                200, json={"attempt_id": "att-7", "state": "committed", "backend": "x", **stored}
            )
        return httpx.Response(
            case.get("http_status", 200),
            content=case["body"].encode("utf-8"),
            headers={"content-type": "application/json"},
        )

    async def run() -> None:
        client = Label309Client(
            api_key="opaque-bearer-fixture-token",
            base_url=BASE,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )
        async with client:
            upload = client.poe.upload_resumable(source=file)
            outcome = case.get("helper", case["expect"])
            if outcome == "ok":
                entry = json.loads(case["body"])["uploads"][0]
                assert (await upload)["uri"] == entry["uri"]
            elif outcome == "accepted":
                assert (await upload)["uri"] == "ar://" + "Q" * 43
                assert requests[1].startswith("/poe/uploads/attempts/")
                return
            elif outcome == "invalid_receipt":
                with pytest.raises(ResumableUploadError) as refused:
                    await upload
                assert refused.value.code == "INVALID_RECEIPT"
            elif outcome == "malformed":
                with pytest.raises(MalformedResponseError):
                    await upload
            else:
                with pytest.raises(PartialUploadError):
                    await upload
        # Whatever the answer is worth, the file may be stored and paid for: it
        # is not sent again. A backend that is only busy is the exception.
        if outcome != "failure":
            assert requests == ["/poe/uploads"]

    asyncio.run(run())


# ---------------------------------------------------------------------------
# An upload session
# ---------------------------------------------------------------------------


@dataclass
class _SessionGateway:
    """A gateway with one open session for ``file``. It records the chunks it
    is sent."""

    file: bytes
    chunk_bytes: int = 16
    chunk_count: int = 2
    # What the status says, or says differently once a completion was refused.
    status: dict[str, Any] = field(default_factory=dict)
    # Whether the first completion is refused as incomplete.
    incomplete: bool = False
    sent: list[int] = field(default_factory=list)
    _refused: bool = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        digest = hashlib.sha256(self.file).hexdigest()
        if "/chunks/" in path:
            self.sent.append(int(path.rsplit("/", 1)[1]))
            answer = {"index": self.sent[-1], "received": self.sent, "remaining": 0}
            return httpx.Response(200, json={**answer, "complete": True})
        if path.endswith("/complete"):
            if self.incomplete and not self._refused:
                self._refused = True
                self.sent.clear()
                return httpx.Response(409, json={"code": "incomplete-upload", "status": 409})
            stored = {"uri": "ar://" + "G" * 43, "sha256": digest, "bytes": len(self.file)}
            return httpx.Response(200, json={"ok": True, "charged_usd_micros": 1, **stored})
        session: dict[str, Any] = {
            "session_id": "sess-grid",
            "chunk_bytes": self.chunk_bytes,
            "chunk_count": self.chunk_count,
            "received": [],
        }
        if request.method == "GET":
            session |= {"state": "open", "sha256": digest, "total_bytes": len(self.file)}
            session |= self.status
        return httpx.Response(200, json=session)

    def upload(self, *, session_id: str | None, expect: str, sends: list[int]) -> None:
        async def run() -> None:
            client = Label309Client(
                api_key="opaque-bearer-fixture-token",
                base_url=BASE,
                http_client=httpx.AsyncClient(transport=httpx.MockTransport(self)),
            )
            async with client:
                upload = client.poe.upload_resumable(
                    source=self.file, threshold=1, session_id=session_id
                )
                if expect == "ok":
                    assert (await upload)["bytes"] == len(self.file)
                else:
                    with pytest.raises(ResumableUploadError) as caught:
                        await upload
                    assert caught.value.code == "INTERRUPTED"
                    assert caught.value.session_id == "sess-grid"
                    assert isinstance(caught.value.__cause__, MalformedResponseError)
            assert sorted(self.sent) == sends

        asyncio.run(run())


@pytest.mark.parametrize("session_id", [None, "sess-grid"], ids=["new", "resumed"])
@pytest.mark.parametrize("case", _cases("session_grid"))
def test_session_grid(case: dict[str, Any], session_id: str | None) -> None:
    every_index = list(range(min(case["chunk_count"], 4)))
    gateway = _SessionGateway(
        b"\x07" * case["total_bytes"],
        chunk_bytes=case["chunk_bytes"],
        chunk_count=case["chunk_count"],
        status={"missing": every_index},
    )
    ok = case["expect"] == "ok"
    gateway.upload(session_id=session_id, expect=case["expect"], sends=every_index if ok else [])


@pytest.mark.parametrize("case", _cases("session_status"))
def test_session_status(case: dict[str, Any]) -> None:
    named: dict[str, Any] = {key: case[key] for key in ("received", "missing") if key in case}
    _SessionGateway(b"\x07" * 20, status=named).upload(
        session_id="sess-grid", expect=case["expect"], sends=case["sends"]
    )


@pytest.mark.parametrize("case", _cases("session_repair"))
def test_session_repair(case: dict[str, Any]) -> None:
    """A completion is refused as incomplete, and the status is read again."""
    _SessionGateway(b"\x07" * 20, status=case["status"], incomplete=True).upload(
        session_id=None, expect=case["expect"], sends=case["sends"]
    )


# ---------------------------------------------------------------------------
# GET /records, GET /records/count
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases("records_list"))
def test_records_list_answer(case: dict[str, Any]) -> None:
    async def list_records(client: Label309Client) -> Any:
        return await client.records.list()

    if case["expect"] == "malformed":
        _expect_malformed(case, list_records, "/records")
        return

    async def run() -> None:
        client, _requests = _answering(case)
        async with client:
            page = await list_records(client)
        # A record still being submitted has no transaction yet and is listed
        # all the same.
        assert [row["tx_hash"] for row in page["data"]] == case["tx_hashes"]
        assert page["tip_block_height"] == case["tip_block_height"]

    asyncio.run(run())


@pytest.mark.parametrize("case", _cases("records_count"))
def test_records_count_answer(case: dict[str, Any]) -> None:
    async def count(client: Label309Client) -> Any:
        return await client.records.count({"signer": "c" * 64})

    if case["expect"] == "malformed":
        _expect_malformed(case, count, "/records/count")
        return

    async def run() -> None:
        client, _requests = _answering(case)
        async with client:
            assert await count(client) == json.loads(case["body"])

    asyncio.run(run())


# ---------------------------------------------------------------------------
# GET /account/balance
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", _cases("balance"))
def test_balance_answer(case: dict[str, Any]) -> None:
    async def balance(client: Label309Client) -> Any:
        return await client.account.balance()

    if case["expect"] == "malformed":
        _expect_malformed(case, balance, "/account/balance")
        return

    async def run() -> None:
        client, _requests = _answering(case)
        async with client:
            assert await balance(client) == json.loads(case["body"])

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Values the caller supplies for a request header
# ---------------------------------------------------------------------------


def _header_values(accepted: bool) -> list[Any]:
    return [
        pytest.param(vector["value"], id=vector["name"])
        for vector in HEADER_VALUES
        if vector["accepted"] is accepted
    ]


def _shown_by(error: BaseException) -> str:
    """Every form in which an error is printed or passed on."""
    return f"{error}\n{error!r}\n{error.args!r}"


@pytest.mark.parametrize("value", _header_values(accepted=False))
def test_an_api_key_a_header_cannot_carry_is_refused_without_quoting_it(value: str) -> None:
    with pytest.raises(InvalidClientConfigError) as exc:
        Label309Client(api_key=value, base_url=BASE)
    assert value not in _shown_by(exc.value)


@pytest.mark.parametrize("value", _header_values(accepted=False))
def test_an_idempotency_key_a_header_cannot_carry_is_refused_before_anything_is_sent(
    value: str,
) -> None:
    async def run() -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(500)

        async with Label309Client(
            base_url=BASE, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        ) as client:
            with pytest.raises(ValueError) as on_publish:
                await client.poe.publish(record="aa", quote_id="q", idempotency_key=value)
            # A chunked upload would send the key last, after every chunk.
            with pytest.raises(ValueError) as on_upload:
                await client.poe.upload_resumable(
                    source=b"x" * 64, threshold=8, idempotency_key=value
                )
        for raised in (on_publish, on_upload):
            assert value not in _shown_by(raised.value)
        assert requests == []

    asyncio.run(run())


@pytest.mark.parametrize("value", _header_values(accepted=True))
def test_a_key_of_visible_ascii_is_sent_as_given(value: str) -> None:
    async def run() -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(202, json={"id": "poe-1", "status": "pending"})

        async with Label309Client(
            api_key=value,
            base_url=BASE,
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        ) as client:
            await client.poe.publish(record="aa", quote_id="q", idempotency_key=value)
        # The space left over in front of an empty key is not part of the value.
        assert requests[0].headers["authorization"].strip() == f"Bearer {value}".strip()
        assert requests[0].headers["idempotency-key"] == value

    asyncio.run(run())

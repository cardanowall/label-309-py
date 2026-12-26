"""The retry of a failed sealed publish, and what a publish may cost once its
files are stored.

A retry must not turn one publish into two: record bytes that exist are
published as they are, and until they exist the retry goes on with the seal,
the receipts and the session of the first call. A session passed in comes back
with every failure that happens before its item is stored. The price cap is
held against what storage was charged plus what the publish charges, over the
vectors every SDK shares. A cancelled task keeps the receipts its callback was
given.

The tests drive a fake gateway and assert on the requests a call does and does
not make, and on the bytes it publishes.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import json
import pathlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, cast

import httpx
import pytest

from cardanowall._crypto.seed_derive import derive_x25519_keypair_from_seed
from cardanowall._crypto.sig import get_public_key_ed25519, sign_ed25519
from cardanowall.client import (
    FileToStore,
    price_after_storing,
    price_while_storing,
    resumable_upload,
)
from cardanowall.client.invalid_upload_receipt_error import InvalidUploadReceiptError
from cardanowall.client.max_usd_exceeded_error import MaxUsdExceededError
from cardanowall.client.partial_upload_error import PartialUploadError
from cardanowall.client.publish import PublishError
from cardanowall.client.resumable_upload import ResumableUploadError
from cardanowall.client.sealed import (
    PassphraseKdfParams,
    PreparedSeal,
    SealedUploadSession,
    SubmitSealedError,
    UploadReceipt,
    seal_prepare,
)
from cardanowall.client.types import QuoteResponse
from cardanowall.poe_standard import ValidateOk, validate

from ._gateway_stub import client_for, multipart_file, problem, refused_upload

LIVE = "2100-01-01T00:00:00Z"
EXPIRED = "2000-01-01T00:00:00Z"

QUOTE: dict[str, Any] = {
    "quote_id": "01956b41-7c00-7000-8000-000000000001",
    "amount": "42",
    "currency": "USD",
    "expires_at": LIVE,
}

PUBLISHED: dict[str, Any] = {
    "id": "poe_06bqrjg0csvqfanaqexvqexvqc",
    "tx_hash": None,
    "status": "submitting",
    "items_count": 1,
    "signed": False,
    "sealed": True,
    "items": [],
    "conformance_profile": "sealed",
    "balance_after_usd_micros": "4500000",
}

SUPERSEDES = "cd" * 32
PASSPHRASE = "correct horse battery"
# The cheapest key derivation the standard allows, so the tests stay fast.
FAST_KDF = PassphraseKdfParams(m=65536, t=3, p=1)

QUOTE_PATH = "/poe/quote"
UPLOADS_PATH = "/poe/uploads"
PUBLISH_PATH = "/poe/publish"


def _ar_uri(fill: str) -> str:
    return "ar://" + fill * 43


def _json(body: dict[str, Any], status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=body)


def _unavailable() -> httpx.Response:
    return problem(503, "service-unavailable")


@dataclass(frozen=True)
class _Seen:
    """One request the gateway received."""

    method: str
    # The path below the API base, e.g. ``/poe/publish``.
    path: str
    content: bytes

    def json(self) -> dict[str, Any]:
        return cast("dict[str, Any]", json.loads(self.content))

    def file(self) -> bytes:
        """The file an upload request carries."""
        return multipart_file(self.content)


_Route = Callable[[_Seen], "httpx.Response | Awaitable[httpx.Response]"]


class _Gateway:
    """A gateway driven by one routing function. Every request is recorded, so
    a test can state exactly which calls a flow made."""

    def __init__(self, route: _Route) -> None:
        self._route = route
        self.seen: list[_Seen] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        seen = _Seen(
            method=request.method,
            path=request.url.path.removeprefix("/api/v1"),
            content=request.content,
        )
        self.seen.append(seen)
        answer = self._route(seen)
        return answer if isinstance(answer, httpx.Response) else await answer

    def calls(self) -> list[str]:
        return [f"{request.method} {request.path}" for request in self.seen]


def _unexpected(seen: _Seen) -> httpx.Response:
    raise AssertionError(f"unexpected {seen.method} {seen.path}")


def _stored_upload(seen: _Seen, uri: str, charged: int | None = None) -> httpx.Response:
    """Answers a single-request upload the way a gateway does: with the digest
    of the bytes it was sent, and the charge when the test names one."""
    data = seen.file()
    stored: dict[str, Any] = {
        "idx": 0,
        "ok": True,
        "uri": uri,
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
    if charged is not None:
        stored["charged_usd_micros"] = charged
    return _json({"uploads": [stored]})


def _failing_once() -> _Gateway:
    """A gateway whose first publish fails after it stored every upload."""
    publishes = 0
    uploads = 0

    def route(seen: _Seen) -> httpx.Response:
        nonlocal publishes, uploads
        if seen.path == QUOTE_PATH:
            return _json(QUOTE)
        if seen.path == UPLOADS_PATH:
            uploads += 1
            return _stored_upload(seen, _ar_uri("ABCDEFGH"[uploads - 1]))
        if seen.path == PUBLISH_PATH:
            publishes += 1
            return _unavailable() if publishes == 1 else _json(PUBLISHED, 202)
        return _unexpected(seen)

    return _Gateway(route)


def _recipients(count: int) -> list[bytes]:
    return [
        derive_x25519_keypair_from_seed(bytes([i]) * 32)["public_key"] for i in range(1, count + 1)
    ]


def _prepared(*contents: str) -> PreparedSeal:
    return seal_prepare(items=list(contents), recipients=_recipients(1), kem="x25519")


def _receipt(prepared: PreparedSeal, index: int, uri: str, charged: Any = None) -> UploadReceipt:
    """The receipt an earlier call would hold for one stored item."""
    item = prepared.items[index]
    return UploadReceipt(
        item_id=item.item_id,
        uri=uri,
        ciphertext_sha256=hashlib.sha256(item.ciphertext).digest(),
        bytes=len(item.ciphertext),
        charged_usd_micros=charged,
    )


class _CountingSigner:
    """A signer that counts what it is asked to sign, like a key that wants a
    touch each time."""

    def __init__(self) -> None:
        self._seed = b"\x42" * 32
        self.signed = 0

    @property
    def signer_pubkey(self) -> bytes:
        return get_public_key_ed25519(self._seed)

    async def sign(self, sig_structure_bytes: bytes, /) -> bytes:
        self.signed += 1
        return sign_ed25519(self._seed, sig_structure_bytes)


class _ShortKeySigner:
    """A signer whose public key is not an Ed25519 key."""

    signer_pubkey = bytes(3)

    def sign(self, sig_structure_bytes: bytes, /) -> bytes:
        raise AssertionError("a signer of the wrong shape is never asked to sign")


async def _failure(call: Awaitable[object]) -> SubmitSealedError:
    with pytest.raises(SubmitSealedError) as caught:
        await call
    return caught.value


async def _reached(point: asyncio.Event, call: asyncio.Future[Any]) -> None:
    """Lets the call run until it reaches the point. A call that ends before
    it gets there fails the test instead of leaving it waiting."""
    while not point.is_set():
        assert not call.done(), "the call ended before it got this far"
        await asyncio.sleep(0)


def _published_record(seen: _Seen) -> str:
    return cast("str", seen.json()["record"])


# ---------------------------------------------------------------------------
# A retry publishes the record that already exists.
# ---------------------------------------------------------------------------


def test_two_phase_the_same_call_plus_what_the_error_holds_sends_the_same_bytes() -> None:
    async def run() -> None:
        signing = _CountingSigner()
        gw = _failing_once()
        async with client_for(gw) as client:
            submit = functools.partial(
                client.poe.submit_sealed,
                prepared=_prepared("signed once"),
                signer=signing,
                supersedes=SUPERSEDES,
                max_usd_micros=42,
            )
            error = await _failure(submit())
            first_record = _published_record(gw.seen[2])

            gw.seen.clear()
            submission = await submit(
                uploaded=error.uploads,
                upload_session=error.upload_session,
                record_bytes=error.record_bytes,
            )

        assert gw.calls() == ["POST /poe/quote", "POST /poe/publish"]
        assert _published_record(gw.seen[1]) == first_record
        assert submission.record_bytes.hex() == first_record
        assert signing.signed == 1
        # The quote is for the bytes that exist, not for an estimate of them.
        assert error.record_bytes is not None
        assert gw.seen[0].json()["record_bytes"] == len(error.record_bytes)

    asyncio.run(run())


@pytest.mark.parametrize("view", [bytearray, memoryview])
def test_record_bytes_in_a_buffer_are_published_as_they_were_when_passed(
    view: Callable[[bytearray], bytearray | memoryview],
) -> None:
    async def run() -> None:
        prepared = _prepared("copied once")
        buffer = bytearray()
        publishes = 0

        def route(seen: _Seen) -> httpx.Response:
            nonlocal publishes
            if seen.path == QUOTE_PATH:
                # The caller reuses its buffer while the call is on its way.
                buffer[:] = bytes(len(buffer))
                return _json(QUOTE)
            if seen.path == UPLOADS_PATH:
                return _stored_upload(seen, _ar_uri("A"))
            if seen.path == PUBLISH_PATH:
                publishes += 1
                return _unavailable() if publishes == 1 else _json(PUBLISHED, 202)
            return _unexpected(seen)

        gw = _Gateway(route)
        async with client_for(gw) as client:
            error = await _failure(client.poe.submit_sealed(prepared=prepared))
            assert error.record_bytes is not None
            record = error.record_bytes
            buffer[:] = record

            gw.seen.clear()
            submission = await client.poe.submit_sealed(
                prepared=prepared,
                uploaded=error.uploads,
                record_bytes=buffer if view is bytearray else view(buffer),
            )

        assert bytes(buffer) != record
        assert gw.seen[0].json()["record_bytes"] == len(record)
        assert _published_record(gw.seen[1]) == record.hex()
        assert submission.record_bytes == record
        assert type(submission.record_bytes) is bytes

    asyncio.run(run())


def test_one_shot_the_same_call_plus_the_error_seals_nothing_and_stores_nothing() -> None:
    async def run() -> None:
        signing = _CountingSigner()
        gw = _failing_once()
        async with client_for(gw) as client:
            publish = functools.partial(
                client.poe.publish_sealed,
                items=["sealed once, signed once"],
                recipients=_recipients(1),
                kem="x25519",
                signer=signing,
                supersedes=SUPERSEDES,
                max_usd_micros=42,
            )
            error = await _failure(publish())
            first_record = _published_record(gw.seen[2])

            gw.seen.clear()
            submission = await publish(retry=error)

        assert gw.calls() == ["POST /poe/quote", "POST /poe/publish"]
        assert _published_record(gw.seen[1]) == first_record
        assert submission.uploads == error.uploads
        assert signing.signed == 1

    asyncio.run(run())


def test_one_shot_before_a_record_exists_the_retry_goes_on_with_the_same_seal() -> None:
    async def run() -> None:
        signing = _CountingSigner()
        stored: list[str] = []
        uploads = 0

        def route(seen: _Seen) -> httpx.Response:
            nonlocal uploads
            if seen.path == QUOTE_PATH:
                return _json(QUOTE)
            if seen.path == UPLOADS_PATH:
                uploads += 1
                # The second upload of the first call is refused for good.
                if uploads == 2:
                    return refused_upload("content-rejected")
                stored.append(hashlib.sha256(seen.file()).hexdigest())
                return _stored_upload(seen, _ar_uri("ABCDEFGH"[uploads]))
            if seen.path == PUBLISH_PATH:
                return _json(PUBLISHED, 202)
            return _unexpected(seen)

        gw = _Gateway(route)
        async with client_for(gw) as client:
            publish = functools.partial(
                client.poe.publish_sealed,
                items=["first", "second"],
                recipients=_recipients(1),
                kem="x25519",
                signer=signing,
                supersedes=SUPERSEDES,
            )
            error = await _failure(publish())
            assert error.record_bytes is None
            assert isinstance(error.prepared, PreparedSeal)
            sealed = error.prepared

            gw.seen.clear()
            submission = await publish(retry=error)

        # Only the item that was not stored goes up, and it is the ciphertext
        # of the first call's seal, not of a new one.
        assert gw.calls() == ["POST /poe/quote", "POST /poe/uploads", "POST /poe/publish"]
        assert stored == [item.item_id for item in sealed.items]
        validated = validate(submission.record_bytes)
        assert isinstance(validated, ValidateOk)
        assert validated.record["supersedes"].hex() == SUPERSEDES
        assert len(validated.record["sigs"]) == 1
        assert signing.signed == 1

    asyncio.run(run())


def test_the_passphrase_one_shot_retries_the_same_way() -> None:
    async def run() -> None:
        gw = _failing_once()
        async with client_for(gw) as client:
            publish = functools.partial(
                client.poe.publish_passphrase_sealed,
                items=["shared secret"],
                passphrase=PASSPHRASE,
                params=FAST_KDF,
            )
            error = await _failure(publish())

            gw.seen.clear()
            await publish(retry=error)

        assert gw.calls() == ["POST /poe/quote", "POST /poe/publish"]
        assert error.record_bytes is not None
        assert _published_record(gw.seen[1]) == error.record_bytes.hex()

    asyncio.run(run())


def test_record_bytes_without_a_receipt_for_every_item_are_not_published() -> None:
    async def run() -> None:
        prepared = _prepared("first", "second")
        gw = _failing_once()
        async with client_for(gw) as client:
            first = await _failure(client.poe.submit_sealed(prepared=prepared))

            gw.seen.clear()
            error = await _failure(
                client.poe.submit_sealed(
                    prepared=prepared,
                    uploaded=first.uploads[:1],
                    record_bytes=first.record_bytes,
                )
            )

        assert isinstance(error.cause, InvalidUploadReceiptError)
        assert gw.calls() == []
        # Nothing the caller passed in is lost with the refusal.
        assert len(error.uploads) == 1
        assert first.record_bytes is not None
        assert error.record_bytes == first.record_bytes

    asyncio.run(run())


def test_an_error_of_the_other_kind_of_seal_is_refused_with_everything_it_held() -> None:
    async def run() -> None:
        gw = _failing_once()
        async with client_for(gw) as client:
            passphrase_error = await _failure(
                client.poe.publish_passphrase_sealed(
                    items=["x"], passphrase=PASSPHRASE, params=FAST_KDF
                )
            )

            gw.seen.clear()
            error = await _failure(
                client.poe.publish_sealed(
                    items=["x"], recipients=_recipients(1), kem="x25519", retry=passphrase_error
                )
            )

        assert gw.calls() == []
        assert error.prepared is passphrase_error.prepared
        assert error.uploads == passphrase_error.uploads
        assert passphrase_error.record_bytes is not None
        assert error.record_bytes == passphrase_error.record_bytes

    asyncio.run(run())


# ---------------------------------------------------------------------------
# A session passed in survives a failure that comes before its upload.
# ---------------------------------------------------------------------------


def _session_input() -> tuple[PreparedSeal, SealedUploadSession]:
    prepared = _prepared("chunks already on the gateway")
    session = SealedUploadSession(item_id=prepared.items[0].item_id, session_id="sess-waiting")
    return prepared, session


@pytest.mark.parametrize(
    "fault",
    [
        pytest.param({"supersedes": "not-hex"}, id="a malformed supersedes"),
        pytest.param(
            {"quote": {**QUOTE, "amount": "1.5"}}, id="a preview whose amount is not a price"
        ),
        pytest.param({"signer": _ShortKeySigner()}, id="a signer of the wrong shape"),
        pytest.param(
            {
                "uploaded": [
                    UploadReceipt(
                        item_id="ff" * 32,
                        uri=_ar_uri("X"),
                        ciphertext_sha256=bytes(32),
                        bytes=1,
                    )
                ]
            },
            id="a receipt of another seal",
        ),
        pytest.param({"record_bytes": "a2"}, id="record bytes that are not bytes"),
    ],
)
def test_a_session_passed_in_comes_back_with_a_fault_found_before_any_request(
    fault: dict[str, Any],
) -> None:
    async def run() -> None:
        prepared, session = _session_input()
        gw = _Gateway(_unexpected)
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(prepared=prepared, upload_session=session, **fault)
            )

        assert error.upload_session == session
        assert gw.calls() == []

    asyncio.run(run())


@pytest.mark.parametrize(
    ("quote", "max_usd_micros"),
    [
        pytest.param(_unavailable, None, id="a quote that cannot be had"),
        pytest.param(lambda: _json(QUOTE), 41, id="a price over the cap"),
    ],
)
def test_a_session_passed_in_comes_back_when_the_quote_stops_the_call(
    quote: Callable[[], httpx.Response], max_usd_micros: int | None
) -> None:
    async def run() -> None:
        prepared, session = _session_input()
        gw = _Gateway(lambda seen: quote() if seen.path == QUOTE_PATH else _unexpected(seen))
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(
                    prepared=prepared, upload_session=session, max_usd_micros=max_usd_micros
                )
            )

        assert error.upload_session == session
        assert gw.calls() == ["POST /poe/quote"]

    asyncio.run(run())


def test_a_session_passed_in_comes_back_when_the_upload_of_an_earlier_item_fails() -> None:
    async def run() -> None:
        prepared = _prepared("first", "second, half uploaded")
        session = SealedUploadSession(item_id=prepared.items[1].item_id, session_id="sess-waiting")

        def route(seen: _Seen) -> httpx.Response:
            if seen.path == QUOTE_PATH:
                return _json(QUOTE)
            if seen.path == UPLOADS_PATH:
                return refused_upload("content-rejected")
            return _unexpected(seen)

        gw = _Gateway(route)
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(prepared=prepared, upload_session=session)
            )

        assert isinstance(error.cause, PartialUploadError)
        assert error.upload_session == session

    asyncio.run(run())


def test_a_session_passed_in_does_not_come_back_once_its_item_is_stored() -> None:
    async def run() -> None:
        prepared, session = _session_input()
        item = prepared.items[0]

        def route(seen: _Seen) -> httpx.Response:
            if seen.path == QUOTE_PATH:
                return _json(QUOTE)
            if seen.path == "/poe/uploads/sessions/sess-waiting" and seen.method == "GET":
                return _json(
                    {
                        "session_id": "sess-waiting",
                        "state": "completed",
                        "sha256": item.item_id,
                        "total_bytes": len(item.ciphertext),
                        "chunk_bytes": 16,
                        "chunk_count": -(-len(item.ciphertext) // 16),
                        "received": [],
                        "missing": [],
                        "uri": _ar_uri("Z"),
                    }
                )
            if seen.path == "/poe/uploads/sessions/sess-waiting/complete":
                stored = {
                    "uri": _ar_uri("Z"),
                    "sha256": item.item_id,
                    "bytes": len(item.ciphertext),
                }
                return _json({"ok": True, "charged_usd_micros": 35, **stored})
            if seen.path == PUBLISH_PATH:
                return _unavailable()
            return _unexpected(seen)

        gw = _Gateway(route)
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(prepared=prepared, upload_session=session)
            )

        assert [(r.uri, r.charged_usd_micros) for r in error.uploads] == [(_ar_uri("Z"), 35)]
        assert error.upload_session is None

    asyncio.run(run())


# ---------------------------------------------------------------------------
# The price cap once the files are stored.
# ---------------------------------------------------------------------------

_PRICE_CAP: dict[str, list[dict[str, Any]]] = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "client" / "price-cap.json").read_text()
)
_VECTORS = _PRICE_CAP["vectors"]

_price_vectors = pytest.mark.parametrize(
    "vector", _VECTORS, ids=[vector["name"] for vector in _VECTORS]
)


def _playing(vector: dict[str, Any]) -> _Gateway:
    """A gateway that plays one vector: the first quote, an upload answer per
    file with the charge the vector names, and a second quote when the first
    is to be found expired after the uploads."""
    quotes = 0
    uploads = 0

    def route(seen: _Seen) -> httpx.Response:
        nonlocal quotes, uploads
        if seen.path == QUOTE_PATH:
            quotes += 1
            first = quotes == 1
            quote = vector["quote_before"] if first else vector["quote_to_consume"]
            live = not first or vector["quote_to_consume"] is None
            return _json(
                {
                    "quote_id": QUOTE["quote_id"],
                    "currency": "USD",
                    "expires_at": LIVE if live else EXPIRED,
                    **quote,
                }
            )
        if seen.path == UPLOADS_PATH:
            uploads += 1
            return _stored_upload(
                seen, _ar_uri("ABCDEFGH"[uploads]), vector["charged"][uploads - 1]
            )
        if seen.path == PUBLISH_PATH:
            return _json(PUBLISHED, 202)
        return _unexpected(seen)

    return _Gateway(route)


def _calls_before_the_publish(vector: dict[str, Any]) -> list[str]:
    return [
        "POST /poe/quote",
        *["POST /poe/uploads"] * len(vector["charged"]),
        *([] if vector["quote_to_consume"] is None else ["POST /poe/quote"]),
    ]


@_price_vectors
def test_a_sealed_publish_is_held_to_the_cap_by_what_was_charged(vector: dict[str, Any]) -> None:
    async def run() -> None:
        prepared = _prepared(*[f"file {index}" for index in range(len(vector["charged"]))])
        gw = _playing(vector)
        before_publish = _calls_before_the_publish(vector)
        async with client_for(gw) as client:
            submit = client.poe.submit_sealed(
                prepared=prepared, max_usd_micros=int(vector["max_usd_micros"])
            )
            if vector["publishes"]:
                await submit
                assert gw.calls() == [*before_publish, "POST /poe/publish"]
                return
            error = await _failure(submit)

        assert isinstance(error.cause, MaxUsdExceededError)
        assert error.cause.quoted_usd_micros == vector["price"]
        assert gw.calls() == before_publish
        # What was stored is paid for, so its receipts come back with the refusal.
        assert len(error.uploads) == len(vector["charged"])

    asyncio.run(run())


@pytest.mark.parametrize(
    "vector",
    _PRICE_CAP["while_storing"],
    ids=[vector["name"] for vector in _PRICE_CAP["while_storing"]],
)
def test_the_next_upload_starts_only_while_the_cap_leaves_room(vector: dict[str, Any]) -> None:
    files = vector["files"]

    def sealed(sizes: list[int]) -> PreparedSeal:
        return seal_prepare(
            items=[bytes([index]) * size for index, size in enumerate(sizes, start=1)],
            recipients=_recipients(1),
            kem="x25519",
        )

    async def run() -> None:
        # Files that are sealed to exactly the sizes the vector names.
        overhead = len(sealed([1]).items[0].ciphertext) - 1
        prepared = sealed([file["bytes"] - overhead for file in files])
        uploaded = [
            _receipt(prepared, index, _ar_uri("ABCDEFGH"[index]), charged=file["charged"])
            for index, file in enumerate(files)
            if "charged" in file
        ]
        gw = _playing({"quote_before": vector["quote"], "quote_to_consume": None, "charged": []})
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(
                    prepared=prepared,
                    uploaded=uploaded,
                    max_usd_micros=int(vector["max_usd_micros"]),
                )
            )

        if vector["goes_on"]:
            assert gw.calls()[:2] == ["POST /poe/quote", "POST /poe/uploads"]
            return
        assert isinstance(error.cause, MaxUsdExceededError)
        assert error.cause.quoted_usd_micros == vector["price"]
        assert gw.calls() == ["POST /poe/quote"]
        assert error.uploads == tuple(uploaded)

    asyncio.run(run())
    price = price_while_storing(
        quote=cast("QuoteResponse", {**QUOTE, **vector["quote"]}),
        files=[FileToStore(file["bytes"], file.get("charged")) for file in files],
    )
    assert price == int(vector["price"])


def test_a_first_file_that_cost_more_than_forecast_leaves_no_room_for_the_second() -> None:
    async def run() -> None:
        # 80 for storing both and 20 for the publish. The first alone costs 70,
        # so 40 for the second and 20 for the publish do not fit under 100 any
        # more.
        gw = _playing(
            {
                "quote_before": {
                    "amount": "100",
                    "breakdown": {
                        "network_usd_micros": "10",
                        "storage_usd_micros": "80",
                        "service_usd_micros": "10",
                    },
                },
                "quote_to_consume": None,
                "charged": [70],
            }
        )
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(prepared=_prepared("file 0", "file 1"), max_usd_micros=100)
            )
        assert isinstance(error.cause, MaxUsdExceededError)
        assert error.cause.quoted_usd_micros == "130"
        assert gw.calls() == ["POST /poe/quote", "POST /poe/uploads"]
        assert [receipt.charged_usd_micros for receipt in error.uploads] == [70]

    asyncio.run(run())


@pytest.mark.parametrize("size", [-1, 1.5, True])
def test_price_while_storing_refuses_a_size_that_is_not_a_whole_number(size: Any) -> None:
    with pytest.raises(ValueError, match="size of a file"):
        price_while_storing(
            quote=cast("QuoteResponse", QUOTE), files=[FileToStore(size), FileToStore(1)]
        )


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param({"uri": "https://files.example/abc"}, id="a place that is not on Arweave"),
        pytest.param({"uri": "ar://abc"}, id="an identifier that is too short"),
        pytest.param({"bytes": 1}, id="another length"),
    ],
)
def test_an_answer_that_is_no_receipt_stops_the_submit(answer: dict[str, Any]) -> None:
    def route(seen: _Seen) -> httpx.Response:
        if seen.path == QUOTE_PATH:
            return _json(QUOTE)
        if seen.path == UPLOADS_PATH:
            stored = json.loads(_stored_upload(seen, _ar_uri("N")).content)["uploads"][0]
            return _json({"uploads": [{**stored, **answer}]})
        return _unexpected(seen)

    async def run() -> None:
        gw = _Gateway(route)
        told: list[UploadReceipt] = []
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(
                    prepared=_prepared("first", "second"), on_uploaded=told.append
                )
            )
        assert isinstance(error.cause, ResumableUploadError)
        assert error.cause.code == "INVALID_RECEIPT"
        assert (error.uploads, told) == ((), [])
        assert gw.calls() == ["POST /poe/quote", "POST /poe/uploads"]

    asyncio.run(run())


@pytest.mark.parametrize("saved", [True, False], ids=["saved", "not saved"])
def test_the_session_of_a_chunked_upload_is_told_before_the_first_chunk(
    monkeypatch: pytest.MonkeyPatch, saved: bool
) -> None:
    """A process killed in the middle of a long upload can go on from it."""
    monkeypatch.setattr(resumable_upload, "RESUMABLE_THRESHOLD_BYTES", 16)
    prepared = _prepared("travels in chunks")
    item = prepared.items[0]
    size = len(item.ciphertext)
    sessions = "/poe/uploads/sessions"

    def route(seen: _Seen) -> httpx.Response:
        if seen.path == QUOTE_PATH:
            return _json(QUOTE)
        if seen.path == sessions:
            grid = {"chunk_bytes": size, "chunk_count": 1, "received": []}
            return _json({"session_id": "sess-1", **grid}, 201)
        if seen.path == f"{sessions}/sess-1/chunks/0":
            return _json({"index": 0, "received": [0], "remaining": 0, "complete": True})
        if seen.path == f"{sessions}/sess-1/complete":
            stored = {"uri": _ar_uri("K"), "sha256": item.item_id, "bytes": size}
            return _json({"ok": True, "charged_usd_micros": 7, **stored})
        if seen.path == PUBLISH_PATH:
            return _json(PUBLISHED, 202)
        return _unexpected(seen)

    async def run() -> None:
        gw = _Gateway(route)
        before_the_session = ["POST /poe/quote", f"POST {sessions}"]

        async def save(session: SealedUploadSession) -> None:
            await asyncio.sleep(0)
            assert session == SealedUploadSession(item_id=item.item_id, session_id="sess-1")
            assert gw.calls() == before_the_session
            if not saved:
                raise OSError("the disk is full")

        async with client_for(gw) as client:
            submit = client.poe.submit_sealed(prepared=prepared, on_upload_session=save)
            if saved:
                assert (await submit).uris == (_ar_uri("K"),)
                return
            error = await _failure(submit)
        assert isinstance(error.cause.__cause__, OSError)
        assert error.upload_session == SealedUploadSession(
            item_id=item.item_id, session_id="sess-1"
        )
        assert gw.calls() == before_the_session

    asyncio.run(run())


@pytest.mark.parametrize(
    "vector",
    [vector for vector in _VECTORS if len(vector["charged"]) == 1],
    ids=lambda vector: vector["name"],
)
def test_a_merkle_publish_is_held_to_the_cap_the_same_way(vector: dict[str, Any]) -> None:
    async def run() -> None:
        leaves: list[bytes | str] = [hashlib.sha256(bytes([i])).digest() for i in range(2)]
        gw = _playing(vector)
        before_publish = _calls_before_the_publish(vector)
        async with client_for(gw) as client:
            publish = client.poe.publish_merkle(
                leaves=leaves, max_usd_micros=int(vector["max_usd_micros"])
            )
            if vector["publishes"]:
                await publish
                assert gw.calls() == [*before_publish, "POST /poe/publish"]
                return
            with pytest.raises(MaxUsdExceededError) as refused:
                await publish

        assert refused.value.quoted_usd_micros == vector["price"]
        assert gw.calls() == before_publish

    asyncio.run(run())


@_price_vectors
def test_price_after_storing_says_the_same_to_a_caller_who_stores_content_himself(
    vector: dict[str, Any],
) -> None:
    def quote(parts: dict[str, Any]) -> QuoteResponse:
        return cast("QuoteResponse", {**QUOTE, **parts})

    uploaded_under = quote(vector["quote_before"])
    price = price_after_storing(
        uploaded_under=uploaded_under,
        to_consume=(
            uploaded_under
            if vector["quote_to_consume"] is None
            else quote(vector["quote_to_consume"])
        ),
        charges=vector["charged"],
    )
    assert price == int(vector["price"])


# The parts of a quote are named in micro-USD whatever its currency says, so a
# check of the total alone would let the second quote through.
_IN_EUR: dict[str, Any] = {
    "amount": "42",
    "currency": "EUR",
    "breakdown": {
        "storage_usd_micros": "30",
        "network_usd_micros": "10",
        "service_usd_micros": "2",
    },
}
_IN_USD: dict[str, Any] = {**_IN_EUR, "currency": "USD"}


@pytest.mark.parametrize(
    ("before", "to_consume", "stored"),
    [(_IN_EUR, None, 0), (_IN_USD, _IN_EUR, 1)],
    ids=["the first quote", "a replacement quote"],
)
def test_a_quote_in_another_currency_cannot_be_held_against_the_cap(
    before: dict[str, Any], to_consume: dict[str, Any] | None, stored: int
) -> None:
    async def run() -> None:
        gw = _playing({"quote_before": before, "quote_to_consume": to_consume, "charged": [30]})
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(prepared=_prepared("one file"), max_usd_micros=1_000_000)
            )

        assert isinstance(error.cause, PublishError)
        assert error.cause.code == PublishError.INVALID_QUOTE_AMOUNT
        assert len(error.uploads) == stored
        assert "POST /poe/publish" not in gw.calls()

    asyncio.run(run())
    with pytest.raises(PublishError) as refused:
        price_after_storing(
            uploaded_under=cast("QuoteResponse", {**QUOTE, **before}),
            to_consume=cast("QuoteResponse", {**QUOTE, **(to_consume or before)}),
            charges=[30],
        )
    assert refused.value.code == PublishError.INVALID_QUOTE_AMOUNT


def test_a_quote_in_another_currency_that_was_shown_is_no_cap_and_nothing_is_asked() -> None:
    async def run() -> None:
        gw = _Gateway(_unexpected)
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(
                    prepared=_prepared("one file"),
                    quote=cast("QuoteResponse", {**QUOTE, **_IN_EUR}),
                )
            )

        assert isinstance(error.cause, PublishError)
        assert error.cause.code == PublishError.INVALID_QUOTE_AMOUNT
        assert gw.calls() == []

    asyncio.run(run())


@pytest.mark.parametrize("charge", [-1, 1.5, True, "90"])
def test_price_after_storing_refuses_a_charge_that_is_not_a_whole_number(charge: Any) -> None:
    quote = cast("QuoteResponse", QUOTE)
    with pytest.raises(ValueError, match="charge"):
        price_after_storing(uploaded_under=quote, to_consume=quote, charges=[charge])


def test_a_retry_counts_what_the_receipts_of_an_earlier_attempt_say_was_charged() -> None:
    async def run() -> None:
        prepared = _prepared("stored by the first attempt")
        first = _playing(
            {
                "quote_before": {
                    "amount": "150",
                    "breakdown": {
                        "network_usd_micros": "30",
                        "storage_usd_micros": "100",
                        "service_usd_micros": "20",
                    },
                },
                "charged": [90],
                "quote_to_consume": None,
            }
        )
        async with client_for(first) as client:
            stored = await client.poe.submit_sealed(prepared=prepared, max_usd_micros=150)
        assert stored.uploads[0].charged_usd_micros == 90

        # Storage got dearer since. The retry has nothing left to store, so the
        # total of its quote is not what it will spend: 90 was charged, and the
        # publish adds 55.
        later = {
            **QUOTE,
            "amount": "175",
            "breakdown": {
                "network_usd_micros": "35",
                "storage_usd_micros": "120",
                "service_usd_micros": "20",
            },
        }

        def route(seen: _Seen) -> httpx.Response:
            if seen.path == QUOTE_PATH:
                return _json(later)
            if seen.path == PUBLISH_PATH:
                return _json(PUBLISHED, 202)
            return _unexpected(seen)

        gw = _Gateway(route)
        async with client_for(gw) as client:
            await client.poe.submit_sealed(
                prepared=prepared, uploaded=stored.uploads, max_usd_micros=145
            )
            assert gw.calls() == ["POST /poe/quote", "POST /poe/publish"]

            refused = await _failure(
                client.poe.submit_sealed(
                    prepared=prepared, uploaded=stored.uploads, max_usd_micros=144
                )
            )
        assert isinstance(refused.cause, MaxUsdExceededError)
        assert refused.cause.quoted_usd_micros == "145"

    asyncio.run(run())


def test_nothing_more_is_stored_once_earlier_charges_and_the_publish_are_above_the_cap() -> None:
    async def run() -> None:
        prepared = _prepared("stored by the first attempt", "not stored yet")
        uploaded = [_receipt(prepared, 0, _ar_uri("A"), charged=90)]

        # The new quote is within the cap, but 90 is spent and the publish adds 80.
        def route(seen: _Seen) -> httpx.Response:
            if seen.path != QUOTE_PATH:
                return _unexpected(seen)
            return _json(
                {
                    **QUOTE,
                    "amount": "150",
                    "breakdown": {
                        "network_usd_micros": "60",
                        "storage_usd_micros": "70",
                        "service_usd_micros": "20",
                    },
                }
            )

        gw = _Gateway(route)
        async with client_for(gw) as client:
            refused = await _failure(
                client.poe.submit_sealed(prepared=prepared, uploaded=uploaded, max_usd_micros=150)
            )

        assert isinstance(refused.cause, MaxUsdExceededError)
        # 90 was charged, the second file is forecast at a little less than half
        # of the 70 for both, and the publish costs 80.
        first, second = (len(item.ciphertext) for item in prepared.items)
        forecast = 70 * second // (first + second)
        assert refused.cause.quoted_usd_micros == str(90 + forecast + 80)
        assert len(refused.uploads) == 1
        assert gw.calls() == ["POST /poe/quote"]

    asyncio.run(run())


@pytest.mark.parametrize("charge", [-1, 1.5, True, "90"])
def test_a_receipt_whose_charge_is_not_a_whole_number_is_refused_before_any_request(
    charge: Any,
) -> None:
    async def run() -> None:
        prepared = _prepared("stored before")
        gw = _Gateway(_unexpected)
        async with client_for(gw) as client:
            error = await _failure(
                client.poe.submit_sealed(
                    prepared=prepared,
                    uploaded=[_receipt(prepared, 0, _ar_uri("A"), charged=charge)],
                )
            )

        assert isinstance(error.cause, InvalidUploadReceiptError)
        assert gw.calls() == []

    asyncio.run(run())


# ---------------------------------------------------------------------------
# A cancelled task. Cancellation is not a failed submit: it carries nothing, so
# what the caller keeps is what its callback was given.
# ---------------------------------------------------------------------------


def test_a_task_cancelled_during_the_second_upload_has_the_first_receipt() -> None:
    async def run() -> None:
        prepared = _prepared("first", "second")
        second_in_flight = asyncio.Event()
        uploads = 0

        async def route(seen: _Seen) -> httpx.Response:
            nonlocal uploads
            if seen.path == QUOTE_PATH:
                return _json(QUOTE)
            if seen.path == UPLOADS_PATH:
                uploads += 1
                if uploads == 2:
                    # Never answered: the request stays open until the task
                    # is cancelled.
                    second_in_flight.set()
                    await asyncio.Event().wait()
                return _stored_upload(seen, _ar_uri("ABCDEFGH"[uploads - 1]), 7)
            if seen.path == PUBLISH_PATH:
                return _json(PUBLISHED, 202)
            return _unexpected(seen)

        gw = _Gateway(route)
        held: list[UploadReceipt] = []
        async with client_for(gw) as client:
            task = asyncio.ensure_future(
                client.poe.submit_sealed(prepared=prepared, on_uploaded=held.append)
            )
            await _reached(second_in_flight, task)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

            assert held == [_receipt(prepared, 0, _ar_uri("A"), charged=7)]

            # The receipt is enough to go on: only the second item is stored.
            gw.seen.clear()
            submission = await client.poe.submit_sealed(prepared=prepared, uploaded=held)

        assert gw.calls() == ["POST /poe/quote", "POST /poe/uploads", "POST /poe/publish"]
        assert hashlib.sha256(gw.seen[1].file()).hexdigest() == prepared.items[1].item_id
        assert [receipt.item_id for receipt in submission.uploads] == [
            item.item_id for item in prepared.items
        ]

    asyncio.run(run())


def test_a_cancellation_that_comes_with_the_answer_to_an_upload_keeps_its_receipt() -> None:
    """A cancellation reaches a task at the next point where it really waits.
    Requested while the answer to an upload is on its way, it must find the
    receipt of that upload already handed out: an extra wait between the
    answer and the callback would lose a paid upload."""

    async def run() -> None:
        prepared = _prepared("first", "second")
        uploads = 0

        async def route(seen: _Seen) -> httpx.Response:
            nonlocal uploads
            if seen.path == QUOTE_PATH:
                return _json(QUOTE)
            if seen.path == UPLOADS_PATH:
                uploads += 1
                if uploads == 1:
                    submitting = asyncio.current_task()
                    assert submitting is not None
                    submitting.cancel()
                    return _stored_upload(seen, _ar_uri("A"), 7)
                await asyncio.Event().wait()
            return _unexpected(seen)

        gw = _Gateway(route)
        held: list[UploadReceipt] = []
        async with client_for(gw) as client:
            task = asyncio.ensure_future(
                client.poe.submit_sealed(prepared=prepared, on_uploaded=held.append)
            )
            with pytest.raises(asyncio.CancelledError):
                await task

        assert held == [_receipt(prepared, 0, _ar_uri("A"), charged=7)]

    asyncio.run(run())


def test_a_cancelled_one_shot_call_ends_as_a_cancellation() -> None:
    async def run() -> None:
        in_flight = asyncio.Event()

        async def route(seen: _Seen) -> httpx.Response:
            if seen.path == QUOTE_PATH:
                return _json(QUOTE)
            if seen.path == UPLOADS_PATH:
                in_flight.set()
                await asyncio.Event().wait()
            return _unexpected(seen)

        gw = _Gateway(route)
        async with client_for(gw) as client:
            task = asyncio.ensure_future(
                client.poe.publish_sealed(items=["x"], recipients=_recipients(1), kem="x25519")
            )
            await _reached(in_flight, task)
            task.cancel()
            # Not a SubmitSealedError: a timeout or a task group that cancelled
            # the call must see its own cancellation come back.
            with pytest.raises(asyncio.CancelledError) as cancelled:
                await task

        assert type(cancelled.value) is asyncio.CancelledError

    asyncio.run(run())

"""Two-phase sealed publishing: prepare determinism, the two portable
prepared-seal artifacts, the retry through the submit error (receipts, an
unfinished upload session, the record bytes), quote consumption/refresh, the
price cap, and the merkle flow. Assertions target request sequences, request
bodies, receipts, and record bytes — never log strings.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, cast

import cbor2
import httpx
import pytest

from cardanowall._crypto.sealed_poe import (
    MAX_SLOTS,
    PASSPHRASE_ARGON2_CEILING,
    Argon2idParams,
    PassphraseEnvelope,
    passphrase_sealed_poe_open,
)
from cardanowall._crypto.seed_derive import (
    derive_mlkem768x25519_keypair_from_seed,
    derive_x25519_keypair_from_seed,
)
from cardanowall._crypto.sig import get_public_key_ed25519, sign_ed25519
from cardanowall.client import resumable_upload
from cardanowall.client.http_error import Label309HttpError
from cardanowall.client.insufficient_funds_error import InsufficientFundsError
from cardanowall.client.invalid_upload_receipt_error import InvalidUploadReceiptError
from cardanowall.client.label309_client import Label309Client
from cardanowall.client.max_usd_exceeded_error import MaxUsdExceededError
from cardanowall.client.partial_upload_error import PartialUploadError
from cardanowall.client.publish import PublishError
from cardanowall.client.resumable_upload import ResumableUploadError
from cardanowall.client.sealed import (
    PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
    PassphraseKdfParams,
    PreparedPassphraseSeal,
    PreparedSeal,
    PreparedSealJsonError,
    SealedUploadSession,
    SealPrepareError,
    SubmitSealedError,
    UploadReceipt,
    _document_of,
    _fingerprint,
    _validate_receipts,
    encode_passphrase_sealed_record,
    encode_sealed_record,
    passphrase_sealed_record,
    seal_prepare,
    sealed_record,
)
from cardanowall.poe_standard import ValidateOk, encode_poe_record, validate
from cardanowall.testing import (
    RngFill,
    ecies_sealed_poe_wrap_deterministic,
    passphrase_seal_prepare_with_rng,
    seal_prepare_with_rng,
)

from ._gateway_stub import (
    ASSEMBLED_URI,
    PASS,
    SINGLE_SHOT_URI,
    StubGateway,
    client_for,
    multipart_file,
    problem,
)

FIXTURE_API_KEY = "opaque-bearer-fixture-token"
QUOTE_ID = "01956b41-7c00-7000-8000-000000000001"

PUBLISH_BODY: dict[str, Any] = {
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


def _counter_rng(start: int) -> RngFill:
    """A deterministic byte source for reproducible prepares: byte ``n`` of
    the stream is ``(start + n) & 0xff``. Trivially replicated in any
    language, so the cross-SDK vectors pin against the same stream."""
    state = start

    def fill(count: int) -> bytes:
        nonlocal state
        out = bytes((state + i) & 0xFF for i in range(count))
        state += count
        return out

    return fill


def _x25519_recipients(count: int) -> list[bytes]:
    """Derive ``count`` classical recipient public keys from fixed seeds."""
    return [
        derive_x25519_keypair_from_seed(bytes([i]) * 32)["public_key"] for i in range(1, count + 1)
    ]


def _deterministic_prepared(plaintexts: list[bytes], recipient_count: int) -> PreparedSeal:
    """A reproducible classical prepared seal over the given plaintexts."""
    return seal_prepare_with_rng(
        items=plaintexts,
        recipients=_x25519_recipients(recipient_count),
        kem="x25519",
        rng=_counter_rng(0),
    )


def _quote_body(
    quote_id: str = QUOTE_ID,
    amount: str = "42",
    expires_at: str = "2100-01-01T00:00:00Z",
) -> dict[str, Any]:
    return {
        "quote_id": quote_id,
        "amount": amount,
        "currency": "USD",
        "expires_at": expires_at,
    }


def _uploads_body(uri: str) -> dict[str, Any]:
    """A stored upload. The digest and the size are left for the handler to
    fill in from the file it receives, as a gateway names what it stored."""
    return {"uploads": [{"idx": 0, "ok": True, "uri": uri}]}


_FAILED_UPLOADS_BODY: dict[str, Any] = {
    "uploads": [
        {
            "idx": 0,
            "ok": False,
            "error": {"code": "storage-provider-rejected", "detail": "arweave timeout"},
        }
    ],
}


@dataclass(frozen=True)
class _Captured:
    """One captured request: its path, headers, and raw body bytes."""

    path: str
    headers: httpx.Headers
    content: bytes

    def json(self) -> dict[str, Any]:
        return cast("dict[str, Any]", json.loads(self.content))

    def multipart_file_bytes(self) -> bytes:
        """The multipart ``file_0`` bytes of a captured /poe/uploads request."""
        marker = b'name="file_0"'
        idx = self.content.find(marker)
        assert idx >= 0, "uploads request carries file_0"
        tail = self.content[idx:]
        data_start = tail.find(b"\r\n\r\n") + 4
        data_end = tail.find(b"\r\n--", data_start)
        return tail[data_start:data_end]


class _ScriptedHandler:
    """Serves a scripted response sequence and captures every request, so a
    test asserts the exact call order, bodies, and headers the helper
    produced."""

    def __init__(self, responses: list[tuple[int, dict[str, Any]]]) -> None:
        self._responses = list(responses)
        self.captured: list[_Captured] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.captured.append(
            _Captured(path=request.url.path, headers=request.headers, content=request.content)
        )
        if not self._responses:
            raise AssertionError(f"unexpected request beyond the script: {request.url.path}")
        status, body = self._responses.pop(0)
        if request.url.path.endswith("/poe/uploads"):
            received = self.captured[-1].multipart_file_bytes()
            named = {"sha256": hashlib.sha256(received).hexdigest(), "bytes": len(received)}
            body = {
                **body,
                "uploads": [
                    {**named, **entry} if entry.get("ok") else entry for entry in body["uploads"]
                ],
            }
        return httpx.Response(status, json=body)

    @property
    def call_count(self) -> int:
        return len(self.captured)


def _client(handler: _ScriptedHandler) -> Label309Client:
    transport = httpx.MockTransport(handler)
    return Label309Client(
        api_key=FIXTURE_API_KEY,
        base_url="http://test.example/api/v1",
        http_client=httpx.AsyncClient(transport=transport),
    )


def _refusing_handler() -> _ScriptedHandler:
    return _ScriptedHandler([])


# ---------------------------------------------------------------------------
# Phase 1: determinism, derivations, and the portable artifact
# ---------------------------------------------------------------------------


def test_seal_prepare_with_rng_is_deterministic_and_derivations_are_pinned() -> None:
    plaintexts = [b"item zero", b"item one"]
    a = _deterministic_prepared(plaintexts, 2)
    b = _deterministic_prepared(plaintexts, 2)
    # The same rng stream reproduces the artifact byte-for-byte.
    assert a == b
    assert a.to_json() == b.to_json()
    assert a.prepared_sha256 == b.prepared_sha256

    # item_id is the lowercase-hex SHA-256 of the item's ciphertext.
    for item in a.items:
        assert item.item_id == hashlib.sha256(item.ciphertext).hexdigest()
    # The secure entry point draws fresh randomness: two prepares of the same
    # input must differ (a repeat would mean a repeated content key).
    secure_a = seal_prepare(items=[b"item zero"], recipients=_x25519_recipients(1), kem="x25519")
    secure_b = seal_prepare(items=[b"item zero"], recipients=_x25519_recipients(1), kem="x25519")
    assert secure_a.prepared_sha256 != secure_b.prepared_sha256


def test_prepared_seal_json_round_trips_and_rejects_corruption() -> None:
    prepared = _deterministic_prepared([b"round trip"], 2)
    serialized = prepared.to_json()

    # Round trip: parse → identical artifact → identical canonical JSON.
    parsed = PreparedSeal.from_json(serialized)
    assert parsed == prepared
    assert parsed.to_json() == serialized

    document = json.loads(serialized)

    # A flipped fingerprint is rejected as corruption.
    tampered_fp = dict(document)
    fp = tampered_fp["prepared_sha256"]
    tampered_fp["prepared_sha256"] = ("1" + fp[1:]) if fp.startswith("0") else ("0" + fp[1:])
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(json.dumps(tampered_fp))
    assert exc.value.code == PreparedSealJsonError.FINGERPRINT_MISMATCH

    # Unknown members are rejected: the strict schema is what makes the
    # fingerprint meaningful (an ignored field would be unauthenticated).
    extra = dict(document)
    extra["surprise"] = True
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(json.dumps(extra))
    assert exc.value.code == PreparedSealJsonError.PARSE

    # A foreign version string is refused before any structural work.
    wrong_version = dict(document)
    wrong_version["version"] = "prepared_seal_json_v2"
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(json.dumps(wrong_version))
    assert exc.value.code == PreparedSealJsonError.UNSUPPORTED_VERSION


def test_prepared_seal_json_rejects_ciphertext_swap_even_with_recomputed_fingerprint() -> None:
    """Tampering with the ciphertext while recomputing a "valid" fingerprint
    test-side must still be rejected by the item_id ↔ ciphertext invariant.
    The test-side recomputation doubles as an independent check of the
    canonical-form definition (sorted keys, compact, fingerprint omitted)."""
    prepared = _deterministic_prepared([b"tamper me"], 1)
    document = json.loads(prepared.to_json())

    def canonical_fingerprint(doc: dict[str, Any]) -> str:
        unfp = {k: v for k, v in doc.items() if k != "prepared_sha256"}
        canonical = json.dumps(unfp, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    # Sanity: recomputing the fingerprint over the canonical form reproduces
    # the SDK's own value.
    assert canonical_fingerprint(document) == prepared.prepared_sha256

    # Swap the ciphertext for different bytes and recompute the fingerprint
    # like an attacker fixing up the checksum would.
    document["items"][0]["ciphertext"] = "AAAA"
    document["prepared_sha256"] = canonical_fingerprint(document)
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(json.dumps(document))
    assert exc.value.code == PreparedSealJsonError.INVALID


# ---------------------------------------------------------------------------
# Pure assembly seams
# ---------------------------------------------------------------------------


def _uniform_index_below(fill: RngFill, modulus: int) -> int:
    ceiling = (1 << 32) - ((1 << 32) % modulus)
    while True:
        draw = int.from_bytes(fill(4), "little")
        if draw < ceiling:
            return draw % modulus


def test_sealed_record_bytes_are_identical_to_the_direct_construction() -> None:
    """The two-phase path must produce byte-identical records to the direct
    single-item construction the one-shot helper always used: same envelope,
    same hashes, same URI → same canonical bytes. The direct side replays the
    pinned rng draw order (content key → nonce → per-slot scalars → shuffle
    index draws) independently of the sealed module, so it doubles as a check
    of that contract."""
    plaintext = b"byte identity"
    recipients = _x25519_recipients(2)
    uri = "ar://" + "B" * 43

    # The prepared path.
    prepared = _deterministic_prepared([plaintext], 2)
    via_prepared = asyncio.run(encode_sealed_record(prepared, [uri]))

    # The direct construction, over the same deterministic wrap output.
    digest = hashlib.sha256(plaintext).digest()
    hashes = {"sha2-256": digest}
    fill = _counter_rng(0)
    cek = fill(32)
    nonce = fill(24)
    secrets = [fill(32) for _ in recipients]
    order = list(range(len(recipients)))
    for i in range(len(order) - 1, 0, -1):
        j = _uniform_index_below(fill, i + 1)
        order[i], order[j] = order[j], order[i]
    sealed = ecies_sealed_poe_wrap_deterministic(
        plaintext=plaintext,
        recipient_public_keys=[recipients[i] for i in order],
        hashes=hashes,
        kem="x25519",
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=[secrets[i] for i in order],
    )
    record = {
        "v": 1,
        "items": [
            {
                "hashes": hashes,
                "uris": [uri],
                "enc": {
                    "scheme": sealed.envelope.scheme,
                    "aead": sealed.envelope.aead,
                    "kem": sealed.envelope.kem,
                    "nonce": sealed.envelope.nonce,
                    "slots": [{"epk": s.epk, "wrap": s.wrap} for s in sealed.envelope.slots],
                    "slots_mac": sealed.envelope.slots_mac,
                },
            }
        ],
    }
    direct = encode_poe_record(cast("Any", record))
    assert via_prepared == direct


def test_sealed_record_supports_multi_item_and_validates_uri_count_and_supersedes() -> None:
    prepared = _deterministic_prepared([b"one", b"two", b"three"], 2)
    uris = ["ar://" + str(i) * 43 for i in range(3)]
    supersedes = "ab" * 32

    record_bytes = asyncio.run(encode_sealed_record(prepared, uris, supersedes=supersedes))
    result = validate(record_bytes)
    assert result.ok
    items = result.record["items"]
    assert len(items) == 3
    for index, item in enumerate(items):
        assert item["uris"] == [uris[index]]
        assert "enc" in item
    assert result.record["supersedes"] == b"\xab" * 32

    # One URI per item is a hard contract.
    with pytest.raises(SealPrepareError) as exc:
        sealed_record(prepared, uris[:2])
    assert exc.value.code == SealPrepareError.URI_COUNT_MISMATCH
    # Supersedes must be a 64-hex transaction hash.
    with pytest.raises(SealPrepareError) as exc:
        sealed_record(prepared, uris, supersedes="not-hex")
    assert exc.value.code == SealPrepareError.INVALID_SUPERSEDES


# ---------------------------------------------------------------------------
# Quoting
# ---------------------------------------------------------------------------


def test_quote_prepared_seal_prices_the_exact_prepared_shape() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"priced one", b"priced two"], 2)
        handler = _ScriptedHandler([(200, _quote_body(amount="123"))])
        async with _client(handler) as client:
            quote = await client.poe.quote_prepared_seal(prepared=prepared)
        assert quote["amount"] == "123"

        sent = handler.captured[0].json()
        # Storage side: the exact size of every ciphertext, since storage is
        # charged per file. Recipient side: one slot per recipient per item.
        assert sent["file_sizes"] == [len(i.ciphertext) for i in prepared.items]
        assert sent["file_bytes_total"] == sum(sent["file_sizes"])
        assert sent["recipient_count"] == 4
        # Record side: an upper bound of the real encoded record with real URIs.
        uris = ["ar://" + str(i) * 43 for i in range(2)]
        actual = len(await encode_sealed_record(prepared, uris))
        assert sent["record_bytes"] >= actual

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Phase 2: submit_sealed
# ---------------------------------------------------------------------------


def test_submit_sealed_uploads_each_item_and_publishes_without_inventing_a_key() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        uri_a = "ar://" + "D" * 43
        uri_b = "ar://" + "E" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(uri_a)),
                (200, _uploads_body(uri_b)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            submission = await client.poe.submit_sealed(prepared=prepared)

        assert handler.call_count == 4
        # Each upload carries its item's ciphertext.
        for index in range(2):
            upload_req = handler.captured[1 + index]
            assert upload_req.path == "/api/v1/poe/uploads"
            assert upload_req.multipart_file_bytes() == prepared.items[index].ciphertext
        # No request carries an Idempotency-Key: storage is addressed by the
        # content's hash and the publish is deduplicated on the record bytes.
        assert [c.headers.get("idempotency-key") for c in handler.captured] == [None] * 4
        # The publish consumed the internal quote and posted the archived bytes.
        publish_body = handler.captured[3].json()
        assert publish_body["quote_id"] == QUOTE_ID
        assert bytes.fromhex(publish_body["record"]) == submission.record_bytes
        assert submission.uris == (uri_a, uri_b)
        # Receipts mirror the uploads, in item order.
        assert len(submission.uploads) == 2
        for index, receipt in enumerate(submission.uploads):
            item = prepared.items[index]
            assert receipt.item_id == item.item_id
            assert receipt.bytes == len(item.ciphertext)
            assert receipt.ciphertext_sha256 == hashlib.sha256(item.ciphertext).digest()
        assert submission.uploads[0].uri == uri_a
        assert submission.uploads[1].uri == uri_b

    asyncio.run(run())


def test_submit_sealed_skips_items_covered_by_validated_receipts() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        uri_a = "ar://" + "D" * 43
        uri_b = "ar://" + "E" * 43
        receipt = UploadReceipt(
            item_id=prepared.items[0].item_id,
            uri=uri_a,
            ciphertext_sha256=hashlib.sha256(prepared.items[0].ciphertext).digest(),
            bytes=len(prepared.items[0].ciphertext),
        )
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(uri_b)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            submission = await client.poe.submit_sealed(prepared=prepared, uploaded=[receipt])

        # Only the uncovered item was uploaded — and it is the SECOND item.
        assert handler.call_count == 3
        assert handler.captured[1].multipart_file_bytes() == prepared.items[1].ciphertext
        # The resumed receipt keeps its slot in item order.
        assert submission.uris == (uri_a, uri_b)
        assert submission.uploads[0] == receipt

    asyncio.run(run())


def test_submit_sealed_places_a_resumed_non_zero_index_receipt_in_its_own_slot() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"item zero", b"item one", b"item two"], 1)
        uri_zero = "ar://" + "0" * 43
        uri_one = "ar://" + "1" * 43
        uri_two = "ar://" + "2" * 43
        # The receipt covers the MIDDLE item (index 1); resuming only item 0
        # cannot tell correct placement apart from a receipts-first ordering.
        receipt = UploadReceipt(
            item_id=prepared.items[1].item_id,
            uri=uri_one,
            ciphertext_sha256=hashlib.sha256(prepared.items[1].ciphertext).digest(),
            bytes=len(prepared.items[1].ciphertext),
        )
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(uri_zero)),
                (200, _uploads_body(uri_two)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            submission = await client.poe.submit_sealed(prepared=prepared, uploaded=[receipt])

        # Only items 0 and 2 upload.
        assert handler.call_count == 4
        assert handler.captured[1].multipart_file_bytes() == prepared.items[0].ciphertext
        assert handler.captured[2].multipart_file_bytes() == prepared.items[2].ciphertext
        # The resumed receipt occupies the MIDDLE slot of the URI + receipt lists.
        assert submission.uris == (uri_zero, uri_one, uri_two)
        assert submission.uploads[1] == receipt

    asyncio.run(run())


def test_submit_sealed_rejects_invalid_receipts_before_any_network() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext"], 1)
        item = prepared.items[0]
        good_digest = hashlib.sha256(item.ciphertext).digest()
        valid_uri = "ar://" + "A" * 43
        good = UploadReceipt(
            item_id=item.item_id,
            uri=valid_uri,
            ciphertext_sha256=good_digest,
            bytes=len(item.ciphertext),
        )
        cases: list[list[UploadReceipt]] = [
            # Unknown item id.
            [
                UploadReceipt(
                    item_id="00" * 32,
                    uri=valid_uri,
                    ciphertext_sha256=good_digest,
                    bytes=len(item.ciphertext),
                )
            ],
            # Digest mismatch.
            [
                UploadReceipt(
                    item_id=item.item_id,
                    uri=valid_uri,
                    ciphertext_sha256=b"\x00" * 32,
                    bytes=len(item.ciphertext),
                )
            ],
            # Byte-count mismatch.
            [
                UploadReceipt(
                    item_id=item.item_id,
                    uri=valid_uri,
                    ciphertext_sha256=good_digest,
                    bytes=1,
                )
            ],
            # Empty URI — not a valid Arweave ar://<43-char txid>.
            [
                UploadReceipt(
                    item_id=item.item_id,
                    uri="",
                    ciphertext_sha256=good_digest,
                    bytes=len(item.ciphertext),
                )
            ],
            # Malformed Arweave URI (a sealed ciphertext receipt must be a strict
            # ar://<43-char txid>): a fragment, wrong-length txid, or non-Arweave
            # scheme is rejected pre-network.
            [
                UploadReceipt(
                    item_id=item.item_id,
                    uri="ar://tooshort",
                    ciphertext_sha256=good_digest,
                    bytes=len(item.ciphertext),
                )
            ],
            # Duplicate receipt for the same item.
            [good, good],
        ]
        for uploaded in cases:
            handler = _refusing_handler()
            async with _client(handler) as client:
                with pytest.raises(SubmitSealedError) as exc:
                    await client.poe.submit_sealed(prepared=prepared, uploaded=uploaded)
            assert exc.value.uploads == ()
            assert isinstance(exc.value.cause, InvalidUploadReceiptError)
            # The seal itself is still good, so the error hands it back.
            assert exc.value.prepared is prepared
            # The rejection is pre-network: no quote was spent.
            assert handler.call_count == 0

    asyncio.run(run())


def test_submit_sealed_enforces_the_price_cap_before_uploading() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"capped"], 1)
        handler = _ScriptedHandler([(200, _quote_body(amount="1500000"))])
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared, max_usd_micros=1_000_000)
        cause = exc.value.cause
        assert isinstance(cause, MaxUsdExceededError)
        assert cause.quoted_usd_micros == "1500000"
        assert cause.max_usd_micros == 1_000_000
        assert exc.value.uploads == ()
        # Only the quote was requested; nothing was uploaded or published.
        assert handler.call_count == 1

    asyncio.run(run())


def test_submit_sealed_caps_against_a_fresh_caller_preview() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"capped preview"], 1)
        # A fresh preview is consumed as the price lock without a quote request,
        # so the cap breach must be caught with zero network traffic. The
        # internal-quote cap test cannot exercise this consumption path.
        pricey = _quote_body(
            quote_id="preview-pricey", amount="1500000", expires_at="2100-01-01T00:00:00Z"
        )
        handler = _refusing_handler()
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(
                    prepared=prepared, quote=cast("Any", pricey), max_usd_micros=1_000_000
                )
        cause = exc.value.cause
        assert isinstance(cause, MaxUsdExceededError)
        assert cause.quoted_usd_micros == "1500000"
        assert cause.max_usd_micros == 1_000_000
        assert exc.value.uploads == ()
        assert handler.call_count == 0

    asyncio.run(run())


def test_submit_sealed_consumes_a_fresh_caller_quote_and_replaces_a_stale_one() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"quoted"], 1)
        uri = "ar://" + "F" * 43

        # A fresh preview is consumed as the price lock: no quote request goes
        # out, and the publish carries the preview's id.
        fresh = _quote_body(quote_id="preview-fresh", expires_at="2100-01-01T00:00:00Z")
        handler = _ScriptedHandler([(200, _uploads_body(uri)), (202, PUBLISH_BODY)])
        async with _client(handler) as client:
            submission = await client.poe.submit_sealed(prepared=prepared, quote=cast("Any", fresh))
        assert handler.call_count == 2
        assert handler.captured[1].json()["quote_id"] == "preview-fresh"
        assert submission.quote["quote_id"] == "preview-fresh"

        # A stale preview is replaced by a new quote of the same price.
        stale = _quote_body(quote_id="preview-stale", expires_at="2000-01-01T00:00:00Z")
        handler = _ScriptedHandler(
            [(200, _quote_body()), (200, _uploads_body(uri)), (202, PUBLISH_BODY)]
        )
        async with _client(handler) as client:
            await client.poe.submit_sealed(prepared=prepared, quote=cast("Any", stale))
        assert handler.call_count == 3
        assert handler.captured[2].json()["quote_id"] == QUOTE_ID

    asyncio.run(run())


def test_an_expired_preview_whose_replacement_costs_more_publishes_nothing() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"previewed"], 1)
        # The caller was shown 42. The preview has expired, and the price went up.
        stale = _quote_body(quote_id="stale", amount="42", expires_at="2000-01-01T00:00:00Z")
        handler = _ScriptedHandler([(200, _quote_body(quote_id="dearer", amount="43"))])
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared, quote=cast("Any", stale))
        cause = exc.value.cause
        assert isinstance(cause, MaxUsdExceededError)
        assert cause.quoted_usd_micros == "43"
        assert cause.max_usd_micros == 42
        # Only the new quote was requested: nothing was uploaded or published.
        assert [c.path for c in handler.captured] == ["/api/v1/poe/quote"]
        assert exc.value.uploads == ()
        assert exc.value.record_bytes is None

    asyncio.run(run())


def test_an_explicit_cap_decides_over_the_previewed_amount() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"previewed"], 1)
        uri = "ar://" + "F" * 43
        stale = _quote_body(quote_id="stale", amount="42", expires_at="2000-01-01T00:00:00Z")
        handler = _ScriptedHandler(
            [
                (200, _quote_body(quote_id="dearer", amount="43")),
                (200, _uploads_body(uri)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            submission = await client.poe.submit_sealed(
                prepared=prepared, quote=cast("Any", stale), max_usd_micros=50
            )
        # The caller said how far it would go, so the dearer quote is accepted.
        assert submission.quote["quote_id"] == "dearer"
        assert handler.captured[2].json()["quote_id"] == "dearer"

    asyncio.run(run())


@pytest.mark.parametrize("cap", [None, 1_000_000])
@pytest.mark.parametrize("amount", ["forty-two", "4.2", "-42", " 42", ""])
def test_a_preview_whose_amount_is_not_decimal_digits_fails_before_any_request(
    amount: str, cap: int | None
) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"previewed"], 1)
        broken = _quote_body(amount=amount)
        handler = _refusing_handler()
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(
                    prepared=prepared, quote=cast("Any", broken), max_usd_micros=cap
                )
        assert isinstance(exc.value.cause, PublishError)
        assert exc.value.cause.code == PublishError.INVALID_QUOTE_AMOUNT
        assert handler.call_count == 0

    asyncio.run(run())


def test_submit_sealed_requotes_after_uploads_when_the_lock_expired() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"slow upload"], 1)
        uri = "ar://" + "G" * 43
        # The internal quote arrives already expired, so after the upload the
        # helper re-quotes and publishes against the SECOND lock.
        handler = _ScriptedHandler(
            [
                (200, _quote_body(quote_id="lock-1", expires_at="2000-01-01T00:00:00Z")),
                (200, _uploads_body(uri)),
                (200, _quote_body(quote_id="lock-2", expires_at="2100-01-01T00:00:00Z")),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            submission = await client.poe.submit_sealed(prepared=prepared)
        assert handler.call_count == 4
        assert handler.captured[3].json()["quote_id"] == "lock-2"
        assert submission.quote["quote_id"] == "lock-2"

        # The refreshed price is re-checked against the cap; a breach carries
        # the completed receipts so the paid upload is not lost.
        handler = _ScriptedHandler(
            [
                (200, _quote_body(quote_id="lock-1", expires_at="2000-01-01T00:00:00Z")),
                (200, _uploads_body(uri)),
                (
                    200,
                    _quote_body(
                        quote_id="lock-2", amount="9000000", expires_at="2100-01-01T00:00:00Z"
                    ),
                ),
            ]
        )
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared, max_usd_micros=1_000_000)
        assert isinstance(exc.value.cause, MaxUsdExceededError)
        assert len(exc.value.uploads) == 1
        assert exc.value.uploads[0].uri == uri

    asyncio.run(run())


def test_submit_sealed_failure_after_upload_carries_receipts_and_resume_completes() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        uri_a = "ar://" + "D" * 43

        # The first attempt uploads item 0, then fails on item 1's upload: the
        # error must hand back item 0's receipt.
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(uri_a)),
                (200, _FAILED_UPLOADS_BODY),
            ]
        )
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
        assert isinstance(exc.value.cause, PartialUploadError)
        assert exc.value.prepared is prepared
        assert len(exc.value.uploads) == 1
        assert exc.value.uploads[0].item_id == prepared.items[0].item_id
        assert exc.value.uploads[0].uri == uri_a
        # A single-request upload leaves no session behind, and the record was
        # never assembled.
        assert exc.value.upload_session is None
        assert exc.value.record_bytes is None

        # The retry resumes from the carried receipts: item 0 is never
        # re-uploaded, only item 1 flows, and the publish completes.
        uri_b = "ar://" + "E" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(uri_b)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            assert isinstance(exc.value.prepared, PreparedSeal)
            submission = await client.poe.submit_sealed(
                prepared=exc.value.prepared,
                uploaded=exc.value.uploads,
                upload_session=exc.value.upload_session,
            )
        assert handler.call_count == 3
        assert handler.captured[1].multipart_file_bytes() == prepared.items[1].ciphertext
        assert submission.uris == (uri_a, uri_b)

    asyncio.run(run())


def test_submit_sealed_publish_failure_carries_all_receipts() -> None:
    """A publish failure must also carry every receipt: the record bytes are
    reproducible from the artifact, so with the receipts nothing is lost."""

    async def run() -> None:
        prepared = _deterministic_prepared([b"published"], 1)
        uri = "ar://" + "H" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(uri)),
                (
                    402,
                    {
                        "status": 402,
                        "code": "insufficient-funds",
                        "title": "Insufficient funds",
                    },
                ),
            ]
        )
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
        assert isinstance(exc.value.cause, InsufficientFundsError)
        assert len(exc.value.uploads) == 1
        assert exc.value.uploads[0].uri == uri
        # The record was assembled before the publish was refused: the error
        # holds the exact bytes that were sent.
        assert exc.value.record_bytes == bytes.fromhex(handler.captured[2].json()["record"])
        assert exc.value.record_bytes == await encode_sealed_record(prepared, [uri])

    asyncio.run(run())


def test_a_publish_that_fails_after_the_upload_is_retried_without_uploading_again() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 2)
        gw = StubGateway()
        gw.script["publish"] = [problem(503, "service-unavailable")]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
            error = exc.value
            assert isinstance(error.cause, Label309HttpError)
            assert error.cause.http_status == 503
            # The publish is sent once; whether to send it again is the caller's call.
            assert gw.kinds == ["quote", "uploads", "uploads", "publish"]
            first_record = bytes.fromhex(gw.of("publish")[0].json()["record"])
            assert error.record_bytes == first_record
            assert [receipt.item_id for receipt in error.uploads] == [
                item.item_id for item in prepared.items
            ]

            assert isinstance(error.prepared, PreparedSeal)
            submission = await client.poe.submit_sealed(
                prepared=error.prepared,
                uploaded=error.uploads,
                upload_session=error.upload_session,
            )
        # The retry prices and publishes; it stores nothing a second time.
        assert gw.kinds[4:] == ["quote", "publish"]
        assert gw.count("uploads") == 2
        # And it publishes the very same record bytes.
        assert bytes.fromhex(gw.of("publish")[1].json()["record"]) == first_record
        assert submission.record_bytes == first_record

    asyncio.run(run())


# ---------------------------------------------------------------------------
# Each receipt is reported the moment its upload is final
# ---------------------------------------------------------------------------


def test_on_uploaded_sees_every_new_receipt_before_the_publish_is_sent() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        gw = StubGateway()
        # What the gateway had received at the moment each receipt was reported.
        seen: list[tuple[UploadReceipt, list[str]]] = []

        def on_uploaded(receipt: UploadReceipt) -> None:
            seen.append((receipt, list(gw.kinds)))

        async with client_for(gw) as client:
            submission = await client.poe.submit_sealed(prepared=prepared, on_uploaded=on_uploaded)

        # Once per item, in item order, each right after its own upload: before
        # the next upload starts and before the publish.
        assert [receipt for receipt, _ in seen] == list(submission.uploads)
        assert [receipt.item_id for receipt, _ in seen] == [i.item_id for i in prepared.items]
        assert [sent for _, sent in seen] == [
            ["quote", "uploads"],
            ["quote", "uploads", "uploads"],
        ]
        assert gw.kinds == ["quote", "uploads", "uploads", "publish"]

    asyncio.run(run())


def test_on_uploaded_may_be_a_coroutine_and_is_awaited_before_the_next_step() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        gw = StubGateway()
        stored: list[tuple[str, int]] = []

        async def on_uploaded(receipt: UploadReceipt) -> None:
            # A slow store: the submit must not move on until it has finished.
            await asyncio.sleep(0.01)
            stored.append((receipt.item_id, len(gw.sent)))

        async with client_for(gw) as client:
            await client.poe.submit_sealed(prepared=prepared, on_uploaded=on_uploaded)
        assert stored == [(prepared.items[0].item_id, 2), (prepared.items[1].item_id, 3)]

    asyncio.run(run())


def test_on_uploaded_is_not_called_for_receipts_passed_in() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        already = UploadReceipt(
            item_id=prepared.items[0].item_id,
            uri="ar://" + "D" * 43,
            ciphertext_sha256=hashlib.sha256(prepared.items[0].ciphertext).digest(),
            bytes=len(prepared.items[0].ciphertext),
        )
        gw = StubGateway()
        reported: list[UploadReceipt] = []
        async with client_for(gw) as client:
            submission = await client.poe.submit_sealed(
                prepared=prepared, uploaded=[already], on_uploaded=reported.append
            )
        assert reported == [submission.uploads[1]]
        assert reported[0].item_id == prepared.items[1].item_id

    asyncio.run(run())


def test_an_on_uploaded_that_raises_stops_the_submit_and_keeps_the_paid_receipt() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        gw = StubGateway()

        def on_uploaded(_receipt: UploadReceipt) -> None:
            raise OSError("the caller's store is full")

        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared, on_uploaded=on_uploaded)
            error = exc.value
            assert isinstance(error.cause, OSError)
            # One upload, then nothing: no second upload, no publish.
            assert gw.kinds == ["quote", "uploads"]
            # The upload that was paid for is in the error, with the seal.
            assert [receipt.item_id for receipt in error.uploads] == [prepared.items[0].item_id]
            assert error.record_bytes is None

            assert isinstance(error.prepared, PreparedSeal)
            submission = await client.poe.submit_sealed(
                prepared=error.prepared, uploaded=error.uploads
            )
        # The retry stores only the second item, then publishes.
        assert gw.kinds[2:] == ["quote", "uploads", "publish"]
        second_upload = gw.of("uploads")[1]
        assert multipart_file(second_upload.content) == prepared.items[1].ciphertext
        assert submission.uploads[0] == error.uploads[0]

    asyncio.run(run())


def test_a_cancellation_inside_on_uploaded_stays_a_cancellation() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext"], 1)
        gw = StubGateway()

        async def on_uploaded(_receipt: UploadReceipt) -> None:
            raise asyncio.CancelledError

        async with client_for(gw) as client:
            with pytest.raises(asyncio.CancelledError):
                await client.poe.submit_sealed(prepared=prepared, on_uploaded=on_uploaded)
        assert gw.count("publish") == 0

    asyncio.run(run())


# ---------------------------------------------------------------------------
# An unfinished chunked upload travels through the error and is continued
# ---------------------------------------------------------------------------


@pytest.fixture
def chunked(monkeypatch: pytest.MonkeyPatch) -> None:
    """Send every ciphertext as a chunked session, as one above the ~48 MiB
    threshold would be."""
    monkeypatch.setattr(resumable_upload, "RESUMABLE_THRESHOLD_BYTES", 8)


def test_an_interrupted_chunked_upload_is_continued_through_the_error(
    chunked: None, waits: list[float]
) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"a ciphertext that spans several chunks"], 1)
        item = prepared.items[0]
        gw = StubGateway(chunk_bytes=16)
        # One chunk lands; every later PUT fails until the retries run out.
        gw.script["chunk"] = [PASS, *[problem(503, "service-unavailable") for _ in range(60)]]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
            error = exc.value
            assert isinstance(error.cause, ResumableUploadError)
            assert error.cause.code == "INTERRUPTED"
            assert error.upload_session == SealedUploadSession(
                item_id=item.item_id, session_id=gw.session_id
            )
            assert error.uploads == ()
            # The session is still there to be finished.
            assert gw.abandoned is False
            stored_before = set(gw.received)
            assert len(stored_before) == 1
            puts_before = gw.put_count

            gw.script["chunk"] = []
            assert isinstance(error.prepared, PreparedSeal)
            submission = await client.poe.submit_sealed(
                prepared=error.prepared,
                uploaded=error.uploads,
                upload_session=error.upload_session,
            )
        # The retry created no second session and did not resend the stored chunk.
        assert gw.count("create") == 1
        assert set(gw.put_indices()[puts_before:]).isdisjoint(stored_before)
        assert gw.assembled() == item.ciphertext
        assert submission.uris == (ASSEMBLED_URI,)
        assert submission.uploads[0].item_id == item.item_id

    asyncio.run(run())


@pytest.mark.parametrize("status", [401, 402, 403])
def test_an_account_refusal_during_a_chunked_upload_names_the_session_to_continue(
    status: int, chunked: None
) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"a ciphertext that spans several chunks"], 1)
        item = prepared.items[0]
        gw = StubGateway(chunk_bytes=16)
        # Every chunk is stored; the account is refused when the session completes.
        gw.script["complete"] = [problem(status, "account-says-no")]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
            error = exc.value
            # The typed HTTP error, raised at once, and the session it left.
            assert isinstance(error.cause, Label309HttpError)
            assert error.cause.http_status == status
            assert gw.count("complete") == 1
            assert gw.abandoned is False
            assert error.upload_session == SealedUploadSession(
                item_id=item.item_id, session_id=gw.session_id
            )
            puts_before = gw.put_count

            # The balance is topped up (or the key fixed), and the caller retries.
            assert isinstance(error.prepared, PreparedSeal)
            submission = await client.poe.submit_sealed(
                prepared=error.prepared,
                uploaded=error.uploads,
                upload_session=error.upload_session,
            )
        # Nothing is uploaded again: the stored session is completed and published.
        assert gw.put_count == puts_before
        assert gw.count("create") == 1
        assert gw.count("uploads") == 0
        assert submission.uris == (ASSEMBLED_URI,)
        assert gw.kinds[-2:] == ["complete", "publish"]

    asyncio.run(run())


def test_an_answer_that_ends_the_session_leaves_none_to_continue(chunked: None) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"a ciphertext that spans several chunks"], 1)
        gw = StubGateway(chunk_bytes=16)
        gw.script["chunk"] = [problem(410, "session-expired")]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
        assert isinstance(exc.value.cause, Label309HttpError)
        # The session was deleted, so the error does not offer it.
        assert gw.abandoned is True
        assert exc.value.upload_session is None

    asyncio.run(run())


def test_a_refused_request_that_does_not_end_the_session_hands_it_back(chunked: None) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"a ciphertext that spans several chunks"], 1)
        gw = StubGateway(chunk_bytes=16)
        gw.script["complete"] = [problem(409, "idempotency-key-conflict")]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared)
        assert isinstance(exc.value.cause, Label309HttpError)
        assert gw.abandoned is False
        assert exc.value.upload_session == SealedUploadSession(
            item_id=prepared.items[0].item_id, session_id=gw.session_id
        )

    asyncio.run(run())


# ---------------------------------------------------------------------------
# What the gateway stored must be the item's ciphertext
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["open", "completed"])
def test_a_session_holding_other_content_of_the_same_size_is_refused_untouched(
    state: str,
) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"mine"], 1)
        item = prepared.items[0]
        gw = StubGateway()
        # A session of exactly this size, but of someone else's bytes.
        gw.seed_session(total_bytes=len(item.ciphertext), received=set())
        gw.session_state = state
        gw.session_uri = "ar://" + "F" * 43 if state == "completed" else None
        assert gw.declared_sha256 != item.item_id
        reported: list[UploadReceipt] = []
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(
                    prepared=prepared,
                    upload_session=SealedUploadSession(
                        item_id=item.item_id, session_id=gw.session_id
                    ),
                    on_uploaded=reported.append,
                )
        assert isinstance(exc.value.cause, ResumableUploadError)
        assert exc.value.cause.code == "SOURCE_MISMATCH"
        # The item has no receipt, the session is not offered again, nobody was
        # told of an upload, no chunk went into the session, it was not
        # completed, and nothing was published.
        assert exc.value.uploads == ()
        assert exc.value.upload_session is None
        assert reported == []
        assert gw.kinds == ["quote", "status"]

    asyncio.run(run())


def test_a_fresh_upload_answered_with_another_digest_is_refused() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"first plaintext", b"second plaintext"], 1)
        second = prepared.items[1]
        gw = StubGateway()
        # The first item is stored as sent; the answer for the second names
        # content with another digest.
        other = {
            "idx": 0,
            "ok": True,
            "uri": "ar://" + "F" * 43,
            "sha256": "00" * 32,
            "bytes": len(second.ciphertext),
        }
        gw.script["uploads"] = [PASS, httpx.Response(200, json={"uploads": [other]})]
        reported: list[UploadReceipt] = []
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared, on_uploaded=reported.append)
        assert isinstance(exc.value.cause, ResumableUploadError)
        assert exc.value.cause.code == "INVALID_RECEIPT"
        # Only the first item has a receipt, and only it was reported.
        assert [receipt.item_id for receipt in exc.value.uploads] == [prepared.items[0].item_id]
        assert list(exc.value.uploads) == reported
        assert exc.value.upload_session is None
        assert exc.value.record_bytes is None
        assert gw.kinds == ["quote", "uploads", "uploads"]

    asyncio.run(run())


@pytest.mark.parametrize("gone", ["404", "410", "failed", "expired"])
def test_a_session_the_gateway_no_longer_has_means_the_item_is_uploaded_afresh(
    gone: str,
) -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"stored after all"], 1)
        item = prepared.items[0]
        gw = StubGateway()
        if gone in ("404", "410"):
            gw.script["status"] = [problem(int(gone), "not-found")]
        else:
            gw.seed_session(total_bytes=len(item.ciphertext), received=set())
            gw.session_state = gone
        async with client_for(gw) as client:
            submission = await client.poe.submit_sealed(
                prepared=prepared,
                upload_session=SealedUploadSession(item_id=item.item_id, session_id=gw.session_id),
            )
        # The dead session is asked about once, then the ciphertext is stored
        # the ordinary way and the record is published.
        assert gw.kinds == ["quote", "status", "uploads", "publish"]
        assert submission.uris == (SINGLE_SHOT_URI,)

    asyncio.run(run())


def test_an_upload_session_for_an_item_outside_the_seal_is_refused_before_any_request() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"mine"], 1)
        foreign = SealedUploadSession(item_id="00" * 32, session_id="some-session")
        handler = _refusing_handler()
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(prepared=prepared, upload_session=foreign)
        assert isinstance(exc.value.cause, InvalidUploadReceiptError)
        assert exc.value.upload_session is None
        assert handler.call_count == 0

    asyncio.run(run())


def test_a_session_created_for_other_bytes_is_not_handed_back_as_resumable() -> None:
    async def run() -> None:
        prepared = _deterministic_prepared([b"mine"], 1)
        item = prepared.items[0]
        gw = StubGateway()
        # The session exists, but for a file of another size than this ciphertext.
        gw.seed_session(total_bytes=len(item.ciphertext) + 1, received=set())
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_sealed(
                    prepared=prepared,
                    upload_session=SealedUploadSession(
                        item_id=item.item_id, session_id=gw.session_id
                    ),
                )
        assert isinstance(exc.value.cause, ResumableUploadError)
        assert exc.value.cause.code == "SOURCE_MISMATCH"
        assert exc.value.upload_session is None
        # Nothing was sent into the foreign session.
        assert gw.put_count == 0

    asyncio.run(run())


def test_a_one_shot_publish_that_cannot_seal_its_input_holds_nothing_to_resume() -> None:
    async def run() -> None:
        handler = _refusing_handler()
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.publish_sealed(items=[b"x"], recipients=[], kem="x25519")
        assert isinstance(exc.value.cause, SealPrepareError)
        assert exc.value.prepared is None
        assert exc.value.uploads == ()
        assert exc.value.upload_session is None
        assert exc.value.record_bytes is None
        assert handler.call_count == 0

    asyncio.run(run())


def test_a_one_shot_publish_failure_is_retried_through_its_error() -> None:
    async def run() -> None:
        gw = StubGateway()
        gw.script["publish"] = [problem(503, "service-unavailable")]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.publish_sealed(
                    items=[b"sealed once"], recipients=_x25519_recipients(1), kem="x25519"
                )
            error = exc.value
            assert isinstance(error.prepared, PreparedSeal)
            submission = await client.poe.submit_sealed(
                prepared=error.prepared,
                uploaded=error.uploads,
                upload_session=error.upload_session,
            )
        # One ciphertext was stored, once; both publishes carried the same record.
        assert gw.count("uploads") == 1
        records = [request.json()["record"] for request in gw.of("publish")]
        assert records[0] == records[1] == submission.record_bytes.hex()

    asyncio.run(run())


# ---------------------------------------------------------------------------
# The merkle flow (internal quote, leaf_alg, price cap)
# ---------------------------------------------------------------------------


def test_publish_merkle_threads_leaf_alg_into_the_uploaded_leaves_list() -> None:
    async def run() -> None:
        leaves: list[bytes | str] = [hashlib.sha256(bytes([i])).digest() for i in range(3)]
        ar_uri = "ar://" + "X" * 43

        async def run_once(leaf_alg: str | None) -> _Captured:
            handler = _ScriptedHandler(
                [
                    (200, _quote_body()),
                    (200, _uploads_body(ar_uri)),
                    (202, PUBLISH_BODY),
                ]
            )
            async with _client(handler) as client:
                await client.poe.publish_merkle(leaves=leaves, leaf_alg=leaf_alg)
            return handler.captured[1]

        # With leaf_alg: the uploaded leaves-list carries the advisory claim.
        upload_req = await run_once("sha2-256")
        with_alg_bytes = upload_req.multipart_file_bytes()
        decoded = cbor2.loads(with_alg_bytes)
        assert decoded["leaf_alg"] == "sha2-256"
        # The helper invents no key for the upload.
        assert upload_req.headers.get("idempotency-key") is None

        # Without leaf_alg: the field is absent, exactly as before the rework.
        without_alg_bytes = (await run_once(None)).multipart_file_bytes()
        assert "leaf_alg" not in cbor2.loads(without_alg_bytes)

    asyncio.run(run())


def test_publish_merkle_enforces_the_price_cap_and_requotes_when_stale() -> None:
    async def run() -> None:
        leaves: list[bytes | str] = [hashlib.sha256(bytes([i])).digest() for i in range(2)]

        # The cap refuses before any upload.
        handler = _ScriptedHandler([(200, _quote_body(amount="1500000"))])
        async with _client(handler) as client:
            with pytest.raises(MaxUsdExceededError):
                await client.poe.publish_merkle(leaves=leaves, max_usd_micros=1_000_000)
        assert handler.call_count == 1

        # An expired lock is refreshed after the upload; the publish consumes
        # the second quote.
        ar_uri = "ar://" + "Y" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body(quote_id="lock-1", expires_at="2000-01-01T00:00:00Z")),
                (200, _uploads_body(ar_uri)),
                (200, _quote_body(quote_id="lock-2", expires_at="2100-01-01T00:00:00Z")),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            out = await client.poe.publish_merkle(leaves=leaves)
        assert handler.call_count == 4
        publish_body = handler.captured[3].json()
        assert publish_body["quote_id"] == "lock-2"
        # The response archives the exact published record bytes.
        assert out["record_bytes"] == bytes.fromhex(publish_body["record"])

    asyncio.run(run())


def test_publish_merkle_re_caps_after_a_stale_quote_refresh() -> None:
    """The merkle re-cap fires against the REFRESHED price: the first lock is
    stale so the leaves-list still uploads, but the post-upload requote comes
    back above the cap and the publish is refused. The prior merkle cap test
    only exercised a refreshed price that stayed within the cap."""

    async def run() -> None:
        leaves: list[bytes | str] = [hashlib.sha256(bytes([i])).digest() for i in range(2)]
        ar_uri = "ar://" + "Z" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body(quote_id="lock-1", expires_at="2000-01-01T00:00:00Z")),
                (200, _uploads_body(ar_uri)),
                (
                    200,
                    _quote_body(
                        quote_id="lock-2", amount="1500000", expires_at="2100-01-01T00:00:00Z"
                    ),
                ),
            ]
        )
        async with _client(handler) as client:
            with pytest.raises(MaxUsdExceededError) as exc:
                await client.poe.publish_merkle(leaves=leaves, max_usd_micros=1_000_000)
        assert exc.value.quoted_usd_micros == "1500000"
        # The refusal is post-upload (quote, upload, requote) but pre-publish.
        assert handler.call_count == 3

    asyncio.run(run())


def test_publish_merkle_reports_a_non_hex_leaf_as_invalid_leaves() -> None:
    """A malformed Merkle leaf is an ``INVALID_LEAVES`` failure, not the
    ``INVALID_DIGEST`` a precomputed-content digest would raise — the decode
    error code is the leaf's, matching the reference SDKs. Rejected before any
    network call."""

    async def run() -> None:
        handler = _refusing_handler()
        async with _client(handler) as client:
            with pytest.raises(PublishError) as exc:
                await client.poe.publish_merkle(leaves=["zz" * 32])
        assert exc.value.code == PublishError.INVALID_LEAVES
        assert handler.call_count == 0

    asyncio.run(run())


# ---------------------------------------------------------------------------
# The bare-str / bare-bytes items trap
# ---------------------------------------------------------------------------


def test_seal_prepare_rejects_a_bare_str_or_bytes_as_the_items_argument() -> None:
    """A lone ``str``/``bytes`` value is itself a sequence, so iterating it
    would silently seal one item per character/byte. Both entry points reject
    the misuse; a ``str`` element inside a real sequence stays valid."""
    recipients = _x25519_recipients(1)
    for bad in ("hello", b"hello", bytearray(b"hello")):
        with pytest.raises(SealPrepareError) as exc:
            seal_prepare(items=cast("Any", bad), recipients=recipients, kem="x25519")
        assert exc.value.code == SealPrepareError.INVALID_ITEMS
        with pytest.raises(SealPrepareError) as exc:
            seal_prepare_with_rng(
                items=cast("Any", bad),
                recipients=recipients,
                kem="x25519",
                rng=_counter_rng(0),
            )
        assert exc.value.code == SealPrepareError.INVALID_ITEMS

    # A str ELEMENT is one item, sealed as its UTF-8 bytes — not five items.
    prepared = seal_prepare_with_rng(
        items=["hello"], recipients=recipients, kem="x25519", rng=_counter_rng(0)
    )
    assert len(prepared.items) == 1
    assert prepared.items[0].item_id == hashlib.sha256(prepared.items[0].ciphertext).hexdigest()


# ---------------------------------------------------------------------------
# Receipt resolution on a pathological duplicate item_id
# ---------------------------------------------------------------------------


def test_validate_receipts_resolves_a_duplicate_item_id_to_the_first_index() -> None:
    """Two prepared items with identical ciphertext share an item_id; a receipt
    for that id resolves to the earliest matching item (index 0), matching the
    reference SDK's position-based lookup rather than last-wins."""
    single = _deterministic_prepared([b"dup"], 1)
    item = single.items[0]
    # Build the (otherwise unreachable) two-identical-item artifact directly:
    # a normal prepare gives every item a fresh key, so item_ids never collide.
    document = _document_of(single.kem, (item, item))
    prepared = PreparedSeal(
        kem=single.kem, items=(item, item), prepared_sha256=_fingerprint(document)
    )
    assert prepared.items[0].item_id == prepared.items[1].item_id

    receipt = UploadReceipt(
        item_id=item.item_id,
        uri="ar://" + "A" * 43,
        ciphertext_sha256=hashlib.sha256(item.ciphertext).digest(),
        bytes=len(item.ciphertext),
    )
    resolved = _validate_receipts(prepared.items, [receipt])
    assert set(resolved.keys()) == {0}


# ---------------------------------------------------------------------------
# from_json accepts only the canonical serialization
# ---------------------------------------------------------------------------


def test_from_json_accepts_only_the_canonical_serialization() -> None:
    """The canonical form is the only accepted form: the byte-equality backstop
    rejects every lexical variant that re-serializes to the same content, so all
    SDKs reach the same verdict by construction. Whitespace and an explicit null
    on an absent optional member are the representative cases."""
    prepared = _deterministic_prepared([b"canonical only"], 2)
    canonical = prepared.to_json()
    # The canonical form round-trips into the identical artifact.
    assert PreparedSeal.from_json(canonical) == prepared

    document = json.loads(canonical)

    # Insignificant whitespace: same content, not the byte-exact canonical form.
    spaced = json.dumps(document, sort_keys=True, indent=2)
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(spaced)
    assert exc.value.code == PreparedSealJsonError.INVALID

    # An explicit null on an absent optional slot member re-serializes away, so
    # the fingerprint still matches — only the canonical backstop catches it.
    with_null = json.loads(canonical)
    with_null["items"][0]["envelope"]["slots"][0]["kem_ct"] = None
    compact_with_null = json.dumps(
        with_null, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(compact_with_null)
    assert exc.value.code == PreparedSealJsonError.INVALID


def test_from_json_rejects_a_duplicate_member_as_a_parse_error() -> None:
    """A repeated member makes the fingerprint ambiguous; the parser rejects a
    duplicate at any level (here, inside an item's ``hashes`` object)."""
    canonical = _deterministic_prepared([b"dup member"], 1).to_json()
    needle = '"hashes":{'
    start = canonical.index(needle) + len(needle)
    end = canonical.index("}", start)
    inner = canonical[start:end]  # e.g. "sha2-256":"<base64url>"
    with_duplicate = canonical[:end] + "," + inner + canonical[end:]
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(with_duplicate)
    assert exc.value.code == PreparedSealJsonError.PARSE


def test_from_json_reports_a_lone_surrogate_as_prepared_seal_error() -> None:
    """A JSON string escape can decode to a lone surrogate, which has no UTF-8
    encoding. It must surface as a typed PreparedSealJsonError, never a raw
    UnicodeEncodeError leaking out of the canonicalization."""
    document = json.loads(_deterministic_prepared([b"surrogate"], 1).to_json())
    # A surrogate in a hashes key reaches the canonical-form fingerprint before
    # any structural decode; ensure_ascii emits it as a \ud800 escape.
    document["items"][0]["hashes"]["\ud800"] = "A" * 43
    text = json.dumps(document)
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(text)
    assert exc.value.code == PreparedSealJsonError.INVALID


# ---------------------------------------------------------------------------
# Package surface
# ---------------------------------------------------------------------------


def _with_slots(prepared: PreparedSeal, slots: list[dict[str, str]]) -> str:
    """The seal as JSON with the slots of its item replaced and the fingerprint
    fitted, as an edited document would carry it."""
    document = json.loads(prepared.to_json())
    document["items"][0]["envelope"]["slots"] = slots
    return _refingerprinted(document)


def _own_slot(prepared: PreparedSeal) -> dict[str, str]:
    slot = json.loads(prepared.to_json())["items"][0]["envelope"]["slots"][0]
    return cast(dict[str, str], slot)


def test_a_prepared_seal_read_back_keeps_to_the_bounds_of_an_envelope() -> None:
    # A fresh seal refuses more than 1024 slots and an envelope above 65,536
    # bytes of canonical CBOR. A seal read back is held to the same two:
    # otherwise its ciphertext is uploaded and paid for before the record is
    # refused. The fingerprint fits every time, so the slots alone decide.
    classical = _deterministic_prepared([b"bounded"], 1)
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(_with_slots(classical, [_own_slot(classical)] * (MAX_SLOTS + 1)))
    assert exc.value.code == PreparedSealJsonError.INVALID
    assert "at most 1024 slots" in str(exc.value)
    # The count is judged before any slot is decoded.
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(_with_slots(classical, [{"wrap": "AA"}] * (MAX_SLOTS + 1)))
    assert "at most 1024 slots" in str(exc.value)

    # A hybrid slot is 1186 bytes of the envelope: 55 of them fit, 56 do not.
    hybrid_key = derive_mlkem768x25519_keypair_from_seed(b"\x07" * 32)["public_key"]
    hybrid = seal_prepare(items=[b"bounded"], recipients=[hybrid_key], kem="mlkem768x25519")
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(_with_slots(hybrid, [_own_slot(hybrid)] * 56))
    assert exc.value.code == PreparedSealJsonError.INVALID
    assert "65536 bytes" in str(exc.value)

    largest = PreparedSeal.from_json(_with_slots(hybrid, [_own_slot(hybrid)] * 55))
    assert len(largest.items[0].envelope.slots) == 55


def test_what_a_retry_needs_is_importable_from_the_client_package() -> None:
    """A caller that persists a failed submit rebuilds the seal, the receipts
    and the unfinished session from its own storage, so those types are part
    of the package surface."""
    from cardanowall import client as client_package

    seal = _deterministic_prepared([b"surface"], 1)
    restored = client_package.PreparedSeal.from_json(seal.to_json())
    assert restored == seal
    session = client_package.SealedUploadSession(item_id=seal.items[0].item_id, session_id="s")
    assert session.session_id == "s"
    assert client_package.SubmitSealedError(ValueError("x"), prepared=restored).prepared == seal


def test_the_client_holds_no_way_to_prepare_a_predictable_seal() -> None:
    # Preparing with a given byte source is for vectors. It lives in
    # cardanowall.testing, which may need a package the SDK is not installed
    # with, so the SDK itself loads neither and offers no such function.
    probe = "\n".join(
        [
            "import sys, cardanowall, cardanowall.client as client",
            "assert 'cardanowall.testing' not in sys.modules",
            "assert 'kyber_py' not in sys.modules",
            "assert not hasattr(client, 'seal_prepare_with_rng')",
            "assert not hasattr(client, 'passphrase_seal_prepare_with_rng')",
        ]
    )
    subprocess.run([sys.executable, "-c", probe], check=True)  # noqa: S603


# ---------------------------------------------------------------------------
# Passphrase two-phase publishing (the shared-secret key path)
# ---------------------------------------------------------------------------

_PASSPHRASE = "correct horse battery staple"


def _deterministic_passphrase_prepared(plaintexts: list[bytes]) -> PreparedPassphraseSeal:
    """A reproducible passphrase prepared seal (counter rng from 0, registry
    floor params) — the fastest Argon2 profile still passes the floor."""
    return passphrase_seal_prepare_with_rng(
        items=plaintexts,
        passphrase=_PASSPHRASE,
        params=PassphraseKdfParams(m=65536, t=3, p=1),
        rng=_counter_rng(0),
    )


def test_submit_passphrase_sealed_exact_quote_equals_published_record_bytes() -> None:
    """The passphrase quote is exact build-and-measure: the ``record_bytes`` it
    prices must equal the length of the record actually published against a real
    fixed-width Arweave receipt. A mis-charge would surface as a size mismatch
    here (the finding the strict receipt-URI validation closed)."""

    async def run() -> None:
        prepared = _deterministic_passphrase_prepared([b"passphrase submit"])
        ar_uri = "ar://" + "P" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(ar_uri)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            out = await client.poe.submit_passphrase_sealed(prepared=prepared)

        assert handler.call_count == 3
        quote_body = handler.captured[0].json()
        publish_body = handler.captured[2].json()
        published = bytes.fromhex(publish_body["record"])
        # The exact-measure quote priced precisely the bytes that were published.
        assert quote_body["record_bytes"] == len(published)
        assert out.record_bytes == published
        assert out.uris == (ar_uri,)
        # No request carries an Idempotency-Key the caller did not give.
        assert [c.headers.get("idempotency-key") for c in handler.captured] == [None] * 3
        # The published bytes equal the directly-assembled record for the URI,
        # and that record validates structurally.
        direct = await encode_passphrase_sealed_record(prepared, [ar_uri])
        assert direct == published
        assert isinstance(validate(published), ValidateOk)

    asyncio.run(run())


class _Ed25519Signer:
    """An in-memory path-1 signer over a fixed seed."""

    def __init__(self, seed: bytes) -> None:
        self._seed = seed
        self.signer_pubkey = get_public_key_ed25519(seed)

    def sign(self, sig_structure_bytes: bytes, /) -> bytes:
        return sign_ed25519(self._seed, sig_structure_bytes)


def test_a_signed_passphrase_seal_is_priced_at_the_length_of_the_record_it_publishes() -> None:
    # The size is measured over a record whose signature does not exist yet;
    # the published record carries the real one, of the same width.
    async def run() -> None:
        prepared = _deterministic_passphrase_prepared([b"signed passphrase submit"])
        ar_uri = "ar://" + "S" * 43
        handler = _ScriptedHandler(
            [
                (200, _quote_body()),
                (200, _uploads_body(ar_uri)),
                (202, PUBLISH_BODY),
            ]
        )
        async with _client(handler) as client:
            out = await client.poe.submit_passphrase_sealed(
                prepared=prepared, signer=_Ed25519Signer(b"\x42" * 32)
            )

        published = bytes.fromhex(handler.captured[2].json()["record"])
        assert handler.captured[0].json()["record_bytes"] == len(published)
        assert out.record_bytes == published
        result = validate(published)
        assert isinstance(result, ValidateOk)
        assert len(result.record["sigs"]) == 1

    asyncio.run(run())


def test_submit_passphrase_sealed_resumes_from_a_validated_receipt() -> None:
    """A receipt from a prior attempt skips the ciphertext upload: the submit
    quotes and publishes without a /poe/uploads call."""

    async def run() -> None:
        prepared = _deterministic_passphrase_prepared([b"resume me"])
        ar_uri = "ar://" + "Q" * 43
        receipt = UploadReceipt(
            item_id=prepared.items[0].item_id,
            uri=ar_uri,
            ciphertext_sha256=hashlib.sha256(prepared.items[0].ciphertext).digest(),
            bytes=len(prepared.items[0].ciphertext),
        )
        handler = _ScriptedHandler([(200, _quote_body()), (202, PUBLISH_BODY)])
        async with _client(handler) as client:
            out = await client.poe.submit_passphrase_sealed(prepared=prepared, uploaded=[receipt])
        # No /poe/uploads request: quote then publish only.
        assert [c.path for c in handler.captured] == ["/api/v1/poe/quote", "/api/v1/poe/publish"]
        assert out.uris == (ar_uri,)
        assert out.uploads[0].uri == ar_uri

    asyncio.run(run())


def test_submit_passphrase_sealed_rejects_a_non_arweave_receipt_uri() -> None:
    """A sealed ciphertext always lives on Arweave, so a resume receipt whose
    URI is not a strict ``ar://<43-char txid>`` is rejected pre-network."""

    async def run() -> None:
        prepared = _deterministic_passphrase_prepared([b"bad receipt"])
        receipt = UploadReceipt(
            item_id=prepared.items[0].item_id,
            uri="ipfs://QmbFMke1KXqnYyBBWxB74N4c5SBnJMVAiMNRcGu6x1AwQH",
            ciphertext_sha256=hashlib.sha256(prepared.items[0].ciphertext).digest(),
            bytes=len(prepared.items[0].ciphertext),
        )
        handler = _refusing_handler()
        async with _client(handler) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_passphrase_sealed(prepared=prepared, uploaded=[receipt])
        assert isinstance(exc.value.cause, InvalidUploadReceiptError)
        # The rejection is pre-network: no quote was spent.
        assert handler.call_count == 0

    asyncio.run(run())


def test_passphrase_sealed_record_rejects_a_non_fetch_set_uri() -> None:
    """The pure assembly seam refuses any URI outside the canonical fetch set,
    so a producer never emits a record local validation would reject."""
    prepared = _deterministic_passphrase_prepared([b"assembly seam"])
    with pytest.raises(SealPrepareError) as exc:
        passphrase_sealed_record(prepared, ["ar://tooshort"])
    assert exc.value.code == SealPrepareError.INVALID_URI


# ---------------------------------------------------------------------------
# The portable passphrase artifact
# ---------------------------------------------------------------------------


def _canonical(document: dict[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _refingerprinted(document: dict[str, Any]) -> str:
    """The document with its fingerprint recomputed, as someone fixing up the
    checksum after an edit would produce it."""
    body = {k: v for k, v in document.items() if k != "prepared_sha256"}
    body_fingerprint = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
    return _canonical({**body, "prepared_sha256": body_fingerprint})


def test_prepared_passphrase_seal_json_round_trips_and_still_opens() -> None:
    plaintext = b"kept for another process"
    prepared = _deterministic_passphrase_prepared([plaintext])
    serialized = prepared.to_json()

    restored = PreparedPassphraseSeal.from_json(serialized)
    assert restored == prepared
    assert restored.to_json() == serialized
    assert json.loads(serialized)["version"] == PREPARED_PASSPHRASE_SEAL_JSON_VERSION
    # The fingerprint is the SHA-256 of the canonical form without itself.
    assert _refingerprinted(json.loads(serialized)) == serialized

    # What was restored is a working seal: the passphrase opens its ciphertext.
    item = restored.items[0]
    opened = passphrase_sealed_poe_open(
        envelope=PassphraseEnvelope(
            scheme=1,
            aead="chacha20-poly1305-stream64k",
            nonce=item.nonce,
            alg="argon2id",
            salt=item.salt,
            params=Argon2idParams(m=item.params.m, t=item.params.t, p=item.params.p),
        ),
        ciphertext=item.ciphertext,
        hashes=dict(item.hashes),
        passphrase=_PASSPHRASE,
    )
    assert opened.matched is True
    assert opened.plaintext == plaintext


def test_prepared_passphrase_seal_json_holds_no_secret() -> None:
    passphrase = "a passphrase that must stay with the caller"
    plaintext = b"the plaintext that must stay with the caller"
    prepared = passphrase_seal_prepare_with_rng(
        items=[plaintext],
        passphrase=passphrase,
        params=PassphraseKdfParams(m=65536, t=3, p=1),
        rng=_counter_rng(0),
    )
    serialized = prepared.to_json()
    assert passphrase not in serialized
    assert passphrase not in repr(prepared)
    assert plaintext not in prepared.items[0].ciphertext
    # Its members are the ciphertext and the public parts of the envelope.
    item = json.loads(serialized)["items"][0]
    assert sorted(item) == ["ciphertext", "envelope", "hashes", "item_id"]
    assert sorted(item["envelope"]) == ["aead", "nonce", "passphrase", "scheme"]
    assert sorted(item["envelope"]["passphrase"]) == ["alg", "params", "salt"]


def test_prepared_passphrase_seal_json_is_as_strict_as_the_recipient_form() -> None:
    prepared = _deterministic_passphrase_prepared([b"strict"])
    serialized = prepared.to_json()
    document = json.loads(serialized)

    def code_of(text: str) -> str:
        with pytest.raises(PreparedSealJsonError) as exc:
            PreparedPassphraseSeal.from_json(text)
        return exc.value.code

    assert code_of("{not json") == PreparedSealJsonError.PARSE

    # An unknown member anywhere would be data the fingerprint does not explain.
    paths: list[list[str | int]] = [
        [],
        ["items", 0],
        ["items", 0, "envelope"],
        ["items", 0, "envelope", "passphrase"],
        ["items", 0, "envelope", "passphrase", "params"],
    ]
    for path in paths:
        extra = json.loads(serialized)
        target: Any = extra
        for step in path:
            target = target[step]
        target["surprise"] = 1
        assert code_of(_refingerprinted(extra)) == PreparedSealJsonError.PARSE, path

    wrong_version = {**document, "version": "prepared_seal_json_v1"}
    assert code_of(_canonical(wrong_version)) == PreparedSealJsonError.UNSUPPORTED_VERSION

    flipped = dict(document)
    fp = flipped["prepared_sha256"]
    flipped["prepared_sha256"] = ("1" if fp[0] == "0" else "0") + fp[1:]
    assert code_of(_canonical(flipped)) == PreparedSealJsonError.FINGERPRINT_MISMATCH

    # Same content, not the canonical serialization.
    assert code_of(json.dumps(document, sort_keys=True, indent=2)) == PreparedSealJsonError.INVALID

    # Neither kind of document is read as the other: their members differ.
    recipient_json = _deterministic_prepared([b"other kind"], 1).to_json()
    assert code_of(recipient_json) == PreparedSealJsonError.PARSE
    with pytest.raises(PreparedSealJsonError) as exc:
        PreparedSeal.from_json(serialized)
    assert exc.value.code == PreparedSealJsonError.PARSE


def test_prepared_passphrase_seal_json_rejects_an_edited_seal_with_a_fixed_up_fingerprint() -> None:
    serialized = _deterministic_passphrase_prepared([b"edit me"]).to_json()

    def edited(path: tuple[str, ...], value: Any) -> str:
        document = json.loads(serialized)
        target = document["items"][0]
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = value
        return _refingerprinted(document)

    edits: dict[str, tuple[tuple[str, ...], Any]] = {
        # Other bytes under the same item id.
        "ciphertext": (("ciphertext",), "A" * 80),
        # Too short to hold a key commitment and one authentication tag.
        "short ciphertext": (("ciphertext",), "AAAA"),
        "nonce length": (("envelope", "nonce"), "AAAA"),
        "salt length": (("envelope", "passphrase", "salt"), "AAAA"),
        "another aead": (("envelope", "aead"), "aes-256-gcm"),
        "another kdf": (("envelope", "passphrase", "alg"), "scrypt"),
        "another scheme": (("envelope", "scheme"), 2),
        # Work factors below what sealing itself accepts.
        "memory below the floor": (("envelope", "passphrase", "params", "m"), 8),
        "passes below the floor": (("envelope", "passphrase", "params", "t"), 1),
        "no lanes": (("envelope", "passphrase", "params", "p"), 0),
    }
    for name, (path, value) in edits.items():
        with pytest.raises(PreparedSealJsonError) as exc:
            PreparedPassphraseSeal.from_json(edited(path, value))
        assert exc.value.code == PreparedSealJsonError.INVALID, name


def test_a_prepared_passphrase_seal_above_the_argon2id_ceiling_is_refused_when_read() -> None:
    # Sealing refuses work factors above the reference ceiling, so a seal read
    # back must too: otherwise its ciphertexts are uploaded and paid for before
    # the record encoder refuses the record. The fingerprint fits every time,
    # so the parameters alone decide.
    serialized = _deterministic_passphrase_prepared([b"restored"]).to_json()

    def with_params(**changed: int) -> str:
        document = json.loads(serialized)
        document["items"][0]["envelope"]["passphrase"]["params"].update(changed)
        return _refingerprinted(document)

    ceiling = PASSPHRASE_ARGON2_CEILING
    for name, above in (("m", ceiling.m + 1), ("t", ceiling.t + 1), ("p", ceiling.p + 1)):
        with pytest.raises(PreparedSealJsonError) as exc:
            PreparedPassphraseSeal.from_json(with_params(**{name: above}))
        assert exc.value.code == PreparedSealJsonError.INVALID, name

    at_the_ceiling = PreparedPassphraseSeal.from_json(
        with_params(m=ceiling.m, t=ceiling.t, p=ceiling.p)
    )
    assert at_the_ceiling.items[0].params == PassphraseKdfParams(
        m=ceiling.m, t=ceiling.t, p=ceiling.p
    )


def test_a_prepared_passphrase_seal_cannot_be_built_with_a_wrong_fingerprint() -> None:
    prepared = _deterministic_passphrase_prepared([b"drift"])
    with pytest.raises(ValueError, match="prepared_sha256"):
        PreparedPassphraseSeal(items=prepared.items, prepared_sha256="00" * 32)


def test_a_passphrase_publish_that_fails_is_finished_by_another_process_through_json() -> None:
    """The first process seals, stores the ciphertext and fails on the publish.
    It persists the seal and the receipts. A second process, which never saw
    the plaintext or the passphrase, restores them and publishes: nothing is
    uploaded again and the record bytes are the same."""

    async def run() -> None:
        gw = StubGateway()
        gw.script["publish"] = [problem(503, "service-unavailable")]
        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.publish_passphrase_sealed(
                    items=[b"sealed in the first process"],
                    passphrase=_PASSPHRASE,
                    params=PassphraseKdfParams(m=65536, t=3, p=1),
                )
        error = exc.value
        assert isinstance(error.prepared, PreparedPassphraseSeal)
        assert gw.kinds == ["quote", "uploads", "publish"]
        first_record = bytes.fromhex(gw.of("publish")[0].json()["record"])
        assert error.record_bytes == first_record
        persisted_seal = error.prepared.to_json()
        persisted_receipts = json.dumps(
            [
                {
                    "item_id": r.item_id,
                    "uri": r.uri,
                    "sha256": r.ciphertext_sha256.hex(),
                    "bytes": r.bytes,
                }
                for r in error.uploads
            ]
        )
        # Neither the error nor what is persisted reveals the passphrase.
        assert _PASSPHRASE not in str(error)
        assert _PASSPHRASE not in repr(error)
        assert _PASSPHRASE not in persisted_seal

        # --- the second process ---
        restored = PreparedPassphraseSeal.from_json(persisted_seal)
        receipts = [
            UploadReceipt(
                item_id=r["item_id"],
                uri=r["uri"],
                ciphertext_sha256=bytes.fromhex(r["sha256"]),
                bytes=r["bytes"],
            )
            for r in json.loads(persisted_receipts)
        ]
        async with client_for(gw) as client:
            submission = await client.poe.submit_passphrase_sealed(
                prepared=restored, uploaded=receipts
            )
        assert gw.kinds[3:] == ["quote", "publish"]
        assert gw.count("uploads") == 1
        assert bytes.fromhex(gw.of("publish")[1].json()["record"]) == first_record
        assert submission.record_bytes == first_record
        assert isinstance(validate(first_record), ValidateOk)

    asyncio.run(run())


def test_submit_passphrase_sealed_reports_each_receipt_and_stops_when_told_to() -> None:
    async def run() -> None:
        prepared = passphrase_seal_prepare_with_rng(
            items=[b"first", b"second"],
            passphrase=_PASSPHRASE,
            params=PassphraseKdfParams(m=65536, t=3, p=1),
            rng=_counter_rng(0),
        )
        gw = StubGateway()
        reported: list[UploadReceipt] = []

        def on_uploaded(receipt: UploadReceipt) -> None:
            reported.append(receipt)
            raise OSError("the caller's store is full")

        async with client_for(gw) as client:
            with pytest.raises(SubmitSealedError) as exc:
                await client.poe.submit_passphrase_sealed(
                    prepared=prepared, on_uploaded=on_uploaded
                )
            assert gw.kinds == ["quote", "uploads"]
            assert list(exc.value.uploads) == reported

            seen: list[UploadReceipt] = []
            submission = await client.poe.submit_passphrase_sealed(
                prepared=prepared, uploaded=exc.value.uploads, on_uploaded=seen.append
            )
        # Only the second item was stored, and only it was reported.
        assert gw.kinds[2:] == ["quote", "uploads", "publish"]
        assert [r.item_id for r in seen] == [prepared.items[1].item_id]
        assert submission.uploads == (reported[0], seen[0])

    asyncio.run(run())

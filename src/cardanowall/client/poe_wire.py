"""The wire calls of the publish surface, each sending exactly one request and
checking that the answer is one the client can rely on:

- ``POST /poe/quote`` — :func:`request_quote`
- ``POST /poe/uploads`` — :func:`post_uploads` / :func:`post_single_upload`
- ``POST /poe/publish`` — :func:`submit_record`
- ``POST /poe/publish-batch`` — :func:`submit_record_batch`

None of them repeats a request. A quote, a publish and a raw upload each spend
or reserve something on the gateway, so whether to send one again is the
caller's decision; the upload helper that may repeat a single-file upload wraps
:func:`post_single_upload` in the retry policy itself.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

from .poe_failed_error import PoeFailedError
from .poe_status import STATUS_FAILED, normalize_status
from .transport import FilePart, GatewayReply, ResolvedConfig, request, single_shot_timeout_ms
from .types import (
    PublishBatchResponse,
    PublishResponse,
    QuoteResponse,
    StorageTarget,
    UploadEntry,
    UploadsResponse,
)

_UPLOADS_PATH = "/poe/uploads"


def _to_hex(record: bytes | str) -> str:
    return record if isinstance(record, str) else bytes(record).hex()


@dataclass(frozen=True)
class QuoteInput:
    """The byte counts a publish is priced from."""

    # Canonical-CBOR length of the record that will be published.
    record_bytes: int
    # Number of sealed recipient slots across the record's items.
    recipient_count: int
    # The size of each file the publish stores (empty for a hash-only record).
    file_sizes: Sequence[int]


# The most files a quote request may list one by one.
_MAX_LISTED_FILES = 500


def _storage_members(file_sizes: Sequence[int]) -> dict[str, Any]:
    """The storage side of a quote request.

    The sizes are listed when there are several files: a gateway takes a bare
    total for one file, so for one file the list says nothing new. Past the
    limit only the total is sent, which prices the files as one and never below
    what storing them costs.
    """
    members: dict[str, Any] = {"file_bytes_total": sum(file_sizes)}
    if 1 < len(file_sizes) <= _MAX_LISTED_FILES:
        members["file_sizes"] = list(file_sizes)
    return members


async def request_quote(config: ResolvedConfig, quote_input: QuoteInput) -> QuoteResponse:
    """Lock a price for the described publish."""
    reply = await request(
        config,
        "POST",
        "/poe/quote",
        json_body={
            "record_bytes": quote_input.record_bytes,
            "recipient_count": quote_input.recipient_count,
            **_storage_members(quote_input.file_sizes),
        },
    )
    root = reply.root()
    for member in ("quote_id", "amount", "currency", "expires_at"):
        reply.string(root, member)
    return cast("QuoteResponse", root)


async def submit_record(
    config: ResolvedConfig,
    *,
    record: bytes | str,
    quote_id: str,
    idempotency_key: str | None = None,
) -> PublishResponse:
    """Submit one finalised record.

    The gateway answers 202 for a freshly enqueued record and 200 when the same
    record bytes were already submitted by this account (``dedup_hit``).

    A gateway can answer 2xx for a record that has already failed for good (a
    repeat of a submission that ended that way). Returning that as a publish
    result would look like success to a caller that only checks for an id, so
    it is raised as :class:`PoeFailedError` instead, with a snapshot built from
    the answer.
    """
    reply = await request(
        config,
        "POST",
        "/poe/publish",
        json_body={"record": _to_hex(record), "quote_id": quote_id},
        idempotency_key=idempotency_key,
    )
    root = reply.root()
    record_id = reply.string(root, "id")
    status = reply.string(root, "status")
    if normalize_status(status) == STATUS_FAILED:
        tx_hash = root.get("tx_hash")
        raise PoeFailedError(
            {
                "id": record_id,
                "status": STATUS_FAILED,
                "tx_hash": tx_hash if isinstance(tx_hash, str) else None,
                "block_height": None,
                "block_time": None,
                "num_confirmations": 0,
                "request_id": None,
            }
        )
    root["dedup_hit"] = reply.status == 200
    return cast("PublishResponse", root)


async def submit_record_batch(
    config: ResolvedConfig,
    *,
    records: Sequence[Mapping[str, Any]],
    idempotency_key: str | None = None,
) -> PublishBatchResponse:
    """Submit 1..50 finalised records; each result keeps its own status or
    error."""
    reply = await request(
        config,
        "POST",
        "/poe/publish-batch",
        json_body={
            "records": [
                {"record": _to_hex(entry["record"]), "quote_id": entry["quote_id"]}
                for entry in records
            ]
        },
        idempotency_key=idempotency_key,
    )
    root = reply.root()
    reply.array(root, "results")
    return cast("PublishBatchResponse", root)


def _check_upload_entry(reply: GatewayReply, value: object) -> None:
    """An entry is one of three kinds, told apart by ``ok`` and ``accepted``;
    each kind must carry what a caller needs to act on it."""
    entry = reply.as_object(value)
    if entry.get("ok") is True:
        reply.string(entry, "uri")
    elif entry.get("ok") is False:
        reply.string(reply.as_object(entry.get("error")), "code")
    elif entry.get("accepted") is True:
        reply.string(entry, "attempt_id")
    else:
        raise reply.malformed()


async def _send_uploads(
    config: ResolvedConfig,
    target: StorageTarget,
    data: Sequence[bytes],
    idempotency_key: str | None,
) -> tuple[GatewayReply, UploadsResponse]:
    files: list[FilePart] = [
        (f"file_{idx}", (f"file_{idx}.bin", payload, "application/octet-stream"))
        for idx, payload in enumerate(data)
    ]
    reply = await request(
        config,
        "POST",
        _UPLOADS_PATH,
        form={"target": target},
        files=files,
        idempotency_key=idempotency_key,
        # The gateway stores the bytes before it answers, so the limit grows
        # with what is being sent.
        timeout_ms=single_shot_timeout_ms(config.timeouts, sum(len(blob) for blob in data)),
    )
    root = reply.root()
    for entry in reply.array(root, "uploads"):
        _check_upload_entry(reply, entry)
    return reply, cast("UploadsResponse", root)


async def post_uploads(
    config: ResolvedConfig,
    *,
    target: StorageTarget,
    data: Sequence[bytes],
    idempotency_key: str | None = None,
) -> UploadsResponse:
    """Upload 1..32 files in one multipart request and return the per-file
    outcomes exactly as the gateway reported them."""
    _, response = await _send_uploads(config, target, data, idempotency_key)
    return response


async def post_single_upload(
    config: ResolvedConfig,
    *,
    target: StorageTarget,
    data: bytes,
    idempotency_key: str | None = None,
) -> tuple[UploadEntry, UploadsResponse]:
    """Upload one file and return its outcome entry together with the whole
    response (which a ``PartialUploadError`` is built from when the file is
    refused).

    An answer without an entry for the file is malformed, and so is a stored
    entry without the hash and size an upload result is built from.
    """
    reply, response = await _send_uploads(config, target, [data], idempotency_key)
    if not response["uploads"]:
        raise reply.malformed()
    entry = response["uploads"][0]
    if entry.get("ok") is True:
        stored = cast("dict[str, Any]", entry)
        reply.string(stored, "sha256")
        reply.count(stored, "bytes")
    return entry, response


__all__ = [
    "QuoteInput",
    "post_single_upload",
    "post_uploads",
    "request_quote",
    "submit_record",
    "submit_record_batch",
]

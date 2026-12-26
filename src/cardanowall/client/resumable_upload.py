"""Threshold-gated upload driver.

A file at or below ``threshold`` is sent in one multipart request. A larger
file is uploaded as a content-addressed session: the helper hashes the whole
file once (streaming, so a multi-GB file is never buffered), creates a session,
PUTs each fixed-size chunk (several in parallel), then completes. Both paths
end in one ``ar://`` URI, and both follow an upload the gateway is still
storing through the same attempt poll.

The chunk size is the server's call: the create response returns the
authoritative ``chunk_bytes`` and a ``max_chunk_bytes`` ceiling, and the helper
recomputes its grid from those rather than from what it requested. So a
deployment behind a stricter proxy cap is honoured without an SDK release.

Storage is content-addressed on the gateway: the same bytes for the same
account are stored and charged once, and a second upload while the first is in
flight attaches to it. Every request the driver makes can therefore be repeated
safely, and it repeats the ones that fail for a passing reason (see
``max_retries``). The driver never invents an ``Idempotency-Key``; it only
forwards the one the caller gives.

A session outlives a failed call whenever it can still be finished: the error
names it (:func:`session_left_by`) and a later call resumes it with
``session_id``. It is deleted only when it cannot be useful any more: the
caller cancelled, the gateway said that the session itself is over, or the
gateway gave up storing its bytes. A request the gateway refuses for a reason
of its own (a wrong key, an empty balance, a reused idempotency key) is no
verdict on the session: the refusal is raised as it is, at once, and the
session stays, so that nothing is uploaded again once the request is put right.

Cancellation is twofold: a cooperative ``cancel`` callable (checked at every
phase) AND ``asyncio.CancelledError`` (a cancelled task). An
``on_session_created`` callback fires the instant a session is created so a
caller can persist the ``session_id`` for crash-resume before any chunk PUT.

Parity twin: ``resumable-upload.ts`` in ``@cardanowall/sdk-ts``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import urllib.parse
import weakref
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeGuard, TypeVar, cast

from cardanowall._crypto.hash import sha256
from cardanowall.poe_standard import is_arweave_tx_uri

from .http_error import Label309HttpError
from .partial_upload_error import PartialUploadError
from .poe_wire import post_single_upload
from .resumable_source import ResumableSource, ResumableSourceInput, to_resumable_source
from .transport import (
    DEFAULT_MAX_RETRIES,
    GatewayReply,
    Pause,
    ResolvedConfig,
    assert_idempotency_key,
    chunk_put_timeout_ms,
    complete_timeout_ms,
    is_transient,
    request,
    sleep,
    with_retries,
)
from .types import (
    StorageTarget,
    UploadAttemptStatus,
    UploadEntry,
    UploadProgress,
    UploadResumableResult,
    UploadSessionCompleteResponse,
    UploadSessionDeduplicatedResponse,
)

# ~48 MiB. Sits comfortably under a 100 MB CDN body cap AND under stricter
# nginx/proxy defaults below it, so a single chunk PUT clears the smallest common
# single-request ceiling. Both the switch-to-chunked threshold and the requested
# chunk size default here; the server's ``max_chunk_bytes`` always wins.
RESUMABLE_THRESHOLD_BYTES = 50_331_648
RESUMABLE_CHUNK_BYTES = 50_331_648
_DEFAULT_PARALLELISM = 4
_DEFAULT_CONTENT_TYPE = "application/octet-stream"
_DEFAULT_TARGET: StorageTarget = "arweave"
_ATTEMPT_POLL_INTERVAL_SECONDS = 1.0
_ATTEMPT_POLL_MAX_ATTEMPTS = 600
# How many times the chunks a completion reports missing are sent again before
# the session is given up on.
_COMPLETE_RESEND_ROUNDS = 2
# A chunk is read into memory before it is sent, and the chunks still missing are
# listed before the first one is. What the gateway answers decides both, so both
# have a ceiling far above any real session.
_MAX_CHUNK_BYTES = 1_073_741_824
_MAX_CHUNK_COUNT = 1_000_000
# How often a pause looks at the cooperative ``cancel`` callable.
_CANCEL_POLL_SECONDS = 0.1

_SESSIONS_PATH = "/poe/uploads/sessions"
_ATTEMPTS_PATH = "/poe/uploads/attempts"

# A session in one of these states can never produce a stored file.
_DEAD_SESSION_STATES = ("failed", "expired")

# What a resume does when the gateway no longer has the session in a usable
# state: report it, or upload the source afresh (for a caller that only cares
# that the bytes end up stored).
WhenSessionGone = Literal["fail", "restart"]

_T = TypeVar("_T")


def _seg(value: str) -> str:
    """Percent-encode an opaque id for safe interpolation as a single URL path segment.

    Session and attempt ids are opaque to the SDK; ``safe=""`` encodes every
    reserved character (including ``/``) so a value can never break out of its
    path segment, matching the TypeScript twin's ``encodeURIComponent``.
    """
    return urllib.parse.quote(value, safe="")


# The progress callback is synchronous: the driver does not await it, so a slow
# one cannot stall an upload. The session callback may return an awaitable, which
# is awaited: a caller that stores the id wants it stored before a byte is sent.
OnProgress = Callable[[UploadProgress], None]
OnSessionCreated = Callable[[str], Awaitable[None] | None]
Cancel = Callable[[], bool]


class ResumableUploadError(Exception):
    """An upload could not be brought to its end.

    ``code`` discriminates the failure:

    - ``INTERRUPTED`` — the upload stopped before the end for a reason that
      says nothing against the session (retries used up on a chunk, a status
      read, a completion or an attempt poll, the source could not be read, a
      callback raised, the gateway answered something unusable). :attr:`cause`
      says what failed. Resume with :attr:`session_id`.
    - ``INVALID_RECEIPT``: the gateway says the file is stored, but names other
      content, another length or no address of the storage it was sent to. The
      file may be stored and charged; what the answer names is not it.
    - ``SOURCE_MISMATCH``: the source is not the file the caller named with
      ``expected_sha256``, or the session of a resume was created for another
      file (another size, or another digest than ``expected_sha256``). Nothing
      was sent.
    - ``SESSION_FAILED`` — the session a resume named has failed or expired on
      the gateway.
    - ``ATTEMPT_FAILED`` — the gateway took the bytes but could not store them
      (:attr:`attempt_id` names the attempt).
    - ``ATTEMPT_POLL_TIMEOUT`` — the gateway was still storing the bytes when
      the helper stopped asking.
    - ``CANCELLED`` — the caller cancelled (see :class:`UploadCancelledError`).

    ``session_id`` is the upload session the failure left on the gateway: when
    set, calling ``upload_resumable`` again with it sends only what is still
    missing. ``attempt_id`` is the storage attempt the gateway opened for the
    bytes, when it got that far. ``cause`` is the underlying failure, when
    there is one (also chained as ``__cause__``).
    """

    INTERRUPTED = "INTERRUPTED"
    INVALID_RECEIPT = "INVALID_RECEIPT"
    SOURCE_MISMATCH = "SOURCE_MISMATCH"
    SESSION_FAILED = "SESSION_FAILED"
    ATTEMPT_FAILED = "ATTEMPT_FAILED"
    ATTEMPT_POLL_TIMEOUT = "ATTEMPT_POLL_TIMEOUT"
    CANCELLED = "CANCELLED"

    def __init__(
        self,
        code: str,
        message: str,
        *,
        session_id: str | None = None,
        attempt_id: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.session_id = session_id
        self.attempt_id = attempt_id
        self.cause = cause


class UploadCancelledError(ResumableUploadError):
    """The upload was stopped by the caller's cooperative ``cancel``.

    The session, if one existed, was deleted. ``session_id`` is set only when
    that deletion failed, so the caller can retry it
    (``poe.abandon_upload_session``).

    A cancelled task does not raise this: its ``asyncio.CancelledError`` goes
    through as it is.
    """

    def __init__(self, message: str, *, session_id: str | None = None) -> None:
        super().__init__(ResumableUploadError.CANCELLED, message, session_id=session_id)


@dataclass(frozen=True)
class _Options:
    """The caller's choices for one upload, resolved to their defaults."""

    target: StorageTarget
    chunk_bytes: int
    parallelism: int
    max_retries: int
    idempotency_key: str | None
    content_type: str
    cancel: Cancel | None
    on_progress: OnProgress | None
    on_session_created: OnSessionCreated | None
    expected_sha256: str | None


@dataclass(frozen=True)
class _ChunkGrid:
    """The chunks the gateway cut the file into."""

    chunk_bytes: int
    chunk_count: int
    total_bytes: int


@dataclass(frozen=True)
class _Sent:
    """What the driver sent, or a session was created for."""

    sha256: str
    bytes: int


@dataclass(frozen=True)
class _SessionChunks:
    """The chunks of a session: how the file is cut, and which are still to be
    sent."""

    grid: _ChunkGrid
    missing: list[int]


def _is_same_digest(a: str, b: str) -> bool:
    """Whether two hex digests are the same one, in whatever letter case."""
    return a.lower() == b.lower()


def _chunk_range(index: int, grid: _ChunkGrid) -> tuple[int, int]:
    start = index * grid.chunk_bytes
    return start, min(start + grid.chunk_bytes, grid.total_bytes)


def _check_cancel(cancel: Cancel | None, session_id: str | None) -> None:
    if cancel is not None and cancel():
        raise UploadCancelledError("upload cancelled", session_id=session_id)


async def _interruptible_sleep(
    seconds: float, cancel: Cancel | None, session_id: str | None
) -> None:
    """Sleep so that a cooperative cancel interrupts a retry or poll wait: in
    short slices when there is a ``cancel`` callable to look at, in one piece
    otherwise."""
    _check_cancel(cancel, session_id)
    if cancel is None:
        await sleep(seconds)
        return
    remaining = seconds
    while remaining > 0:
        step = min(_CANCEL_POLL_SECONDS, remaining)
        await sleep(step)
        remaining -= step
        _check_cancel(cancel, session_id)


def _pause(cancel: Cancel | None, session_id: str | None) -> Pause:
    async def pause(seconds: float) -> None:
        await _interruptible_sleep(seconds, cancel, session_id)

    return pause


# ---------------------------------------------------------------------------
# The wire calls
# ---------------------------------------------------------------------------


def _read_chunk_indices(
    reply: GatewayReply, source: dict[str, Any], key: str, chunk_count: int
) -> list[int]:
    """The chunk indices in an answer: each inside the grid, and none twice."""
    indices = reply.array(source, key)
    if any(
        isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < chunk_count
        for index in indices
    ) or len(set(indices)) != len(indices):
        raise reply.malformed()
    return cast("list[int]", indices)


def _session_chunks(
    reply: GatewayReply,
    answer: dict[str, Any],
    total_bytes: int,
    known: _ChunkGrid | None = None,
) -> _SessionChunks:
    """The chunks an answer describes, refused as malformed when they cannot be
    those of a file of ``total_bytes``: chunks read off an impossible grid would
    carry bytes from the wrong offsets, or none.

    The server's ``missing`` list is the source of truth for what is still to
    be sent, ``received`` only a progress signal. An answer that leaves
    ``missing`` out (a new session, or a gateway that does not report it) falls
    back to the gap derived from ``received``.

    ``known`` is the grid the session had before: a session keeps the one it was
    created with, so an answer with another is not about this session.
    """
    chunk_bytes = reply.count(answer, "chunk_bytes")
    chunk_count = reply.count(answer, "chunk_count")
    if (
        not 0 < chunk_bytes <= _MAX_CHUNK_BYTES
        or chunk_count > _MAX_CHUNK_COUNT
        or -(-total_bytes // chunk_bytes) != chunk_count
    ):
        raise reply.malformed()
    grid = _ChunkGrid(chunk_bytes, chunk_count, total_bytes)
    if known is not None and grid != known:
        raise reply.malformed()
    received = set(_read_chunk_indices(reply, answer, "received", chunk_count))
    if "missing" in answer:
        missing = _read_chunk_indices(reply, answer, "missing", chunk_count)
    else:
        missing = [index for index in range(chunk_count) if index not in received]
    return _SessionChunks(grid, missing)


@dataclass(frozen=True)
class _NewSession:
    """An open session. Its chunks are read once the caller knows its id."""

    session_id: str
    chunks: Callable[[], _SessionChunks]


@dataclass(frozen=True)
class _SessionState:
    """A session as its status describes it."""

    state: str
    sha256: str
    total_bytes: int
    # Where the file is stored, once the session is completed.
    uri: str | None
    reply: GatewayReply
    answer: dict[str, Any]

    def chunks(self, sent: _Sent | None = None, grid: _ChunkGrid | None = None) -> _SessionChunks:
        """``sent`` and ``grid`` are what the driver knows of the session
        already; see :func:`_session_chunks`."""
        if sent is not None and not _is_same_digest(sent.sha256, self.sha256):
            raise self.reply.malformed()
        return _session_chunks(self.reply, self.answer, self.total_bytes, grid)


def _read_stored_file(reply: GatewayReply, source: dict[str, Any]) -> None:
    """The three members every "these bytes are stored" answer carries."""
    reply.string(source, "uri")
    reply.string(source, "sha256")
    reply.count(source, "bytes")


async def create_session(
    config: ResolvedConfig,
    body: dict[str, Any],
) -> _NewSession | UploadSessionDeduplicatedResponse:
    """``POST /poe/uploads/sessions``. A funding error is raised through the
    typed-error path like any other non-2xx; the create-time dedup arrives as
    a 2xx and is told apart by its ``deduplicated`` member: the gateway holds
    these bytes already, and the answer is their receipt."""
    reply = await request(config, "POST", _SESSIONS_PATH, json_body=body)
    root = reply.root()
    if root.get("deduplicated") is True:
        _read_stored_file(reply, root)
        return cast("UploadSessionDeduplicatedResponse", root)
    return _NewSession(
        session_id=reply.string(root, "session_id"),
        chunks=lambda: _session_chunks(reply, root, body["total_bytes"]),
    )


async def get_session_status(config: ResolvedConfig, session_id: str) -> _SessionState:
    """``GET /poe/uploads/sessions/{sid}``."""
    reply = await request(config, "GET", f"{_SESSIONS_PATH}/{_seg(session_id)}")
    root = reply.root()
    # The answer has to be about the session that was asked for: what is sent
    # next, and what is returned, is read off it.
    if reply.string(root, "session_id") != session_id:
        raise reply.malformed()
    return _SessionState(
        state=reply.string(root, "state"),
        sha256=reply.string(root, "sha256"),
        total_bytes=reply.count(root, "total_bytes"),
        uri=None if root.get("uri") is None else reply.string(root, "uri"),
        reply=reply,
        answer=root,
    )


async def put_chunk(
    config: ResolvedConfig,
    session_id: str,
    index: int,
    data: bytes,
) -> None:
    """``PUT /poe/uploads/sessions/{sid}/chunks/{index}``."""
    # The per-chunk Digest header is RFC 4648 base64 over the chunk's SHA-256. A
    # matching-digest re-PUT is an idempotent 200 server-side, so a retried chunk
    # is always safe.
    digest = base64.b64encode(sha256(data)).decode("ascii")
    reply = await request(
        config,
        "PUT",
        f"{_SESSIONS_PATH}/{_seg(session_id)}/chunks/{index}",
        content=data,
        headers={
            "content-type": "application/octet-stream",
            "content-length": str(len(data)),
            "digest": f"sha-256={digest}",
        },
        timeout_ms=chunk_put_timeout_ms(config.timeouts, len(data)),
    )
    # Nothing is read from the answer, but it must be the gateway's own: a 200
    # from something in between would otherwise pass for a stored chunk.
    reply.root()


async def complete_session(
    config: ResolvedConfig,
    session_id: str,
    *,
    session_bytes: int,
    idempotency_key: str | None = None,
) -> UploadSessionCompleteResponse:
    """``POST /poe/uploads/sessions/{sid}/complete``. The gateway assembles and
    stores the file while the request is open, so the limit grows with the
    session's size."""
    reply = await request(
        config,
        "POST",
        f"{_SESSIONS_PATH}/{_seg(session_id)}/complete",
        idempotency_key=idempotency_key,
        timeout_ms=complete_timeout_ms(config.timeouts, session_bytes),
    )
    root = reply.root()
    if root.get("ok") is True:
        _read_stored_file(reply, root)
    elif root.get("accepted") is True:
        reply.string(root, "attempt_id")
    else:
        raise reply.malformed()
    return cast("UploadSessionCompleteResponse", root)


async def get_attempt(config: ResolvedConfig, attempt_id: str) -> UploadAttemptStatus:
    """``GET /poe/uploads/attempts/{id}``. ``reserved`` is the only state still
    in flight; a state the client does not know cannot be waited out."""
    reply = await request(config, "GET", f"{_ATTEMPTS_PATH}/{_seg(attempt_id)}")
    root = reply.root()
    state = root.get("state")
    if state == "committed":
        _read_stored_file(reply, root)
    elif state == "released":
        reply.string(root, "reason")
    elif state != "reserved":
        raise reply.malformed()
    return cast("UploadAttemptStatus", root)


async def abandon_session(config: ResolvedConfig, session_id: str) -> None:
    """Discard an in-progress upload session: ``DELETE /poe/uploads/sessions/{sid}``.

    Idempotent — a 404/410 (already gone) is treated as success, so a
    double-abandon is safe. Any other non-2xx raises a typed error.
    """
    try:
        await request(config, "DELETE", f"{_SESSIONS_PATH}/{_seg(session_id)}")
    except Label309HttpError as error:
        if error.http_status not in (404, 410):
            raise


async def _abandon_quietly(config: ResolvedConfig, session_id: str | None) -> bool:
    """Best-effort abandon on a path that is already raising something else:
    whatever goes wrong here must not replace that error. Returns True when the
    session is gone."""
    if session_id is None:
        return True
    try:
        await abandon_session(config, session_id)
        return True
    except Exception:
        return False


def _is_incomplete_upload(err: BaseException) -> bool:
    # The typed HTTP error carries the RFC 7807 ``code``; an incomplete upload at
    # /complete is a 409 with code ``incomplete-upload``.
    return isinstance(err, Label309HttpError) and err.code == "incomplete-upload"


def _is_definitive_refusal(error: BaseException) -> bool:
    """An HTTP verdict the gateway will repeat however often the same request
    is sent."""
    return isinstance(error, Label309HttpError) and not is_transient(error)


# The problem codes with which a gateway says that a session is over: its bytes
# did not match the digest it was created for, the storage provider will not
# have them, it expired, or it is not there. Any other refusal is about the
# request that was sent (the key, the balance, a reused idempotency key, a
# malformed chunk) and leaves the session as it was.
# The HTTP status cannot tell the two apart: a 409 is a reused idempotency key
# as well as a chunk that conflicts.
_SESSION_OVER_CODES = frozenset(
    {"sha256-mismatch", "storage-rejected", "session-expired", "not-found"}
)


def _says_session_is_over(error: Label309HttpError) -> bool:
    return error.code in _SESSION_OVER_CODES


# A refusal that leaves the session reaches the caller as the typed HTTP error
# the gateway's answer maps to, untouched, so the session it leaves behind is
# remembered beside the error instead of on it.
_sessions_left_by_refusals: weakref.WeakKeyDictionary[Label309HttpError, str] = (
    weakref.WeakKeyDictionary()
)


def session_left_by(error: BaseException) -> str | None:
    """The upload session a failed ``upload_resumable`` left on the gateway, if
    it left one. Pass it back as ``session_id`` to send only what is still
    missing, or to ``abandon_upload_session`` when the upload will not be
    continued.

    A :class:`ResumableUploadError` names the session itself; a typed HTTP
    error (the gateway refused a request but not the session) is answered from
    here.
    """
    if isinstance(error, ResumableUploadError):
        return error.session_id
    if isinstance(error, Label309HttpError):
        return _sessions_left_by_refusals.get(error)
    return None


def _is_charge(value: object) -> TypeGuard[int]:
    """Whether a value is a charge for stored bytes: a whole, non-negative
    number of micro-USD. ``True`` and ``False`` are integers to Python and are
    not a charge."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _charge_named(answer: dict[str, Any]) -> dict[str, int]:
    """The charge an answer names, as the result member it becomes. Only a
    whole number of micro-USD counts; the member is reported, never relied on,
    so anything else reads as not named instead of failing an upload that is
    already stored."""
    charge = answer.get("charged_usd_micros")
    return {"charged_usd_micros": charge} if _is_charge(charge) else {}


def _cancel_requested(cancel: Cancel | None) -> bool:
    return cancel is not None and cancel()


# ---------------------------------------------------------------------------
# Following an upload the gateway is still storing
# ---------------------------------------------------------------------------


async def _follow_attempt(
    config: ResolvedConfig,
    attempt_id: str,
    *,
    session_id: str | None,
    mode: Literal["single-shot", "chunked"],
    options: _Options,
) -> UploadResumableResult:
    """Poll a storage attempt until it ends and turn its end into the upload's
    result. Both ingress paths come here: a session completion the gateway
    accepted, and a single-shot upload of bytes that were already being
    stored. A poll that cannot go on is reported as ``INTERRUPTED`` naming the
    attempt (and the session it belongs to, if any)."""
    cancel = options.cancel
    pause = _pause(cancel, session_id)

    async def read() -> UploadAttemptStatus:
        _check_cancel(cancel, session_id)
        return await get_attempt(config, attempt_id)

    for _ in range(_ATTEMPT_POLL_MAX_ATTEMPTS):
        try:
            status = await with_retries(read, max_retries=options.max_retries, pause=pause)
        except Exception as error:
            if isinstance(error, UploadCancelledError) or _cancel_requested(cancel):
                raise
            if isinstance(error, Label309HttpError) and _is_definitive_refusal(error):
                # The refusal is about the attempt; the session it belongs to
                # stays.
                if session_id is not None:
                    _sessions_left_by_refusals[error] = session_id
                raise
            raise ResumableUploadError(
                ResumableUploadError.INTERRUPTED,
                f"could not learn the outcome of upload attempt {attempt_id}: {error}",
                session_id=session_id,
                attempt_id=attempt_id,
                cause=error,
            ) from error
        if status["state"] == "committed":
            return cast(
                "UploadResumableResult",
                {
                    "uri": status["uri"],
                    "sha256": status["sha256"],
                    "bytes": status["bytes"],
                    # A committed attempt that charged nothing matched bytes
                    # already stored for this account on this backend.
                    "deduplicated": status.get("charged_usd_micros") == 0,
                    **_charge_named(cast("dict[str, Any]", status)),
                    "mode": mode,
                },
            )
        if status["state"] == "released":
            # The gateway gave up on the bytes it took: there is no session
            # left to resume, so the error names only the attempt.
            raise ResumableUploadError(
                ResumableUploadError.ATTEMPT_FAILED,
                f"upload attempt {attempt_id} was released: {status['reason']}",
                attempt_id=attempt_id,
            )
        await pause(_ATTEMPT_POLL_INTERVAL_SECONDS)
    raise ResumableUploadError(
        ResumableUploadError.ATTEMPT_POLL_TIMEOUT,
        f"upload attempt {attempt_id} did not reach a terminal state in time",
        session_id=session_id,
        attempt_id=attempt_id,
    )


# ---------------------------------------------------------------------------
# The single-request path
# ---------------------------------------------------------------------------


async def _upload_single_shot(
    config: ResolvedConfig,
    data: bytes,
    options: _Options,
) -> UploadResumableResult:
    cancel = options.cancel

    async def send() -> UploadEntry:
        _check_cancel(cancel, None)
        entry, response = await post_single_upload(
            config,
            target=options.target,
            data=data,
            idempotency_key=options.idempotency_key,
        )
        # A refused file is raised so that the retry policy can tell a storage
        # backend that is momentarily unavailable (worth repeating) from a
        # real refusal.
        if entry.get("ok") is False:
            raise PartialUploadError(response)
        return entry

    entry = await with_retries(send, max_retries=options.max_retries, pause=_pause(cancel, None))
    outcome = cast("dict[str, Any]", entry)
    if outcome.get("accepted") is True:
        return await _follow_attempt(
            config,
            outcome["attempt_id"],
            session_id=None,
            mode="single-shot",
            options=options,
        )
    return cast(
        "UploadResumableResult",
        {
            "uri": outcome["uri"],
            "sha256": outcome["sha256"],
            "bytes": outcome["bytes"],
            "deduplicated": False,
            **_charge_named(outcome),
            "mode": "single-shot",
        },
    )


# ---------------------------------------------------------------------------
# The session path
# ---------------------------------------------------------------------------


@dataclass
class _Progress:
    """The bytes the gateway took from this call so far. One count spans the
    first pass and any resend, so it only grows."""

    bytes_sent: int = 0

    def chunk_stored(
        self, index: int, byte_length: int, grid: _ChunkGrid, options: _Options
    ) -> None:
        # Chunks land out of order under parallelism, so the byte count adds up
        # their lengths; the index is that of the chunk that just landed.
        self.bytes_sent += byte_length
        if options.on_progress is not None:
            options.on_progress(
                {
                    "bytes_sent": self.bytes_sent,
                    "total_bytes": grid.total_bytes,
                    "chunk_index": index,
                    "chunks_total": grid.chunk_count,
                }
            )


@dataclass(frozen=True)
class _Session:
    """Everything the session steps share once a session exists."""

    config: ResolvedConfig
    session_id: str
    source: ResumableSource
    options: _Options
    sent: _Sent
    progress: _Progress


async def _put_chunk_with_retries(session: _Session, index: int, data: bytes) -> None:
    session_id = session.session_id
    cancel = session.options.cancel

    async def put() -> None:
        _check_cancel(cancel, session_id)
        await put_chunk(session.config, session_id, index, data)

    await with_retries(
        put, max_retries=session.options.max_retries, pause=_pause(cancel, session_id)
    )


async def _upload_chunks(
    session: _Session,
    grid: _ChunkGrid,
    missing: Sequence[int],
) -> None:
    """Send the ``missing`` chunks over a few parallel lanes.

    The first lane to fail stops the others: their requests in flight are
    cancelled, no further chunk is started and no further progress is reported,
    so the failure the caller sees is the one that happened and the progress it
    saw is never ahead of what it can act on.
    """
    cancel = session.options.cancel
    failure: Exception | None = None
    cursor = 0

    async def lane() -> None:
        nonlocal cursor, failure
        try:
            while failure is None:
                _check_cancel(cancel, session.session_id)
                if cursor >= len(missing):
                    return
                index = missing[cursor]
                cursor += 1
                start, end = _chunk_range(index, grid)
                # Taken once: a source may hand out memory it still writes to,
                # and every attempt must send what the digest is computed over.
                data = bytes(await session.source.slice(start, end))
                await _put_chunk_with_retries(session, index, data)
                # A sibling may have failed while this chunk was in flight.
                if failure is not None:
                    return
                session.progress.chunk_stored(index, len(data), grid, session.options)
        except Exception as error:
            # Recorded here, in the failing lane itself, so no other lane can
            # report or take another chunk between the failure and the stop.
            if failure is None:
                failure = error
            raise

    lane_count = max(1, min(session.options.parallelism, len(missing)))
    lanes = [asyncio.create_task(lane()) for _ in range(lane_count)]
    try:
        await asyncio.wait(lanes, return_when=asyncio.FIRST_EXCEPTION)
    finally:
        for task in lanes:
            task.cancel()
        await asyncio.gather(*lanes, return_exceptions=True)
    if failure is not None:
        raise failure


async def _finish_session(session: _Session, grid: _ChunkGrid) -> UploadResumableResult:
    """Drive ``/complete`` to a stored result. When the gateway reports the
    upload incomplete, its status is read again and the chunks it lists as
    missing are sent. They are cut as before: a session keeps the size, the
    digest and the grid it was created with, so a status that names others is
    not an answer about this one."""
    config, session_id, options = session.config, session.session_id, session.options
    pause = _pause(options.cancel, session_id)

    async def complete() -> UploadSessionCompleteResponse:
        _check_cancel(options.cancel, session_id)
        return await complete_session(
            config,
            session_id,
            session_bytes=grid.total_bytes,
            idempotency_key=options.idempotency_key,
        )

    async def read_status() -> _SessionState:
        _check_cancel(options.cancel, session_id)
        return await get_session_status(config, session_id)

    resend_round = 0
    while True:
        try:
            completion = await with_retries(complete, max_retries=options.max_retries, pause=pause)
        except Label309HttpError as error:
            if not _is_incomplete_upload(error) or resend_round >= _COMPLETE_RESEND_ROUNDS:
                raise
            resend_round += 1
            status = await with_retries(read_status, max_retries=options.max_retries, pause=pause)
            still_missing = status.chunks(session.sent, grid).missing
            # Nothing missing means assembly is racing the request: ask again.
            if still_missing:
                await _upload_chunks(session, grid, still_missing)
            continue
        outcome = cast("dict[str, Any]", completion)
        if outcome.get("ok") is True:
            return cast(
                "UploadResumableResult",
                {
                    "uri": outcome["uri"],
                    "sha256": outcome["sha256"],
                    "bytes": outcome["bytes"],
                    # The gateway reports a charge of 0 when the bytes were
                    # already stored.
                    "deduplicated": outcome.get("charged_usd_micros") == 0,
                    **_charge_named(outcome),
                    "mode": "chunked",
                },
            )
        return await _follow_attempt(
            config,
            outcome["attempt_id"],
            session_id=session_id,
            mode="chunked",
            options=options,
        )


async def _cancelled(config: ResolvedConfig, session_id: str) -> UploadCancelledError:
    """Delete the session of a cancelled upload and build the error that says
    so. The session id is reported only when the delete failed and the caller
    has something left to clean up."""
    if await _abandon_quietly(config, session_id):
        return UploadCancelledError("upload cancelled")
    return UploadCancelledError(
        f"upload cancelled; abandon of session {session_id} failed", session_id=session_id
    )


async def _conclude_failure(
    config: ResolvedConfig, session_id: str, error: Exception, options: _Options
) -> Exception:
    """Decide what a failure inside a live session means for the session, and
    return the error the caller should see.

    Cancelled by the caller, declared over by the gateway, or given up on by
    the gateway's storage: the session can serve no later call, so it is
    deleted and the original error stands (a failing delete is ignored for that
    reason). Any other refusal is about the request, not the session: it stands
    as the typed HTTP error it is and the session stays, remembered beside it.
    Anything else leaves the session in place too and is reported as a
    :class:`ResumableUploadError` that names it.
    """
    if isinstance(error, UploadCancelledError) or _cancel_requested(options.cancel):
        return await _cancelled(config, session_id)
    # A failure that already names the session it leaves has been decided.
    if session_left_by(error) is not None:
        return error
    if isinstance(error, Label309HttpError) and _is_definitive_refusal(error):
        if _says_session_is_over(error):
            await _abandon_quietly(config, session_id)
        else:
            _sessions_left_by_refusals[error] = session_id
        return error
    if isinstance(error, ResumableUploadError):
        # The gateway gave up on the bytes it took: nothing is left to resume.
        if error.code == ResumableUploadError.ATTEMPT_FAILED:
            await _abandon_quietly(config, session_id)
        return error
    return ResumableUploadError(
        ResumableUploadError.INTERRUPTED,
        f"upload stopped before the end; resume it with session {session_id}: {error}",
        session_id=session_id,
        cause=error,
    )


async def _in_session(
    config: ResolvedConfig,
    session_id: str,
    options: _Options,
    steps: Callable[[], Awaitable[_T]],
) -> _T:
    """Run steps of a live session; when they fail, settle what becomes of the
    session before the failure reaches the caller."""
    try:
        return await steps()
    except asyncio.CancelledError:
        # A cancelled task: delete the session, then let the cancellation
        # through as it is, also when the delete failed. A timeout or a task
        # group that cancelled the task has to get its own cancellation back;
        # the gateway drops the session when it expires, and a caller that
        # wants to delete it sooner has its id from ``on_session_created``.
        await _abandon_quietly(config, session_id)
        raise
    except Exception as error:
        concluded_error = await _conclude_failure(config, session_id, error, options)
        if concluded_error is error:
            raise
        raise concluded_error from error


def _receipt_of(
    sent: _Sent, target: StorageTarget, stored: UploadResumableResult
) -> UploadResumableResult:
    """Refuse an answer that is not the receipt of the file that was sent: it
    names other content, another length, or no address of the storage it was
    meant for. Published, such an address would make a paid record that leads
    to something else."""
    if not _is_same_digest(stored["sha256"], sent.sha256):
        why = f"the digest {stored['sha256']!r}"
    elif stored["bytes"] != sent.bytes:
        why = f"a length of {stored['bytes']}"
    elif target == "arweave" and not is_arweave_tx_uri(stored["uri"]):
        why = f"{stored['uri']!r}, not a valid Arweave ar://<43-char txid> uri"
    else:
        return stored
    raise ResumableUploadError(
        ResumableUploadError.INVALID_RECEIPT,
        f"the gateway answered the upload of {sent.sha256} ({sent.bytes} bytes) with {why}",
    )


async def _announce_session(session_id: str, on_session_created: OnSessionCreated | None) -> None:
    """Tell the caller the id of a new session, and stop when it cannot be
    kept."""
    if on_session_created is None:
        return
    try:
        told = on_session_created(session_id)
        if inspect.isawaitable(told):
            await told
    except Exception as error:
        # Whatever the caller raised is about the caller. An error of this
        # client from a call of its own must not be read as a verdict on this
        # session.
        raise ResumableUploadError(
            ResumableUploadError.INTERRUPTED,
            f"on_session_created failed, so nothing was sent; resume with session "
            f"{session_id}: {error}",
            session_id=session_id,
            cause=error,
        ) from error


async def _run_fresh_session(
    config: ResolvedConfig, source: ResumableSource, options: _Options
) -> UploadResumableResult:
    total_bytes = source.size
    # The only path that reads the whole source: the session is addressed by
    # the digest declared here.
    declared_sha256 = await _hash_whole_file(source, options.cancel)
    if options.expected_sha256 is not None:
        _assert_expected_source(declared_sha256, options.expected_sha256)
    _check_cancel(options.cancel, None)
    # Made once: a second create could open a second session for the same
    # bytes, and nothing has been sent yet that a retry would save.
    opened = await create_session(
        config,
        {
            "target": options.target,
            "sha256": declared_sha256,
            "total_bytes": total_bytes,
            "chunk_bytes": options.chunk_bytes,
            "content_type": options.content_type,
        },
    )
    sent = _Sent(declared_sha256, total_bytes)
    # The bytes already exist; nothing is uploaded.
    if not isinstance(opened, _NewSession):
        return _receipt_of(
            sent,
            options.target,
            cast(
                "UploadResumableResult",
                {
                    "uri": opened["uri"],
                    "sha256": opened["sha256"],
                    "bytes": opened["bytes"],
                    "deduplicated": True,
                    **_charge_named(cast("dict[str, Any]", opened)),
                    "mode": "chunked",
                },
            ),
        )
    session = _Session(
        config=config,
        session_id=opened.session_id,
        source=source,
        options=options,
        sent=sent,
        progress=_Progress(),
    )

    async def steps() -> UploadResumableResult:
        # Told before any chunk is sent, so the caller can persist the id and
        # resume after a crash that happens before this call returns.
        await _announce_session(session.session_id, options.on_session_created)
        # The server's chunk size is authoritative (it may clamp the request).
        chunks = opened.chunks()
        if chunks.missing:
            await _upload_chunks(session, chunks.grid, chunks.missing)
        return await _finish_session(session, chunks.grid)

    stored = await _in_session(config, session.session_id, options, steps)
    return _receipt_of(sent, options.target, stored)


async def _read_status_for_resume(
    config: ResolvedConfig, session_id: str, options: _Options
) -> _SessionState | Label309HttpError:
    """Read the status of the session a resume names.

    A refusal is returned instead of raised: it says the gateway does not offer
    this session to this caller, so there is nothing of the caller's to delete,
    and what it means is the resume's decision.
    """

    async def read() -> _SessionState:
        _check_cancel(options.cancel, session_id)
        return await get_session_status(config, session_id)

    async def steps() -> _SessionState | Label309HttpError:
        try:
            return await with_retries(
                read, max_retries=options.max_retries, pause=_pause(options.cancel, session_id)
            )
        except Label309HttpError as error:
            if is_transient(error) or _cancel_requested(options.cancel):
                raise
            return error

    return await _in_session(config, session_id, options, steps)


async def _resume_session(
    config: ResolvedConfig,
    source: ResumableSource,
    session_id: str,
    options: _Options,
    when_session_gone: WhenSessionGone,
) -> UploadResumableResult | None:
    """Continue the session ``session_id``. Returns ``None`` when the session
    is gone and the caller asked for the source to be uploaded afresh in that
    case."""
    # A session is content-addressed: its digest, total and chunk grid live on
    # the gateway. They are adopted from its status and the local source is
    # never hashed again, so resuming a multi-GB upload costs one request, not
    # a full read of the file. The gateway checks the whole-file hash when the
    # session completes.
    status = await _read_status_for_resume(config, session_id, options)
    if isinstance(status, Label309HttpError):
        if _says_session_is_over(status):
            if when_session_gone == "restart":
                return None
        else:
            # The request was refused, not the session: it is still the one to
            # continue.
            _sessions_left_by_refusals[status] = session_id
        raise status
    state = status.state
    if state in _DEAD_SESSION_STATES:
        if when_session_gone == "restart":
            return None
        raise ResumableUploadError(
            ResumableUploadError.SESSION_FAILED,
            f"cannot resume session {session_id} in state '{state}'",
        )
    # The session fixed the total, the digest and the chunk grid together when
    # it was created. A source of another size, or of another digest when the
    # caller knows it, cannot be the file it was created for: slicing it
    # against that grid would send bytes the digest does not cover, completing
    # it would store and charge the other file, and the file a finished session
    # stored is not this one. So it is refused before anything is sent or
    # returned, whatever the caller wants done about a session that is gone:
    # this one is there, and it belongs to something else.
    total_bytes = status.total_bytes
    if source.size != total_bytes:
        raise ResumableUploadError(
            ResumableUploadError.SOURCE_MISMATCH,
            f"session {session_id} was created for {total_bytes} byte(s), "
            f"but the source is {source.size} byte(s)",
            session_id=session_id,
        )
    expected_sha256 = options.expected_sha256
    if expected_sha256 is not None and not _is_same_digest(expected_sha256, status.sha256):
        raise ResumableUploadError(
            ResumableUploadError.SOURCE_MISMATCH,
            f"session {session_id} was created for content with another SHA-256 than the source's",
            session_id=session_id,
        )

    session = _Session(
        config=config,
        session_id=session_id,
        source=source,
        options=options,
        sent=_Sent(status.sha256, total_bytes),
        progress=_Progress(),
    )

    async def steps() -> UploadResumableResult:
        chunks = status.chunks()
        # Only an open session takes chunks. One that is being assembled or is
        # completed just needs its completion asked for again: the answer names
        # the charge, which the status does not.
        if state == "open" and chunks.missing:
            await _upload_chunks(session, chunks.grid, chunks.missing)
        try:
            return await _finish_session(session, chunks.grid)
        except Label309HttpError as error:
            if state != "completed" or status.uri is None or not _is_definitive_refusal(error):
                raise
            # A gateway that does not answer for a completed session again has
            # still said where the file is. What storing it cost stays unsaid.
            return {
                "uri": status.uri,
                "sha256": status.sha256,
                "bytes": total_bytes,
                "deduplicated": False,
                "mode": "chunked",
            }

    stored = await _in_session(config, session_id, options, steps)
    return _receipt_of(session.sent, options.target, stored)


async def upload_resumable(
    config: ResolvedConfig,
    *,
    source: ResumableSourceInput,
    target: StorageTarget | None = None,
    threshold: int | None = None,
    chunk_bytes: int | None = None,
    parallelism: int | None = None,
    max_retries: int | None = None,
    idempotency_key: str | None = None,
    content_type: str | None = None,
    session_id: str | None = None,
    expected_sha256: str | None = None,
    cancel: Cancel | None = None,
    on_progress: OnProgress | None = None,
    on_session_created: OnSessionCreated | None = None,
    when_session_gone: WhenSessionGone = "fail",
) -> UploadResumableResult:
    """Upload one file, in one request or as a chunked session depending on its
    size. The module docstring describes both paths; ``PoeNamespace.upload_resumable``
    documents the arguments.

    One argument exists for helpers built on the driver. ``when_session_gone``
    decides what a resume does when the gateway no longer has the session in a
    usable state (unknown, failed or expired): ``"fail"`` reports it,
    ``"restart"`` uploads the source afresh.
    """
    # The key rides the last request of a chunked upload. One that can never
    # be sent is turned down before the first, not once every chunk is stored.
    assert_idempotency_key(idempotency_key)
    resolved_source = to_resumable_source(source)
    options = _Options(
        target=target if target is not None else _DEFAULT_TARGET,
        chunk_bytes=chunk_bytes if chunk_bytes is not None else RESUMABLE_CHUNK_BYTES,
        parallelism=parallelism if parallelism is not None else _DEFAULT_PARALLELISM,
        max_retries=max_retries if max_retries is not None else DEFAULT_MAX_RETRIES,
        idempotency_key=idempotency_key,
        content_type=content_type if content_type is not None else _DEFAULT_CONTENT_TYPE,
        cancel=cancel,
        on_progress=on_progress,
        on_session_created=on_session_created,
        expected_sha256=expected_sha256,
    )
    _check_cancel(cancel, None)

    if session_id is not None:
        resumed = await _resume_session(
            config, resolved_source, session_id, options, when_session_gone
        )
        if resumed is not None:
            return resumed

    # A session that is gone leaves the source to be uploaded like any other.
    total_bytes = resolved_source.size
    if total_bytes <= (threshold if threshold is not None else RESUMABLE_THRESHOLD_BYTES):
        # Small enough to read once into memory for the multipart body. Taken
        # once: a source may hand out memory it still writes to, and a repeat
        # that read it again could send, and pay to store, a second file.
        data = bytes(await resolved_source.slice(0, total_bytes))
        sent = _Sent(hashlib.sha256(data).hexdigest(), len(data))
        if expected_sha256 is not None:
            _assert_expected_source(sent.sha256, expected_sha256)
        result = _receipt_of(sent, options.target, await _upload_single_shot(config, data, options))
        # There is no chunk grid here: one report at 100% lets a progress
        # handler still see the end.
        if on_progress is not None:
            on_progress(
                {
                    "bytes_sent": total_bytes,
                    "total_bytes": total_bytes,
                    "chunk_index": 0,
                    "chunks_total": 1,
                }
            )
        return result

    return await _run_fresh_session(config, resolved_source, options)


def _assert_expected_source(actual_sha256: str, expected_sha256: str) -> None:
    """Refuse a source that is not the content the caller named.

    A file can change between the caller's own hashing and the upload; the
    bytes would then be stored and charged under a digest they do not have.
    """
    if actual_sha256 == expected_sha256.lower():
        return
    raise ResumableUploadError(
        ResumableUploadError.SOURCE_MISMATCH,
        f"the source has the SHA-256 {actual_sha256}, not the expected {expected_sha256}; "
        "nothing was sent",
    )


async def _hash_whole_file(source: ResumableSource, cancel: Cancel | None) -> str:
    """Whole-file SHA-256 (lowercase hex), streamed so a large file is never buffered."""
    digest = hashlib.sha256()
    async for chunk in source.stream():
        _check_cancel(cancel, None)
        digest.update(chunk)
    return digest.hexdigest()


__all__ = [
    "RESUMABLE_CHUNK_BYTES",
    "RESUMABLE_THRESHOLD_BYTES",
    "Cancel",
    "OnProgress",
    "OnSessionCreated",
    "ResumableUploadError",
    "UploadCancelledError",
    "WhenSessionGone",
    "abandon_session",
    "session_left_by",
    "upload_resumable",
]

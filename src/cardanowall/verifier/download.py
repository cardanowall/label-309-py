"""The bytes of a claim, fetched into storage of the caller.

A record names its content by hashes and by addresses. The verifier checks
the one against the other and keeps nothing; this function is for the caller
that wants the bytes. It asks the same plan of sources through the same
egress, writes what arrives into a target piece by piece, and says how it
ended. It is not a verdict about a record.

What makes it more than one request:

* a body that breaks off is continued where it stopped: at the same gateway
  while that gets the download on, then at the next source. A gateway that
  keeps breaking off after a few bytes is left, and so is one whose next
  request would be taken from the gateways still to be asked: one bad gateway
  must not cost the call the good one behind it. When the requests that were
  kept back kept a gateway from starting at its first byte, the round they
  were kept for runs, on an empty target;
* a continuation is used only when the answer says that it starts at the
  offset that was asked and belongs to content of the size named before. One
  that brings less than the rest is continued in its turn. Otherwise the
  target is emptied and that source starts from its first byte, once;
* complete content that is not the expected one puts its gateway out when
  every byte came from that gateway. Bytes of several gateways, or of an
  earlier call, leave nobody to blame: everything is fetched again, each
  gateway on its own;
* bytes that are what an address provably names, and still not the expected
  content, say that the record is wrong. No other source is asked.

However a call ends, the target holds exactly the first ``received`` bytes
that were delivered, in order, and a later call can go on from there.
"""

from __future__ import annotations

import inspect
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal, Protocol, TypeVar, cast

from cardanowall.fetch.content_range import parse_content_range, parse_unsatisfied_range
from cardanowall.fetch.egress import (
    EgressAnswer,
    HttpCallRecord,
    pass_pending_cancel,
    wrap_fetch_outbound,
)
from cardanowall.fetch.errors import BodyTooLargeError, RunLimitError
from cardanowall.fetch.limits import RunLimitName, VerifyLimits
from cardanowall.fetch.redirect import max_requests_of_one_fetch
from cardanowall.fetch.transport import FetchOutbound, default_fetch_outbound
from cardanowall.poe_standard.quote import quote_for_message

from .cancel import until_cancelled
from .content import failure_text
from .digests import (
    CONTENT_DIGEST_LENGTH,
    CONTENT_DIGEST_NAMES,
    digests_are_at,
    digests_match_hashes,
    start_digests,
)
from .input import (
    VerifierInputError,
    check_callback,
    check_deny_hosts,
    check_gateways,
    check_limits,
    is_integer_in,
)
from .off_loop import WorkThread
from .sources import (
    Gateways,
    Source,
    SourceRequest,
    ask_source,
    plan_sources,
    refuse_denied_requests,
)

_T = TypeVar("_T")


class DownloadTarget(Protocol):
    """Where the content goes: a file, a buffer, anything that can take bytes
    at a position, be cut short, and hand back what it took.

    Each method may be plain or ``async``. A plain one is taken to block, as
    work on a file does, and is called on a thread the download keeps for its
    target, so that the other tasks of the caller go on meanwhile: one call
    at a time, each after the one before it ended, and none after the
    download ended, also when that was cancelled. An ``async`` one is awaited
    where the download runs.
    """

    def write(self, piece: bytes, position: int) -> Awaitable[None] | None:
        """Stores the whole ``piece`` at ``position``, or raises: a file that
        took a part of it has to be given the rest. Pieces come in order and
        without gaps: ``position`` is always the number of bytes the target
        holds. A target that keeps the piece itself rather than a copy must
        not expect it to stay unchanged when the transport is the caller's
        own."""
        ...

    def truncate(self, length: int) -> Awaitable[None] | None:
        """Cuts the target to its first ``length`` bytes."""
        ...

    def read(self, position: int, length: int) -> Awaitable[bytes] | bytes:
        """The bytes from ``position`` on: at least one, at most ``length``.
        Asked only for bytes the target holds, in two cases: the bytes of an
        earlier call that ``resume_from`` names, and the whole content for a
        judge."""
        ...


#: Decides whether complete content is the expected one, for content whose
#: hash no record carries (the ciphertext of a sealed item). It is called
#: where the download runs, with the content, read back from the target piece
#: by piece, and its length, and answers at once or, as an ``async`` function
#: does, with an awaitable. ``True`` accepts the content. ``False`` refuses
#: it, and the next source is tried: another gateway, or the next URI when
#: these bytes are the ones the address names, because then every gateway has
#: the same. When it raises, the call ends with what it raised and the target
#: keeps the content: a judge that cannot decide, for want of the right key,
#: does not cost a second download.
DownloadJudge = Callable[[AsyncIterator[bytes], int], Awaitable[bool] | bool]


@dataclass(frozen=True, kw_only=True)
class DownloadProgress:
    """How far a download is."""

    #: The bytes in the target. It goes back to 0 when the target was emptied.
    received: int
    #: The gateway that is being read.
    gateway: str
    #: The size of the whole content, when the answer that is being read
    #: names it.
    total: int | None = None


#: Why a source did not deliver the content.
#:
#: - ``declined``: the URI is not fetched at all (not ``ar://`` or
#:   ``ipfs://``, or no gateway for it);
#: - ``denied``: the gateway is on the deny list and was not contacted;
#: - ``unreachable``: no usable answer, or a body that broke off and was not
#:   continued;
#: - ``refused``: complete content that is not the expected one;
#: - ``too_large``: more bytes than ``limits.max_fetch_bytes``.
DownloadFailureReason = Literal["declined", "denied", "unreachable", "refused", "too_large"]


@dataclass(frozen=True, kw_only=True)
class DownloadFailure:
    uri: str
    reason: DownloadFailureReason
    #: What happened, for a person to read.
    message: str
    #: The gateway. ``None`` for ``declined``, where none was chosen.
    gateway: str | None = None
    #: The host on the deny list, for ``denied``.
    host: str | None = None


#: How a download ended.
#:
#: - ``complete``: the target holds the expected content.
#: - ``record_mismatch``: the address names its bytes, a gateway delivered
#:   exactly those, and they do not have the expected ``hashes``. The record
#:   contradicts itself; the target is empty. Never with a judge, whose
#:   refusal is no statement about the record.
#: - ``unavailable``: no source delivered the content. ``failures`` says why.
#: - ``limit``: a limit ended the call.
DownloadOutcome = Literal["complete", "record_mismatch", "unavailable", "limit"]


@dataclass(frozen=True, kw_only=True)
class DownloadResult:
    outcome: DownloadOutcome
    #: The bytes the target holds: the first ``received`` bytes that were
    #: delivered, in order. After ``complete`` it is the size of the content.
    #: After any other outcome a later call may pass it as ``resume_from``.
    received: int
    #: The sources that did not deliver the content, in the order of ``uris``
    #: and then of the gateways. A gateway is listed with what it did last.
    failures: tuple[DownloadFailure, ...]
    #: Every request of the call.
    audit_trail: tuple[HttpCallRecord, ...]
    #: For ``complete``, the URI of the source that delivered the last byte;
    #: for ``record_mismatch``, the address the bytes belong to.
    uri: str | None = None
    #: The gateway of that source.
    gateway: str | None = None
    #: For ``limit``, the limit that ended the call. ``max_fetch_bytes``: no
    #: source delivered the content and at least one had more bytes than are
    #: accepted. Any other: a limit of the whole call was reached and no
    #: further source was asked.
    limit: Literal["max_fetch_bytes"] | RunLimitName | None = None


# -----------------------------------------------------------------------------
# Input
# -----------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class _Settings:
    uris: tuple[str, ...]
    hashes: Mapping[str, bytes] | None
    judge: DownloadJudge | None
    target: DownloadTarget
    resume_from: int
    gateways: Gateways
    deny_hosts: tuple[str, ...]
    limits: VerifyLimits
    on_progress: Callable[[DownloadProgress], None] | None
    transport: FetchOutbound


def _check_hashes(value: object) -> dict[str, bytes]:
    """The hashes this SDK computes, out of those the caller names. A name it
    does not know is left out: it could neither confirm nor refute anything."""
    if not isinstance(value, Mapping):
        raise VerifierInputError("hashes", "must map hash algorithms to digests")
    computed: dict[str, bytes] = {}
    for alg, digest in value.items():
        if alg not in CONTENT_DIGEST_NAMES:
            continue
        if not isinstance(digest, bytes) or len(digest) != CONTENT_DIGEST_LENGTH:
            raise VerifierInputError(
                f"hashes.{alg}", f"must be exactly {CONTENT_DIGEST_LENGTH} bytes"
            )
        computed[alg] = digest
    if len(computed) == 0:
        raise VerifierInputError(
            "hashes",
            f"names no hash algorithm this SDK computes ({', '.join(CONTENT_DIGEST_NAMES)})",
        )
    return computed


def _check_target(value: object) -> DownloadTarget:
    for method in ("write", "truncate", "read"):
        if not callable(getattr(value, method, None)):
            raise VerifierInputError(f"target.{method}", "must be callable")
    return cast("DownloadTarget", value)


# -----------------------------------------------------------------------------
# The download
# -----------------------------------------------------------------------------

#: The target is asked for the bytes it holds in pieces of at most this size.
_READ_BACK_BYTES: Final = 1024 * 1024

#: A request that broke off after fewer new bytes than this did not get the
#: download on.
_SHORT_REQUEST_BYTES: Final = 64 * 1024
#: After this many of them in a row a gateway is left.
_SHORT_REQUESTS_IN_A_ROW: Final = 3

_KEPT: Final = "the requests that are left are kept for the other gateways"


# What one request came to, and what asking one gateway came to.


@dataclass(frozen=True)
class _Ended:
    """The body ended: the target holds complete content."""


@dataclass(frozen=True)
class _UnusableRange:
    """An answer to a request for a range that cannot be used as one."""

    message: str


@dataclass(frozen=True)
class _Failed:
    """No usable answer, or a body that broke off."""

    message: str


@dataclass(frozen=True)
class _TooLarge:
    pass


@dataclass(frozen=True)
class _Limit:
    limit: RunLimitName


@dataclass(frozen=True)
class _GaveUp:
    """The gateway delivers nothing further. What it delivered stays in the
    target. ``start_kept_back``: it could not continue what the target holds,
    and its start from the first byte was not made, only for lack of
    requests."""

    message: str
    start_kept_back: bool = False


_Attempt = _Ended | _UnusableRange | _Failed | _TooLarge | _Limit
_Visit = _Ended | _GaveUp | _TooLarge | _Limit


@dataclass(frozen=True, eq=False)
class _Candidate:
    """One gateway of one source. Two of them are the same only when they are
    the same object."""

    source: Source
    request: SourceRequest

    @property
    def requests_of_one_ask(self) -> int:
        # What one ask is counted as when requests are kept back: the most it
        # can take. ``limits.max_fetch_attempts`` counts redirect hops, and a
        # gateway that redirects as often as it may must not use up what was
        # kept for the others.
        return max_requests_of_one_fetch(self.source.purpose)


@dataclass(frozen=True)
class _NotDelivered:
    """What a gateway did last, when it did not deliver the content."""

    reason: DownloadFailureReason
    message: str
    host: str | None = None


async def _settled(answered: Awaitable[_T] | _T) -> _T:
    """What a callback of the caller answered, at once or as an awaitable."""
    if inspect.isawaitable(answered):
        return await answered
    return answered


async def download_content(
    *,
    uris: Sequence[str],
    target: DownloadTarget,
    hashes: Mapping[str, bytes] | None = None,
    judge: DownloadJudge | None = None,
    resume_from: int = 0,
    arweave_gateway_chain: Sequence[str] | None = None,
    ipfs_gateway_chain: Sequence[str] | None = None,
    deny_hosts: Sequence[str] | None = None,
    limits: VerifyLimits | None = None,
    on_progress: Callable[[DownloadProgress], None] | None = None,
    fetch_outbound: FetchOutbound | None = None,
) -> DownloadResult:
    """Fetch the bytes of a claim into ``target``.

    - ``uris``: the ``uris`` of the claim, alternative sources of the same
      bytes.
    - ``hashes`` or ``judge``, exactly one: what tells the right bytes from
      wrong ones. ``hashes`` are those of the record's item: every algorithm
      this SDK computes (``sha2-256``, ``blake2b-256``) must match, and at
      least one of them must be there; the digests are computed while the
      bytes arrive. ``judge`` is a :data:`DownloadJudge` of the caller.
    - ``resume_from``: the target already holds this many bytes of the
      content, from an earlier call that reported them as ``received``. They
      are read back and hashed, and anything the target holds beyond them is
      cut off. With 0 the target is emptied.
    - ``arweave_gateway_chain``, ``ipfs_gateway_chain``, ``deny_hosts``,
      ``limits`` and ``fetch_outbound`` are those of ``VerifyTxInput`` with
      the same names. ``limits.max_fetch_bytes`` is the largest content that
      is accepted, however many requests it arrives in; the bytes are never
      held in memory, so it can be raised to any size.
    - ``on_progress`` is called where the download runs, after each piece
      that was written, and never after the call ended.

    The result is a value for everything the caller has to decide on. What is
    the caller's own fault is raised: an argument that cannot be used
    (``VerifierInputError``), and an error of the target, of the judge or of
    the progress callback, as it is. A call whose task is cancelled ends as
    cancelled; one that is cancelled before it starts makes no request.
    """
    if not isinstance(uris, (list, tuple)) or not all(isinstance(uri, str) for uri in uris):
        raise VerifierInputError("uris", "must be a list of URIs")
    checked_limits = check_limits(limits)
    largest = checked_limits.max_fetch_bytes
    if not is_integer_in(resume_from, 0, largest):
        raise VerifierInputError(
            "resume_from", f"must be an integer from 0 to limits.max_fetch_bytes ({largest})"
        )
    if (hashes is None) == (judge is None):
        raise VerifierInputError("hashes", "or judge must be given, and not both")
    settings = _Settings(
        uris=tuple(uris),
        hashes=None if hashes is None else _check_hashes(hashes),
        judge=check_callback("judge", judge),
        target=_check_target(target),
        resume_from=resume_from,
        gateways=check_gateways(
            arweave_gateway_chain=arweave_gateway_chain, ipfs_gateway_chain=ipfs_gateway_chain
        ),
        deny_hosts=check_deny_hosts(deny_hosts),
        limits=checked_limits,
        on_progress=check_callback("on_progress", on_progress),
        transport=check_callback("fetch_outbound", fetch_outbound) or default_fetch_outbound,
    )

    async def run() -> DownloadResult:
        with WorkThread() as thread:
            return await _Download(settings, thread).run()

    return await until_cancelled(run)


class _Download:
    """One call: the target, and what is known of the bytes in it."""

    def __init__(self, settings: _Settings, thread: WorkThread) -> None:
        self._settings = settings
        self._target = settings.target
        self._thread = thread
        self._audit: list[HttpCallRecord] = []
        self._egress = wrap_fetch_outbound(
            settings.transport,
            self._audit,
            deny_hosts=settings.deny_hosts,
            limits=settings.limits,
        )
        self._plan = plan_sources(settings.uris, settings.gateways)
        self._candidates = [
            _Candidate(source, request)
            for source in self._plan.sources
            for request in source.requests
        ]

        self._received = settings.resume_from
        self._digests = start_digests()
        # Whose bytes the target holds: the gateways of this call, and an
        # earlier call.
        self._writers: set[_Candidate] = set()
        self._from_earlier_call = False
        # The size of the whole content as answers to range requests named it.
        self._named_total: int | None = None
        # Whether the answer that ended last said that the content ends there:
        # a whole body does, a range only when the size of the whole was named.
        self._end_is_known = True
        # The size the answer that is being read lets expect.
        self._expected_total: int | None = None
        # What each gateway did last, when it did not deliver the content.
        self._failed: dict[_Candidate, _NotDelivered] = {}
        # What a part of the caller raised while a body was read: the target
        # or the progress callback. The request it interrupted fails with the
        # same error, which must not be taken for a failure of the gateway.
        self._fault: Exception | None = None

    # -- how the call ends -----------------------------------------------------------

    def _failures(self) -> tuple[DownloadFailure, ...]:
        rows = [
            (
                declined.uri_index,
                DownloadFailure(
                    uri=declined.uri, reason="declined", message=f"not fetched: {declined.why}"
                ),
            )
            for declined in self._plan.declined
        ]
        for candidate in self._candidates:
            failure = self._failed.get(candidate)
            if failure is not None:
                rows.append(
                    (
                        candidate.source.uri_index,
                        DownloadFailure(
                            uri=candidate.source.uri,
                            gateway=candidate.request.gateway,
                            reason=failure.reason,
                            host=failure.host,
                            message=failure.message,
                        ),
                    )
                )
        return tuple(failure for _, failure in sorted(rows, key=lambda row: row[0]))

    def _end(
        self,
        outcome: DownloadOutcome,
        *,
        by: _Candidate | None = None,
        limit: Literal["max_fetch_bytes"] | RunLimitName | None = None,
    ) -> DownloadResult:
        return DownloadResult(
            outcome=outcome,
            received=self._received,
            failures=self._failures(),
            audit_trail=tuple(self._audit),
            uri=None if by is None else by.source.uri,
            gateway=None if by is None else by.request.gateway,
            limit=limit,
        )

    # -- the target ------------------------------------------------------------------

    async def _of_target(self, method: Callable[..., Awaitable[_T] | _T], *arguments: object) -> _T:
        """What a method of the target answers. A plain one may block, so it
        is called on the thread of this download."""
        if inspect.iscoroutinefunction(method):
            return await cast("Awaitable[_T]", method(*arguments))
        return await _settled(await self._thread.do(lambda: method(*arguments)))

    async def _read_back(self, short: Callable[[int], Exception]) -> AsyncGenerator[bytes, None]:
        """The bytes the target holds. ``short`` makes the error for a target
        that hands out fewer."""
        length = self._received
        position = 0
        while position < length:
            asked = min(_READ_BACK_BYTES, length - position)
            piece = await self._of_target(self._target.read, position, asked)
            if not isinstance(piece, (bytes, bytearray)) or not 0 < len(piece) <= asked:
                raise short(position)
            position += len(piece)
            yield bytes(piece)

    async def _empty(self) -> None:
        """Empties the target: nobody vouches for what it held."""
        if self._received > 0:
            await self._of_target(self._target.truncate, 0)
        self._received = 0
        self._digests = start_digests()
        self._writers.clear()
        self._from_earlier_call = False
        self._named_total = None

    async def _write(self, piece: bytes, candidate: _Candidate) -> None:
        if len(piece) == 0:
            return
        try:
            await self._of_target(self._target.write, piece, self._received)
            await self._digests.update(piece)
            self._received += len(piece)
            self._writers.add(candidate)
            if self._settings.on_progress is not None:
                self._settings.on_progress(
                    DownloadProgress(
                        received=self._received,
                        total=self._expected_total,
                        gateway=candidate.request.gateway,
                    )
                )
        except Exception as error:
            if self._fault is None:
                self._fault = error
            raise

    # -- one request, one gateway ----------------------------------------------------

    async def _attempt(self, candidate: _Candidate) -> _Attempt:
        """One request: for everything from the first byte the target lacks."""
        start = self._received

        async def read(answer: EgressAnswer) -> _Attempt:
            # Where the content ends, as far as an answer to a range request
            # says it.
            named_end = 0
            if start == 0:
                # Only an answer of 200 has a body that could be the bytes.
                if answer.status != 200:
                    return _Failed(f"answered HTTP {answer.status}")
                self._expected_total = answer.content_length
                self._end_is_known = True
            else:
                if (
                    answer.status == 416
                    and parse_unsatisfied_range(answer.content_range) == start
                    and self._named_total in (None, start)
                ):
                    # The content of this gateway ends where the target does:
                    # there is nothing left to fetch, only to judge.
                    self._named_total = start
                    self._end_is_known = True
                    return _Ended()
                if answer.status in (200, 416):
                    return _UnusableRange(
                        f"answered HTTP {answer.status} when asked for the bytes from {start} on"
                    )
                if answer.status != 206:
                    return _Failed(f"answered HTTP {answer.status}")
                stated = parse_content_range(answer.content_range)
                if (
                    stated is None
                    or stated.start != start
                    or (
                        stated.total is not None
                        and self._named_total is not None
                        and stated.total != self._named_total
                    )
                ):
                    header = (
                        "no Content-Range"
                        if answer.content_range is None
                        else f"the Content-Range {quote_for_message(answer.content_range)}"
                    )
                    return _UnusableRange(
                        f"answered a request for the bytes from {start} on with {header}"
                    )
                if stated.total is not None:
                    self._named_total = stated.total
                self._end_is_known = self._named_total is not None
                if self._named_total is not None:
                    named_end = self._expected_total = self._named_total
                else:
                    named_end = stated.end + 1
                    self._expected_total = (
                        None if answer.content_length is None else start + answer.content_length
                    )
            async for piece in answer.body:
                await self._write(piece, candidate)
            # A server may answer with less than it was asked for. That is not
            # the whole content, and not a content the gateway stands for.
            if self._received < named_end:
                return _Failed(f"its answer ended after {self._received} of {named_end} bytes")
            return _Ended()

        try:
            return await ask_source(
                self._egress,
                candidate.source,
                candidate.request,
                read,
                from_=start if start > 0 else None,
                # The limit is on the content, so a continuation may bring
                # what is left of it.
                max_bytes=self._settings.limits.max_fetch_bytes - start,
            )
        except Exception as error:
            failure = error
        if self._fault is not None:
            # Raised here, outside the handler, so that the error reaches the
            # caller as its own code raised it.
            raise self._fault
        if isinstance(failure, RunLimitError):
            return _Limit(failure.limit)
        if isinstance(failure, BodyTooLargeError):
            return _TooLarge()
        return _Failed(f"failed: {quote_for_message(failure_text(failure))}")

    async def _visit(self, candidate: _Candidate, may_ask_again: Callable[[], bool]) -> _Visit:
        """One gateway, asked until it delivered the end of the content or is
        left. ``may_ask_again`` says whether the call can afford one more
        request to it."""
        started_again = False
        short_in_a_row = 0
        while True:
            before = self._received
            result = await self._attempt(candidate)
            if isinstance(result, _UnusableRange):
                # What the target holds and what this gateway serves do not
                # fit together. The gateway gets one start from its first
                # byte; one that then cannot continue its own body is passed
                # over.
                if started_again:
                    return _GaveUp(result.message)
                if not may_ask_again():
                    return _GaveUp(f"{result.message}; {_KEPT}", start_kept_back=True)
                started_again = True
                await self._empty()
                continue
            if not isinstance(result, _Failed):
                return result
            brought = self._received - before
            if brought == 0:
                return _GaveUp(result.message)
            # A gateway that delivered something is asked again at once, for
            # the rest, unless it only trickles or the other gateways would
            # pay for it.
            short_in_a_row = short_in_a_row + 1 if brought < _SHORT_REQUEST_BYTES else 0
            if short_in_a_row == _SHORT_REQUESTS_IN_A_ROW:
                return _GaveUp(
                    f"kept breaking off: {_SHORT_REQUESTS_IN_A_ROW} requests in a row "
                    f"brought less than {_SHORT_REQUEST_BYTES} bytes each"
                )
            if not may_ask_again():
                return _GaveUp(f"kept breaking off: {_KEPT}")

    async def _judged(self, judge: DownloadJudge) -> bool:
        """What the caller's judge says to the content in the target."""
        await pass_pending_cancel()
        received = self._received
        content = self._read_back(
            lambda held: VerifierInputError(
                "target",
                f"hands out no more than {held} of the {received} bytes that were written to it",
            )
        )
        try:
            verdict = await _settled(judge(content, received))
        finally:
            await content.aclose()
        if not isinstance(verdict, bool):
            raise VerifierInputError("judge", "must answer True or False")
        return verdict

    # -- the call --------------------------------------------------------------------

    async def run(self) -> DownloadResult:
        settings = self._settings
        if self._received > 0:
            # The bytes of the earlier call count like any others: they are
            # hashed with the rest, and nothing is taken on trust.
            resumed = self._received
            held_back = self._read_back(
                lambda held: VerifierInputError(
                    "resume_from",
                    f"is {resumed}, but the target hands out no more than {held} bytes",
                )
            )
            try:
                async for piece in held_back:
                    await self._egress.check_run()
                    await self._digests.update(piece)
            except RunLimitError as reached:
                return self._end("limit", limit=reached.limit)
            finally:
                await held_back.aclose()
            self._from_earlier_call = True
        # Whatever lies beyond is not part of this content.
        await self._of_target(self._target.truncate, self._received)

        for denied in await refuse_denied_requests(
            self._egress, self._plan.sources, settings.deny_hosts
        ):
            for candidate in self._candidates:
                if candidate.source is denied.source and candidate.request is denied.request:
                    self._failed[candidate] = _NotDelivered(
                        "denied", f"the host {denied.host} is on the deny list", denied.host
                    )

        # Gateways whose own content is known not to be the expected one, and
        # addresses whose content the judge refused, whoever serves it.
        out: set[_Candidate] = set()
        refused_addresses: set[int] = set()

        def may_deliver(candidate: _Candidate) -> bool:
            return candidate not in out and candidate.source.uri_index not in refused_addresses

        def put_out(candidate: _Candidate, failure: _NotDelivered) -> None:
            out.add(candidate)
            self._failed[candidate] = failure

        # While ``mixing``, a gateway continues what the target holds, whoever
        # delivered it. After content that nobody could be blamed for was
        # refused, every gateway starts on an empty target.
        mixing = True
        queue = [candidate for candidate in self._candidates if candidate not in self._failed]
        # A gateway could not continue what the target holds and was not asked
        # from its first byte, because the requests for that were kept for the
        # round from 0.
        start_kept_back = False
        position = 0
        while True:
            if position == len(queue):
                # What the target holds kept a gateway from delivering, and
                # the round the requests were kept for has not run: it runs
                # now. A gateway that was only left while it continued does
                # not bring this about: its bytes may be good, and they stay
                # for a later call.
                if not mixing or not start_kept_back:
                    break
                await self._empty()
                mixing = False
                queue = [candidate for candidate in queue if may_deliver(candidate)]
                position = 0
                continue
            candidate = queue[position]
            if not may_deliver(candidate):
                position += 1
                continue
            if not mixing:
                await self._empty()
            self._failed.pop(candidate, None)

            # Every gateway is asked once whatever is left. It is asked again
            # only when that leaves one ask, at its longest, for each gateway
            # that may still have its turn: those after it in this round, and,
            # while bytes are mixed, all that are not out, for the round from
            # 0 that may follow.
            def may_ask_again(
                asking: _Candidate = candidate,
                after: Sequence[_Candidate] = queue[position + 1 :],
                everyone: Sequence[_Candidate] = queue if mixing else (),
            ) -> bool:
                left = self._egress.content_requests_left()
                if left is None:
                    return True
                kept_back = sum(
                    other.requests_of_one_ask for other in (*after, *everyone) if may_deliver(other)
                )
                return left - asking.requests_of_one_ask >= kept_back

            visited = await self._visit(candidate, may_ask_again)
            if isinstance(visited, _Limit):
                return self._end("limit", limit=visited.limit)
            if isinstance(visited, _GaveUp):
                self._failed[candidate] = _NotDelivered("unreachable", visited.message)
                start_kept_back = start_kept_back or visited.start_kept_back
                position += 1
                continue
            if isinstance(visited, _TooLarge):
                # This gateway's own answer ran past the limit, whatever came
                # before it.
                put_out(
                    candidate,
                    _NotDelivered(
                        "too_large",
                        f"delivered more than {settings.limits.max_fetch_bytes} bytes "
                        "(limits.max_fetch_bytes)",
                    ),
                )
                await self._empty()
                position += 1
                continue

            computed = self._digests.finish()
            accepted = (
                digests_match_hashes(computed, settings.hashes)
                if settings.hashes is not None
                else await self._judged(cast("DownloadJudge", settings.judge))
            )
            if accepted:
                return self._end("complete", by=candidate)
            # Bytes that are what their address names are the record's own,
            # whoever delivered them: no gateway could serve others for it.
            address = candidate.source.address
            bound = address is not None and digests_are_at(computed, address)
            alone = not self._from_earlier_call and self._writers <= {candidate}
            await self._empty()
            if bound and settings.hashes is not None:
                return self._end("record_mismatch", by=candidate)
            if bound:
                refused_addresses.add(candidate.source.uri_index)
                put_out(
                    candidate,
                    _NotDelivered(
                        "refused",
                        "delivered the bytes the address names, and the judge refused them",
                    ),
                )
                position += 1
                continue
            if alone:
                put_out(
                    candidate,
                    _NotDelivered("refused", "delivered other bytes than the expected content")
                    if self._end_is_known
                    else _NotDelivered(
                        "unreachable",
                        "what it delivered is not the expected content, and it never said "
                        "how large the content is: the end may be missing",
                    ),
                )
                position += 1
                continue
            mixing = False
            queue = [candidate for candidate in queue if may_deliver(candidate)]
            position = 0

        too_large = any(failure.reason == "too_large" for failure in self._failed.values())
        return (
            self._end("limit", limit="max_fetch_bytes") if too_large else self._end("unavailable")
        )


__all__ = [
    "DownloadFailure",
    "DownloadFailureReason",
    "DownloadJudge",
    "DownloadOutcome",
    "DownloadProgress",
    "DownloadResult",
    "DownloadTarget",
    "download_content",
]

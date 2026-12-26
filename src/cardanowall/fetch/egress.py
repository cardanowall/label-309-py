"""The recording egress: the one object a run reaches the network through.

It refuses a denied host before anything is sent, follows the redirects an
Arweave gateway needs, and writes one audit row per request: sent, refused or
failed. The transport only hands out a stream; everything that bounds a call
is done here, while the stream is read: the bytes are counted, the reading
stops at the byte ceiling, a silence that lasts too long ends the call, and so
does the end of the run. A run that goes through this object ends within its
limits whatever a server does.

The body of an answer exists only inside the reader the caller passes in.
When the reader is done, whatever is left of the body is closed here, on
every path, so no request stays open behind a call that returned.

A call ends early in one way: the task that runs it is cancelled. The
cancellation passes through this module untouched.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final, Generic, TypeVar

from .body import body_of_bytes
from .deny_hosts import denied_host_of
from .errors import (
    BodyTooLargeError,
    DenyHostError,
    OutboundTimeoutError,
    RedirectRefusedError,
    RunLimitError,
    UnsupportedTargetError,
)
from .limits import VerifyLimits
from .redirect import MAX_REDIRECT_HOPS, follows_redirects, redirect_target
from .transport import (
    FetchOutbound,
    FetchOutboundOptions,
    FetchOutboundResult,
    HttpMethod,
    HttpPurpose,
)
from .url import read_http_url

_T = TypeVar("_T")


@dataclass(frozen=True, kw_only=True)
class HttpCallRecord:
    """One request as the audit trail records it. ``status`` is ``None`` when
    no usable answer was received: the call was refused, failed, or was ended
    by a limit. ``bytes`` is what was read of the body, whether or not the
    call succeeded."""

    url: str
    method: HttpMethod
    status: int | None
    bytes: int
    duration_ms: int
    purpose: HttpPurpose


@dataclass(frozen=True, kw_only=True)
class BodyProgress:
    """How far the body of one answer has been read."""

    received: int
    #: The size the answer announced, when the transport knows one.
    total: int | None = None


@dataclass(frozen=True, kw_only=True)
class EgressRequest:
    method: HttpMethod
    purpose: HttpPurpose
    headers: Mapping[str, str] | None = None
    body: str | None = None
    #: Ask for the body from this byte on (``range: bytes=<n>-``). Unlike
    #: ``headers``, which are meant for the host that is asked first, it goes
    #: to every hop of a redirect: it says which bytes are wanted, not who
    #: asks.
    range_from: int | None = None
    #: A lower byte ceiling than ``limits.max_fetch_bytes`` for this call.
    max_bytes: int | None = None
    #: Hears of every piece of the body after it was read and counted: the
    #: bytes of this answer so far, and the size the answer announced. When it
    #: raises, the call fails with what it raised.
    on_piece: Callable[[BodyProgress], None] | None = None


@dataclass(frozen=True, kw_only=True)
class EgressAnswer:
    """The answer to one request, as its reader sees it."""

    status: int
    #: The body. It is read at most once and only while the reader runs. A
    #: read fails when the body crosses the byte ceiling of the call, when no
    #: byte arrives for ``limits.idle_timeout_ms``, and when the run is out of
    #: time.
    body: AsyncIterator[bytes]
    #: The Content-Range header of the answer, when it carries one.
    content_range: str | None = None
    #: The size the answer announced for its body, when the transport knows
    #: one. A hint only.
    content_length: int | None = None


#: Addresses in audit rows and messages are cut to this many characters.
MAX_RECORDED_URL_LENGTH: Final = 2048

# A body that arrives without a pause gives other tasks a turn this often.
_BYTES_BETWEEN_TURNS: Final = 1024 * 1024


def cut_url(url: str) -> str:
    return url[:MAX_RECORDED_URL_LENGTH]


def _now_ms() -> float:
    return time.monotonic() * 1000


async def pass_pending_cancel() -> None:
    """Let a cancellation that was asked for while this task was running take
    effect here. Without a pause the task would go on to its end, and a run
    that was cancelled would hand out a result."""
    task = asyncio.current_task()
    if task is not None and task.cancelling() > 0:
        await asyncio.sleep(0)


async def _close(body: AsyncIterator[bytes]) -> None:
    closer = getattr(body, "aclose", None)
    if closer is None:
        return
    try:
        await closer()
    except Exception:  # noqa: S110
        # A body that cannot be closed is the transport's to clean up.
        pass


@dataclass(frozen=True)
class _Deadline:
    """A moment after which a wait is given up, and what that is reported as."""

    at_ms: float
    error: Callable[[], Exception]


async def _within(deadlines: Sequence[_Deadline], wait: Awaitable[_T]) -> _T:
    """``wait``, or the error of the deadline that passes first. The wait is
    cancelled when it is given up, so nothing of it goes on behind the call."""
    first = min(deadlines, key=lambda deadline: deadline.at_ms)
    loop = asyncio.get_running_loop()
    scope = asyncio.timeout_at(loop.time() + (first.at_ms - _now_ms()) / 1000)
    try:
        async with scope:
            return await wait
    except TimeoutError:
        if scope.expired():
            raise first.error() from None
        raise


class _Call:
    """What is known of one request while it is made."""

    def __init__(
        self,
        url: str,
        ceiling: int,
        error_at_ceiling: Callable[[], Exception],
        *,
        ceiling_is_run_budget: bool = False,
    ) -> None:
        self.url = url
        self.ceiling = ceiling
        self.error_at_ceiling = error_at_ceiling
        # Whether the ceiling of this call is what is left of the run's budget.
        self.ceiling_is_run_budget = ceiling_is_run_budget
        self.status: int | None = None
        self.total: int | None = None
        self.bytes = 0
        self.body: AsyncIterator[bytes] | None = None
        self.ended = False
        # The first failure of the body: it fails the call, whatever the
        # reader does with the error it was raised.
        self.failure: Exception | None = None
        # A read that was cancelled half way: the body was neither read to
        # its end nor did it fail.
        self.interrupted = False


class _CountedBody:
    """The body of an answer as its reader sees it: every piece is counted
    and bounded before it is handed out."""

    def __init__(
        self,
        egress: Egress,
        call: _Call,
        request: EgressRequest,
        whole_call: Sequence[_Deadline],
    ) -> None:
        self._egress = egress
        self._call = call
        self._request = request
        self._whole_call = whole_call
        self._since_turn = 0

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    def _fail(self, error: Exception) -> Exception:
        if self._call.failure is None:
            self._call.failure = error
        return self._call.failure

    async def __anext__(self) -> bytes:
        call = self._call
        if call.failure is not None:
            raise call.failure
        if call.ended or call.body is None:
            raise StopAsyncIteration
        # An answer that announces more than the call accepts can only cross
        # the ceiling or break off, so nothing of it is read. When the ceiling
        # is what is left of the run's budget, that much of it is still worth
        # having: a later run can go on from there.
        if (
            call.bytes == 0
            and call.total is not None
            and call.total > call.ceiling
            and not call.ceiling_is_run_budget
        ):
            raise self._fail(call.error_at_ceiling())
        egress = self._egress
        idle_ms = egress.limits.idle_timeout_ms
        idle = _Deadline(
            _now_ms() + idle_ms,
            lambda: OutboundTimeoutError(
                "idle_timeout_ms", f"no further byte of the answer within {idle_ms} ms"
            ),
        )
        call.interrupted = True
        if self._since_turn >= _BYTES_BETWEEN_TURNS:
            self._since_turn = 0
            await asyncio.sleep(0)
        else:
            await pass_pending_cancel()
        try:
            piece = await _within([*self._whole_call, idle], call.body.__anext__())
        except StopAsyncIteration:
            call.interrupted = False
            call.ended = True
            raise
        except Exception as error:
            call.interrupted = False
            raise self._fail(error) from None
        call.interrupted = False
        # What was read crossed the wire, so it counts, also when the call
        # fails: a gateway cannot send for free by never finishing. Of the
        # piece that crosses the ceiling one byte beyond it counts: how the
        # network cut the body must not decide what the run has left.
        size = min(len(piece), call.ceiling - call.bytes + 1)
        call.bytes += size
        self._since_turn += len(piece)
        egress._count(self._request.purpose, size)
        if call.bytes > call.ceiling:
            # The failure must not keep the piece alive through its traceback.
            del piece
            raise self._fail(call.error_at_ceiling())
        if self._request.on_piece is not None:
            try:
                self._request.on_piece(BodyProgress(received=call.bytes, total=call.total))
            except Exception as error:
                del piece
                raise self._fail(error) from None
        return piece


@dataclass(frozen=True)
class _Redirect:
    location: str


@dataclass(frozen=True)
class _Value(Generic[_T]):
    value: _T


class Egress:
    """The recording egress of one run. The run's clock starts when it is
    made: ``limits.run_timeout_ms`` counts from then."""

    def __init__(
        self,
        transport: FetchOutbound,
        audit: list[HttpCallRecord],
        *,
        deny_hosts: Sequence[str] = (),
        limits: VerifyLimits | None = None,
    ) -> None:
        self._transport = transport
        self._audit = audit
        self._deny_hosts = tuple(deny_hosts)
        self.limits = limits if limits is not None else VerifyLimits()
        run_ms = self.limits.run_timeout_ms
        self._run_deadline_ms = None if run_ms is None else _now_ms() + run_ms
        self._content_bytes = 0
        self._content_requests = 0

    # -- what the run may still do -------------------------------------------------

    def _run_time_is_up(self) -> RunLimitError | None:
        run_ms = self.limits.run_timeout_ms
        if run_ms is None or self._run_deadline_ms is None or _now_ms() < self._run_deadline_ms:
            return None
        return RunLimitError("run_timeout_ms", run_ms)

    async def check_run(self) -> None:
        """Whether the run may go on. A cancellation that is pending takes
        effect here, and ``RunLimitError`` is raised when the time of the run
        is up. Work that costs time without a request asks here before it
        starts."""
        await pass_pending_cancel()
        error = self._run_time_is_up()
        if error is not None:
            raise error

    def content_requests_left(self) -> int | None:
        """The content requests the run may still make, redirect hops
        included, or ``None`` when ``limits.max_fetch_attempts`` is switched
        off. For a caller that has to share them out between several
        sources."""
        attempts = self.limits.max_fetch_attempts
        return None if attempts is None else max(0, attempts - self._content_requests)

    def _count(self, purpose: HttpPurpose, size: int) -> None:
        """Count ``size`` bytes read of a body against the budget of the run.
        Explorer answers are not content."""
        if purpose != "cardano":
            self._content_bytes += size

    # -- one request ---------------------------------------------------------------

    def _record(
        self, url: str, request: EgressRequest, status: int | None, size: int, started_ms: float
    ) -> None:
        self._audit.append(
            HttpCallRecord(
                url=cut_url(url),
                method=request.method,
                status=status,
                bytes=size,
                duration_ms=int(_now_ms() - started_ms),
                purpose=request.purpose,
            )
        )

    def _refusal(self, url: str, request: EgressRequest) -> Exception | None:
        """Why this request is not sent at all, if it is not."""
        if request.purpose not in ("cardano", "arweave", "ipfs"):
            return UnsupportedTargetError(url, "a call must be for cardano, arweave or ipfs")
        if read_http_url(url) is None:
            return UnsupportedTargetError(url, "only http and https addresses are called")
        denied = denied_host_of(url, self._deny_hosts)
        if denied is not None:
            return DenyHostError(denied, cut_url(url))
        error = self._run_time_is_up()
        if error is not None:
            return error
        if request.purpose != "cardano":
            attempts = self.limits.max_fetch_attempts
            if attempts is not None and self._content_requests >= attempts:
                return RunLimitError("max_fetch_attempts", attempts)
            total = self.limits.max_total_fetch_bytes
            if total is not None and total - self._content_bytes <= 0:
                return RunLimitError("max_total_fetch_bytes", total)
        return None

    def _begin(self, url: str, request: EgressRequest) -> _Call:
        """The byte ceiling of a request that is about to be sent, and what
        crossing it means."""
        limits = self.limits
        ceiling = min(
            request.max_bytes if request.max_bytes is not None else limits.max_fetch_bytes,
            limits.max_fetch_bytes,
        )
        if request.purpose != "cardano":
            self._content_requests += 1
            total = limits.max_total_fetch_bytes
            if total is not None and total - self._content_bytes < ceiling:
                return _Call(
                    url,
                    total - self._content_bytes,
                    lambda: RunLimitError("max_total_fetch_bytes", total),
                    ceiling_is_run_budget=True,
                )
        return _Call(url, ceiling, lambda: BodyTooLargeError(cut_url(url), ceiling))

    def _whole_call_deadlines(self, request: EgressRequest) -> list[_Deadline]:
        deadlines: list[_Deadline] = []
        run_ms = self.limits.run_timeout_ms
        if run_ms is not None and self._run_deadline_ms is not None:
            deadlines.append(
                _Deadline(self._run_deadline_ms, lambda: RunLimitError("run_timeout_ms", run_ms))
            )
        if request.purpose == "cardano":
            explorer_ms = self.limits.explorer_timeout_ms
            deadlines.append(
                _Deadline(
                    _now_ms() + explorer_ms,
                    lambda: OutboundTimeoutError(
                        "explorer_timeout_ms", f"no complete answer within {explorer_ms} ms"
                    ),
                )
            )
        return deadlines

    async def _send(
        self,
        url: str,
        request: EgressRequest,
        read: Callable[[EgressAnswer, str | None], Awaitable[_T]],
    ) -> _T:
        """One request: what refuses it, what bounds it, its reader, its audit
        row."""
        await pass_pending_cancel()
        started_ms = _now_ms()
        refusal = self._refusal(url, request)
        if refusal is not None:
            self._record(url, request, None, 0, started_ms)
            raise refusal

        call = self._begin(url, request)
        whole_call = self._whole_call_deadlines(request)
        headers = request.headers
        if request.range_from is not None:
            headers = {**(headers or {}), "range": f"bytes={request.range_from}-"}
        try:
            headers_ms = self.limits.connect_timeout_ms + self.limits.idle_timeout_ms
            answer: FetchOutboundResult = await _within(
                [
                    *whole_call,
                    _Deadline(
                        _now_ms() + headers_ms,
                        lambda: OutboundTimeoutError(
                            "connect_timeout_ms", f"no answer within {headers_ms} ms"
                        ),
                    ),
                ],
                self._transport(
                    url,
                    FetchOutboundOptions(
                        method=request.method,
                        purpose=request.purpose,
                        headers=headers,
                        body=request.body,
                    ),
                ),
            )
            call.status = answer.status
            call.total = answer.content_length
            call.body = (
                body_of_bytes(answer.body) if isinstance(answer.body, bytes) else answer.body
            )
            try:
                value = await read(
                    EgressAnswer(
                        status=answer.status,
                        content_range=answer.content_range,
                        content_length=answer.content_length,
                        body=_CountedBody(self, call, request, whole_call),
                    ),
                    answer.location,
                )
            except Exception:
                if call.failure is not None:
                    raise call.failure from None
                raise
            if call.failure is not None:
                raise call.failure
            # The call ran out of time while the reader was busy with
            # something else than the body.
            await pass_pending_cancel()
            passed = [deadline for deadline in whole_call if _now_ms() >= deadline.at_ms]
            if passed:
                raise min(passed, key=lambda deadline: deadline.at_ms).error()
            return value
        finally:
            try:
                if call.body is not None and not call.ended:
                    # The rest of the body is not wanted.
                    await _close(call.body)
            finally:
                unusable = call.failure is not None or call.interrupted
                self._record(
                    url, request, None if unusable else call.status, call.bytes, started_ms
                )

    async def __call__(
        self,
        url: str,
        request: EgressRequest,
        read: Callable[[EgressAnswer], Awaitable[_T]],
    ) -> _T:
        """One request, redirects already followed. ``read`` receives the
        answer and its result is the result of the call. A body that failed
        fails the call with that failure, whatever the reader made of it."""

        async def step(answer: EgressAnswer, location: str | None) -> _Value[_T] | _Redirect:
            is_redirect = 300 <= answer.status < 400
            if not is_redirect or not follows_redirects(request.purpose) or location is None:
                return _Value(await read(answer))
            return _Redirect(location)

        current = url
        current_request = request
        hop = 0
        while True:
            outcome = await self._send(current, current_request, step)
            if isinstance(outcome, _Value):
                return outcome.value
            following = (
                redirect_target(
                    purpose=request.purpose,
                    deny_hosts=self._deny_hosts,
                    start_url=url,
                    from_url=current,
                    location=outcome.location,
                )
                if hop < MAX_REDIRECT_HOPS
                else None
            )
            if following is None:
                # The hop that is not made has a row of its own.
                self._record(outcome.location, request, None, 0, _now_ms())
                raise RedirectRefusedError(
                    "the answer redirects to an address that is not followed: only https, "
                    "only the host the fetch started from or a subdomain of it"
                    if hop < MAX_REDIRECT_HOPS
                    else f"the answer is redirect number {hop + 1}; "
                    f"at most {MAX_REDIRECT_HOPS} are followed"
                )
            # Headers were meant for the host that was asked first.
            if current_request.headers is not None and not _same_host(following, url):
                current_request = replace(current_request, headers=None)
            current = following
            hop += 1


def _same_host(one: str, other: str) -> bool:
    first, second = read_http_url(one), read_http_url(other)
    return (
        first is not None
        and second is not None
        and (first.host, first.port) == (second.host, second.port)
    )


def wrap_fetch_outbound(
    transport: FetchOutbound,
    audit: list[HttpCallRecord],
    *,
    deny_hosts: Sequence[str] = (),
    limits: VerifyLimits | None = None,
) -> Egress:
    """Wrap a transport into the recording egress of one run."""
    return Egress(transport, audit, deny_hosts=deny_hosts, limits=limits)


__all__ = [
    "MAX_RECORDED_URL_LENGTH",
    "BodyProgress",
    "Egress",
    "EgressAnswer",
    "EgressRequest",
    "HttpCallRecord",
    "cut_url",
    "pass_pending_cancel",
    "wrap_fetch_outbound",
]

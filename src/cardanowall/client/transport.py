"""The one door every gateway request goes through.

It owns what all calls have in common: where the gateway is, the bearer
credential, the time limit of a request, the reading of an answer, and the
policy for repeating a call that failed for a passing reason. The namespaces
and the upload/publish helpers describe a request and say what they expect
back; none of them touches the ``httpx`` client, builds an ``Authorization``
header, or decides on its own how long to wait.

Parity twin: the ``transport`` module of ``@cardanowall/sdk-ts``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import math
import re
import socket
import ssl
from collections.abc import Awaitable, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from typing import Any, TypeVar

import httpx

from .http_error import Label309HttpError
from .invalid_client_config_error import InvalidClientConfigError
from .malformed_response_error import MalformedResponseError
from .parse_http_error import parse_http_error
from .partial_upload_error import PartialUploadError
from .request_timeout_error import RequestTimeoutError

_T = TypeVar("_T")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


def _whole_milliseconds(name: str, seconds: float) -> int:
    """A time limit given in seconds, as the whole milliseconds every limit is
    derived from. Whole milliseconds keep the arithmetic identical across the
    SDKs."""
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        raise InvalidClientConfigError(
            f"Label309Client: timeouts.{name} must be a positive number of seconds."
        )
    if not math.isfinite(seconds) or round(seconds * 1000) < 1:
        raise InvalidClientConfigError(
            f"Label309Client: timeouts.{name} must be a positive number of seconds "
            "(at least one millisecond)."
        )
    return round(seconds * 1000)


@dataclass(frozen=True)
class ClientTimeouts:
    """The two base time limits every request limit is derived from, in seconds.

    - one chunk of a chunked upload: ``request_seconds`` + 1 s per 64 KiB of
      the chunk;
    - a single-shot upload: ``upload_seconds`` + 1 s per 64 KiB of the files;
    - completing a chunked upload: ``upload_seconds`` + 1 s per 32 MiB of the
      whole file;
    - any other call: ``request_seconds``.

    A request must finish, body included, within its limit or it fails with
    :class:`~cardanowall.client.request_timeout_error.RequestTimeoutError`.
    The status stream behind ``poe.wait()`` has no total limit; it is bounded
    by the wait's own deadline and reconnects after 90 seconds of silence.

    A value that is not a positive number (of at least one millisecond) raises
    :class:`~cardanowall.client.invalid_client_config_error.InvalidClientConfigError`.
    """

    #: Limit of an ordinary request.
    request_seconds: float = 60.0
    #: Base limit of a request during which the gateway stores bytes before it
    #: answers (it may take 300 seconds over that).
    upload_seconds: float = 330.0

    def __post_init__(self) -> None:
        _whole_milliseconds("request_seconds", self.request_seconds)
        _whole_milliseconds("upload_seconds", self.upload_seconds)

    @property
    def request_ms(self) -> int:
        return _whole_milliseconds("request_seconds", self.request_seconds)

    @property
    def upload_ms(self) -> int:
        return _whole_milliseconds("upload_seconds", self.upload_seconds)


_VISIBLE_ASCII = re.compile(r"[\x21-\x7e]*")


def _is_header_value(value: str) -> bool:
    """Whether a value the caller supplies may travel in a request header:
    visible ASCII only, so no space, line break, control or non-ASCII
    character. An HTTP client that refuses a header value quotes it in its
    error, and a credential must never end up in error text, so such a value
    is turned down here, by an error that names the setting and not the value.
    """
    return _VISIBLE_ASCII.fullmatch(value) is not None


def _not_a_header_value(setting: str) -> str:
    return (
        f"Label309Client: {setting} may contain visible ASCII characters only "
        "(no spaces, line breaks or other control characters)."
    )


def assert_idempotency_key(idempotency_key: str | None) -> None:
    """Refuse an idempotency key that cannot travel in a header. Every request
    is held to it; a helper that sends the key only on its last request calls
    it before the first."""
    if idempotency_key is not None and not _is_header_value(idempotency_key):
        raise ValueError(_not_a_header_value("idempotency_key"))


@dataclass(frozen=True)
class ResolvedConfig:
    """What every request needs: the gateway base URL (API version segment
    included, no trailing slash), the optional bearer credential, the HTTP
    client and the time limits.

    The credential is left out of the debug form, so printing or logging a
    configuration (or anything that holds one) never reveals it. One that a
    request header cannot carry raises
    :class:`~cardanowall.client.invalid_client_config_error.InvalidClientConfigError`,
    whose message does not contain it.
    """

    base_url: str
    api_key: str | None = field(repr=False)
    http_client: httpx.AsyncClient = field(repr=False)
    timeouts: ClientTimeouts = field(default_factory=ClientTimeouts)
    #: The client for requests to this machine, which goes through no proxy.
    #: ``None`` when the caller supplied ``http_client``: that one then sends
    #: every request, set up the way the caller chose.
    direct_http_client: httpx.AsyncClient | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.api_key is not None and not _is_header_value(self.api_key):
            raise InvalidClientConfigError(_not_a_header_value("api_key"))

    def http_client_for(self, url: str) -> httpx.AsyncClient:
        """The HTTP client that sends a request to ``url``."""
        if self.direct_http_client is not None and _names_this_machine(url):
            return self.direct_http_client
        return self.http_client


def direct_http_client() -> httpx.AsyncClient:
    """An HTTP client like the default one, except that it never uses a proxy.

    ``httpx`` takes a proxy from the environment (``HTTP_PROXY``,
    ``HTTPS_PROXY``, ``ALL_PROXY``, less the hosts in ``NO_PROXY``) unless it
    is handed its transport, so this one is.
    """
    return httpx.AsyncClient(transport=httpx.AsyncHTTPTransport())


_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")

# A host that may be an IPv4 address in one of the spellings the system
# resolver reads besides four decimal numbers: "127.1", "0x7f.0.0.1".
_IPV4_OTHER_SPELLING = re.compile(r"[0-9A-Fa-fXx.]+")


def _names_this_machine(url: str) -> bool:
    """Whether a request URL names this machine: the host ``localhost``, an
    address in 127.0.0.0/8, or ``::1``. It is read off the parsed host, so
    every spelling of such an address counts and a name that only contains
    one does not.

    Such a URL is chosen because nothing leaves the machine, and over plain
    ``http`` a proxy would read the credential with the request.
    """
    try:
        host = httpx.URL(url).host
    except httpx.InvalidURL:
        return False
    if host == "localhost":
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if _IPV4_OTHER_SPELLING.fullmatch(host) is None:
            return False
        try:
            return socket.inet_aton(host)[0] == 127
        except OSError:
            return False
    if isinstance(address, ipaddress.IPv4Address):
        return address.is_loopback
    return address == _IPV6_LOOPBACK


# ---------------------------------------------------------------------------
# Time limits
# ---------------------------------------------------------------------------

# The slowest upload link a request is still given time for: every 64 KiB of
# body adds a second to the limit of the request that carries it.
_UPLOAD_BYTES_PER_SECOND = 65_536

# The slowest pace at which a gateway is expected to assemble and store a
# finished session: every 32 MiB of session adds a second to the completion
# limit.
_ASSEMBLY_BYTES_PER_SECOND = 33_554_432

# Connecting is given its own, shorter limit; everything after it is bounded
# by the request's time limit alone. Passing this with every request also
# switches off the default timeouts of the ``httpx`` client in use, so neither
# the built-in client nor one the caller supplies cuts a request shorter than
# its limit.
_CONNECT_SECONDS = 10.0
_NO_CLIENT_LIMITS = httpx.Timeout(None, connect=_CONNECT_SECONDS)


def _transfer_allowance_ms(byte_count: int, bytes_per_second: int) -> int:
    # Integer arithmetic, rounded down to a whole millisecond, so every SDK
    # derives the same limit from the same byte count.
    return byte_count * 1000 // bytes_per_second


def chunk_put_timeout_ms(timeouts: ClientTimeouts, byte_count: int) -> int:
    """Time limit of one chunk PUT carrying ``byte_count`` bytes."""
    return timeouts.request_ms + _transfer_allowance_ms(byte_count, _UPLOAD_BYTES_PER_SECOND)


def single_shot_timeout_ms(timeouts: ClientTimeouts, byte_count: int) -> int:
    """Time limit of a single-shot upload carrying ``byte_count`` bytes in
    total. The gateway stores the bytes before it answers, hence the longer
    base."""
    return timeouts.upload_ms + _transfer_allowance_ms(byte_count, _UPLOAD_BYTES_PER_SECOND)


def complete_timeout_ms(timeouts: ClientTimeouts, session_bytes: int) -> int:
    """Time limit of completing a session of ``session_bytes`` bytes."""
    return timeouts.upload_ms + _transfer_allowance_ms(session_bytes, _ASSEMBLY_BYTES_PER_SECOND)


# ---------------------------------------------------------------------------
# Reading an answer
# ---------------------------------------------------------------------------

#: The longest wait a ``Retry-After`` header can ask of the client, in seconds.
MAX_RETRY_AFTER_SECONDS = 300

_RETRY_AFTER_SECONDS_RE = re.compile(r"[0-9]{1,9}", re.ASCII)


def parse_retry_after(header: str | None) -> int | None:
    """Read a ``Retry-After`` header as whole seconds.

    Only the delta-seconds form counts, written as one to nine ASCII digits and
    nothing else: no sign, no fraction, no surrounding whitespace, no HTTP
    date. Anything else yields ``None``, so a header the client does not fully
    understand never stretches or shortens a wait. An accepted value is capped
    at :data:`MAX_RETRY_AFTER_SECONDS`, which keeps a misconfigured or hostile
    gateway from parking the client for hours.
    """
    if header is None or _RETRY_AFTER_SECONDS_RE.fullmatch(header) is None:
        return None
    return min(int(header), MAX_RETRY_AFTER_SECONDS)


def _parse_json_body(response: httpx.Response) -> object:
    """The response body as parsed JSON; ``None`` when it is empty or not JSON."""
    if not response.content:
        return None
    try:
        parsed: object = json.loads(response.content)
    except ValueError:
        return None
    return parsed


def http_error_from(response: httpx.Response) -> Label309HttpError:
    """Build the most specific :class:`Label309HttpError` for a non-2xx
    answer, decoding the RFC 7807 body and lifting the request id and
    ``Retry-After`` headers. The response body must already be read."""
    return parse_http_error(
        http_status=response.status_code,
        body=_parse_json_body(response),
        request_id=response.headers.get("x-request-id"),
        retry_after_seconds=parse_retry_after(response.headers.get("retry-after")),
    )


@dataclass(frozen=True)
class GatewayReply:
    """A 2xx answer: its status, the endpoint it came from, and its parsed body
    (``None`` when the body was empty or not JSON).

    The readers return a value of the asked shape or raise the
    :class:`MalformedResponseError` for this answer, so an endpoint states what
    it relies on in one line per field.
    """

    status: int
    endpoint: str
    body: object

    def malformed(self) -> MalformedResponseError:
        return MalformedResponseError(http_status=self.status, endpoint=self.endpoint)

    def as_object(self, value: object) -> dict[str, Any]:
        """``value`` as a JSON object (not an array, not ``null``)."""
        if not isinstance(value, dict):
            raise self.malformed()
        return value

    def root(self) -> dict[str, Any]:
        """The body as a JSON object."""
        return self.as_object(self.body)

    def string(self, source: Mapping[str, Any], key: str) -> str:
        """A non-empty string member."""
        value = source.get(key)
        if not isinstance(value, str) or value == "":
            raise self.malformed()
        return value

    def array(self, source: Mapping[str, Any], key: str) -> list[Any]:
        """An array member."""
        value = source.get(key)
        if not isinstance(value, list):
            raise self.malformed()
        return value

    def count(self, source: Mapping[str, Any], key: str) -> int:
        """A non-negative whole-number member."""
        value = source.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise self.malformed()
        return value


# ---------------------------------------------------------------------------
# Sending a request
# ---------------------------------------------------------------------------

#: One part of a multipart form: ``(field name, (file name, bytes, content type))``.
FilePart = tuple[str, tuple[str, bytes, str]]


def _headers(
    config: ResolvedConfig,
    *,
    multipart: bool,
    extra: Mapping[str, str] | None,
    idempotency_key: str | None,
) -> dict[str, str]:
    headers = {"accept": "application/json"}
    # A multipart form names its own content type: only the HTTP client knows
    # its boundary.
    if not multipart:
        headers["content-type"] = "application/json"
    if extra is not None:
        headers.update(extra)
    if config.api_key is not None:
        headers["authorization"] = f"Bearer {config.api_key}"
    if idempotency_key is not None:
        headers["idempotency-key"] = idempotency_key
    return headers


async def request(
    config: ResolvedConfig,
    method: str,
    path: str,
    *,
    params: Mapping[str, str | int] | None = None,
    json_body: object = None,
    content: bytes | None = None,
    form: Mapping[str, str] | None = None,
    files: Sequence[FilePart] | None = None,
    headers: Mapping[str, str] | None = None,
    idempotency_key: str | None = None,
    timeout_ms: int | None = None,
) -> GatewayReply:
    """Send a request and read its whole answer within the request's time
    limit (``timeout_ms``, or the client's ordinary request limit).

    ``path`` is the bare resource suffix appended to the base URL, e.g.
    ``/poe/quote``. The body is ``json_body`` (sent as compact JSON),
    ``content`` (raw bytes; name the content type in ``headers``), or a
    multipart ``form`` + ``files`` pair.

    Returns the reply on 2xx. Raises the typed :class:`Label309HttpError` on
    any other status, :class:`RequestTimeoutError` when the limit elapses, and
    the ``httpx`` error as it is when the exchange breaks. An idempotency key
    that cannot travel in a header raises ``ValueError`` before anything is
    sent.
    """
    assert_idempotency_key(idempotency_key)
    limit_ms = timeout_ms if timeout_ms is not None else config.timeouts.request_ms
    body = (
        json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        if json_body is not None
        else content
    )
    # The client keeps the time itself rather than leaning on the HTTP
    # client's own timeouts, so the limit covers the whole exchange (sending,
    # waiting and reading the body) and holds for any client the caller
    # supplies.
    limit = asyncio.timeout(limit_ms / 1000)
    url = f"{config.base_url}{path}"
    try:
        async with limit:
            response = await config.http_client_for(url).request(
                method,
                url,
                params=params or None,
                content=body,
                data=form,
                files=files,
                headers=_headers(
                    config,
                    multipart=files is not None,
                    extra=headers,
                    idempotency_key=idempotency_key,
                ),
                timeout=_NO_CLIENT_LIMITS,
            )
    except TimeoutError as error:
        if not limit.expired():
            raise
        raise RequestTimeoutError(endpoint=path, timeout_seconds=limit_ms / 1000) from error
    if not response.is_success:
        raise http_error_from(response)
    return GatewayReply(status=response.status_code, endpoint=path, body=_parse_json_body(response))


def open_stream(
    config: ResolvedConfig,
    path: str,
    headers: Mapping[str, str],
) -> AbstractAsyncContextManager[httpx.Response]:
    """Open the response of a long-lived stream and hand it back unread.

    No time limit applies here: a stream has no natural end, so its reader
    decides when silence means a dead connection.
    """
    merged = dict(headers)
    if config.api_key is not None:
        merged["authorization"] = f"Bearer {config.api_key}"
    url = f"{config.base_url}{path}"
    return config.http_client_for(url).stream("GET", url, headers=merged, timeout=_NO_CLIENT_LIMITS)


# ---------------------------------------------------------------------------
# Repeating a call
# ---------------------------------------------------------------------------

#: Retries a repeatable call is given when the caller names no other count.
DEFAULT_MAX_RETRIES = 4

# Pause before each retry, in order. A count above the ladder's length keeps
# using its last step.
_RETRY_WAITS_SECONDS = (0.25, 0.5, 1.0, 2.0)

# How far the chain of causes behind a failed exchange is followed when
# looking for the reason.
_CAUSE_CHAIN_DEPTH = 8

#: An awaitable pause of the given number of seconds.
Pause = Callable[[float], Awaitable[None]]

# The pause between retries; module-level so tests can replace it.
_sleep: Pause = asyncio.sleep


async def sleep(seconds: float) -> None:
    """Pause for ``seconds``; every retry and poll wait of the client goes
    through here."""
    await _sleep(seconds)


def is_unrecoverable_exchange_failure(error: BaseException) -> bool:
    """Whether a failed exchange is one that repeating cannot fix: a rejected
    TLS certificate, or a URL or header the client itself cannot send. Asking
    again would only delay the report."""
    if isinstance(error, (httpx.UnsupportedProtocol, httpx.LocalProtocolError)):
        return True
    current: BaseException | None = error
    for _ in range(_CAUSE_CHAIN_DEPTH):
        if current is None:
            return False
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        current = current.__cause__ or current.__context__
    return False


def is_transient(error: BaseException) -> bool:
    """Whether a failure is worth repeating the same request for: the exchange
    broke or ran out of time, the gateway answered 408, 429 or 5xx, or a
    storage backend reported itself momentarily unavailable for every refused
    file. Everything else is a verdict, and asking again would only repeat it.
    """
    if isinstance(error, RequestTimeoutError):
        return True
    if isinstance(error, Label309HttpError):
        return error.http_status in (408, 429) or error.http_status >= 500
    if isinstance(error, PartialUploadError):
        return len(error.failed) > 0 and all(
            entry["error"]["code"] == "service-unavailable" for entry in error.failed
        )
    if isinstance(error, httpx.TransportError):
        return not is_unrecoverable_exchange_failure(error)
    return False


def retry_wait_seconds(retry: int, error: BaseException) -> float:
    """The pause before retry number ``retry`` (0-based) of a call that failed
    with ``error``."""
    step = _RETRY_WAITS_SECONDS[min(retry, len(_RETRY_WAITS_SECONDS) - 1)]
    # A gateway that says when to come back is never asked sooner.
    asked = error.retry_after_seconds if isinstance(error, Label309HttpError) else None
    return step if asked is None else max(step, float(asked))


async def with_retries(
    attempt: Callable[[], Awaitable[_T]],
    *,
    max_retries: int,
    pause: Pause = sleep,
) -> _T:
    """Run ``attempt``, repeating it after a transient failure up to
    ``max_retries`` times. The failure of the last attempt, or the first
    definitive one, is raised unchanged. Only calls the gateway treats as
    repeatable belong here."""
    retry = 0
    while True:
        try:
            return await attempt()
        except Exception as error:
            if retry >= max_retries or not is_transient(error):
                raise
            wait = retry_wait_seconds(retry, error)
        await pause(wait)
        retry += 1


__all__ = [
    "DEFAULT_MAX_RETRIES",
    "MAX_RETRY_AFTER_SECONDS",
    "ClientTimeouts",
    "FilePart",
    "GatewayReply",
    "Pause",
    "ResolvedConfig",
    "chunk_put_timeout_ms",
    "complete_timeout_ms",
    "direct_http_client",
    "http_error_from",
    "is_transient",
    "is_unrecoverable_exchange_failure",
    "open_stream",
    "parse_retry_after",
    "request",
    "retry_wait_seconds",
    "single_shot_timeout_ms",
    "sleep",
    "with_retries",
]

"""The transport: one HTTP request, one answer, its body as a stream.

A transport never follows a redirect, never retries, and never decides how
much of a body is read: it reports the status, the Location and Content-Range
headers, and hands out the body piece by piece. The recording egress reads the
stream, counts it, stops it at the byte ceiling and ends a call that takes too
long by cancelling it. A caller that supplies its own transport
(``fetch_outbound`` on the verifier inputs) implements this same contract.

Every request asks for the content as it is (``accept-encoding: identity``):
a range counts bytes of the content, and a compressed answer can grow a
thousandfold when it is decoded. An answer that is compressed all the same is
decoded in pieces of bounded size when it carries one layer of ``gzip`` or
``deflate``, and is refused otherwise.
"""

from __future__ import annotations

import re
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Literal

import httpx

# The helper of the HTTP client that tells an address of this machine, so that
# both parts of the package keep such a request away from a proxy by one rule.
from cardanowall.client.transport import _names_this_machine, direct_http_client
from cardanowall.poe_standard.quote import quote_for_message

from .errors import OutboundFailedError

#: What a call is for: an explorer, an Arweave gateway, an IPFS gateway.
HttpPurpose = Literal["cardano", "arweave", "ipfs"]
HttpMethod = Literal["GET", "POST"]


@dataclass(frozen=True, kw_only=True)
class FetchOutboundOptions:
    method: HttpMethod
    purpose: HttpPurpose
    headers: Mapping[str, str] | None = None
    body: str | None = None


@dataclass(frozen=True, kw_only=True)
class FetchOutboundResult:
    status: int
    #: The body, after any content decoding, in the order it arrives. A stream
    #: is read at most once, and its ``aclose()`` is awaited when the rest is
    #: not wanted. A transport that already holds the whole body may hand it
    #: out as one ``bytes``.
    body: AsyncIterator[bytes] | bytes
    #: The Location header of the answer, when it carries one.
    location: str | None = None
    #: The Content-Range header of the answer, when it carries one.
    content_range: str | None = None
    #: The size the answer announces for its body, when it announces one and
    #: the body is not compressed on the way. A body that announces more
    #: than the call accepts is not read.
    content_length: int | None = None


#: One request. The call is cancelled when it must end: the caller gave up or
#: a limit was reached. A transport then stops and closes the connection.
FetchOutbound = Callable[[str, FetchOutboundOptions], Awaitable[FetchOutboundResult]]

_ANNOUNCED_LENGTH = re.compile(r"[0-9]{1,15}", re.ASCII)

# The egress keeps the time of every call, so the client keeps none.
_NO_CLIENT_LIMITS = httpx.Timeout(None)


def _failure_of(
    error: httpx.HTTPError | httpx.InvalidURL | httpx.StreamError | UnicodeError,
) -> Exception:
    """What a failed request or a failed read is reported as: no connection,
    or a body that broke off."""
    text = str(error)
    name = type(error).__name__
    return OutboundFailedError(f"{name}: {text}" if text != "" else name)


ContentCoding = Literal["gzip", "deflate"]

# The most a compressed answer is decoded into at once: the reader counts a
# piece when it has it, so a larger one would be held before it is counted.
_DECODED_PIECE_BYTES = 64 * 1024


def _content_coding(headers: httpx.Headers) -> ContentCoding | OutboundFailedError | None:
    """The one coding the body of an answer is in, ``None`` for a body that is
    sent as it is. A body in any other coding, or in several, is not read: the
    error says so."""
    stated = headers.get("content-encoding")
    if stated is None:
        return None
    codings = [
        coding
        for coding in (part.strip().lower() for part in stated.split(","))
        if coding not in ("", "identity")
    ]
    if len(codings) == 0:
        return None
    if codings == ["gzip"] or codings == ["x-gzip"]:
        return "gzip"
    if codings == ["deflate"]:
        return "deflate"
    return OutboundFailedError(
        f"the answer is in a content encoding that is not read: {quote_for_message(stated)}"
    )


def _decoder_of(coding: ContentCoding, start: bytes) -> zlib._Decompress:
    if coding == "gzip":
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    # "deflate" is the zlib format, and some servers send the bare stream
    # inside it: the two bytes of a zlib header tell which one this is.
    wrapped = len(start) >= 2 and start[0] & 0x0F == 8 and ((start[0] << 8) | start[1]) % 31 == 0
    return zlib.decompressobj(zlib.MAX_WBITS if wrapped else -zlib.MAX_WBITS)


async def _close_stream(stream: AsyncIterator[bytes]) -> None:
    # A stream that is a generator would otherwise be closed by the
    # interpreter at some later time, in a task of its own.
    closer = getattr(stream, "aclose", None)
    if closer is not None:
        await closer()


async def _decoded(raw: AsyncIterator[bytes], coding: ContentCoding) -> AsyncIterator[bytes]:
    """The content of a compressed body, in pieces of bounded size. Nothing is
    decoded before the piece ahead of it was taken."""
    decoder: zlib._Decompress | None = None
    start = b""
    try:
        async for chunk in raw:
            if decoder is None:
                start += chunk
                if len(start) < 2:
                    continue
                decoder, chunk = _decoder_of(coding, start), start
            if decoder.eof:
                if len(chunk) > 0:
                    raise OutboundFailedError("bytes follow the end of the compressed body")
                continue
            while True:
                try:
                    piece = decoder.decompress(chunk, _DECODED_PIECE_BYTES)
                except zlib.error as error:
                    raise OutboundFailedError(f"the compressed body is damaged: {error}") from error
                chunk = decoder.unconsumed_tail
                if len(piece) > 0:
                    yield piece
                if decoder.eof:
                    if len(decoder.unused_data) > 0:
                        raise OutboundFailedError("bytes follow the end of the compressed body")
                    break
                # A full piece may leave content behind that needs no more
                # input: it is asked for before the next chunk is read.
                if len(piece) < _DECODED_PIECE_BYTES and len(chunk) == 0:
                    break
        # An answer without a body (a redirect, an empty file) holds no
        # compressed stream at all.
        if (decoder is None and len(start) > 0) or (decoder is not None and not decoder.eof):
            raise OutboundFailedError("the compressed body broke off before its end")
    finally:
        await _close_stream(raw)


async def _unreadable(raw: AsyncIterator[bytes], why: OutboundFailedError) -> AsyncIterator[bytes]:
    """A body that fails when it is read. Whoever needs only the status or
    the ``Location`` of the answer does not read it."""
    try:
        raise why
        yield b""
    finally:
        await _close_stream(raw)


class _ResponseBody:
    """The body of a response as the stream the contract asks for. Closing it
    closes the connection, whether or not a piece was read."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        response: httpx.Response,
        coding: ContentCoding | OutboundFailedError | None,
    ) -> None:
        self._client = client
        self._response = response
        raw = response.aiter_raw()
        if coding is None:
            self._pieces = raw
        elif isinstance(coding, OutboundFailedError):
            self._pieces = _unreadable(raw, coding)
        else:
            self._pieces = _decoded(raw, coding)

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        # A body that ended or failed has nothing more to give, and nobody is
        # left to close it.
        try:
            return await self._pieces.__anext__()
        except (StopAsyncIteration, OutboundFailedError):
            await self.aclose()
            raise
        except (httpx.HTTPError, httpx.StreamError) as error:
            await self.aclose()
            raise _failure_of(error) from error

    async def aclose(self) -> None:
        try:
            await _close_stream(self._pieces)
        finally:
            try:
                await self._response.aclose()
            finally:
                await self._client.aclose()


def _announced_length(headers: httpx.Headers) -> int | None:
    announced = headers.get("content-length")
    if announced is None or _ANNOUNCED_LENGTH.fullmatch(announced) is None:
        return None
    return int(announced)


def _request_headers(options: FetchOutboundOptions) -> dict[str, str]:
    headers = {
        name: value
        for name, value in (options.headers or {}).items()
        if name.lower() != "accept-encoding"
    }
    headers["accept-encoding"] = "identity"
    return headers


async def default_fetch_outbound(url: str, opts: FetchOutboundOptions) -> FetchOutboundResult:
    """The default transport, on ``httpx``."""
    # A request to this machine is contacted directly: a proxy named by the
    # environment would see it, and nothing of it is meant to leave.
    client = (
        direct_http_client()
        if _names_this_machine(url)
        else httpx.AsyncClient(follow_redirects=False)
    )
    response: httpx.Response | None = None
    try:
        response = await client.send(
            client.build_request(
                opts.method,
                url,
                headers=_request_headers(opts),
                content=opts.body.encode("utf-8") if opts.body is not None else None,
                timeout=_NO_CLIENT_LIMITS,
            ),
            stream=True,
            follow_redirects=False,
        )
    except (httpx.HTTPError, httpx.InvalidURL, UnicodeError) as error:
        # The client reads the ``Location`` of a redirect it does not follow,
        # and fails with a UnicodeError when the host in it is no host name.
        raise _failure_of(error) from error
    finally:
        if response is None:
            await client.aclose()
    coding = _content_coding(response.headers)
    return FetchOutboundResult(
        status=response.status_code,
        location=response.headers.get("location"),
        content_range=response.headers.get("content-range"),
        # The length a compressed answer announces is that of the compressed
        # bytes, which is not what the body hands out.
        content_length=_announced_length(response.headers) if coding is None else None,
        body=_ResponseBody(client, response, coding),
    )


__all__ = [
    "FetchOutbound",
    "FetchOutboundOptions",
    "FetchOutboundResult",
    "HttpMethod",
    "HttpPurpose",
    "default_fetch_outbound",
]

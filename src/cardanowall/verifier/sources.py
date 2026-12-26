"""The sources of a claim: the places its bytes may be fetched from.

The URIs of a claim are alternative sources for the same bytes. Planning
turns them into requests: each address once, at every gateway of its scheme
in the order of the chain, and sets aside the URIs this deployment does not
fetch. Nothing here judges bytes or reports anything: the plan, the one
request and the pass over denied gateways below are the parts every reader of
content is built from.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Final, Literal, TypeVar
from urllib.parse import quote

from cardanowall.fetch.deny_hosts import denied_host_of
from cardanowall.fetch.egress import BodyProgress, Egress, EgressAnswer, EgressRequest
from cardanowall.fetch.errors import DenyHostError
from cardanowall.poe_standard import parse_cid

from .cid import ContentAddress, content_address_of
from .ipfs_path import ipfs_request_path

_T = TypeVar("_T")


@dataclass(frozen=True)
class Gateways:
    #: Base addresses of Arweave gateways, without a trailing slash, in the
    #: order they are asked.
    arweave: tuple[str, ...]
    #: Base addresses of IPFS gateways, likewise. None means ``ipfs://`` is
    #: not fetched.
    ipfs: tuple[str, ...]


@dataclass(frozen=True)
class SourceRequest:
    gateway: str
    url: str


@dataclass(frozen=True)
class Source:
    """One address of a claim, and where to ask for it."""

    #: The position of the URI in the claim's list.
    uri_index: int
    uri: str
    purpose: Literal["arweave", "ipfs"]
    #: One request per gateway, in the order of the chain.
    requests: tuple[SourceRequest, ...]
    #: The digest the address itself names over the bytes, when it names one:
    #: fetched bytes that have it are provably the ones the URI points to.
    address: ContentAddress | None


@dataclass(frozen=True)
class DeclinedUri:
    """A URI this deployment does not fetch, and why."""

    uri_index: int
    uri: str
    why: str


@dataclass(frozen=True)
class SourcePlan:
    sources: tuple[Source, ...]
    declined: tuple[DeclinedUri, ...]


_SCHEME: Final = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://", re.ASCII)
_ARWEAVE_TXID: Final = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
# What stays as it is when a CID becomes a path segment.
_UNESCAPED_IN_SEGMENT: Final = "-_.!~*'()"


def _ipfs_source(
    uri_index: int, uri: str, rest: str, gateways: Gateways, seen: set[tuple[str, ...]]
) -> Source | str | None:
    """The source of an ``ipfs://`` URI, why it is declined, or ``None`` for
    an address the plan already has."""
    cid, slash, tail = rest.partition("/")
    path = slash + tail
    if parse_cid(cid) is None:
        return "it names no CID a record may carry"
    if ("ipfs", cid, path) in seen:
        return None
    seen.add(("ipfs", cid, path))
    if len(gateways.ipfs) == 0:
        return "no IPFS gateway is configured"
    request_path = ipfs_request_path(path)
    if request_path is None:
        return "a gateway could read its path as a place outside the content the CID names"
    segment = quote(cid, safe=_UNESCAPED_IN_SEGMENT)
    return Source(
        uri_index=uri_index,
        uri=uri,
        purpose="ipfs",
        requests=tuple(
            SourceRequest(gateway, f"{gateway}/ipfs/{segment}{request_path}")
            for gateway in gateways.ipfs
        ),
        address=content_address_of(cid, path),
    )


def plan_sources(uris: Sequence[str], gateways: Gateways) -> SourcePlan:
    """The sources of a claim, each address once: a later URI that names the
    same scheme, address and path as an earlier one is left out. Only the
    scheme is folded to lower case; the rest of a URI is a case-sensitive
    content address."""
    sources: list[Source] = []
    declined: list[DeclinedUri] = []
    seen: set[tuple[str, ...]] = set()
    for uri_index, uri in enumerate(uris):
        match = _SCHEME.match(uri)
        scheme = match[1].lower() if match is not None else None
        rest = uri[match.end() :] if match is not None else ""
        planned: Source | str | None
        if scheme == "ar" and _ARWEAVE_TXID.fullmatch(rest) is not None:
            if ("ar", rest) in seen:
                continue
            seen.add(("ar", rest))
            planned = Source(
                uri_index=uri_index,
                uri=uri,
                purpose="arweave",
                requests=tuple(
                    SourceRequest(gateway, f"{gateway}/{rest}") for gateway in gateways.arweave
                ),
                address=None,
            )
        elif scheme == "ipfs":
            planned = _ipfs_source(uri_index, uri, rest, gateways, seen)
        else:
            planned = "it is not an ar:// or ipfs:// content address"
        if isinstance(planned, Source):
            sources.append(planned)
        elif planned is not None:
            declined.append(DeclinedUri(uri_index, uri, planned))
    return SourcePlan(tuple(sources), tuple(declined))


@dataclass(frozen=True, kw_only=True)
class SourceProgress:
    """How far the body of one request of a source has been read."""

    #: The bytes of this answer so far.
    received: int
    #: The gateway that is being read.
    gateway: str
    #: The size the answer announced, when it announced one.
    total: int | None = None


def ask_source(
    egress: Egress,
    source: Source,
    request: SourceRequest,
    read: Callable[[EgressAnswer], Awaitable[_T]],
    *,
    from_: int | None = None,
    max_bytes: int | None = None,
    on_progress: Callable[[SourceProgress], None] | None = None,
) -> Awaitable[_T]:
    """One request of a source, through the egress of the run: its deny list,
    its redirects, its limits and its audit rows apply. ``read`` receives the
    answer and its result is the result of the call.

    ``from_`` asks for the bytes from that offset on, ``max_bytes`` sets a
    lower byte ceiling than ``limits.max_fetch_bytes`` for this request, and
    ``on_progress`` hears of every piece of the body the reader takes; when
    it raises, the call fails with what it raised."""
    on_piece: Callable[[BodyProgress], None] | None = None
    if on_progress is not None:
        heard = on_progress

        def on_piece(piece: BodyProgress) -> None:
            heard(
                SourceProgress(received=piece.received, total=piece.total, gateway=request.gateway)
            )

    return egress(
        request.url,
        EgressRequest(
            method="GET",
            purpose=source.purpose,
            range_from=from_,
            max_bytes=max_bytes,
            on_piece=on_piece,
        ),
        read,
    )


@dataclass(frozen=True)
class DeniedRequest:
    """A request of a plan whose gateway is on the deny list."""

    source: Source
    request: SourceRequest
    #: The denied host, in its canonical spelling.
    host: str


async def _unread(_answer: EgressAnswer) -> None:
    return None


async def refuse_denied_requests(
    egress: Egress, sources: Sequence[Source], deny_hosts: Sequence[str]
) -> list[DeniedRequest]:
    """The requests of a plan that would go to a host on the deny list. Each
    is handed to the egress, which refuses it before anything is sent and
    writes its audit row, so a run shows what it was set up to ask and did
    not."""
    denied: list[DeniedRequest] = []
    for source in sources:
        for request in source.requests:
            if denied_host_of(request.url, deny_hosts) is None:
                continue
            try:
                await ask_source(egress, source, request, _unread)
            except DenyHostError as refused:
                denied.append(DeniedRequest(source, request, refused.host))
    return denied


__all__ = [
    "DeclinedUri",
    "DeniedRequest",
    "Gateways",
    "Source",
    "SourcePlan",
    "SourceProgress",
    "SourceRequest",
    "ask_source",
    "plan_sources",
    "refuse_denied_requests",
]

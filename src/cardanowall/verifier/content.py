"""Obtaining the bytes of a claim: the one walk behind item content, Merkle
leaves lists and sealed ciphertext.

The URIs of a claim are alternative sources for the same bytes. Each is asked
at the gateways of its scheme, and every copy that arrives is handed to the
claim's own judge. What a copy that fails the judge means depends on whose
bytes it is:

* attributable bytes (supplied by the caller, or fetched for a content
  address they were verified against) are the record's own: the record is
  condemned;
* any other fetched bytes say something about the gateway only: a warning,
  and the walk goes on.

The outcome must not depend on the order the record lists its URIs in, nor on
the order of the gateways. So nothing a single source does ends the walk
early except evidence about the record itself: a denied gateway is reported
wherever it stands, and after the claim is satisfied the walk still visits
the sources whose bytes can be attributed, because one of them could condemn
the record.

Two sources are passed over for reasons of this deployment alone: a fetch cut
at the byte ceiling, and a URI the deployment declines. What they are worth
is known only at the end. While the claim is open (nothing arrived, or
nothing that could be judged), each is the reason a source that might have
settled it was not used: an error about the run. Once the claim is settled
they changed nothing, and an error would contradict a claim that was checked:
the cut fetch is one more failed attempt, the declined URI is not mentioned.

A limit of the whole run ends the walk and every later one, wherever it is
reached: in a request, or while a copy is judged.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Generic, Literal, TypeVar

from cardanowall.fetch.deny_hosts import denied_host_of
from cardanowall.fetch.egress import Egress, EgressAnswer, pass_pending_cancel
from cardanowall.fetch.errors import BodyTooLargeError, RunLimitError
from cardanowall.poe_standard import ErrorCode
from cardanowall.poe_standard.quote import quote_for_message

from .digests import Taking
from .issues import IssuePath, IssueSink
from .sources import (
    Gateways,
    Source,
    SourceProgress,
    ask_source,
    plan_sources,
    refuse_denied_requests,
)
from .types import OnProgress, VerifyProgress

_T = TypeVar("_T")
_A = TypeVar("_A")
_F = TypeVar("_F")


@dataclass
class ClaimContext:
    """What the claims of one run share."""

    egress: Egress
    arweave_gateways: tuple[str, ...]
    ipfs_gateways: tuple[str, ...]
    deny_hosts: tuple[str, ...]
    #: Whether bytes that were not supplied may be fetched.
    fetch_content: bool
    #: Hears of every piece of a content body the run reads.
    on_progress: OnProgress | None
    issues: IssueSink
    #: Set when a limit of the whole run was reached: what it says goes into
    #: every later claim.
    run_limit: str | None = None


@dataclass(frozen=True)
class Claim:
    """A claim of the record that is about bytes: ``items[index]`` or
    ``merkle[index]``."""

    kind: Literal["items", "merkle"]
    index: int


# -- what a claim makes of one copy of its bytes ------------------------------------


@dataclass(frozen=True)
class Accept(Generic[_A]):
    """The copy satisfies the claim."""

    value: _A


@dataclass(frozen=True)
class Reject:
    """The copy does not satisfy the claim. ``unsure`` marks a failure that a
    wrong credential of the caller explains as well as wrong bytes do: it
    counts against the bytes only once another copy proved the credential
    right."""

    code: ErrorCode
    message: str
    unsure: bool = False


@dataclass(frozen=True)
class Final(Generic[_F]):
    """A finding that no other copy of the bytes could change. It is a
    judgement of one copy and the outcome of the claim alike."""

    value: _F


Judgement = Accept[_A] | Reject | Final[_F]


# -- how the walk of a claim ended --------------------------------------------------


@dataclass(frozen=True)
class Accepted(Generic[_A]):
    value: _A


@dataclass(frozen=True)
class Condemned:
    """Attributable bytes failed the claim. ``accepted`` tells whether
    another source satisfied it."""

    code: ErrorCode
    message: str
    accepted: bool


@dataclass(frozen=True)
class Undecided:
    """Bytes arrived and failed in a way the caller's credential may explain."""

    code: ErrorCode
    message: str


@dataclass(frozen=True)
class Unavailable:
    """No copy settled the claim. ``limit`` says which limit of the whole run
    is the reason, when one is."""

    limit: str | None


@dataclass(frozen=True)
class NotAttempted:
    """Nothing was supplied and nothing was to be fetched."""


ClaimOutcome = Accepted[_A] | Condemned | Final[_F] | Undecided | Unavailable | NotAttempted


@dataclass(frozen=True)
class _Copy(Generic[_T]):
    taken: _T


@dataclass(frozen=True)
class _Unsure:
    source: Source
    code: ErrorCode
    message: str
    bound: bool


def failure_text(error: Exception) -> str:
    """What an error says, for a message. An error that says nothing is
    named by its kind."""
    return str(error) or type(error).__name__


async def walk_claim(
    *,
    ctx: ClaimContext,
    claim: Claim,
    uris: Sequence[str],
    supplied: bytes | None,
    what: str,
    taking: Taking[_T],
    judge: Callable[[_T], Awaitable[Judgement[_A, _F]]],
) -> ClaimOutcome[_A, _F]:
    """Obtain the bytes of one claim and have them judged.

    ``supplied`` are bytes the caller supplied for this claim: they are used
    instead of the URIs. ``what`` names the bytes in messages: "content",
    "leaves list", "ciphertext". ``taking`` says what is kept of a copy while
    it arrives; ``judge`` then decides on what was kept. Supplied bytes are
    taken the same way as fetched ones.

    What the walk itself reports about a single source goes to the path of
    that URI inside the claim (``("items", i, "uris", j)``). The end state is
    returned for the caller to report.
    """
    # The caller may have given up while an earlier claim was judged.
    await pass_pending_cancel()

    # A judge that works for its answer may find the time of the run up. That
    # is the limit of the run like any other: None, and the walk is over.
    async def judged(taken: _T) -> Judgement[_A, _F] | None:
        try:
            return await judge(taken)
        except RunLimitError as limit:
            ctx.run_limit = str(limit)
            return None

    if supplied is not None:
        judgement = await judged(await taking.take_held(supplied))
        if judgement is None:
            return Unavailable(ctx.run_limit)
        if isinstance(judgement, Accept):
            return Accepted(judgement.value)
        if isinstance(judgement, Final):
            return judgement
        if judgement.unsure:
            return Undecided(judgement.code, judgement.message)
        return Condemned(judgement.code, judgement.message, accepted=False)

    if not ctx.fetch_content:
        return NotAttempted()

    plan = plan_sources(uris, Gateways(arweave=ctx.arweave_gateways, ipfs=ctx.ipfs_gateways))

    def uri_path(uri_index: int) -> IssuePath:
        return (claim.kind, claim.index, "uris", uri_index)

    # A progress callback that raises ends the run with what it raised. The
    # call it interrupted fails with the same error, which must not be taken
    # for a failure of the source.
    progress_failed = False
    follow: Callable[[SourceProgress], None] | None = None
    if ctx.on_progress is not None:
        on_progress = ctx.on_progress

        def follow(progress: SourceProgress) -> None:
            nonlocal progress_failed
            try:
                on_progress(
                    VerifyProgress(
                        claim=claim.kind,
                        index=claim.index,
                        received=progress.received,
                        total=progress.total,
                        gateway=progress.gateway,
                    )
                )
            except Exception:
                progress_failed = True
                raise

    # A gateway on the deny list is reported for every source that would use
    # it, whether or not the walk gets that far.
    for denied in await refuse_denied_requests(ctx.egress, plan.sources, ctx.deny_hosts):
        ctx.issues.add(
            "SERVICE_INDEPENDENCE_VIOLATION",
            uri_path(denied.source.uri_index),
            f"the {what} of {quote_for_message(denied.source.uri)} would be fetched from "
            f"{denied.host}, which is on the deny list",
        )

    # Fetches that were cut at the byte ceiling, reported when the walk is over.
    cut: list[tuple[int, str]] = []

    def blames_provider(source: Source, code: ErrorCode) -> None:
        ctx.issues.add(
            "URI_PROVIDER_INTEGRITY_MISMATCH",
            uri_path(source.uri_index),
            f"the {what} served for {quote_for_message(source.uri)} fails the record ({code}) "
            "and cannot be shown to be what the address names: this speaks against the "
            "gateway, not the record",
        )

    # Only an answer of 200 has a body that could be the bytes.
    async def read(answer: EgressAnswer) -> _Copy[_T] | int:
        if answer.status != 200:
            return answer.status
        return _Copy(await taking.take(answer.body))

    async def visit() -> ClaimOutcome[_A, _F]:
        accepted: Accepted[_A] | None = None
        unsure: list[_Unsure] = []
        for source in plan.sources:
            if ctx.run_limit is not None:
                break
            # Once the claim is satisfied, only bytes that can be attributed
            # to their address are still of interest.
            if accepted is not None and source.address is None:
                continue
            for request in source.requests:
                if ctx.run_limit is not None:
                    break
                if denied_host_of(request.url, ctx.deny_hosts) is not None:
                    continue
                fetch = f"the fetch of {quote_for_message(source.uri)} from {request.gateway}"
                try:
                    copy = await ask_source(ctx.egress, source, request, read, on_progress=follow)
                except RunLimitError as limit:
                    ctx.run_limit = str(limit)
                    break
                except BodyTooLargeError as too_large:
                    cut.append(
                        (
                            source.uri_index,
                            f"{fetch} was aborted at the {too_large.limit_bytes}-byte ceiling "
                            "(limits.max_fetch_bytes)",
                        )
                    )
                    continue
                except Exception as error:
                    # A callback of the caller failed: the run has no outcome.
                    if progress_failed:
                        raise
                    ctx.issues.add(
                        "URI_FETCH_FAILED",
                        uri_path(source.uri_index),
                        f"{fetch} failed: {quote_for_message(failure_text(error))}",
                    )
                    continue
                if isinstance(copy, int):
                    ctx.issues.add(
                        "URI_FETCH_FAILED",
                        uri_path(source.uri_index),
                        f"{fetch} answered HTTP {copy}",
                    )
                    continue
                judgement = await judged(copy.taken)
                if judgement is None:
                    break
                if isinstance(judgement, Final):
                    return judgement
                bound = source.address is not None and await taking.is_at(
                    copy.taken, source.address
                )
                if isinstance(judgement, Accept):
                    if accepted is None:
                        accepted = Accepted(judgement.value)
                    # The claim is satisfied. Whether the address contradicts
                    # it is settled too, unless this gateway served the right
                    # content for an address that names other bytes: the next
                    # one may serve those.
                    if source.address is None or bound:
                        break
                    continue
                # A copy that fails the claim: its address decides whose
                # fault it is.
                if judgement.unsure:
                    unsure.append(_Unsure(source, judgement.code, judgement.message, bound))
                    # Bound bytes are the same at every gateway.
                    if bound:
                        break
                    continue
                if bound:
                    return Condemned(judgement.code, judgement.message, accepted is not None)
                blames_provider(source, judgement.code)

        if accepted is not None:
            # The credential is proven right, so a copy it could not open is
            # wrong bytes: the record's own when they are bound to their
            # address.
            provable = next((failure for failure in unsure if failure.bound), None)
            if provable is not None:
                return Condemned(provable.code, provable.message, accepted=True)
            for failure in unsure:
                blames_provider(failure.source, failure.code)
            return accepted
        if unsure:
            return Undecided(unsure[0].code, unsure[0].message)
        return Unavailable(ctx.run_limit)

    outcome = await visit()
    still_open = isinstance(outcome, (Unavailable, Undecided))
    for uri_index, message in cut:
        ctx.issues.add(
            "CONTENT_FETCH_LIMIT_EXCEEDED" if still_open else "URI_FETCH_FAILED",
            uri_path(uri_index),
            message,
        )
    if still_open:
        for declined in plan.declined:
            ctx.issues.add(
                "URI_TARGET_FORBIDDEN",
                uri_path(declined.uri_index),
                f"{quote_for_message(declined.uri)} is not fetched: {declined.why}",
            )
    return outcome


def limit_message(what: str, limit: str) -> str:
    """The message of a claim that a limit left unchecked."""
    return f"the {what} was not obtained: {limit}"


__all__ = [
    "Accept",
    "Accepted",
    "Claim",
    "ClaimContext",
    "ClaimOutcome",
    "Condemned",
    "Final",
    "Judgement",
    "NotAttempted",
    "Reject",
    "Unavailable",
    "Undecided",
    "failure_text",
    "limit_message",
    "walk_claim",
]

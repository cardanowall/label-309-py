"""Resolving a transaction: an ordered chain of explorers (Koios-compatible
endpoints, then Blockfrost when a project id is given), with the bytes of
every answer bound to the requested hash before anything is read out of them.

The raw transaction is fetched, never an explorer's JSON rendering of its
metadata: a rendering loses the exact bytes a signature was made over.

What the binding establishes is certain: these bytes are the transaction.
What it cannot establish is stated by the explorer: that the transaction is
in a block, at which height, slot and time. Those chain facts are checked for
shape and against the transaction itself, and ``min_explorers`` lets a caller
require that several explorers agree on them.

When nobody serves, the outcome follows the strongest evidence seen:

* TX_INTEGRITY_MISMATCH: an explorer served bytes of another transaction;
* TX_NOT_FOUND: an explorer answered that it knows no such transaction;
* PROVIDER_UNAVAILABLE: no explorer gave a usable answer.

One explorer's "not found" is not the chain's, so the others are still asked.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal
from urllib.parse import quote

from cardanowall.fetch.body import collect_body
from cardanowall.fetch.deny_hosts import denied_host_of
from cardanowall.fetch.egress import (
    Egress,
    EgressAnswer,
    EgressRequest,
    HttpCallRecord,
    wrap_fetch_outbound,
)
from cardanowall.fetch.errors import (
    BodyTooLargeError,
    DenyHostError,
    OutboundTimeoutError,
    RunLimitError,
)
from cardanowall.fetch.limits import EXPLORER_ANSWER_MAX_BYTES, VerifyLimits
from cardanowall.fetch.transport import FetchOutbound, HttpMethod, default_fetch_outbound
from cardanowall.poe_standard.quote import quote_for_message

from .cancel import until_cancelled
from .cbor_walker import TxComponents
from .content import failure_text
from .input import (
    MAX_BLOCK_TIME,
    MAX_SAFE_INTEGER,
    Explorer,
    ExplorerSettings,
    check_callback,
    check_deny_hosts,
    check_explorers,
    check_limits,
    check_tx_hash,
)
from .tx_binding import UnboundTransaction, bind_transaction
from .tx_body import (
    is_on_network,
    network_of_tx_body,
    other_network_message,
    slot_is_within_validity_interval,
)
from .types import CardanoNetwork, ExplorerChainFacts


@dataclass(frozen=True, kw_only=True)
class ResolvedTx:
    #: Lower case.
    tx_hash: str
    #: The network the run asked about. A transaction whose own body names
    #: another one is not resolved; a body that names none does not confirm
    #: it.
    network: CardanoNetwork
    #: The raw transaction, bound to ``tx_hash``.
    tx_cbor: bytes
    components: TxComponents
    #: Depth in blocks, the smallest that the explorers which agree state:
    #: depth 1 is the tip block.
    confirmation_depth: int
    #: POSIX seconds UTC.
    block_time: int
    block_slot: int
    #: Every explorer that served the chain facts, in the order asked. One
    #: whose block differs from ``block_time`` and ``block_slot`` was
    #: outvoted.
    sources: tuple[ExplorerChainFacts, ...]


#: SERVICE_INDEPENDENCE_VIOLATION: an explorer of the run is on the deny list.
ResolveFailureCode = Literal[
    "TX_NOT_FOUND",
    "PROVIDER_UNAVAILABLE",
    "TX_INTEGRITY_MISMATCH",
    "SERVICE_INDEPENDENCE_VIOLATION",
]


@dataclass(frozen=True)
class ResolveFailure:
    code: ResolveFailureCode
    message: str


ResolveOutcome = ResolvedTx | ResolveFailure


async def resolve_cardano_tx(
    *,
    tx_hash: str,
    cardano_network: CardanoNetwork = "mainnet",
    cardano_gateway_chain: Sequence[str] | None = None,
    blockfrost_project_id: str | None = None,
    min_explorers: int | None = None,
    limits: VerifyLimits | None = None,
    deny_hosts: Sequence[str] | None = None,
    fetch_outbound: FetchOutbound | None = None,
    audit_trail: list[HttpCallRecord] | None = None,
) -> ResolveOutcome:
    """Fetch a transaction from the configured explorers, bind its bytes to
    the hash, and read its chain facts.

    The arguments are those of ``VerifyTxInput`` with the same names.
    ``audit_trail`` receives one row per network call, whatever the outcome.
    Raises ``VerifierInputError`` for an argument it cannot work with; every
    other outcome is returned.
    """
    checked_hash = check_tx_hash(tx_hash)
    settings = check_explorers(
        cardano_network=cardano_network,
        cardano_gateway_chain=cardano_gateway_chain,
        blockfrost_project_id=blockfrost_project_id,
        min_explorers=min_explorers,
    )
    denied = check_deny_hosts(deny_hosts)
    egress = wrap_fetch_outbound(
        check_callback("fetch_outbound", fetch_outbound) or default_fetch_outbound,
        audit_trail if audit_trail is not None else [],
        deny_hosts=denied,
        limits=check_limits(limits),
    )
    return await until_cancelled(
        lambda: resolve_through_egress(
            tx_hash=checked_hash, settings=settings, deny_hosts=denied, egress=egress
        )
    )


@dataclass(frozen=True)
class _Served:
    tx_cbor: bytes
    components: TxComponents
    facts: ExplorerChainFacts


@dataclass(frozen=True)
class _NotServed:
    kind: Literal["not_found", "integrity_mismatch", "unusable"]
    detail: str


class _Unusable(Exception):
    """An answer that is not complete and consistent. The explorer is passed
    over."""


async def resolve_through_egress(
    *, tx_hash: str, settings: ExplorerSettings, deny_hosts: Sequence[str], egress: Egress
) -> ResolveOutcome:
    """The resolver on an egress the caller already holds, so that one run
    has one clock and one audit trail. ``deny_hosts`` is the list that egress
    enforces."""
    explorers = settings.explorers
    min_explorers = settings.min_explorers

    # A denied explorer ends the run wherever it stands in the chain: without
    # this pass it would do so only when no earlier explorer served. The call
    # is made so that the egress refuses and records it.
    refusal: str | None = None
    for explorer in explorers:
        if denied_host_of(explorer.url, deny_hosts) is None:
            continue
        try:
            await _first_request(explorer, tx_hash, egress)
        except DenyHostError as refused:
            if refusal is None:
                refusal = str(refused)
    if refusal is not None:
        return ResolveFailure("SERVICE_INDEPENDENCE_VIOLATION", refusal)

    served: list[_Served] = []
    # Those that name the same block as the one that answered last.
    agreeing: list[_Served] = []
    integrity_mismatch: str | None = None
    not_found: str | None = None
    unusable: list[str] = []
    for explorer in explorers:
        attempt: _Served | _NotServed
        try:
            attempt = await _ask_explorer(explorer, tx_hash, settings.cardano_network, egress)
        except RunLimitError as limit:
            # The time of the run is up: no later explorer can answer either.
            return ResolveFailure("PROVIDER_UNAVAILABLE", str(limit))
        except (_Unusable, OutboundTimeoutError, BodyTooLargeError) as known:
            attempt = _NotServed("unusable", f"{explorer.url}: {known}")
        except Exception as error:
            # What a transport of the caller raises is text this verifier did
            # not write.
            attempt = _NotServed(
                "unusable",
                f"{explorer.url}: the request failed: {quote_for_message(failure_text(error))}",
            )
        if isinstance(attempt, _Served):
            served.append(attempt)
            agreeing = [other for other in served if _is_same_block(other.facts, attempt.facts)]
        elif attempt.kind == "integrity_mismatch":
            if integrity_mismatch is None:
                integrity_mismatch = attempt.detail
        elif attempt.kind == "not_found":
            if not_found is None:
                not_found = attempt.detail
        else:
            unusable.append(attempt.detail)
        if len(agreeing) == min_explorers:
            break

    stated = ", ".join(
        f"{one.facts.url} (time {one.facts.block_time}, slot {one.facts.block_slot})"
        for one in served
    )
    if len(served) == 0:
        if integrity_mismatch is not None:
            return ResolveFailure(
                "TX_INTEGRITY_MISMATCH",
                f"no explorer served bytes that are transaction {tx_hash}: {integrity_mismatch}",
            )
        if not_found is not None:
            return ResolveFailure(
                "TX_NOT_FOUND", f"no explorer knows transaction {tx_hash}: {not_found}"
            )
        return ResolveFailure("PROVIDER_UNAVAILABLE", "; ".join(unusable))
    if len(served) < min_explorers:
        silent = [
            detail for detail in (integrity_mismatch, not_found, *unusable) if detail is not None
        ]
        return ResolveFailure(
            "PROVIDER_UNAVAILABLE",
            f"{min_explorers} explorers must serve the transaction, {len(served)} did: "
            f"{stated}; the others: {'; '.join(silent)}",
        )
    if len(agreeing) < min_explorers:
        return ResolveFailure(
            "PROVIDER_UNAVAILABLE",
            f"the explorers disagree on the block of the transaction: {stated}",
        )
    first = agreeing[0]
    return ResolvedTx(
        tx_hash=tx_hash,
        network=settings.cardano_network,
        tx_cbor=first.tx_cbor,
        components=first.components,
        confirmation_depth=min(one.facts.confirmation_depth for one in agreeing),
        block_time=first.facts.block_time,
        block_slot=first.facts.block_slot,
        sources=tuple(one.facts for one in served),
    )


def _is_same_block(a: ExplorerChainFacts, b: ExplorerChainFacts) -> bool:
    return a.block_time == b.block_time and a.block_slot == b.block_slot


# Whether an entry that names its transaction as ``stated`` is about another
# one than ``tx_hash``. An entry that names none is taken as the answer to
# the question.
def _is_about_another(stated: object, tx_hash: str) -> bool:
    return stated is not None and not (isinstance(stated, str) and stated == tx_hash)


@dataclass(frozen=True, kw_only=True)
class _StatedFacts:
    """What an explorer said about the block of the transaction, as it
    said it."""

    block_time: object
    block_slot: object
    block_height: object
    tip_height: object


_JSON_HEADERS: Final[Mapping[str, str]] = {
    "content-type": "application/json",
    "accept": "application/json",
}


@dataclass(frozen=True)
class _ExplorerAnswer:
    status: int
    data: bytes


# One answer of an explorer, in memory. Its size is bounded before anything
# is parsed, and only an answer of 200 has a body this resolver reads.
async def _ask(
    egress: Egress,
    url: str,
    *,
    method: HttpMethod,
    headers: Mapping[str, str],
    body: str | None = None,
) -> _ExplorerAnswer:
    async def read(answer: EgressAnswer) -> _ExplorerAnswer:
        return _ExplorerAnswer(
            answer.status, await collect_body(answer.body) if answer.status == 200 else b""
        )

    return await egress(
        url,
        EgressRequest(
            method=method,
            purpose="cardano",
            headers=headers,
            body=body,
            max_bytes=EXPLORER_ANSWER_MAX_BYTES,
        ),
        read,
    )


def _koios_question(tx_hash: str) -> str:
    return json.dumps({"_tx_hashes": [tx_hash]}, separators=(",", ":"))


def _blockfrost_headers(explorer: Explorer) -> dict[str, str]:
    return {"project_id": explorer.project_id or "", "accept": "application/json"}


async def _first_request(explorer: Explorer, tx_hash: str, egress: Egress) -> _ExplorerAnswer:
    if explorer.provider == "koios":
        return await _ask(
            egress,
            f"{explorer.url}/tx_cbor",
            method="POST",
            headers=_JSON_HEADERS,
            body=_koios_question(tx_hash),
        )
    return await _ask(
        egress,
        f"{explorer.url}/txs/{quote(tx_hash, safe='')}/cbor",
        method="GET",
        headers=_blockfrost_headers(explorer),
    )


async def _ask_explorer(
    explorer: Explorer, tx_hash: str, cardano_network: CardanoNetwork, egress: Egress
) -> _Served | _NotServed:
    def at(detail: str) -> str:
        return f"{explorer.url}: {detail}"

    # 1. The bytes.
    cbor_answer = await _first_request(explorer, tx_hash, egress)
    if explorer.provider == "koios":
        rows = _json_of(cbor_answer, "tx_cbor")
        if not isinstance(rows, list):
            raise _Unusable("tx_cbor did not answer with a list")
        if len(rows) == 0:
            return _NotServed("not_found", at("knows no such transaction"))
        cbor_hex = _object_of(rows[0], "tx_cbor").get("cbor")
    else:
        if cbor_answer.status == 404:
            return _NotServed("not_found", at("knows no such transaction"))
        cbor_hex = _object_of(
            _json_of(cbor_answer, "the transaction bytes"), "the transaction bytes"
        ).get("cbor")
    tx_cbor = _bytes_of_hex(cbor_hex)

    # 2. They are bound to the hash before anything else is asked or read.
    bound = bind_transaction(tx_hash, tx_cbor)
    if isinstance(bound, UnboundTransaction):
        if bound.kind == "unreadable":
            raise _Unusable(bound.message)
        return _NotServed("integrity_mismatch", at(bound.message))
    components = bound.components

    # 3. A transaction of another network is not the one this run looks for.
    body_network = network_of_tx_body(components.tx_body)
    if body_network is not None and not is_on_network(body_network, cardano_network):
        return _NotServed("not_found", at(other_network_message(body_network, cardano_network)))

    # 4. The chain facts. Every request is made before a value is judged. Depth
    # is counted from the two heights: a number of confirmations that an
    # explorer states itself is not read, because explorers do not count it
    # alike.
    stated = (
        await _koios_facts(explorer, tx_hash, egress)
        if explorer.provider == "koios"
        else await _blockfrost_facts(explorer, tx_hash, egress)
    )

    confirmation_depth = (
        _natural_number(stated.tip_height, "the tip height")
        - _natural_number(stated.block_height, "the block height")
        + 1
    )
    if confirmation_depth < 1:
        raise _Unusable("the tip is reported below the block of the transaction")
    block_time = _natural_number(stated.block_time, "the block time")
    if block_time > MAX_BLOCK_TIME:
        raise _Unusable("the block time is past the year 9999")
    block_slot = _natural_number(stated.block_slot, "the block slot")
    if not slot_is_within_validity_interval(components.tx_body, block_slot):
        raise _Unusable(
            f"slot {block_slot} is outside the validity interval of the transaction itself"
        )

    return _Served(
        tx_cbor,
        components,
        ExplorerChainFacts(
            provider=explorer.provider,
            url=explorer.url,
            confirmation_depth=confirmation_depth,
            block_time=block_time,
            block_slot=block_slot,
        ),
    )


async def _koios_facts(explorer: Explorer, tx_hash: str, egress: Egress) -> _StatedFacts:
    info_answer = await _ask(
        egress,
        f"{explorer.url}/tx_info",
        method="POST",
        headers=_JSON_HEADERS,
        body=_koios_question(tx_hash),
    )
    rows = _json_of(info_answer, "tx_info")
    if not isinstance(rows, list):
        raise _Unusable("tx_info did not answer with a list")
    # The bytes are bound to the hash and these facts are not, so an entry
    # that names another transaction is not one of them.
    entries = [_object_of(row, "tx_info") for row in rows]
    info = next(
        (entry for entry in entries if not _is_about_another(entry.get("tx_hash"), tx_hash)), None
    )
    if info is None:
        raise _Unusable("tx_info has no entry for a transaction whose bytes were served")
    tip_answer = await _ask(
        egress, f"{explorer.url}/tip", method="GET", headers={"accept": "application/json"}
    )
    tip_rows = _json_of(tip_answer, "tip")
    if not isinstance(tip_rows, list) or len(tip_rows) == 0:
        raise _Unusable("tip has no entry")
    return _StatedFacts(
        block_time=info.get("tx_timestamp"),
        block_slot=info.get("absolute_slot"),
        block_height=info.get("block_height"),
        tip_height=_object_of(tip_rows[0], "tip").get("block_height"),
    )


async def _blockfrost_facts(explorer: Explorer, tx_hash: str, egress: Egress) -> _StatedFacts:
    headers = _blockfrost_headers(explorer)
    tx_answer = await _ask(
        egress, f"{explorer.url}/txs/{quote(tx_hash, safe='')}", method="GET", headers=headers
    )
    tx = _object_of(_json_of(tx_answer, "the transaction"), "the transaction")
    if _is_about_another(tx.get("hash"), tx_hash):
        raise _Unusable("it describes another transaction")
    tip_answer = await _ask(egress, f"{explorer.url}/blocks/latest", method="GET", headers=headers)
    tip = _object_of(_json_of(tip_answer, "the latest block"), "the latest block")
    return _StatedFacts(
        block_time=tx.get("block_time"),
        block_slot=tx.get("slot"),
        block_height=tx.get("block_height"),
        tip_height=tip.get("height"),
    )


def _no_such_number(literal: str) -> float:
    raise ValueError(f"{literal} is not a JSON number")


# A whole number of more digits than any value the resolver accepts is read
# as a fraction: it is out of range either way, and reading it as an integer
# costs time that grows with its length.
def _whole_number(digits: str) -> int | float:
    return int(digits) if len(digits) <= 17 else float(digits)


def _json_of(answer: _ExplorerAnswer, what: str) -> object:
    if answer.status != 200:
        raise _Unusable(f"{what} answered HTTP {answer.status}")
    try:
        parsed: object = json.loads(
            answer.data.decode("utf-8").removeprefix("\ufeff"),
            parse_constant=_no_such_number,
            parse_int=_whole_number,
        )
    except (ValueError, RecursionError) as cause:
        raise _Unusable(f"{what} did not answer with JSON") from cause
    return parsed


def _object_of(value: object, what: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise _Unusable(f"{what} did not answer with an object")
    return value


# A JSON number with an integral value from 0 to 2^53 - 1. ``1700000000.0``
# is one; a number written as text is not.
def _natural_number(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _Unusable(f"{what} is not a whole number from 0 to 2^53 - 1")
    if isinstance(value, float):
        if not value.is_integer():
            raise _Unusable(f"{what} is not a whole number from 0 to 2^53 - 1")
        value = int(value)
    if not 0 <= value <= MAX_SAFE_INTEGER:
        raise _Unusable(f"{what} is not a whole number from 0 to 2^53 - 1")
    return value


_HEX: Final = re.compile(r"[0-9a-fA-F]*", re.ASCII)


def _bytes_of_hex(value: object) -> bytes:
    if not isinstance(value, str) or len(value) % 2 != 0 or _HEX.fullmatch(value) is None:
        raise _Unusable("the transaction bytes are not hexadecimal text")
    return bytes.fromhex(value)


__all__ = [
    "ResolveFailure",
    "ResolveFailureCode",
    "ResolveOutcome",
    "ResolvedTx",
    "resolve_cardano_tx",
    "resolve_through_egress",
]

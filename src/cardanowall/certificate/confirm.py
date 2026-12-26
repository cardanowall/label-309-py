"""Confirming a certificate: the file's math, then its anchor on chain.

:func:`verify_inclusion_certificate` settles what the file can settle alone.
This is the step after it: the transaction the file names is read from chain
explorers the caller chooses, its bytes are bound to its hash, the record it
carries is validated, and the commitment, the block time and the network are
held against the file.

Nothing the file says about where to look is used: its ``explorer_urls`` are
the producer's word, and a producer who invents a root can invent a page that
shows it.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from cardanowall.fetch.egress import Egress, HttpCallRecord, wrap_fetch_outbound
from cardanowall.fetch.limits import VerifyLimits
from cardanowall.fetch.transport import FetchOutbound, default_fetch_outbound
from cardanowall.poe_standard import ValidateOk, validate
from cardanowall.verifier.cancel import until_cancelled
from cardanowall.verifier.input import (
    ExplorerSettings,
    check_callback,
    check_deny_hosts,
    check_explorers,
    check_limits,
    check_threshold,
)
from cardanowall.verifier.off_loop import off_loop_when_large
from cardanowall.verifier.resolve import ResolvedTx, ResolveFailure, resolve_through_egress
from cardanowall.verifier.tx_record import CarriedRecordBody, NoRecordBody, record_body_carried_by
from cardanowall.verifier.types import CardanoNetwork

from .anchor import AnchorRecord, AnchorTransaction, compare_certificate_with_chain
from .read import read_inclusion_certificate
from .types import (
    InclusionCertificateChain,
    InclusionCertificateConfirmResult,
    InclusionCertificateRejection,
    InclusionCertificateV1,
    InclusionCertificateVerifyResult,
)
from .verify import verify_certificate_math


async def confirm_inclusion_certificate(
    input: object,
    *,
    cardano_network: CardanoNetwork = "mainnet",
    cardano_gateway_chain: Sequence[str] | None = None,
    blockfrost_project_id: str | None = None,
    min_explorers: int | None = None,
    confirmation_depth_threshold: int | None = None,
    limits: VerifyLimits | None = None,
    deny_hosts: Sequence[str] | None = None,
    fetch_outbound: FetchOutbound | None = None,
) -> InclusionCertificateConfirmResult:
    """Verify a certificate's math and confirm its anchor on chain.

    ``input`` is the parsed JSON of a certificate file, or anything else. A
    file whose math fails is ``rejected`` without a network call. Otherwise
    the transaction is read from the explorers the arguments name, with the
    quorum and the binding to the transaction hash of the verifier, and the
    answer says what the chain carries:

    - ``confirmed``: the record of the transaction commits to the file's root
      with the file's tree size, on the file's network, at the file's block
      time, and the transaction is at least ``confirmation_depth_threshold``
      deep (15 when not given);
    - ``rejected``: the chain contradicts the file (see ``reason``);
    - ``unconfirmed``: this run could not establish either.

    ``chain`` says what the run found: the block time, slot and depth are
    those the explorers in ``sources`` state, never the file's, and
    ``network`` is the one the run was asked to read. ``cardano_network`` is
    that network: a certificate of another network is confirmed only when its
    network is named here. The explorer arguments, ``limits``, ``deny_hosts``
    and ``fetch_outbound`` are those of ``VerifyTxInput`` with the same names.

    Raises ``VerifierInputError`` for an argument it cannot work with, before
    any call. A run whose task is cancelled ends as cancelled, never with a
    result.
    """
    settings = check_explorers(
        cardano_network=cardano_network,
        cardano_gateway_chain=cardano_gateway_chain,
        blockfrost_project_id=blockfrost_project_id,
        min_explorers=min_explorers,
    )
    threshold = check_threshold(confirmation_depth_threshold)
    denied = check_deny_hosts(deny_hosts)
    audit_trail: list[HttpCallRecord] = []
    egress = wrap_fetch_outbound(
        check_callback("fetch_outbound", fetch_outbound) or default_fetch_outbound,
        audit_trail,
        deny_hosts=denied,
        limits=check_limits(limits),
    )

    async def run() -> InclusionCertificateConfirmResult:
        confirmed = await _confirm_through_egress(input, settings, threshold, denied, egress)
        return replace(confirmed, audit_trail=tuple(audit_trail))

    return await until_cancelled(run)


@dataclass(frozen=True)
class _Read:
    """A value after reading and recomputing: the certificate when it is
    one, and its math either way."""

    certificate: InclusionCertificateV1 | None
    math: InclusionCertificateVerifyResult


def _read_and_recompute(input: object) -> _Read:
    reading = read_inclusion_certificate(input)
    if isinstance(reading, InclusionCertificateRejection):
        return _Read(
            None,
            InclusionCertificateVerifyResult(
                ok=False, items=(), anchor_claim=None, rejection=reading
            ),
        )
    return _Read(reading, verify_certificate_math(reading))


def _bytes_to_hash(input: object) -> int:
    """About how many bytes the math of ``input`` hashes: one node of the
    tree for the leaf and for each sibling of every item."""
    items = input.get("items") if isinstance(input, dict) else None
    if not isinstance(items, list):
        return 0
    nodes = 0
    for item in items:
        proof = item.get("proof") if isinstance(item, dict) else None
        nodes += 1 + (len(proof) if isinstance(proof, list) else 0)
    return 65 * nodes


async def _confirm_through_egress(
    input: object,
    settings: ExplorerSettings,
    threshold: int,
    deny_hosts: Sequence[str],
    egress: Egress,
) -> InclusionCertificateConfirmResult:
    # The proofs of a large file take long enough to hash that every other
    # task of the caller would wait for them.
    read = await off_loop_when_large(_bytes_to_hash(input), lambda: _read_and_recompute(input))
    certificate, math = read.certificate, read.math
    if certificate is None or not math.ok:
        return InclusionCertificateConfirmResult(state="rejected", math=math)

    outcome = await resolve_through_egress(
        tx_hash=certificate["anchor"]["tx_hash"],
        settings=settings,
        deny_hosts=deny_hosts,
        egress=egress,
    )
    if isinstance(outcome, ResolveFailure):
        return InclusionCertificateConfirmResult(
            state="unconfirmed",
            math=math,
            # An explorer on the deny list was not asked: for this run it is
            # one more explorer that gave no answer.
            reason="PROVIDER_UNAVAILABLE"
            if outcome.code == "SERVICE_INDEPENDENCE_VIOLATION"
            else outcome.code,
        )

    comparison = compare_certificate_with_chain(
        certificate,
        AnchorTransaction(
            network=outcome.network,
            record=_record_of(outcome),
            block_time=outcome.block_time,
            confirmation_depth=outcome.confirmation_depth,
        ),
        threshold,
    )
    return InclusionCertificateConfirmResult(
        state=comparison.state,
        math=math,
        reason=comparison.reason,
        chain=None
        if comparison.merkle_index is None
        else InclusionCertificateChain(
            tx_hash=outcome.tx_hash,
            network=outcome.network,
            merkle_index=comparison.merkle_index,
            block_time=outcome.block_time,
            block_slot=outcome.block_slot,
            confirmation_depth=outcome.confirmation_depth,
            sources=outcome.sources,
        ),
    )


def _record_of(resolved: ResolvedTx) -> AnchorRecord:
    # The record of the anchor transaction, validated as any public verifier
    # reads it. What keeps the metadata from being a valid record does not
    # matter here: a file anchored in it is refused either way.
    carried = record_body_carried_by(resolved.components)
    if isinstance(carried, NoRecordBody):
        return "absent"
    if not isinstance(carried, CarriedRecordBody):
        return "invalid"
    validation = validate(carried.body, role="public")
    if not isinstance(validation, ValidateOk):
        return "invalid"
    return validation.record.get("merkle", [])


__all__ = ["confirm_inclusion_certificate"]

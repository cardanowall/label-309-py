"""The Label 309 standalone verifier.

``verify_tx`` runs these steps in order; a step whose outcome forecloses the
rest ends the run:

1.  Resolve the transaction through the explorer chain, as raw bytes.
    Nothing found, or nothing usable: ``unverifiable``.
2.  Bind the bytes to the transaction hash (done inside the resolver, per
    answer). No answer survives: TX_INTEGRITY_MISMATCH, ``unverifiable``.
3.  Unwrap the auxiliary data and reassemble the label 309 value. No label
    309: METADATA_NOT_FOUND, ``failed``, because the bound transaction
    itself proves the absence.
4.  Validate the record structurally. A run that will decrypt validates as a
    recipient verifier, every other run as a public one.
5.  Check the confirmation depth. Below the threshold:
    INSUFFICIENT_CONFIRMATIONS, ``pending``, and nothing further runs,
    because nothing computed over a transaction that may yet be orphaned is
    final.
6.  Verify the record signatures.
7.  Fetch and check item content and Merkle leaves lists.
8.  Decrypt sealed items with the keyring.
9.  Report: verdict, issues in the normative order, one entry per item and
    per commitment, every network call.

``verify_resolved`` starts at step 4 with a record body and chain facts the
caller supplies; when the caller also supplies the raw transaction, steps 2
and 3 run over it first.

Both check their whole input before step 1 and raise ``VerifierInputError``
for an argument they cannot work with. Cancelling the task that runs one ends
it with ``asyncio.CancelledError``, and a callback of the caller that fails
ends it with that failure. None of these is ever reported as a verdict.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from cardanowall._crypto.compare_ct import compare_ct
from cardanowall.fetch.egress import Egress, HttpCallRecord, wrap_fetch_outbound
from cardanowall.poe_standard import (
    ErrorCode,
    PoeRecord,
    ValidateFail,
    ValidationIssue,
    severity_of,
    validate,
)

from .cancel import until_cancelled
from .cbor_walker import TxComponents, unwrap_auxiliary_data
from .content import ClaimContext
from .decrypt import decrypt_item
from .input import (
    CallerChainFactsSettings,
    ExplorerSettings,
    RunSettings,
    check_caller_chain_facts,
    check_explorers,
    check_run_input,
)
from .issues import IssuePath, IssueSink
from .items import check_item_content
from .merkle import MerkleCommitOutcome, check_merkle_commit
from .profile import out_of_profile_issues, profile_at_least
from .resolve import ResolveFailure, resolve_through_egress
from .signatures import verify_record_signatures
from .tx_binding import UnboundTransaction, bind_transaction
from .tx_body import (
    is_on_network,
    network_of_tx_body,
    other_network_message,
    slot_is_within_validity_interval,
)
from .tx_record import (
    CarriedRecordBody,
    MalformedAuxiliaryData,
    NoRecordBody,
    record_body_carried_by,
)
from .tx_witnesses import decode_tx_summary, decode_tx_witnesses
from .types import (
    EXIT_CODE_FOR_VERDICT,
    CallerChainFacts,
    CardanoNetwork,
    ChainFactSource,
    Verdict,
    VerifyItemEntry,
    VerifyMerkleEntry,
    VerifyRecordSignature,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxInput,
    VerifyTxSummary,
    VerifyTxWitness,
)


@dataclass(frozen=True)
class _ChainFacts:
    confirmation_depth: int
    block_time: int
    block_slot: int | None
    sources: tuple[ChainFactSource, ...]


@dataclass(frozen=True)
class _TxDescription:
    """The transaction-level view: witnesses, summary and the labels the
    transaction carries metadata under. It only describes the carrying
    transaction, so a part that cannot be decoded is left out and never
    touches the verdict."""

    tx_witnesses: tuple[VerifyTxWitness, ...] | None = None
    tx_summary: VerifyTxSummary | None = None
    metadata_labels: tuple[int, ...] | None = None


@dataclass(frozen=True)
class _Run:
    """What every report of one run has in common, whatever the run finds."""

    settings: RunSettings
    audit_trail: list[HttpCallRecord]
    egress: Egress
    chain: _ChainFacts | None = None
    tx_description: _TxDescription | None = None


def _start_run(settings: RunSettings) -> _Run:
    audit_trail: list[HttpCallRecord] = []
    egress = wrap_fetch_outbound(
        settings.transport, audit_trail, deny_hosts=settings.deny_hosts, limits=settings.limits
    )
    return _Run(settings, audit_trail, egress)


def _report(
    run: _Run,
    verdict: Verdict,
    issues: Sequence[ValidationIssue],
    *,
    items: Sequence[VerifyItemEntry] = (),
    merkle: Sequence[VerifyMerkleEntry] = (),
    record: PoeRecord | None = None,
    signatures: Sequence[VerifyRecordSignature] | None = None,
) -> VerifyReport:
    settings = run.settings
    chain = run.chain
    described = run.tx_description
    return VerifyReport(
        verdict=verdict,
        exit_code=EXIT_CODE_FOR_VERDICT[verdict],
        issues=tuple(issues),
        items=tuple(items),
        merkle=tuple(merkle),
        audit_trail=tuple(run.audit_trail),
        network=f"cardano:{settings.cardano_network}",
        tx_hash=settings.tx_hash,
        profile=settings.profile,
        confirmation_threshold=settings.confirmation_threshold,
        confirmation_depth=chain.confirmation_depth if chain is not None else None,
        block_time=chain.block_time if chain is not None else None,
        block_slot=chain.block_slot if chain is not None else None,
        chain_fact_sources=chain.sources if chain is not None else None,
        record=record,
        signatures=tuple(signatures) if signatures else None,
        tx_witnesses=described.tx_witnesses if described is not None else None,
        tx_summary=described.tx_summary if described is not None else None,
        metadata_labels=described.metadata_labels if described is not None else None,
    )


# A run that ends on one finding about the transaction as a whole.
def _ends_with(run: _Run, code: ErrorCode, message: str) -> VerifyReport:
    issues = IssueSink()
    issues.add(code, (), message)
    return _report(run, issues.verdict(), issues.sorted())


async def verify_tx(input: VerifyTxInput) -> VerifyReport:
    """Verify the Label 309 record of a transaction read from chain explorers."""
    settings = check_run_input(input)
    explorers = check_explorers(
        cardano_network=input.cardano_network,
        cardano_gateway_chain=input.cardano_gateway_chain,
        blockfrost_project_id=input.blockfrost_project_id,
        min_explorers=input.min_explorers,
    )
    return await until_cancelled(lambda: _verify_fetched(settings, explorers))


async def _verify_fetched(settings: RunSettings, explorers: ExplorerSettings) -> VerifyReport:
    run = _start_run(settings)

    # Steps 1 and 2.
    resolved = await resolve_through_egress(
        tx_hash=settings.tx_hash,
        settings=explorers,
        deny_hosts=settings.deny_hosts,
        egress=run.egress,
    )
    if isinstance(resolved, ResolveFailure):
        return _ends_with(run, resolved.code, resolved.message)

    return await _verify_bound_transaction(
        replace(
            run,
            chain=_ChainFacts(
                resolved.confirmation_depth,
                resolved.block_time,
                resolved.block_slot,
                resolved.sources,
            ),
            tx_description=_describe_transaction(resolved.components, settings.cardano_network),
        ),
        resolved.components,
        None,
    )


async def verify_resolved(input: VerifyResolvedInput) -> VerifyReport:
    """The same pipeline over a record body and chain facts the caller
    supplies: the path a viewer takes to show indexed data without a chain
    fetch at render time. The chain facts are the caller's word and the
    report says so. With ``tx_cbor`` the record body is bound to the
    transaction; without it, the caller alone vouches that the body is the
    label 309 metadata of ``tx_hash``."""
    settings = check_run_input(input)
    stated = check_caller_chain_facts(
        metadata_cbor=input.metadata_cbor,
        confirmation_depth=input.confirmation_depth,
        block_time=input.block_time,
        block_slot=input.block_slot,
        tx_cbor=input.tx_cbor,
    )
    return await until_cancelled(lambda: _verify_supplied(settings, stated))


async def _verify_supplied(settings: RunSettings, stated: CallerChainFactsSettings) -> VerifyReport:
    chain = _ChainFacts(
        stated.confirmation_depth,
        stated.block_time,
        stated.block_slot,
        (
            CallerChainFacts(
                confirmation_depth=stated.confirmation_depth,
                block_time=stated.block_time,
                block_slot=stated.block_slot,
            ),
        ),
    )
    run = replace(_start_run(settings), chain=chain)
    if stated.tx_cbor is None:
        return await _verify_record_body(run, stated.metadata_cbor)

    bound = bind_transaction(settings.tx_hash, stated.tx_cbor)
    if isinstance(bound, UnboundTransaction):
        return _ends_with(run, "TX_INTEGRITY_MISMATCH", bound.message)
    body_network = network_of_tx_body(bound.components.tx_body)
    if body_network is not None and not is_on_network(body_network, settings.cardano_network):
        return _ends_with(
            run,
            "TX_INTEGRITY_MISMATCH",
            other_network_message(body_network, settings.cardano_network),
        )
    if stated.block_slot is not None and not slot_is_within_validity_interval(
        bound.components.tx_body, stated.block_slot
    ):
        return _ends_with(
            run,
            "TX_INTEGRITY_MISMATCH",
            f"the supplied slot {stated.block_slot} is outside the validity interval of the "
            "supplied transaction itself",
        )
    return await _verify_bound_transaction(
        replace(
            run,
            tx_description=_describe_transaction(bound.components, settings.cardano_network),
        ),
        bound.components,
        stated.metadata_cbor,
    )


# Step 3, over a transaction that is bound to its hash. ``expected_body`` is
# the record body a caller supplied beside the transaction: it must be the
# one the transaction carries.
async def _verify_bound_transaction(
    run: _Run, components: TxComponents, expected_body: bytes | None
) -> VerifyReport:
    carried = record_body_carried_by(components)
    if isinstance(carried, MalformedAuxiliaryData):
        return _ends_with(run, "MALFORMED_CBOR", carried.message)
    if isinstance(carried, NoRecordBody):
        return _ends_with(
            run,
            "METADATA_NOT_FOUND",
            "the transaction is the requested one and carries no metadata under label 309",
        )
    if not isinstance(carried, CarriedRecordBody):
        return _report(run, "failed", [carried.issue])

    if expected_body is not None and not compare_ct(carried.body, expected_body):
        # Nothing of the transaction is shown beside a record it does not carry.
        return _ends_with(
            replace(run, tx_description=None),
            "TX_INTEGRITY_MISMATCH",
            "the supplied record body is not the label 309 metadata of the supplied transaction",
        )
    return await _verify_record_body(run, carried.body)


# Steps 4 to 9.
async def _verify_record_body(run: _Run, record_body: bytes) -> VerifyReport:
    settings = run.settings
    chain = run.chain
    assert chain is not None  # noqa: S101 - both entry points set it before this step

    # Step 4. A run that will decrypt must not process a sealed delivery
    # under an envelope it only half understands, so it validates in the role
    # that refuses one. A run that never decrypts keeps the public reading,
    # keyring or not.
    has_keyring = len(settings.recipient_secret_keys) + len(settings.passphrases) > 0
    decrypts = has_keyring and profile_at_least(settings.profile, "recipient-sealed")
    validation = validate(record_body, role="recipient_or_strict" if decrypts else "public")
    if isinstance(validation, ValidateFail):
        return _report(run, "failed", validation.issues)
    record = validation.record
    issues = IssueSink()
    issues.push_all(validation.warnings)
    issues.push_all(validation.info)

    items = record.get("items") or []
    commits = record.get("merkle") or []

    # Step 5.
    if chain.confirmation_depth < settings.confirmation_threshold:
        issues.add(
            "INSUFFICIENT_CONFIRMATIONS",
            (),
            f"the transaction is {chain.confirmation_depth} blocks deep and the threshold is "
            f"{settings.confirmation_threshold}; signatures, content and decryption were not "
            "checked",
        )
        return _report(
            run,
            "pending",
            issues.sorted(),
            items=[VerifyItemEntry(content_check="not_checked") for _ in items],
            merkle=[VerifyMerkleEntry(content_check="not_checked") for _ in commits],
            record=record,
        )

    # A field above the active profile is skipped and said to be: a record is
    # never invalid because this run does not implement an extension.
    issues.push_all(out_of_profile_issues(record, settings.profile))

    # Step 6.
    signatures: tuple[VerifyRecordSignature, ...] | None = None
    if profile_at_least(settings.profile, "signed") and len(record.get("sigs") or ()) > 0:
        signatures = verify_record_signatures(
            record=record, cardano_network=settings.cardano_network, issues=issues
        )

    # Steps 7 and 8.
    ctx = ClaimContext(
        egress=run.egress,
        arweave_gateways=settings.arweave_gateways,
        ipfs_gateways=settings.ipfs_gateways,
        deny_hosts=settings.deny_hosts,
        fetch_content=settings.fetch_content,
        on_progress=settings.on_progress,
        issues=issues,
    )

    # Input that was supplied and cannot be used is said, so that a caller
    # does not take silence for "checked".
    def unused(path: IssuePath, message: str) -> None:
        issues.add_once("OUT_OF_PROFILE_SKIPPED", path, message)

    item_entries: list[VerifyItemEntry] = []
    for i, item in enumerate(items):
        if item.get("enc") is None:
            item_entries.append(
                VerifyItemEntry(
                    content_check=await check_item_content(item=item, item_index=i, ctx=ctx)
                )
            )
            continue
        supplied = settings.ciphertext_bytes.get(i)
        if not decrypts:
            # Without decryption the claim of a sealed item cannot be
            # checked: its URIs hold ciphertext, and the claim is about the
            # plaintext.
            if has_keyring:
                unused(
                    ("items", i, "enc"),
                    "the keyring is not used: decryption takes the profile 'recipient-sealed' "
                    f"and the run has '{settings.profile}'",
                )
            elif supplied is not None:
                unused(
                    ("items", i, "enc"),
                    "the supplied ciphertext is not used: the run has no keyring",
                )
            item_entries.append(VerifyItemEntry(content_check="not_checked"))
            continue
        result = await decrypt_item(
            item=item,
            item_index=i,
            recipient_secret_keys=settings.recipient_secret_keys,
            passphrases=settings.passphrases,
            supplied=supplied,
            on_plaintext=settings.on_plaintext,
            ctx=ctx,
        )
        if supplied is not None and result.decryption.code == "WRONG_DECRYPTION_INPUT_SHAPE":
            unused(
                ("items", i, "enc"),
                "the supplied ciphertext is not used: the keyring holds no credential of the "
                "kind the item takes",
            )
        item_entries.append(
            VerifyItemEntry(content_check=result.content_check, decryption=result.decryption)
        )
    for i in settings.ciphertext_bytes:
        if i >= len(items) or items[i].get("enc") is None:
            unused(
                ("items", i, "enc"),
                f"the supplied ciphertext is not used: the record has no sealed item at index {i}",
            )

    merkle_outcomes: list[MerkleCommitOutcome] = []
    for i, commit in enumerate(commits):
        merkle_outcomes.append(
            await check_merkle_commit(
                commit=commit,
                commit_index=i,
                supplied=settings.merkle_leaves.get(i),
                record_has_items=len(items) > 0,
                ctx=ctx,
            )
        )
    for i in settings.merkle_leaves:
        if i >= len(commits):
            unused(
                ("merkle", i),
                f"the supplied leaves list is not used: the record has no commitment at index {i}",
            )

    # A leaves list that could not be obtained is a warning beside another
    # content commitment that was verified, and leaves the run without a
    # verdict on the record when there is none.
    another_is_verified = any(entry.content_check == "checked" for entry in item_entries) or any(
        outcome.content_check == "checked" for outcome in merkle_outcomes
    )
    for outcome in merkle_outcomes:
        if outcome.unavailable is None:
            continue
        issues.add(
            "MERKLE_LEAVES_UNAVAILABLE",
            outcome.unavailable,
            "the leaves list could not be obtained; another content commitment of the record "
            "was verified"
            if another_is_verified
            else "the leaves list could not be obtained, and no content commitment of the "
            "record was verified",
            severity=severity_of("MERKLE_LEAVES_UNAVAILABLE") if another_is_verified else "error",
        )

    # Step 9.
    return _report(
        run,
        issues.verdict(),
        issues.sorted(),
        items=item_entries,
        merkle=[
            VerifyMerkleEntry(content_check=outcome.content_check) for outcome in merkle_outcomes
        ],
        record=record,
        signatures=signatures,
    )


def _describe_transaction(components: TxComponents, network: CardanoNetwork) -> _TxDescription:
    # Whatever goes wrong while a part is decoded, that part is left out.
    metadata_labels: tuple[int, ...] | None = ()
    if components.auxiliary_data is not None:
        try:
            metadata_labels = unwrap_auxiliary_data(components.auxiliary_data).metadata_labels
        except Exception:
            metadata_labels = None
    tx_witnesses: tuple[VerifyTxWitness, ...] | None
    try:
        tx_witnesses = decode_tx_witnesses(components.witness_set, components.tx_body)
    except Exception:
        tx_witnesses = None
    tx_summary: VerifyTxSummary | None
    try:
        tx_summary = decode_tx_summary(components.tx_body, components.witness_set, network)
    except Exception:
        tx_summary = None
    return _TxDescription(tx_witnesses, tx_summary, metadata_labels)


__all__ = ["verify_resolved", "verify_tx"]

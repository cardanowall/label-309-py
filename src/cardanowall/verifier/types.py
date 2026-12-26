"""Public types of the Label 309 standalone verifier.

The verifier is service-independent: it depends only on the caller-supplied
Cardano, Arweave and IPFS gateway chains and a ``deny_hosts`` policy. Every
outbound network call goes through the recording egress and lands in
``VerifyReport.audit_trail``.

``VerifyReport`` implements the normative report contract: the required key
set, the verdict and exit-code enums, the per-claim content-check states and
the audit-trail entry shape are all pinned by the published verify-report
JSON Schema. The schema is a minimum: this implementation adds informational
fields (``record``, ``signatures``, ``chain_fact_sources``, the transaction
description) on top of it.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from cardanowall.fetch.egress import HttpCallRecord
from cardanowall.fetch.limits import VerifyLimits
from cardanowall.fetch.transport import FetchOutbound
from cardanowall.poe_standard import PoeRecord, ValidationIssue

# ``failed`` is reserved for outcomes the record itself answers for:
# integrity, structure, signatures, a Merkle mismatch, a deny-listed host, and
# METADATA_NOT_FOUND (the bound transaction proves the absence). A provider
# that misbehaves can never produce it. ``unverifiable`` means that nothing
# speaks against the record and a required check could not run, or could not
# be attributed. ``pending`` is the outcome below the confirmation threshold;
# nothing of a pending record may be shown as final.
Verdict = Literal["valid", "pending", "unverifiable", "failed"]

# valid 0, failed 1, unverifiable 2, pending 3. Exit codes from 4 up belong
# to failures of the host that runs a verifier and never to a verdict.
ExitCode = Literal[0, 1, 2, 3]

EXIT_CODE_FOR_VERDICT: Final[Mapping[Verdict, ExitCode]] = {
    "valid": 0,
    "failed": 1,
    "unverifiable": 2,
    "pending": 3,
}

# Each profile reads everything the one before it reads, plus one surface. A
# verifier of a lower profile that sees a field of a higher one reports
# OUT_OF_PROFILE_SKIPPED (info) and goes on: the record is not invalid.
Profile = Literal["core", "signed", "sealed", "recipient-sealed"]

PROFILE_RANK: Final[Mapping[Profile, int]] = {
    "core": 0,
    "signed": 1,
    "sealed": 2,
    "recipient-sealed": 3,
}

CardanoNetwork = Literal["mainnet", "preprod"]

# So that an unchecked claim can never pass for a verified one: ``checked``,
# bytes were obtained and every committed digest matched; ``mismatched``,
# attributable bytes failed a commitment; ``not_checked``, anything else.
ContentCheck = Literal["checked", "mismatched", "not_checked"]


# -----------------------------------------------------------------------------
# The keyring
# -----------------------------------------------------------------------------
#
# The credentials of a run are a set, not a list paired with the sealed items.
# Every credential that fits an item's key path is tried on it: recipient keys
# on the ``enc.slots`` path, passphrases on the ``enc.passphrase`` path. One
# credential may open several items. A sealed item for which the keyring
# holds no credential of the fitting kind is WRONG_DECRYPTION_INPUT_SHAPE.


@dataclass(frozen=True, kw_only=True, repr=False)
class DecryptionRecipient:
    """A recipient key: a 32-byte X25519 scalar or a 32-byte X-Wing
    decapsulation seed. The envelope says which."""

    recipient_secret_key: bytes

    def __repr__(self) -> str:
        # A log line, an error chain or a traceback must never show the key.
        return "DecryptionRecipient(recipient_secret_key=<redacted>)"


@dataclass(frozen=True, kw_only=True, repr=False)
class DecryptionPassphrase:
    """A passphrase, normalized under the pinned profile before Argon2id."""

    passphrase: str

    def __repr__(self) -> str:
        return "DecryptionPassphrase(passphrase=<redacted>)"


Decryption = DecryptionRecipient | DecryptionPassphrase


# -----------------------------------------------------------------------------
# Callbacks
# -----------------------------------------------------------------------------

#: Called with the index and the plaintext of a sealed item once it was
#: decrypted and its hashes matched the record, before the run goes on to the
#: next item. The run waits for it, also when it returns an awaitable; when it
#: raises, the run ends with that error. It is never called for any other
#: outcome, and the report never carries plaintext.
OnPlaintext = Callable[[int, bytes], Awaitable[None] | None]


@dataclass(frozen=True, kw_only=True)
class VerifyProgress:
    """How far a run is with the bytes of one claim."""

    #: The claim the bytes belong to: ``items[index]``, its ciphertext
    #: included, or ``merkle[index]``.
    claim: Literal["items", "merkle"]
    index: int
    #: The bytes received from the source that is being read. It starts again
    #: at another source.
    received: int
    #: The gateway that is being read.
    gateway: str
    #: The size that source announced, when it announced one.
    total: int | None = None


#: Called after each piece of a content body the run reads: never for an
#: explorer answer, a redirect or supplied bytes, and never after the run
#: ended. When it raises, the run ends with that error. It changes nothing in
#: the report.
OnProgress = Callable[[VerifyProgress], None]


# -----------------------------------------------------------------------------
# Input
# -----------------------------------------------------------------------------
#
# Both entry points check their whole input before anything else happens and
# raise ``VerifierInputError`` for a value they cannot work with, so a bad
# argument is never reported as a statement about a record.
#
# A run ends early in one way: the task that runs it is cancelled. It then
# ends with ``asyncio.CancelledError`` and never with a report, every request
# in flight is closed, and no further one is made.


@dataclass(frozen=True, kw_only=True)
class VerifyOptions:
    """What the two entry points have in common."""

    #: 64 hex characters, in either case.
    tx_hash: str
    #: The conformance profile to verify under.
    profile: Profile = "recipient-sealed"
    #: The network the run verifies. A transaction of another network is not
    #: found on this one. It also fixes the network byte recomputed for the
    #: address of a wallet signature.
    cardano_network: CardanoNetwork = "mainnet"
    #: Blocks a transaction must be deep before its record is final.
    #: Default 15.
    confirmation_depth_threshold: int | None = None
    #: Arweave gateway base addresses, asked in order. None or empty: the
    #: public defaults.
    arweave_gateway_chain: Sequence[str] | None = None
    #: IPFS gateway base addresses, asked in order. There is no default: a
    #: run without one declines every ``ipfs://`` URI.
    ipfs_gateway_chain: Sequence[str] | None = None
    #: Hosts the run must not contact (see ``matches_deny_list``). A filter on
    #: names and IP literals: it does not resolve names. Nothing is sent to a
    #: listed host, and a run that is set up to use one is ``failed`` with
    #: SERVICE_INDEPENDENCE_VIOLATION. A listed explorer ends the run before
    #: any explorer is asked. A listed storage gateway does not: it is
    #: reported at each URI it would have served, and the other gateways and
    #: claims are checked all the same.
    deny_hosts: Sequence[str] | None = None
    #: Whether content may be fetched. When false, no item content, leaves
    #: list or ciphertext is fetched and those claims are ``not_checked``;
    #: bytes supplied through ``ciphertext_bytes`` and ``merkle_leaves`` are
    #: still verified.
    fetch_content: bool = True
    #: How long the run waits and how much it reads.
    limits: VerifyLimits | None = None
    #: The keyring. With one, and under the ``recipient-sealed`` profile, the
    #: run is a recipient verifier.
    decryption: Sequence[Decryption] | None = None
    #: Ciphertext of sealed items, by item index. Supplied bytes are used
    #: instead of the item's URIs and count as attributable.
    ciphertext_bytes: Mapping[int, bytes] | None = None
    #: Leaves-list documents, by ``merkle[]`` index. Used instead of the
    #: URIs; attributable.
    merkle_leaves: Mapping[int, bytes] | None = None
    on_plaintext: OnPlaintext | None = None
    on_progress: OnProgress | None = None
    #: A transport to use instead of the default one.
    fetch_outbound: FetchOutbound | None = None


@dataclass(frozen=True, kw_only=True)
class VerifyTxInput(VerifyOptions):
    """A run that reads the transaction from chain explorers."""

    #: Koios-compatible base addresses, asked in order. Default: the public
    #: Koios endpoint of the network.
    cardano_gateway_chain: Sequence[str] | None = None
    #: Adds the Blockfrost endpoint of the network after the Koios chain.
    blockfrost_project_id: str | None = None
    #: How many explorers must serve the transaction and agree on its block
    #: time and slot. They are asked in order until that many agree.
    #: Default 1.
    min_explorers: int | None = None


@dataclass(frozen=True, kw_only=True)
class VerifyResolvedInput(VerifyOptions):
    """A run over a record body and chain facts the caller supplies: the path
    a viewer takes to show indexed data without a chain fetch at render time.
    The chain facts are the caller's word and the report says so."""

    #: The reassembled record body: the label 309 chunk array already
    #: concatenated.
    metadata_cbor: bytes
    #: Depth in blocks, at least 1: a transaction in the tip block has depth 1.
    confirmation_depth: int
    #: POSIX seconds UTC of the slot of the including block.
    block_time: int
    block_slot: int | None = None
    #: The raw transaction. When given, it is bound to ``tx_hash`` and must
    #: carry ``metadata_cbor`` under label 309, and the report describes the
    #: transaction (witnesses, summary, metadata labels). Without it nothing
    #: binds the record body to the transaction.
    tx_cbor: bytes | None = None


# -----------------------------------------------------------------------------
# Report
# -----------------------------------------------------------------------------


@dataclass(frozen=True, kw_only=True)
class DecryptionOutcome:
    """What decrypting one sealed item came to, after every fitting
    credential of the keyring was tried."""

    decrypted: bool
    #: Whether the plaintext has every digest of the item's ``hashes``. Set
    #: whenever decryption ran to its end; false raises
    #: URI_INTEGRITY_MISMATCH and fails the record.
    plaintext_hash_ok: bool | None = None
    #: Why the item was not opened; the same code is in the issue list when
    #: it bears on the verdict.
    code: str | None = None


@dataclass(frozen=True, kw_only=True)
class VerifyItemEntry:
    """The report entry of ``items[i]``, at the same position."""

    content_check: ContentCheck
    decryption: DecryptionOutcome | None = None


@dataclass(frozen=True, kw_only=True)
class VerifyMerkleEntry:
    """The report entry of ``merkle[i]``, at the same position."""

    content_check: ContentCheck


SignatureVerdict = Literal["valid", "invalid", "unsupported", "unresolved"]
SignerType = Literal["in-signature-kid", "wallet-inline-key"]
SigFailureReason = Literal[
    "SIG_PRIVATE_KEY_LEAKED",
    "MALFORMED_SIG_COSE_SIGN1",
    "SIGNATURE_UNSUPPORTED",
    "SIGNER_KEY_UNRESOLVED",
    "SIGNATURE_INVALID",
    "WALLET_ADDRESS_MISMATCH",
]


@dataclass(frozen=True, kw_only=True)
class VerifyRecordSignature:
    index: int
    verdict: SignatureVerdict
    #: Lower-case hex of the 32-byte Ed25519 public key the entry resolved to.
    signer_pub: str | None = None
    signer_type: SignerType | None = None
    reason: SigFailureReason | None = None


# The transaction that carried the record: which keys authorised and paid for
# it, the fee, the outputs. This is "who submitted the anchoring", not who
# authored the record (``signatures``). A false ``signature_valid`` here is
# information and never changes the verdict. The field names are the wire
# names already.


@dataclass(frozen=True, kw_only=True)
class VerifyTxWitness:
    type: Literal["vkey"]
    vkey: str  # hex, 32-byte Ed25519 public key
    key_hash: str  # hex, 28-byte Blake2b-224 of the key
    signature_valid: bool


@dataclass(frozen=True, kw_only=True)
class VerifyTxOutput:
    address: str  # bech32
    lovelace: str  # decimal text


@dataclass(frozen=True, kw_only=True)
class VerifyTxSummary:
    fee_lovelace: str  # decimal text
    input_count: int
    output_count: int
    outputs: tuple[VerifyTxOutput, ...]
    total_output_lovelace: str  # decimal text
    script_witness_count: int
    #: Slots. The JSON form writes one above 2^53 - 1 as text.
    invalid_before: int | None = None
    invalid_hereafter: int | None = None
    required_signer_key_hashes: tuple[str, ...] | None = None
    network_id: int | None = None


# Depth, block time and slot are not bound by the transaction hash: somebody
# states them. The report names who.


@dataclass(frozen=True, kw_only=True)
class ExplorerChainFacts:
    source: Literal["explorer"] = "explorer"
    provider: Literal["koios", "blockfrost"]
    #: The base address the explorer was asked at.
    url: str
    confirmation_depth: int
    block_time: int
    block_slot: int


@dataclass(frozen=True, kw_only=True)
class CallerChainFacts:
    source: Literal["caller"] = "caller"
    confirmation_depth: int
    block_time: int
    block_slot: int | None = None


ChainFactSource = ExplorerChainFacts | CallerChainFacts


@dataclass(frozen=True, kw_only=True)
class VerifyReport:
    """The report of one run. ``verify_report_to_dict`` gives its JSON form."""

    verdict: Verdict
    exit_code: ExitCode
    #: The issues of the structural validator and of the run, in the
    #: normative order (see ``sort_issues``). Issues about the run as a whole
    #: have an empty path.
    issues: tuple[ValidationIssue, ...]
    #: One entry per ``items[]`` element of the record, at the same position.
    #: Empty when no record was parsed.
    items: tuple[VerifyItemEntry, ...]
    #: One entry per ``merkle[]`` element of the record, likewise.
    merkle: tuple[VerifyMerkleEntry, ...]
    #: Every network request of the run, whatever its outcome.
    audit_trail: tuple[HttpCallRecord, ...]
    #: The network the run verified, as ``cardano:mainnet``.
    network: str
    #: Lower case.
    tx_hash: str
    profile: Profile
    confirmation_threshold: int
    #: Depth in blocks; present whenever the transaction resolved.
    confirmation_depth: int | None = None
    #: POSIX seconds UTC of the slot of the including block: the time T in
    #: "this content existed on or before T".
    block_time: int | None = None
    block_slot: int | None = None
    #: Who stated the chain facts: every explorer that served them, in the
    #: order asked, or the caller of ``verify_resolved``. Absent when nothing
    #: resolved.
    chain_fact_sources: tuple[ChainFactSource, ...] | None = None
    record: PoeRecord | None = None
    signatures: tuple[VerifyRecordSignature, ...] | None = None
    #: The three members below describe the transaction and are present only
    #: when the run had its raw bytes: always for ``verify_tx``, and for
    #: ``verify_resolved`` when ``tx_cbor`` was given.
    tx_witnesses: tuple[VerifyTxWitness, ...] | None = None
    tx_summary: VerifyTxSummary | None = None
    #: Ascending; every metadata label of the transaction. The JSON form
    #: writes a label above 2^53 - 1 as text.
    metadata_labels: tuple[int, ...] | None = None


__all__ = [
    "EXIT_CODE_FOR_VERDICT",
    "PROFILE_RANK",
    "CallerChainFacts",
    "CardanoNetwork",
    "ChainFactSource",
    "ContentCheck",
    "Decryption",
    "DecryptionOutcome",
    "DecryptionPassphrase",
    "DecryptionRecipient",
    "ExitCode",
    "ExplorerChainFacts",
    "OnPlaintext",
    "OnProgress",
    "Profile",
    "SigFailureReason",
    "SignatureVerdict",
    "SignerType",
    "Verdict",
    "VerifyItemEntry",
    "VerifyMerkleEntry",
    "VerifyOptions",
    "VerifyProgress",
    "VerifyRecordSignature",
    "VerifyReport",
    "VerifyResolvedInput",
    "VerifyTxInput",
    "VerifyTxOutput",
    "VerifyTxSummary",
    "VerifyTxWitness",
]

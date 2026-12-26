"""Type surface for the Label 309 Inclusion Certificate.

An inclusion certificate is a downloadable, self-contained, standalone-
verifiable proof that one or more content hashes were committed as leaves of an
RFC 9162 (Certificate Transparency) SHA-256 Merkle tree whose root was published
on Cardano under metadata label 309. Each item embeds its full sibling path, so
the inclusion math re-verifies forever from the file alone.

Three kinds of value live here:

- the *input* shapes (``CertificateAnchor``, ``CertificateMerkle``,
  ``CertificateTarget``) the builder consumes, with raw ``bytes`` values;
- the certificate *file* (``InclusionCertificateV1`` and friends), with hex
  string values, exactly as it sits on disk: what the builder emits and what
  the reader hands back; and
- the *answers*: the result of recomputing a file's math, and of confirming
  its anchor on chain.

The file shapes are typed as ``TypedDict`` and produced as plain ``dict``
values inserted in the normative key order; Python preserves dict insertion
order, so the serialised JSON is stable across the parity twins.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, NotRequired, TypedDict

from cardanowall.fetch.egress import HttpCallRecord
from cardanowall.verifier.types import CardanoNetwork, ExplorerChainFacts


@dataclass(frozen=True)
class CertificateAnchor:
    """The blockchain anchor: the Cardano transaction whose Label 309 record
    carries the Merkle root.

    Every time/height/slot value here is asserted by the public blockchain (via
    explorers), never cryptographically bound by the certificate.
    """

    network: str
    """Cardano network name, e.g. ``"mainnet"`` or ``"preprod"``."""
    tx_hash: str
    """Transaction hash, 64 lowercase hex characters."""
    block_time: int
    """Block time in POSIX seconds, as asserted by the explorer."""
    chain: Literal["cardano"] = "cardano"
    metadata_label: Literal[309] = 309
    block_height: int | None = None
    slot: int | None = None
    confirmations_at_generation: int | None = None
    """Confirmation count snapshot at generation; informational, not a claim."""
    explorer_urls: tuple[str, ...] | None = None


@dataclass(frozen=True)
class CertificateMerkle:
    """The Merkle commitment the certificate proves inclusion against.

    ``root`` is the raw 32-byte tree head; ``tree_size`` is the on-chain
    ``leaf_count``.
    """

    tree_alg: str
    """Tree algorithm identifier; only ``"rfc9162-sha256"`` is supported."""
    root: bytes
    tree_size: int
    """Number of leaves in the tree (the on-chain ``leaf_count``)."""
    leaves_list_uri: str | None = None
    leaves_list_url: str | None = None


@dataclass(frozen=True)
class CertificateTarget:
    """One target the caller wants proven: a committed content hash (a leaf)
    plus an optional human label and the algorithm used to hash a file into the
    leaf.
    """

    leaf: bytes
    """The 32-byte content hash that was committed as a leaf."""
    leaf_alg: str | None = None
    """How a file is hashed to reproduce ``leaf`` (default ``"sha2-256"``)."""
    label: str | None = None
    """Optional user note / filename."""
    index: int | None = None
    """Which leaf of the list is meant, counted from 0. Two files with the same
    content are two leaves with one hash; without an index the first of them is
    certified. A target whose ``leaf`` is not what the list holds there is
    reported as not found."""


class InclusionCertificateAnchor(TypedDict):
    """The anchor block of the certificate file (snake_case, hex strings)."""

    chain: Literal["cardano"]
    network: str
    tx_hash: str
    """64 lowercase hex characters."""
    metadata_label: Literal[309]
    block_time: int
    """POSIX seconds, ``0 .. 253402300799`` (the years 1970 to 9999)."""
    block_time_iso: str
    """The ``YYYY-MM-DDTHH:MM:SS.000Z`` rendering of ``block_time``."""
    block_height: NotRequired[int]
    slot: NotRequired[int]
    confirmations_at_generation: NotRequired[int]
    explorer_urls: NotRequired[list[str]]


class InclusionCertificateMerkle(TypedDict):
    """The Merkle block of the certificate file."""

    tree_alg: str
    root: str
    """Hex of the raw 32-byte root; the builder emits lowercase."""
    tree_size: int
    """``1 .. 2^32 - 1``."""
    leaves_list_uri: NotRequired[str]
    leaves_list_url: NotRequired[str]


class InclusionCertificateItem(TypedDict):
    """One certificate item: a leaf, its position, and the sibling path that
    recomputes the root.

    ``verified`` and ``error`` are the producer's own account of the item; a
    verifier never reads them as a verdict and recomputes the proof instead. A
    target absent from the tree is still emitted, with ``verified`` False, an
    empty ``proof`` and an explanatory ``error``.
    """

    leaf: str
    """Hex of the committed content hash; the builder emits lowercase."""
    leaf_alg: NotRequired[str]
    index: int
    proof: list[str]
    """Sibling hashes, leaf to root, as hex; ``[]`` for a single-leaf tree."""
    verified: bool
    label: NotRequired[str]
    error: NotRequired[str]


class InclusionCertificateVerification(TypedDict):
    """Human/machine-readable statement of how to check the certificate."""

    method: NotRequired[str]
    independent_tools: NotRequired[list[str]]
    requires_issuer_trust: NotRequired[bool]
    time_asserted_by: NotRequired[str]


class InclusionCertificateV1(TypedDict):
    """The Label 309 inclusion certificate, JSON form. Optional members are
    absent when the file does not carry them (a ``null`` in the file reads as
    absent)."""

    format: str
    generated_at: NotRequired[str]
    """Informational; never trusted."""
    anchor: InclusionCertificateAnchor
    merkle: InclusionCertificateMerkle
    items: list[InclusionCertificateItem]
    """At least one item."""
    claim: str
    verification: InclusionCertificateVerification


#: Why a value is not a certificate this version reads.
InclusionCertificateRejectionReason = Literal[
    "NOT_AN_OBJECT",
    "MISSING_FIELD",
    "INVALID_FIELD",
    "UNSUPPORTED_FORMAT",
    "UNSUPPORTED_TREE_ALG",
    "UNSUPPORTED_ANCHOR",
    "NO_ITEMS",
]


@dataclass(frozen=True)
class InclusionCertificateRejection:
    """The first defect of a value that is not a readable certificate.

    ``path`` leads from the certificate to the field: text segments are member
    names, integer segments are list positions, and the empty path is the
    certificate itself.
    """

    reason: InclusionCertificateRejectionReason
    path: tuple[str | int, ...]


#: Why an item does not prove inclusion.
#:
#: - ``INDEX_OUT_OF_RANGE``: ``index`` is not a position of a tree of
#:   ``tree_size`` leaves.
#: - ``INVALID_LEAF``: ``leaf`` is not 32 bytes of hex.
#: - ``INVALID_PROOF``: a ``proof`` entry is not 32 bytes of hex.
#: - ``ROOT_MISMATCH``: the proof folds to another root than ``merkle.root``.
#: - ``NOT_IN_TREE``: the producer itself recorded the target as absent
#:   (``verified`` False, an ``error``, an empty ``proof``) and the
#:   recomputation agrees that nothing is proven.
InclusionCertificateItemReason = Literal[
    "INDEX_OUT_OF_RANGE", "INVALID_LEAF", "INVALID_PROOF", "ROOT_MISMATCH", "NOT_IN_TREE"
]


@dataclass(frozen=True)
class InclusionCertificateItemVerdict:
    """The recomputed verdict of one item."""

    index: int
    leaf: str
    """The item's ``leaf`` text exactly as the certificate carries it."""
    verified: bool
    reason: InclusionCertificateItemReason | None = None
    """Present exactly when ``verified`` is False."""


@dataclass(frozen=True)
class InclusionCertificateVerifyResult:
    """Result of :func:`verify_inclusion_certificate`.

    A value that is not a readable certificate has ``rejection``, no items and
    no anchor. A readable one has a verdict per item, in file order, and ``ok``
    is true only when every item recomputes to ``merkle.root``.

    ``ok`` speaks about the file's arithmetic alone. Whether ``merkle.root`` is
    on chain in the transaction the file names, and when, is ``anchor_claim``:
    the file's own word until :func:`confirm_inclusion_certificate` has checked
    it.
    """

    ok: bool
    items: tuple[InclusionCertificateItemVerdict, ...]
    anchor_claim: CertificateAnchor | None
    rejection: InclusionCertificateRejection | None = None


#: - ``rejected``: the file is wrong. Its math fails, or the chain contradicts
#:   it.
#: - ``unconfirmed``: the file may be right, but this run could not establish
#:   it.
#: - ``confirmed``: the math holds and the chain carries the root the file
#:   names, in the transaction, tree size, block time and network the file
#:   names.
InclusionCertificateConfirmState = Literal["rejected", "unconfirmed", "confirmed"]

#: Why a certificate with sound math is not ``confirmed``.
#:
#: Rejected, the chain contradicts the file:
#:
#: - ``NETWORK_MISMATCH``: the transaction is on another network than
#:   ``anchor.network``.
#: - ``METADATA_NOT_FOUND``: the transaction carries no label 309 metadata.
#: - ``RECORD_INVALID``: its label 309 metadata is not a valid record.
#: - ``ROOT_NOT_IN_RECORD``: no ``merkle[]`` commitment of the record has
#:   this root.
#: - ``TREE_SIZE_MISMATCH``: the root is committed, with another
#:   ``leaf_count``.
#: - ``BLOCK_TIME_MISMATCH``: the block time is not ``anchor.block_time``.
#:
#: Unconfirmed, nothing was established either way:
#:
#: - ``TX_NOT_FOUND``, ``PROVIDER_UNAVAILABLE``, ``TX_INTEGRITY_MISMATCH``:
#:   the transaction could not be read from the configured explorers.
#: - ``INSUFFICIENT_CONFIRMATIONS``: the transaction is not deep enough yet.
InclusionCertificateConfirmReason = Literal[
    "NETWORK_MISMATCH",
    "METADATA_NOT_FOUND",
    "RECORD_INVALID",
    "ROOT_NOT_IN_RECORD",
    "TREE_SIZE_MISMATCH",
    "BLOCK_TIME_MISMATCH",
    "TX_NOT_FOUND",
    "PROVIDER_UNAVAILABLE",
    "TX_INTEGRITY_MISMATCH",
    "INSUFFICIENT_CONFIRMATIONS",
]


@dataclass(frozen=True, kw_only=True)
class InclusionCertificateChain:
    """What the chain says about the anchor. Every value is read from the
    chain in this run; none is copied from the file."""

    tx_hash: str
    network: CardanoNetwork
    merkle_index: int
    """Position in the record's ``merkle[]`` of the commitment the file proves
    against."""
    block_time: int
    """POSIX seconds UTC: the time T in "existed on or before T"."""
    block_slot: int
    confirmation_depth: int
    """Depth in blocks, the smallest that the explorers which agree on the
    block state; the tip block has depth 1."""
    sources: tuple[ExplorerChainFacts, ...]
    """Every explorer that served these facts, in the order asked, and what
    each said."""


@dataclass(frozen=True, kw_only=True)
class InclusionCertificateConfirmResult:
    """Result of :func:`confirm_inclusion_certificate`."""

    state: InclusionCertificateConfirmState
    math: InclusionCertificateVerifyResult
    """The file's own arithmetic, as :func:`verify_inclusion_certificate`
    reports it."""
    reason: InclusionCertificateConfirmReason | None = None
    """``None`` when ``confirmed``, and when the math alone rejected the
    file."""
    chain: InclusionCertificateChain | None = None
    """Present once the commitment the file proves against was found in the
    record."""
    audit_trail: tuple[HttpCallRecord, ...] = ()
    """Every network call of the run."""


__all__ = [
    "CertificateAnchor",
    "CertificateMerkle",
    "CertificateTarget",
    "InclusionCertificateAnchor",
    "InclusionCertificateChain",
    "InclusionCertificateConfirmReason",
    "InclusionCertificateConfirmResult",
    "InclusionCertificateConfirmState",
    "InclusionCertificateItem",
    "InclusionCertificateItemReason",
    "InclusionCertificateItemVerdict",
    "InclusionCertificateMerkle",
    "InclusionCertificateRejection",
    "InclusionCertificateRejectionReason",
    "InclusionCertificateV1",
    "InclusionCertificateVerification",
    "InclusionCertificateVerifyResult",
]

"""Builder for the Label 309 inclusion certificate (artifact 1, JSON form).

:func:`build_inclusion_certificate` takes the decoded Merkle leaves and a set of
targets, locates each target leaf, computes and self-verifies its inclusion
proof, and emits the typed JSON object. The output serialises directly to the
on-disk certificate; the parity twins reproduce the same value byte-for-byte.
"""

from __future__ import annotations

import hmac
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import cast

from cardanowall._crypto.merkle_sha2_256 import (
    merkle_sha2_256_inclusion_proof,
    merkle_sha2_256_root,
    merkle_sha2_256_verify_inclusion,
)

from .constants import (
    CERTIFICATE_CLAIM,
    CERTIFICATE_INDEPENDENT_TOOLS,
    CERTIFICATE_TIME_ASSERTED_BY,
    CERTIFICATE_TREE_ALG,
    CERTIFICATE_VERIFICATION_METHOD,
    INCLUSION_CERTIFICATE_FORMAT_V1,
    METADATA_LABEL_309,
)
from .field_rules import (
    MAX_BLOCK_TIME,
    block_time_iso,
    is_block_time,
    is_count,
    is_transaction_hash,
)
from .types import (
    CertificateAnchor,
    CertificateMerkle,
    CertificateTarget,
    InclusionCertificateAnchor,
    InclusionCertificateItem,
    InclusionCertificateMerkle,
    InclusionCertificateV1,
)

_DIGEST_LENGTH = 32


def _now_iso() -> str:
    # The shape of ``block_time_iso``, with the milliseconds of the clock.
    now = datetime.now(tz=UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def build_inclusion_certificate(
    *,
    anchor: CertificateAnchor,
    merkle: CertificateMerkle,
    leaves: Sequence[bytes],
    targets: Sequence[CertificateTarget],
    generated_at: str | None = None,
) -> InclusionCertificateV1:
    """Build an inclusion certificate over the given leaves for the given targets.

    For each target this finds the leaf's index in ``leaves`` (or takes the one
    the target names), computes its sibling path, re-verifies the path against
    ``merkle.root``, and records the verdict. A target not present in ``leaves``
    is still emitted as an item with ``verified`` False and an ``error`` string:
    the certificate stays honest about misses rather than dropping them.

    ``generated_at`` is written verbatim to the certificate; supply a fixed value
    to make the emitted JSON reproducible (cross-language parity vectors pin it).
    When omitted, the current time is used. It is purely informational and never
    trusted by a verifier.

    Raises ``ValueError`` only on structural misuse of the inputs:

    - ``targets`` is empty (a certificate proves at least one leaf),
    - ``merkle.tree_alg`` is not ``"rfc9162-sha256"``,
    - ``merkle.root`` is not exactly 32 bytes,
    - ``merkle.tree_size`` does not equal ``len(leaves)``,
    - ``merkle.root`` does not match the root recomputed from ``leaves``,
    - ``anchor.tx_hash`` is not 64 lowercase hex characters,
    - ``anchor.block_time`` is outside the years 1970 to 9999, or
    - ``anchor.block_height``, ``anchor.slot`` or
      ``anchor.confirmations_at_generation`` is given and is not an integer in
      ``0 .. 2^53 - 1``.
    """
    # A file without items is not a certificate: every reader refuses it.
    if len(targets) == 0:
        raise ValueError(
            "build_inclusion_certificate: targets is empty, there is nothing to certify"
        )
    if merkle.tree_alg != CERTIFICATE_TREE_ALG:
        raise ValueError(
            "build_inclusion_certificate: unsupported merkle.tree_alg "
            f"(only {CERTIFICATE_TREE_ALG!r} is supported)"
        )
    if not isinstance(merkle.root, (bytes, bytearray)) or len(merkle.root) != _DIGEST_LENGTH:
        raise ValueError(
            f"build_inclusion_certificate: merkle.root must be a {_DIGEST_LENGTH}-byte value"
        )
    if not is_count(merkle.tree_size) or merkle.tree_size != len(leaves):
        raise ValueError(
            f"build_inclusion_certificate: merkle.tree_size ({merkle.tree_size}) "
            f"!= len(leaves) ({len(leaves)})"
        )
    # The declared root must be the root the given leaves actually produce.
    # Building proofs against a root the leaves do not hash to would emit a
    # certificate every item of which fails verification: a structural misuse,
    # not an honest miss, so it is refused up front. (Recomputing also validates
    # every leaf is a 32-byte digest, which the index lookup would otherwise skip.)
    recomputed_root = merkle_sha2_256_root(leaves)
    if not hmac.compare_digest(recomputed_root, bytes(merkle.root)):
        raise ValueError(
            "build_inclusion_certificate: merkle.root does not match the root "
            "recomputed from leaves"
        )
    if not is_transaction_hash(anchor.tx_hash):
        raise ValueError(
            "build_inclusion_certificate: anchor.tx_hash must be 64 lowercase hex characters"
        )
    if not is_block_time(anchor.block_time):
        raise ValueError(
            "build_inclusion_certificate: anchor.block_time must be an integer in "
            f"0 .. {MAX_BLOCK_TIME} (POSIX seconds of the years 1970 to 9999)"
        )
    for field in ("block_height", "slot", "confirmations_at_generation"):
        count = getattr(anchor, field)
        if count is not None and not is_count(count):
            raise ValueError(
                f"build_inclusion_certificate: anchor.{field} must be an integer in 0 .. 2^53 - 1"
            )

    items = [_build_item(target, leaves, bytes(merkle.root)) for target in targets]

    return {
        "format": INCLUSION_CERTIFICATE_FORMAT_V1,
        "generated_at": generated_at if generated_at is not None else _now_iso(),
        "anchor": _build_anchor(anchor),
        "merkle": _build_merkle(merkle),
        "items": items,
        "claim": CERTIFICATE_CLAIM,
        "verification": {
            "method": CERTIFICATE_VERIFICATION_METHOD,
            "independent_tools": list(CERTIFICATE_INDEPENDENT_TOOLS),
            "requires_issuer_trust": False,
            "time_asserted_by": CERTIFICATE_TIME_ASSERTED_BY,
        },
    }


def _build_item(
    target: CertificateTarget,
    leaves: Sequence[bytes],
    root: bytes,
) -> InclusionCertificateItem:
    is_well_formed = (
        isinstance(target.leaf, (bytes, bytearray)) and len(target.leaf) == _DIGEST_LENGTH
    )
    index = _find_leaf_index(leaves, target) if is_well_formed else -1

    proof: list[str] = []
    verified = False
    error: str | None = None

    if not is_well_formed:
        error = f"leaf must be a {_DIGEST_LENGTH}-byte value"
    elif index < 0:
        error = (
            "leaf not found in the committed leaf set"
            if target.index is None
            else "leaf not found at the given index of the committed leaf set"
        )
    else:
        sibling = merkle_sha2_256_inclusion_proof(leaves, index)
        proof = [s.hex() for s in sibling]
        verified = merkle_sha2_256_verify_inclusion(
            bytes(target.leaf), index, len(leaves), sibling, root
        )

    # The members go in the normative order, so the serialised JSON is the
    # same in every implementation:
    #   { leaf, leaf_alg?, index, proof, verified, label?, error? }
    item: dict[str, object] = {"leaf": bytes(target.leaf).hex()}
    if target.leaf_alg is not None:
        item["leaf_alg"] = target.leaf_alg
    item["index"] = index
    item["proof"] = proof
    item["verified"] = verified
    if target.label is not None:
        item["label"] = target.label
    if error is not None:
        item["error"] = error
    return cast(InclusionCertificateItem, item)


def _find_leaf_index(leaves: Sequence[bytes], target: CertificateTarget) -> int:
    """Index of the leaf the target names: the one at ``target.index`` when it
    gives one, else the first byte-equal leaf. -1 when there is no such leaf.

    Equality is checked with the constant-time digest comparator; the leaves are
    digests by now, the root was computed from them.
    """
    leaf, index = bytes(target.leaf), target.index
    if index is None:
        return next(
            (i for i, held in enumerate(leaves) if hmac.compare_digest(bytes(held), leaf)), -1
        )
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(leaves):
        return -1
    return index if hmac.compare_digest(bytes(leaves[index]), leaf) else -1


def _build_anchor(anchor: CertificateAnchor) -> InclusionCertificateAnchor:
    out: InclusionCertificateAnchor = {
        "chain": anchor.chain,
        "network": anchor.network,
        "tx_hash": anchor.tx_hash,
        "metadata_label": METADATA_LABEL_309,
        "block_time": anchor.block_time,
        "block_time_iso": block_time_iso(anchor.block_time),
    }
    if anchor.block_height is not None:
        out["block_height"] = anchor.block_height
    if anchor.slot is not None:
        out["slot"] = anchor.slot
    if anchor.confirmations_at_generation is not None:
        out["confirmations_at_generation"] = anchor.confirmations_at_generation
    if anchor.explorer_urls is not None:
        out["explorer_urls"] = list(anchor.explorer_urls)
    return out


def _build_merkle(merkle: CertificateMerkle) -> InclusionCertificateMerkle:
    out: InclusionCertificateMerkle = {
        "tree_alg": CERTIFICATE_TREE_ALG,
        "root": bytes(merkle.root).hex(),
        "tree_size": merkle.tree_size,
    }
    if merkle.leaves_list_uri is not None:
        out["leaves_list_uri"] = merkle.leaves_list_uri
    if merkle.leaves_list_url is not None:
        out["leaves_list_url"] = merkle.leaves_list_url
    return out


__all__ = ["build_inclusion_certificate"]

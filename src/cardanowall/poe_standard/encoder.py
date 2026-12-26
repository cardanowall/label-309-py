"""Label 309 v1 record encoder.

Produces canonical CBOR bytes per RFC 8949 §4.2.1 deterministic encoding —
definite lengths, bytewise-lexicographically sorted map keys, no duplicate
keys, shortest-form integers. The canonical layer
(``cardanowall._crypto.cbor``) owns those rules, so this module's job is only
to project the typed record onto the CBOR value algebra.

That projection is the identity: under the Label 309 wire shapes every record
field already IS its CBOR value — ``hashes`` is a text-keyed map of
byte-string digests, each URI is a single text string, ``kem_ct`` /
``cose_sign1`` / ``cose_key`` are single byte strings, and the canonical
encoder derives map-key order itself. The only transformation performed here
is, for the signing body, removing ``sigs``. Extension keys are part of the
canonical map and of the signed record body, so they pass through verbatim —
dropping them would break cross-language tx-identity and record-level COSE
signatures.

The encoders that produce bytes for publication check what they wrote: the
result is read back by the structural validator, and a record it would reject
never leaves as bytes.
"""

from __future__ import annotations

from collections.abc import Set as AbstractSet
from typing import cast

from cardanowall._crypto.cbor import (
    CanonicalCborError,
    CanonicalCborValue,
    encode_canonical_cbor,
)

from .schema import PoeRecord
from .validator import ValidateFail, ValidationIssue, validate

_SHOWN_ISSUES = 5


class InvalidRecordError(Exception):
    """A record that the structural validator rejects; ``issues`` is its full
    list."""

    def __init__(self, issues: tuple[ValidationIssue, ...]) -> None:
        errors = [issue for issue in issues if issue.severity == "error"]
        shown = [
            f"{issue.code} at {'.'.join(map(str, issue.path)) or 'the record'}"
            for issue in errors[:_SHOWN_ISSUES]
        ]
        more = f", and {len(errors) - len(shown)} more" if len(errors) > len(shown) else ""
        super().__init__(f"not a valid Label 309 record: {', '.join(shown)}{more}")
        self.issues: tuple[ValidationIssue, ...] = issues


def _without_sigs(record: PoeRecord) -> PoeRecord:
    return cast("PoeRecord", {key: value for key, value in record.items() if key != "sigs"})


def _canonical_bytes(record: PoeRecord) -> bytes:
    return encode_canonical_cbor(cast("CanonicalCborValue", dict(record)))


def encode_poe_record(
    record: PoeRecord,
    *,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> bytes:
    """Canonical CBOR bytes of the full record body: the bytes the chunk-array
    transport carries on chain.

    The bytes are validated as a public verifier with the reference resource
    bounds would validate them. Raises :class:`InvalidRecordError` for a record
    that does not pass, so that nothing a verifier rejects is published. A
    record that has no canonical CBOR encoding at all (a text string that
    starts with a byte-order mark, a float) is refused the same way, as the one
    issue ``MALFORMED_CBOR`` at the record root. To encode anything else, use
    the canonical CBOR encoder.

    ``supported_critical_extensions`` names the critical extensions the
    publisher implements. A record whose ``crit`` lists any other name is
    refused, as every verifier would refuse it that does not know the
    extension. Default: none.
    """
    try:
        encoded = _canonical_bytes(record)
    except CanonicalCborError as cause:
        # A reader would refuse such bytes as malformed CBOR, had they been
        # written: the caller is told in the same terms.
        raise InvalidRecordError((ValidationIssue("MALFORMED_CBOR", (), str(cause)),)) from cause
    result = validate(encoded, supported_critical_extensions=supported_critical_extensions)
    if isinstance(result, ValidateFail):
        raise InvalidRecordError(result.issues)
    return encoded


def encode_record_body_for_signing(
    record: PoeRecord,
    *,
    supported_critical_extensions: AbstractSet[str] | None = None,
) -> bytes:
    """Canonical CBOR bytes of the record body **with ``sigs`` removed**: the
    body a record-level signature covers, for a producer about to sign it.

    Producers prepend the 25-byte UTF-8 domain prefix
    ``cardano-poe-record-sig-v1`` before invoking Ed25519 (the
    ``build_label309_sig_structure`` helper handles the prefix and the
    ``Sig_structure`` wrapping).

    Checked like :func:`encode_poe_record`: raises :class:`InvalidRecordError`
    rather than hand out an invalid body to sign. Signatures already on the
    record are not judged, since they are not part of the body.
    """
    return encode_poe_record(
        _without_sigs(record), supported_critical_extensions=supported_critical_extensions
    )


def encode_signed_record_body(record: PoeRecord) -> bytes:
    """The same bytes as :func:`encode_record_body_for_signing`, without the
    check: the body that the signatures of a record cover, for a verifier.

    A verifier has already validated the record under its own options, and a
    second judgement here could only disagree with the first.
    """
    return _canonical_bytes(_without_sigs(record))


__all__ = [
    "InvalidRecordError",
    "encode_poe_record",
    "encode_record_body_for_signing",
    "encode_signed_record_body",
]

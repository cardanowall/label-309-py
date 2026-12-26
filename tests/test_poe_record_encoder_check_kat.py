"""The record encoders write only what the structural validator accepts,
against the shared vector ``poe-record/encoder-check.json``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.cbor import CanonicalCborError, decode_canonical_cbor
from cardanowall.poe_standard import (
    InvalidRecordError,
    PoeRecord,
    encode_poe_record,
    encode_record_body_for_signing,
    encode_signed_record_body,
)

_VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "poe-record" / "encoder-check.json").read_text(
        encoding="utf-8"
    )
)["vectors"]


def _answer(encode: Callable[[], bytes]) -> tuple[str | None, list[str]]:
    """What an encoder answered: the bytes, or the error codes of its refusal."""
    try:
        return encode().hex(), []
    except InvalidRecordError as refusal:
        return None, sorted(issue.code for issue in refusal.issues if issue.severity == "error")


@pytest.mark.parametrize("vector", _VECTORS, ids=lambda v: v["name"])
def test_writes_the_record_or_refuses_it(vector: dict[str, Any]) -> None:
    record = cast(PoeRecord, decode_canonical_cbor(bytes.fromhex(vector["record_cbor_hex"])))
    supported = vector.get("supported_critical_extensions")
    extensions = None if supported is None else frozenset(supported)

    assert _answer(lambda: encode_poe_record(record, supported_critical_extensions=extensions)) == (
        vector["expected_cbor_hex"],
        vector["expected_error_codes"],
    )
    assert _answer(
        lambda: encode_record_body_for_signing(record, supported_critical_extensions=extensions)
    ) == (vector["expected_body_cbor_hex"], vector["expected_body_error_codes"])
    # A verifier reads the signed body of a record it has judged already: the
    # same bytes, whatever the record is.
    if vector["expected_body_cbor_hex"] is not None:
        assert encode_signed_record_body(record).hex() == vector["expected_body_cbor_hex"]


def test_a_refusal_lists_every_issue_with_its_path() -> None:
    vector = next(v for v in _VECTORS if v["name"] == "maximal-without-declaration")
    record = cast(PoeRecord, decode_canonical_cbor(bytes.fromhex(vector["record_cbor_hex"])))
    with pytest.raises(InvalidRecordError) as refusal:
        encode_poe_record(record)
    assert [(issue.code, issue.path, issue.severity) for issue in refusal.value.issues] == [
        ("EXTENSION_UNSUPPORTED_CRITICAL", ("crit", 0), "error")
    ]


def test_a_record_canonical_cbor_cannot_carry_is_refused_as_an_invalid_record() -> None:
    # A text string that starts with a byte-order mark has no canonical
    # encoding, so there are no bytes to validate. The caller still gets the
    # refusal it is promised, in the terms a reader of such bytes would use.
    valid = next(v for v in _VECTORS if v["expected_cbor_hex"] is not None)
    record = cast(
        PoeRecord,
        cast(dict[str, Any], decode_canonical_cbor(bytes.fromhex(valid["record_cbor_hex"])))
        | {"x-note": "\ufeffnote"},
    )
    for encode in (encode_poe_record, encode_record_body_for_signing):
        with pytest.raises(InvalidRecordError) as refusal:
            encode(record)
        assert [(issue.code, issue.path, issue.severity) for issue in refusal.value.issues] == [
            ("MALFORMED_CBOR", (), "error")
        ]
        assert isinstance(refusal.value.__cause__, CanonicalCborError)
        assert refusal.value.issues[0].message == str(refusal.value.__cause__)
    # The encoder that judges nothing keeps the error of the layer below.
    with pytest.raises(CanonicalCborError):
        encode_signed_record_body(record)

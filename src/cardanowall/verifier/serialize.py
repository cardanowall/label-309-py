"""The JSON form of a report.

The member names of the JSON form are those of the published verify-report
schema: the field names of the report in camel case, except the chain facts
``block_time`` and ``block_slot`` and the members of the transaction
description, which the schema spells as they are. What is left is to turn
every value into one JSON can carry, the same way in every implementation:

* text, booleans: as they are;
* bytes: lower-case hex;
* an integer of at most 53 bits: a number; a larger one: its decimal digits
  as text, because a JSON reader would round it;
* a map whose keys are all text: an object; any other map: a list of
  ``[key, value]`` pairs in the order of the record;
* a member that is absent: left out, never written as null.

The record is the one part of a report whose shape the verifier does not
decide: its extension members hold whatever a producer put there. A null
inside the record is a value of the record and stays; everywhere else in a
report null would only mean "absent". The one member of the report that is
null on purpose is the ``status`` of a request that got no answer.

Serialising never fails: a report can always be shown.
"""

from __future__ import annotations

import dataclasses
import math
from collections.abc import Iterable, Mapping
from typing import Any, Final

from cardanowall._crypto.cbor import EncodedMapKey, decode_canonical_cbor

from .types import VerifyReport, VerifyTxOutput, VerifyTxSummary, VerifyTxWitness

_MAX_SAFE: Final = 2**53 - 1

# The members the published schema spells with an underscore.
_SCHEMA_SPELLING: Final = frozenset({"block_time", "block_slot"})
# The dataclasses whose field names are the names of the schema already.
_SCHEMA_NAMED: Final = (VerifyTxWitness, VerifyTxOutput, VerifyTxSummary)
# The members of a report in which a null is a value.
_NULL_IS_A_VALUE: Final = frozenset({"record", "audit_trail"})


def _camel_case(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.title() for part in rest)


def _member_name(owner: object, field: str) -> str:
    if isinstance(owner, _SCHEMA_NAMED) or field in _SCHEMA_SPELLING:
        return field
    return _camel_case(field)


def _integer(value: int) -> int | str:
    return value if -_MAX_SAFE <= value <= _MAX_SAFE else str(value)


def _members(entries: Iterable[tuple[str, object]], keep_null: bool) -> dict[str, Any]:
    return {
        key: _project(value, keep_null) for key, value in entries if keep_null or value is not None
    }


def _key(key: object, keep_null: bool) -> Any:
    # A key the decoder could not hold as itself is written as what it encodes.
    if isinstance(key, EncodedMapKey):
        try:
            return _project(decode_canonical_cbor(key.encoded), keep_null)
        except Exception:
            return key.encoded.hex()
    return _project(key, keep_null)


def _project(value: object, keep_null: bool) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return _integer(value)
    if isinstance(value, float):
        if value.is_integer():
            return _integer(int(value))
        # JSON has no NaN and no infinity.
        if math.isnan(value):
            return "NaN"
        return value if math.isfinite(value) else ("Infinity" if value > 0 else "-Infinity")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_project(element, keep_null) for element in value]
    if isinstance(value, Mapping):
        if all(isinstance(key, str) for key in value):
            return _members(value.items(), keep_null)
        return [
            [_key(key, keep_null), _project(element, keep_null)] for key, element in value.items()
        ]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _members(
            (
                (_member_name(value, field.name), getattr(value, field.name))
                for field in dataclasses.fields(value)
            ),
            keep_null,
        )
    # Nothing a report is built from; shown rather than refused.
    return str(value)


def verify_report_to_dict(report: VerifyReport) -> dict[str, Any]:
    """The JSON form of ``report``: a ``dict`` that ``json.dumps`` writes as
    the published verify-report schema describes it."""
    return {
        _member_name(report, field.name): _project(
            getattr(report, field.name), field.name in _NULL_IS_A_VALUE
        )
        for field in dataclasses.fields(report)
        if getattr(report, field.name) is not None
    }


__all__ = ["verify_report_to_dict"]

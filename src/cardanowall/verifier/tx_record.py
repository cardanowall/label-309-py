"""The record body a transaction carries: the label 309 value of its auxiliary
data, put back together from its chunks.

The transaction must already be bound to its hash: what is read here is then
certain, and so is the absence of a label 309 value.
"""

from __future__ import annotations

from dataclasses import dataclass

from cardanowall.poe_standard import ValidationIssue

from .carriage import Label309ReassemblyOk, reassemble_label_309_value
from .cbor_walker import MalformedTxCborError, TxComponents, unwrap_auxiliary_data


@dataclass(frozen=True)
class CarriedRecordBody:
    body: bytes


@dataclass(frozen=True)
class NoRecordBody:
    """The transaction has no metadata under label 309."""


@dataclass(frozen=True)
class MalformedAuxiliaryData:
    """The auxiliary data is not CBOR this verifier can walk."""

    message: str


@dataclass(frozen=True)
class UnassembledRecordBody:
    """The label 309 value is not the chunks of one record body."""

    issue: ValidationIssue


RecordBodyOfTransaction = (
    CarriedRecordBody | NoRecordBody | MalformedAuxiliaryData | UnassembledRecordBody
)


def record_body_carried_by(components: TxComponents) -> RecordBodyOfTransaction:
    try:
        label_309 = (
            None
            if components.auxiliary_data is None
            else unwrap_auxiliary_data(components.auxiliary_data).label_309
        )
    except MalformedTxCborError as cause:
        return MalformedAuxiliaryData(str(cause))
    if label_309 is None:
        return NoRecordBody()
    reassembly = reassemble_label_309_value(label_309)
    if isinstance(reassembly, Label309ReassemblyOk):
        return CarriedRecordBody(reassembly.body)
    return UnassembledRecordBody(reassembly.issue)


__all__ = [
    "CarriedRecordBody",
    "MalformedAuxiliaryData",
    "NoRecordBody",
    "RecordBodyOfTransaction",
    "UnassembledRecordBody",
    "record_body_carried_by",
]

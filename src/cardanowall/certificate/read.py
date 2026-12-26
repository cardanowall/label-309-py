"""Reading a certificate file.

:func:`read_inclusion_certificate` takes any JSON value and answers with either
the certificate, typed, or the first thing that keeps the value from being one.
It never raises. Each field is stated once below (its name, whether the file
must carry it, and the values it may hold) in the order of the companion
document, which is also the order defects are found in: the rejection names
the first one.

Rules that hold for every field:

- a member that is ``null`` reads as a member that is absent;
- members this version does not know are ignored and not handed on;
- a number is read by its value, so ``309.0`` is the integer 309, while a
  text or a boolean is never a number.

What the reader settles is whether the file is a certificate. Whether an item
proves anything (its index lies in the tree, its leaf and proof are digests,
the proof folds to the root) is the verifier's question, answered per item, so
one bad item does not hide the verdicts of the others.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final, TypeVar, cast

from .constants import CERTIFICATE_TREE_ALG, INCLUSION_CERTIFICATE_FORMAT_V1, METADATA_LABEL_309
from .field_rules import (
    MAX_BLOCK_TIME,
    MAX_COUNT,
    MAX_TREE_SIZE,
    block_time_iso,
    digest_from_hex,
    is_transaction_hash,
)
from .types import (
    InclusionCertificateAnchor,
    InclusionCertificateItem,
    InclusionCertificateMerkle,
    InclusionCertificateRejection,
    InclusionCertificateRejectionReason,
    InclusionCertificateV1,
    InclusionCertificateVerification,
)

_T = TypeVar("_T")

# The path is one list for the whole reading: a step into a member or an
# element pushes its segment and pops it on the way out, so walking a long
# list allocates nothing, and a rejection copies the path as it stands.
_Path = list[str | int]
_Reader = Callable[[object, _Path], _T]


def read_inclusion_certificate(
    input: object,
) -> InclusionCertificateV1 | InclusionCertificateRejection:
    """The certificate a JSON value is, or the first defect that keeps it from
    being one. The value is what ``json.loads`` gives: objects as ``dict``,
    lists as ``list``."""
    try:
        return _certificate(input, [])
    except _Rejected as rejected:
        return rejected.rejection


# -----------------------------------------------------------------------------
# The certificate, field by field
# -----------------------------------------------------------------------------


def _certificate(value: object, path: _Path) -> InclusionCertificateV1:
    member = _Members(value, path, "NOT_AN_OBJECT")
    member.required("format", _only(INCLUSION_CERTIFICATE_FORMAT_V1, "UNSUPPORTED_FORMAT"))
    member.optional("generated_at", _text)
    member.required("anchor", _anchor)
    member.required("merkle", _merkle)
    member.required("items", _at_least_one(_list_of(_item), "NO_ITEMS"))
    member.required("claim", _text)
    member.required("verification", _verification)
    return cast(InclusionCertificateV1, member.read)


def _anchor(value: object, path: _Path) -> InclusionCertificateAnchor:
    member = _Members(value, path)
    member.required("chain", _only("cardano", "UNSUPPORTED_ANCHOR"))
    member.required("network", _text)
    member.required("tx_hash", _text_that(is_transaction_hash))
    member.required("metadata_label", _only(METADATA_LABEL_309, "UNSUPPORTED_ANCHOR"))
    block_time = member.required("block_time", _integer(0, MAX_BLOCK_TIME))
    # The rendering is a function of the time, so exactly one text is right.
    member.required("block_time_iso", _only(block_time_iso(block_time), "INVALID_FIELD"))
    member.optional("block_height", _count)
    member.optional("slot", _count)
    member.optional("confirmations_at_generation", _count)
    member.optional("explorer_urls", _list_of(_text))
    return cast(InclusionCertificateAnchor, member.read)


def _merkle(value: object, path: _Path) -> InclusionCertificateMerkle:
    member = _Members(value, path)
    member.required("tree_alg", _only(CERTIFICATE_TREE_ALG, "UNSUPPORTED_TREE_ALG"))
    member.required("root", _text_that(_is_digest))
    member.required("tree_size", _integer(1, MAX_TREE_SIZE))
    member.optional("leaves_list_uri", _text)
    member.optional("leaves_list_url", _text)
    return cast(InclusionCertificateMerkle, member.read)


def _item(value: object, path: _Path) -> InclusionCertificateItem:
    member = _Members(value, path)
    member.required("leaf", _text)
    member.optional("leaf_alg", _text)
    # Any integer reads: a producer writes -1 for a target it did not find.
    member.required("index", _integer(-MAX_COUNT, MAX_COUNT))
    member.required("proof", _list_of(_text))
    member.required("verified", _flag)
    member.optional("label", _text)
    member.optional("error", _text)
    return cast(InclusionCertificateItem, member.read)


def _verification(value: object, path: _Path) -> InclusionCertificateVerification:
    member = _Members(value, path)
    member.optional("method", _text)
    member.optional("independent_tools", _list_of(_text))
    member.optional("requires_issuer_trust", _flag)
    member.optional("time_asserted_by", _text)
    return cast(InclusionCertificateVerification, member.read)


# -----------------------------------------------------------------------------
# The parser the fields above are written in
# -----------------------------------------------------------------------------
#
# A reader turns a present value into its typed form or rejects it.


class _Rejected(Exception):
    """Carries the first defect out of the nested readers; never leaves this
    module."""

    def __init__(self, rejection: InclusionCertificateRejection) -> None:
        super().__init__(rejection.reason)
        self.rejection = rejection


def _reject(reason: InclusionCertificateRejectionReason, path: _Path) -> _Rejected:
    return _Rejected(InclusionCertificateRejection(reason=reason, path=tuple(path)))


def _step(path: _Path, segment: str | int, read: _Reader[_T], value: object) -> _T:
    path.append(segment)
    result = read(value, path)
    path.pop()
    return result


class _Members:
    """The members of one object of the file, read in the order they are asked
    for. ``read`` collects them under their names, in that order."""

    def __init__(
        self,
        value: object,
        path: _Path,
        otherwise: InclusionCertificateRejectionReason = "INVALID_FIELD",
    ) -> None:
        if not isinstance(value, dict):
            raise _reject(otherwise, path)
        self._object: dict[object, object] = value
        self._path = path
        self.read: dict[str, object] = {}

    def required(self, name: str, reader: _Reader[_T]) -> _T:
        """The named member, which the file must carry."""
        found = self._object.get(name)
        if found is None:
            self._path.append(name)
            raise _reject("MISSING_FIELD", self._path)
        return self._take(name, reader, found)

    def optional(self, name: str, reader: _Reader[_T]) -> None:
        """The named member when the file carries it; no key at all when it
        does not."""
        found = self._object.get(name)
        if found is not None:
            self._take(name, reader, found)

    def _take(self, name: str, reader: _Reader[_T], found: object) -> _T:
        value = _step(self._path, name, reader, found)
        self.read[name] = value
        return value


def _text(value: object, path: _Path) -> str:
    if not isinstance(value, str):
        raise _reject("INVALID_FIELD", path)
    return value


def _flag(value: object, path: _Path) -> bool:
    if not isinstance(value, bool):
        raise _reject("INVALID_FIELD", path)
    return value


def _integer(low: int, high: int) -> _Reader[int]:
    """A JSON number whose value is an integer in ``low .. high``."""

    def read(value: object, path: _Path) -> int:
        # ``True`` is an ``int`` to Python and never a number to a certificate.
        if isinstance(value, bool):
            raise _reject("INVALID_FIELD", path)
        if isinstance(value, float) and value.is_integer():
            # JSON spells an integer as 309.0 or 3.09e2 as well, and zero as -0.
            value = int(value)
        if not isinstance(value, int) or not low <= value <= high:
            raise _reject("INVALID_FIELD", path)
        return value

    return read


#: A height, a slot or a number of confirmations.
_count: Final = _integer(0, MAX_COUNT)


def _text_that(holds: Callable[[str], bool]) -> _Reader[str]:
    def read(value: object, path: _Path) -> str:
        text = _text(value, path)
        if not holds(text):
            raise _reject("INVALID_FIELD", path)
        return text

    return read


def _is_digest(text: str) -> bool:
    return digest_from_hex(text) is not None


_Only = TypeVar("_Only", str, int)


def _only(expected: _Only, otherwise: InclusionCertificateRejectionReason) -> _Reader[_Only]:
    """The one value this version accepts in a field. A value of another type
    is an invalid field; a value of the right type that is not ``expected`` is
    rejected with ``otherwise``."""
    same_type: _Reader[str] | _Reader[int] = (
        _text if isinstance(expected, str) else _integer(-MAX_COUNT, MAX_COUNT)
    )

    def read(value: object, path: _Path) -> _Only:
        if same_type(value, path) != expected:
            raise _reject(otherwise, path)
        return expected

    return read


def _list_of(element: _Reader[_T]) -> _Reader[list[_T]]:
    def read(value: object, path: _Path) -> list[_T]:
        if not isinstance(value, list):
            raise _reject("INVALID_FIELD", path)
        return [_step(path, index, element, entry) for index, entry in enumerate(value)]

    return read


def _at_least_one(
    entries: _Reader[list[_T]], otherwise: InclusionCertificateRejectionReason
) -> _Reader[list[_T]]:
    def read(value: object, path: _Path) -> list[_T]:
        read_entries = entries(value, path)
        if not read_entries:
            raise _reject(otherwise, path)
        return read_entries

    return read


__all__ = ["read_inclusion_certificate"]

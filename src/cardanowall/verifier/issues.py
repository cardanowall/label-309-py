"""Issue construction and the normative issue ordering.

The report's issue list merges the structural validator's output with every
verifier-layer code the run raises. The combined list is sorted by the same
rule the validator uses internally, so two implementations replaying the same
run emit the same issue order:

* paths compare segment-wise from the record root: two integer segments
  numerically, two text segments by the bytewise order of their UTF-8
  encodings, integer before text where the kinds differ, and a path that is a
  strict prefix of another orders before it;
* issues carrying an identical path tie-break by the position of their code
  in the error-code registry.

Run-level verifier codes (``TX_NOT_FOUND``, ``PROVIDER_UNAVAILABLE``, ...)
carry an empty path and therefore sort ahead of every record-located issue.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Final, Literal

from cardanowall.poe_standard import (
    ErrorCode,
    Severity,
    ValidationIssue,
    error_code_registry_index,
    severity_of,
)

IssuePath = tuple[str | int, ...]


def issue_of(
    code: ErrorCode, path: IssuePath, message: str, severity: Severity | None = None
) -> ValidationIssue:
    """One issue with the registry's default severity for the code. Pass
    ``severity`` to apply a context-promoted reading (dual-severity codes
    only: no code may ever be softened below its registry severity)."""
    return ValidationIssue(
        code=code,
        path=path,
        message=message,
        severity=severity if severity is not None else severity_of(code),
    )


def _segment_key(segment: str | int) -> tuple[int, int, bytes]:
    # Integer segments order before text segments where the kinds differ.
    if isinstance(segment, int):
        return (0, segment, b"")
    return (1, 0, segment.encode("utf-8", errors="surrogatepass"))


def _path_key(path: Sequence[str | int]) -> tuple[tuple[int, int, bytes], ...]:
    # A tuple that is a strict prefix of another orders before it.
    return tuple(_segment_key(segment) for segment in path)


def compare_issue_paths(a: Sequence[str | int], b: Sequence[str | int]) -> int:
    """Negative, zero or positive as ``a`` orders before, with or after ``b``."""
    first, second = _path_key(a), _path_key(b)
    return (first > second) - (first < second)


def sort_issues(issues: Iterable[ValidationIssue]) -> list[ValidationIssue]:
    return sorted(
        issues,
        key=lambda issue: (_path_key(issue.path), error_code_registry_index(issue.code)),
    )


# What an error-severity issue says, fixed where it is raised:
#
#   * ``record``: the record is wrong, whoever verifies it. Verdict ``failed``.
#   * ``run``: this run could not establish something. Verdict ``unverifiable``.
#
# Most codes always mean the same thing, so the class has a default by code.
# The exception is passed in at the place that knows better: a failure that
# cannot tell a wrong credential from tampered bytes is ``run`` there and
# ``record`` once another copy proved the credential right.
IssueClass = Literal["record", "run"]

_RUN_CLASS_CODES: Final[frozenset[str]] = frozenset(
    {
        # The network, a provider, or a policy of this deployment.
        "TX_NOT_FOUND",
        "PROVIDER_UNAVAILABLE",
        "TX_INTEGRITY_MISMATCH",
        "CONTENT_UNAVAILABLE",
        "CONTENT_FETCH_LIMIT_EXCEEDED",
        "CIPHERTEXT_UNAVAILABLE",
        "MERKLE_LEAVES_UNAVAILABLE",
        "URI_TARGET_FORBIDDEN",
        # The credentials the caller brought.
        "WRONG_RECIPIENT_KEY",
        "WRONG_DECRYPTION_INPUT_SHAPE",
        "ENC_PASSPHRASE_EMPTY",
        "ENC_PASSPHRASE_UNNORMALIZABLE",
        "KDF_DERIVATION_FAILED",
    }
)


def default_issue_class(code: ErrorCode) -> IssueClass:
    return "run" if code in _RUN_CLASS_CODES else "record"


class IssueSink:
    """The issues of one run. Pipeline steps append; the report sorts once."""

    def __init__(self) -> None:
        self._entries: list[tuple[ValidationIssue, IssueClass]] = []

    def add(
        self,
        code: ErrorCode,
        path: IssuePath,
        message: str,
        *,
        severity: Severity | None = None,
        issue_class: IssueClass | None = None,
    ) -> None:
        self._entries.append(
            (
                issue_of(code, path, message, severity),
                issue_class if issue_class is not None else default_issue_class(code),
            )
        )

    def add_once(
        self,
        code: ErrorCode,
        path: IssuePath,
        message: str,
        *,
        severity: Severity | None = None,
        issue_class: IssueClass | None = None,
    ) -> None:
        """A no-op when the sink already holds an issue with the same code,
        path and severity: two steps may conclude the same fact about the
        same place, and the report carries it once."""
        effective = severity if severity is not None else severity_of(code)
        duplicate = any(
            issue.code == code and issue.severity == effective and tuple(issue.path) == path
            for issue, _ in self._entries
        )
        if not duplicate:
            self.add(code, path, message, severity=severity, issue_class=issue_class)

    def push_all(self, issues: Iterable[ValidationIssue]) -> None:
        """Issues raised elsewhere (the structural validator), each of its
        code's default class."""
        for issue in issues:
            self._entries.append((issue, default_issue_class(issue.code)))

    def sorted(self) -> tuple[ValidationIssue, ...]:
        return tuple(sort_issues(issue for issue, _ in self._entries))

    def verdict(self) -> Literal["valid", "unverifiable", "failed"]:
        """The verdict the issues allow. Only error severity counts, and an
        error about the record outweighs any number of errors about the run."""
        saw_run_error = False
        for issue, issue_class in self._entries:
            if issue.severity != "error":
                continue
            if issue_class == "record":
                return "failed"
            saw_run_error = True
        return "unverifiable" if saw_run_error else "valid"


__all__ = [
    "IssueClass",
    "IssuePath",
    "IssueSink",
    "compare_issue_paths",
    "default_issue_class",
    "issue_of",
    "sort_issues",
]

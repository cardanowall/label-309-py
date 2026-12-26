"""Records with several defects: every issue is listed, in the pinned order."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.poe_standard import ValidateOk, validate

_VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "validator" / "issue-lists.json").read_text()
)["vectors"]


@pytest.mark.parametrize("vector", _VECTORS, ids=lambda v: v["name"])
def test_every_issue_is_listed_in_order(vector: dict[str, Any]) -> None:
    options = vector.get("validator_options", {})
    result = validate(bytes.fromhex(vector["cbor_hex"]), **options)
    issues = result.info if isinstance(result, ValidateOk) else result.issues
    assert result.ok is vector["expected_valid"]
    assert [
        {"path": list(issue.path), "code": issue.code, "severity": issue.severity}
        for issue in issues
    ] == vector["expected_issues"]

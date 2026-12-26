"""How one ``sigs`` entry is judged, against the shared vector
``validator/signature-entries.json``: private key material under any key type,
the algorithm, the inline key, and the order of the checks.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.poe_standard import ValidateOk, validate

_VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "validator" / "signature-entries.json").read_text(
        encoding="utf-8"
    )
)["vectors"]


@pytest.mark.parametrize("vector", _VECTORS, ids=lambda v: v["name"])
def test_the_entry_is_judged_as_pinned(vector: dict[str, Any]) -> None:
    result = validate(bytes.fromhex(vector["cbor_hex"]))
    issues = result.info if isinstance(result, ValidateOk) else result.issues
    assert result.ok is vector["expected_valid"]
    assert [
        {"path": list(issue.path), "code": issue.code, "severity": issue.severity}
        for issue in issues
    ] == vector["expected_issues"]

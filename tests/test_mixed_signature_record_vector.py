"""One record body signed twice, by both signer-key paths.

The vector holds a record whose ``sigs`` list carries one entry with the signer
key in the protected header (``kid``) and one with a wallet key carried inline
(``cose_key``), in both entry orders. Each must pass structural validation and
verify both signatures, each resolved by its own path.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.poe_standard import ValidateOk, validate
from cardanowall.verifier import IssueSink, verify_record_signatures

_FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "poe-record" / "mixed-signature-record.json").read_text(
        encoding="utf-8"
    )
)


@pytest.mark.parametrize("vector", _FIXTURE["vectors"], ids=lambda v: v["name"])
def test_both_signer_paths_verify_in_either_order(vector: dict[str, Any]) -> None:
    validated = validate(bytes.fromhex(vector["cbor_hex"]))
    assert isinstance(validated, ValidateOk)
    assert vector["expected_error_codes"] == []

    assert _FIXTURE["cardano_network"] == "mainnet"
    checks = verify_record_signatures(
        record=validated.record, cardano_network="mainnet", issues=IssueSink()
    )
    assert [
        {
            "index": check.index,
            "signer_type": check.signer_type,
            "signer_pub_hex": check.signer_pub,
            "ok": check.verdict == "valid",
        }
        for check in checks
    ] == vector["expected_signer_verdicts"]

"""Which inline COSE_Key yields an Ed25519 signer key, against the shared
vector ``cose/cose-key-ed25519.json``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.cose_key import parse_cose_key_ed25519

_VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "cose" / "cose-key-ed25519.json").read_text(
        encoding="utf-8"
    )
)["vectors"]


@pytest.mark.parametrize("vector", _VECTORS, ids=lambda v: cast(str, v["name"]))
def test_reads_the_key_or_none(vector: dict[str, Any]) -> None:
    key = parse_cose_key_ed25519(bytes.fromhex(vector["cose_key_hex"]))
    assert (None if key is None else key.hex()) == vector["expected_public_key_hex"]

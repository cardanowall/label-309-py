"""The shared vectors for the two text rules of the verifier: how an IPFS
path is sent to a gateway, and how foreign text is quoted inside a message."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.verifier import quote_for_message
from cardanowall.verifier.ipfs_path import ipfs_request_path

_FIXTURES = Path(__file__).parent / "fixtures" / "verifier"


def _vectors(name: str) -> list[dict[str, Any]]:
    loaded: list[dict[str, Any]] = json.loads((_FIXTURES / name).read_text(encoding="utf-8"))[
        "vectors"
    ]
    return loaded


@pytest.mark.parametrize("vector", _vectors("ipfs-paths.json"), ids=lambda vector: vector["name"])
def test_ipfs_request_path(vector: dict[str, Any]) -> None:
    assert ipfs_request_path(vector["path"]) == vector["requestPath"]


@pytest.mark.parametrize("vector", _vectors("quote.json"))
def test_quoting_for_a_message(vector: dict[str, Any]) -> None:
    assert quote_for_message(vector["text"]) == vector["quoted"]

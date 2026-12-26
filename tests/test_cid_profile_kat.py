"""The shared CID-profile vectors: one verdict for every CID and ``ipfs://`` URI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.poe_standard import fetch_set_uri_rejection, parse_cid, validate_cid_profile

_CORPUS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "uri" / "cid-profile.json").read_text()
)


@pytest.mark.parametrize("vector", _CORPUS["valid_cid_vectors"], ids=lambda v: v["name"])
def test_a_cid_inside_the_profile_is_parsed(vector: dict[str, Any]) -> None:
    parsed = parse_cid(vector["cid"])
    assert parsed is not None
    assert parsed.version == vector["version"]
    assert parsed.codec == vector["codec"]
    assert parsed.multihash_code == vector["multihash_code"]
    assert parsed.digest.hex() == vector["digest_hex"]


@pytest.mark.parametrize("vector", _CORPUS["invalid_cid_vectors"], ids=lambda v: v["name"])
def test_a_cid_outside_the_profile_is_refused(vector: dict[str, Any]) -> None:
    assert parse_cid(vector["cid"]) is None
    assert validate_cid_profile(vector["cid"]) is False


@pytest.mark.parametrize("vector", _CORPUS["uri_vectors"], ids=lambda v: v["name"])
def test_an_ipfs_uri_gets_the_pinned_verdict(vector: dict[str, Any]) -> None:
    assert (fetch_set_uri_rejection(vector["uri"]) is None) is vector["valid"]

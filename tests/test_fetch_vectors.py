"""The shared vectors of the network layer: host canonicalisation, deny-list
decisions and redirect targets, as every implementation must decide them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.fetch import canonical_host, denied_host_of, redirect_target

_FIXTURES = Path(__file__).parent / "fixtures" / "verifier"
_DENY: dict[str, Any] = json.loads((_FIXTURES / "deny-hosts.json").read_text(encoding="utf-8"))
_REDIRECTS: dict[str, Any] = json.loads((_FIXTURES / "redirects.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("vector", _DENY["canonical"], ids=lambda vector: vector["host"])
def test_a_host_has_one_canonical_form(vector: dict[str, str]) -> None:
    assert canonical_host(vector["host"]) == vector["canonical"]


@pytest.mark.parametrize("vector", _DENY["decisions"], ids=lambda vector: vector["name"])
def test_the_deny_list_decides_by_the_host_of_the_address(vector: dict[str, Any]) -> None:
    denied = denied_host_of(vector["url"], vector["denyHosts"]) is not None
    assert denied == vector["denied"]


@pytest.mark.parametrize("vector", _REDIRECTS["vectors"], ids=lambda vector: vector["name"])
def test_a_redirect_leads_where_the_vectors_say(vector: dict[str, Any]) -> None:
    following = redirect_target(
        purpose=vector["purpose"],
        deny_hosts=vector["denyHosts"],
        start_url=vector["startUrl"],
        from_url=vector["fromUrl"],
        location=vector["location"],
    )
    assert following == vector["next"]

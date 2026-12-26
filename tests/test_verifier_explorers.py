"""Replays the shared explorer vectors: one verification run each, against a
network that knows exactly the answers the vector lists."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from cardanowall.verifier import (
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifyTxInput,
    verify_report_to_dict,
    verify_tx,
)

_VECTORS: list[dict[str, Any]] = json.loads(
    (Path(__file__).parent / "fixtures" / "verifier" / "explorers.json").read_text(encoding="utf-8")
)["vectors"]

_INPUT_NAMES = {
    "txHash": "tx_hash",
    "cardanoGatewayChain": "cardano_gateway_chain",
    "cardanoNetwork": "cardano_network",
    "blockfrostProjectId": "blockfrost_project_id",
    "minExplorers": "min_explorers",
    "denyHosts": "deny_hosts",
}


@pytest.mark.parametrize("vector", _VECTORS, ids=lambda vector: vector["name"])
def test_explorer_vector(vector: dict[str, Any]) -> None:
    requests: list[str] = []
    unlisted: list[str] = []

    async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        requests.append(url)
        listed = next(
            (
                response
                for response in vector["responses"]
                if response["url"] == url and response["method"] == options.method
            ),
            None,
        )
        if listed is None:
            unlisted.append(f"{options.method} {url}")
            return FetchOutboundResult(status=500, body=b"")
        text = (
            json.dumps(listed["json"], separators=(",", ":"), ensure_ascii=False)
            if "json" in listed
            else listed.get("text", "")
        )
        return FetchOutboundResult(status=listed["status"], body=text.encode("utf-8"))

    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                **{_INPUT_NAMES[name]: value for name, value in vector["input"].items()},
                fetch_outbound=transport,
            )
        )
    )

    expected = vector["expected"]
    assert unlisted == []
    assert requests == expected["requests"]
    shown = verify_report_to_dict(report)
    assert {
        "verdict": shown["verdict"],
        "network": shown["network"],
        "issues": [issue["code"] for issue in shown["issues"]],
        "confirmationDepth": shown.get("confirmationDepth"),
        "block_time": shown.get("block_time"),
        "block_slot": shown.get("block_slot"),
        "chainFactSources": shown.get("chainFactSources"),
    } == {
        "verdict": expected["verdict"],
        "network": expected["network"],
        "issues": expected["issues"],
        "confirmationDepth": expected.get("confirmationDepth"),
        "block_time": expected.get("block_time"),
        "block_slot": expected.get("block_slot"),
        "chainFactSources": expected.get("chainFactSources"),
    }

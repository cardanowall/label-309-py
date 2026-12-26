"""Arguments a run cannot work with are refused before any request, with the
name of the field at fault."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

import pytest

from cardanowall._crypto.hash import sha256
from cardanowall.verifier import (
    DecryptionPassphrase,
    DecryptionRecipient,
    FetchOutbound,
    VerifierInputError,
    VerifyLimits,
    VerifyResolvedInput,
    VerifyTxInput,
    resolve_cardano_tx,
    verify_resolved,
    verify_tx,
)

from ._records import carry, network, utf8

CARRIED = carry({"items": [{"hashes": {"sha2-256": sha256(utf8("content"))}}]})
TX_HASH = CARRIED.tx_hash


def field_refused(run: Callable[[FetchOutbound], Awaitable[object]]) -> str:
    net = network()
    with pytest.raises(VerifierInputError) as refused:
        asyncio.run(run(net.transport))  # type: ignore[arg-type]
    assert net.asked == []
    assert refused.value.code == "INVALID_INPUT"
    # The message starts with the field it is about.
    assert str(refused.value).startswith(f"{refused.value.field} ")
    return refused.value.field


def tx(over: dict[str, Any]) -> str:
    return field_refused(
        lambda transport: verify_tx(
            VerifyTxInput(**{"tx_hash": TX_HASH, "fetch_outbound": transport, **over})
        )
    )


def resolved(over: dict[str, Any]) -> str:
    members = {
        "tx_hash": TX_HASH,
        "metadata_cbor": CARRIED.metadata_cbor,
        "confirmation_depth": 50,
        "block_time": 1700000000,
    }
    return field_refused(
        lambda transport: verify_resolved(
            VerifyResolvedInput(**{**members, "fetch_outbound": transport, **over})
        )
    )


@pytest.mark.parametrize(
    ("over", "field"),
    [
        pytest.param({"tx_hash": "abc"}, "tx_hash", id="a hash that is not 64 hex digits"),
        pytest.param({"tx_hash": f"0x{TX_HASH}"}, "tx_hash", id="a hash with a 0x prefix"),
        pytest.param({"tx_hash": f"{TX_HASH}\n"}, "tx_hash", id="a hash with a line end"),
        pytest.param({"tx_hash": 5}, "tx_hash", id="a hash that is not text"),
        pytest.param({"cardano_network": "preview"}, "cardano_network", id="an unknown network"),
        pytest.param({"profile": "everything"}, "profile", id="an unknown profile"),
        pytest.param(
            {"confirmation_depth_threshold": -1},
            "confirmation_depth_threshold",
            id="a negative threshold",
        ),
        pytest.param(
            {"confirmation_depth_threshold": 1.5},
            "confirmation_depth_threshold",
            id="a fractional threshold",
        ),
        pytest.param(
            {"confirmation_depth_threshold": True},
            "confirmation_depth_threshold",
            id="a threshold that is a truth value",
        ),
        pytest.param(
            {"confirmation_depth_threshold": 2**32},
            "confirmation_depth_threshold",
            id="a threshold above 32 bits",
        ),
        pytest.param({"limits": {"idle_timeout_ms": 5}}, "limits", id="limits that are no limits"),
        pytest.param(
            {"limits": VerifyLimits(idle_timeout_ms=0)},
            "limits.idle_timeout_ms",
            id="a limit of zero",
        ),
        pytest.param(
            {"limits": VerifyLimits(max_fetch_bytes=1.5)},  # type: ignore[arg-type]
            "limits.max_fetch_bytes",
            id="a limit that is not a whole number",
        ),
        pytest.param(
            {"limits": VerifyLimits(max_fetch_bytes=None)},  # type: ignore[arg-type]
            "limits.max_fetch_bytes",
            id="None for a limit that cannot be lifted",
        ),
        pytest.param(
            {"cardano_gateway_chain": ["ftp://explorer.example"]},
            "cardano_gateway_chain[0]",
            id="an explorer that is not http(s)",
        ),
        pytest.param(
            {"cardano_gateway_chain": ["https://u:p@explorer.example"]},
            "cardano_gateway_chain[0]",
            id="an explorer address with credentials",
        ),
        pytest.param(
            {"cardano_gateway_chain": ["https://a.example", "https://b.example/?key=1"]},
            "cardano_gateway_chain[1]",
            id="an explorer address with a query",
        ),
        pytest.param(
            {"cardano_gateway_chain": "https://a.example"},
            "cardano_gateway_chain",
            id="one address where a list of them belongs",
        ),
        pytest.param(
            {"arweave_gateway_chain": ["https://a.example/#x"]},
            "arweave_gateway_chain[0]",
            id="a gateway address with a fragment",
        ),
        pytest.param(
            {"ipfs_gateway_chain": ["ipfs.example"]},
            "ipfs_gateway_chain[0]",
            id="a gateway that is not an address",
        ),
        pytest.param({"cardano_gateway_chain": []}, "cardano_gateway_chain", id="no explorer"),
        pytest.param(
            {
                "cardano_gateway_chain": ["https://a.example", "https://a.example/"],
                "min_explorers": 2,
            },
            "min_explorers",
            id="more explorers required than configured",
        ),
        pytest.param(
            {
                "cardano_gateway_chain": ["http://127.0.0.1/x", "HTTP://127.1:80/x"],
                "min_explorers": 2,
            },
            "min_explorers",
            id="more explorers required than configured, one of them spelled twice",
        ),
        pytest.param({"min_explorers": 0}, "min_explorers", id="zero required explorers"),
        pytest.param({"decryption": [{}]}, "decryption[0]", id="a keyring entry that is none"),
        pytest.param(
            {
                "decryption": [
                    DecryptionPassphrase(passphrase="p"),
                    DecryptionRecipient(recipient_secret_key=bytes(31)),
                ]
            },
            "decryption[1].recipient_secret_key",
            id="a recipient key that is not 32 bytes",
        ),
        pytest.param(
            {"decryption": [DecryptionPassphrase(passphrase=7)]},  # type: ignore[arg-type]
            "decryption[0].passphrase",
            id="a passphrase that is not text",
        ),
        pytest.param(
            {"ciphertext_bytes": {-1: b"\x00"}},
            "ciphertext_bytes",
            id="ciphertext under a key that is no item index",
        ),
        pytest.param(
            {"merkle_leaves": {1.5: b"\x00"}},
            "merkle_leaves",
            id="a leaves list under a key that is no index",
        ),
        pytest.param(
            {"merkle_leaves": {0: "text"}}, "merkle_leaves[0]", id="a leaves list that is not bytes"
        ),
        pytest.param({"deny_hosts": [5]}, "deny_hosts", id="a deny list that is no list of names"),
        pytest.param({"deny_hosts": "localhost"}, "deny_hosts", id="a deny list that is one name"),
        pytest.param({"fetch_content": "no"}, "fetch_content", id="a fetch_content that is text"),
        pytest.param({"on_progress": True}, "on_progress", id="a progress callback that is none"),
        pytest.param({"on_plaintext": {}}, "on_plaintext", id="a plaintext callback that is none"),
    ],
)
def test_verify_tx_refuses(over: dict[str, Any], field: str) -> None:
    assert tx(over) == field


def test_accepts_a_second_explorer_through_the_blockfrost_project_id() -> None:
    net = network()
    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                tx_hash=TX_HASH,
                blockfrost_project_id="project",
                min_explorers=2,
                fetch_outbound=net.transport,
            )
        )
    )
    assert report.verdict == "unverifiable"
    assert {urlsplit(url).hostname for url in net.asked} == {
        "api.koios.rest",
        "cardano-mainnet.blockfrost.io",
    }


@pytest.mark.parametrize(
    ("over", "field"),
    [
        pytest.param({"confirmation_depth": 0}, "confirmation_depth", id="a depth of zero"),
        pytest.param({"confirmation_depth": 2.5}, "confirmation_depth", id="a fractional depth"),
        pytest.param({"block_time": -1}, "block_time", id="a negative block time"),
        pytest.param(
            {"block_time": 253402300800}, "block_time", id="a block time beyond the year 9999"
        ),
        pytest.param({"block_slot": 1.5}, "block_slot", id="a slot that is not a whole number"),
        pytest.param({"block_slot": 2**53}, "block_slot", id="a slot above the exact integers"),
        pytest.param({"metadata_cbor": "a0"}, "metadata_cbor", id="a record body that is text"),
        pytest.param({"tx_cbor": "a0"}, "tx_cbor", id="a transaction that is text"),
        pytest.param({"tx_hash": ""}, "tx_hash", id="a hash that is not 64 hex digits"),
    ],
)
def test_verify_resolved_refuses(over: dict[str, Any], field: str) -> None:
    assert resolved(over) == field


def test_verify_resolved_accepts_the_largest_values() -> None:
    report = asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=TX_HASH,
                metadata_cbor=CARRIED.metadata_cbor,
                confirmation_depth=1,
                confirmation_depth_threshold=0,
                block_time=253402300799,
                block_slot=2**53 - 1,
            )
        )
    )
    assert report.verdict == "valid"


@pytest.mark.parametrize(
    ("over", "field"),
    [
        pytest.param({"tx_hash": "zz"}, "tx_hash", id="a hash that is not 64 hex digits"),
        pytest.param({"min_explorers": 2}, "min_explorers", id="more explorers than configured"),
        pytest.param({"cardano_network": "testnet"}, "cardano_network", id="an unknown network"),
        pytest.param({"deny_hosts": "localhost"}, "deny_hosts", id="a deny list that is one name"),
        pytest.param(
            {"limits": VerifyLimits(explorer_timeout_ms=0)},
            "limits.explorer_timeout_ms",
            id="a limit of zero",
        ),
    ],
)
def test_resolve_cardano_tx_refuses(over: dict[str, Any], field: str) -> None:
    assert (
        field_refused(
            lambda transport: resolve_cardano_tx(
                **{"tx_hash": TX_HASH, "fetch_outbound": transport, **over}
            )
        )
        == field
    )

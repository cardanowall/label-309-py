"""The resolver on its own: a caller that wants the transaction and its chain
facts, and no report, asks it directly."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from cardanowall._crypto.hash import blake2b_256
from cardanowall.verifier import (
    ExplorerChainFacts,
    HttpCallRecord,
    ResolvedTx,
    ResolveFailure,
    ResolveOutcome,
    VerifierInputError,
    resolve_cardano_tx,
)

from ._records import KOIOS, Route, at, carry, koios, network

TX = carry({"items": [{"hashes": {"sha2-256": bytes(32)}}]})
SECOND = "https://second.example"


def resolve(routes: list[Route], **arguments: Any) -> ResolveOutcome:
    members: dict[str, Any] = {
        "tx_hash": TX.tx_hash,
        "cardano_gateway_chain": [KOIOS],
        "fetch_outbound": network(*routes).transport,
        **arguments,
    }
    return asyncio.run(resolve_cardano_tx(**members))


def test_hands_back_the_bytes_bound_to_the_hash_the_chain_facts_and_who_stated_them() -> None:
    audit: list[HttpCallRecord] = []
    resolved = resolve([koios(TX)], tx_hash=TX.tx_hash.upper(), audit_trail=audit)
    assert isinstance(resolved, ResolvedTx)
    assert resolved.tx_hash == TX.tx_hash
    assert resolved.network == "mainnet"
    assert resolved.tx_cbor == TX.tx_cbor
    assert blake2b_256(resolved.components.tx_body).hex() == TX.tx_hash
    assert (resolved.confirmation_depth, resolved.block_time, resolved.block_slot) == (
        50,
        1700000000,
        99,
    )
    assert resolved.sources == (
        ExplorerChainFacts(
            provider="koios",
            url=KOIOS,
            confirmation_depth=50,
            block_time=1700000000,
            block_slot=99,
        ),
    )
    # Every request of the run stands in the trail the caller handed in.
    assert [(call.url, call.status, call.purpose) for call in audit] == [
        (f"{KOIOS}/tx_cbor", 200, "cardano"),
        (f"{KOIOS}/tx_info", 200, "cardano"),
        (f"{KOIOS}/tip", 200, "cardano"),
    ]


def test_states_the_smallest_depth_of_the_explorers_that_agree() -> None:
    resolved = resolve(
        [koios(TX, 50), koios(TX, 40, SECOND)],
        cardano_gateway_chain=[KOIOS, SECOND],
        min_explorers=2,
    )
    assert isinstance(resolved, ResolvedTx)
    assert resolved.confirmation_depth == 40
    assert [source.url for source in resolved.sources] == [KOIOS, SECOND]


def test_a_transaction_no_explorer_knows_is_not_found() -> None:
    outcome = resolve([at(f"{KOIOS}/tx_cbor", b"[]")])
    assert isinstance(outcome, ResolveFailure)
    assert outcome.code == "TX_NOT_FOUND"


def test_explorers_that_do_not_answer_are_unavailable_and_their_calls_are_on_record() -> None:
    audit: list[HttpCallRecord] = []
    outcome = resolve([], audit_trail=audit)
    assert isinstance(outcome, ResolveFailure)
    assert outcome.code == "PROVIDER_UNAVAILABLE"
    assert [(call.url, call.status) for call in audit] == [(f"{KOIOS}/tx_cbor", 500)]


def test_bytes_that_are_another_transaction_are_an_integrity_mismatch() -> None:
    other = carry({"items": [{"hashes": {"sha2-256": bytes([1]) * 32}}]})
    served = json.dumps([{"tx_hash": TX.tx_hash, "cbor": other.tx_cbor.hex()}]).encode("utf-8")
    outcome = resolve([at(f"{KOIOS}/tx_cbor", served)])
    assert isinstance(outcome, ResolveFailure)
    assert outcome.code == "TX_INTEGRITY_MISMATCH"


@pytest.mark.parametrize(
    ("arguments", "field"),
    [
        ({"tx_hash": "not a hash"}, "tx_hash"),
        ({"cardano_network": "testnet"}, "cardano_network"),
        ({"cardano_gateway_chain": ["ftp://explorer.example"]}, "cardano_gateway_chain[0]"),
        ({"min_explorers": 0}, "min_explorers"),
        ({"deny_hosts": "localhost"}, "deny_hosts"),
    ],
)
def test_an_argument_it_cannot_work_with_is_refused_before_any_request(
    arguments: dict[str, Any], field: str
) -> None:
    net = network(koios(TX))
    with pytest.raises(VerifierInputError) as refused:
        resolve([], fetch_outbound=net.transport, **arguments)
    assert refused.value.field == field
    assert net.asked == []

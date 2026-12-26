"""Replay of the Cardano vectors under ``tests/fixtures/cardano/``.

``tx-binding.json``: a transaction is the one that was asked for when the
Blake2b-256 of its body is the requested hash and the body commits to the
auxiliary data as it was fetched. ``tx-envelope-encodings.json``: whole
transactions in the encodings the ledger accepts outside the record
(indefinite lengths, deeply nested Plutus data, 64-bit integers).
``confirmation-depth.json``: the depth is counted in blocks from the tip, and
a depth below the threshold leaves the run pending.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.hash import blake2b_256
from cardanowall.poe_standard import encode_poe_record
from cardanowall.verifier import (
    FetchOutboundOptions,
    FetchOutboundResult,
    Label309ReassemblyFail,
    Label309ReassemblyOk,
    TxBindingFail,
    TxBindingOk,
    VerifyTxInput,
    auxiliary_data_hash_from_tx_body,
    bind_transaction_bytes,
    reassemble_label_309_value,
    slice_tx_components,
    unwrap_auxiliary_data,
    verify_tx,
)

from ._records import KOIOS, answer_json, network, tx_carrying

_FIXTURES = Path(__file__).parent / "fixtures" / "cardano"


def _vectors(filename: str) -> list[dict[str, Any]]:
    doc = json.loads((_FIXTURES / filename).read_text(encoding="utf-8"))
    return cast("list[dict[str, Any]]", doc["vectors"])


_TX_BINDING = _vectors("tx-binding.json")
_TX_ENVELOPE = _vectors("tx-envelope-encodings.json")
_CONFIRMATION_DEPTH = _vectors("confirmation-depth.json")


@pytest.mark.parametrize("vector", _TX_BINDING, ids=lambda v: cast("str", v["name"]))
def test_tx_binding(vector: dict[str, Any]) -> None:
    tx_body = bytes.fromhex(vector["transaction_body_cbor_hex"])
    auxiliary_data = bytes.fromhex(vector["auxiliary_data_cbor_hex"])
    expected = cast("dict[str, Any]", vector["expected"])

    binding = bind_transaction_bytes(
        requested_tx_hash_hex=vector["requested_tx_hash_hex"],
        tx_body=tx_body,
        auxiliary_data=auxiliary_data,
    )
    if expected.get("error_code") == "TX_INTEGRITY_MISMATCH":
        assert isinstance(binding, TxBindingFail)
        return

    assert isinstance(binding, TxBindingOk)
    if "computed_tx_hash_hex" in expected:
        assert blake2b_256(tx_body).hex() == expected["computed_tx_hash_hex"]
    if "computed_auxiliary_data_hash_hex" in expected:
        assert blake2b_256(auxiliary_data).hex() == expected["computed_auxiliary_data_hash_hex"]

    unwrapped = unwrap_auxiliary_data(auxiliary_data)
    if expected.get("error_code") == "METADATA_NOT_FOUND":
        # The transaction is the one asked for, and it carries no label 309.
        assert unwrapped.label_309 is None
        return
    assert unwrapped.label_309 is not None
    reassembly = reassemble_label_309_value(unwrapped.label_309)
    assert isinstance(reassembly, Label309ReassemblyOk)
    assert reassembly.body.hex() == expected["record_body_hex"]


@pytest.mark.parametrize("vector", _TX_ENVELOPE, ids=lambda v: cast("str", v["name"]))
def test_tx_envelope_encodings(vector: dict[str, Any]) -> None:
    expected = cast("dict[str, Any]", vector["expected"])
    components = slice_tx_components(bytes.fromhex(vector["transaction_cbor_hex"]))
    assert components.auxiliary_data is not None
    assert blake2b_256(components.tx_body).hex() == expected["transaction_body_blake2b256"]
    assert blake2b_256(components.witness_set).hex() == expected["witness_set_blake2b256"]
    assert blake2b_256(components.auxiliary_data).hex() == expected["auxiliary_data_blake2b256"]
    committed = auxiliary_data_hash_from_tx_body(components.tx_body)
    assert committed is not None
    assert committed.hex() == expected["auxiliary_data_blake2b256"]

    unwrapped = unwrap_auxiliary_data(components.auxiliary_data)
    # Decimal text in the vectors: a label may be above 2^53 - 1.
    assert [str(label) for label in unwrapped.metadata_labels] == expected["metadata_labels"]
    assert unwrapped.label_309 is not None
    reassembly = reassemble_label_309_value(unwrapped.label_309)
    if "error_code" in expected:
        assert isinstance(reassembly, Label309ReassemblyFail)
        assert reassembly.issue.code == expected["error_code"]
    else:
        assert isinstance(reassembly, Label309ReassemblyOk)
        assert reassembly.body.hex() == expected["record_body_hex"]


@pytest.mark.parametrize("vector", _CONFIRMATION_DEPTH, ids=lambda v: cast("str", v["name"]))
def test_confirmation_depth(vector: dict[str, Any]) -> None:
    tx = tx_carrying(encode_poe_record({"v": 1, "items": [{"hashes": {"sha2-256": bytes(32)}}]}))

    # An explorer that states the two heights and leaves the counting to the
    # verifier.
    def explorer(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult | None:
        if url == f"{KOIOS}/tx_cbor":
            return answer_json([{"tx_hash": tx.tx_hash, "cbor": tx.tx_cbor.hex()}])
        if url == f"{KOIOS}/tx_info":
            return answer_json(
                [
                    {
                        "tx_hash": tx.tx_hash,
                        "tx_timestamp": 1700000000,
                        "absolute_slot": 99,
                        "block_height": vector["block_height"],
                    }
                ]
            )
        if url == f"{KOIOS}/tip":
            return answer_json([{"block_height": vector["tip_height"]}])
        return None

    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                tx_hash=tx.tx_hash,
                cardano_gateway_chain=[KOIOS],
                confirmation_depth_threshold=vector["threshold"],
                fetch_outbound=network(explorer).transport,
            )
        )
    )
    assert report.confirmation_depth == vector["expected_depth"]
    expected = cast("dict[str, Any]", vector["expected"])
    if expected["status"] == "pending":
        assert report.verdict == "pending"
        assert report.exit_code == 3
        assert [issue.code for issue in report.issues] == [expected["code"]]
    else:
        assert report.verdict == "valid"
        assert report.exit_code == 0
        assert report.issues == ()

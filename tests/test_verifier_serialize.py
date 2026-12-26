"""The JSON form of a report: what is left out, what stays null, how the
values of a record are written, and that every report a run produces is one
the published schema describes. The projection of record values is pinned by
``tests/fixtures/verifier/record-projection.json``, vectors shared with the
other implementations; the schema is ``tests/fixtures/verify-report.schema.json``.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, cast

import jsonschema
import pytest

from cardanowall._crypto.cbor import decode_canonical_cbor
from cardanowall._crypto.hash import sha256
from cardanowall.poe_standard import PoeRecord
from cardanowall.verifier import (
    CallerChainFacts,
    FetchOutboundOptions,
    FetchOutboundResult,
    HttpCallRecord,
    VerifyRecordSignature,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxOutput,
    VerifyTxSummary,
    verify_report_to_dict,
    verify_resolved,
)

from ._records import AR_TXID, carry, utf8

_FIXTURES = Path(__file__).parent / "fixtures"
_SCHEMA = json.loads((_FIXTURES / "verify-report.schema.json").read_text(encoding="utf-8"))
_PROJECTION = json.loads(
    (_FIXTURES / "verifier" / "record-projection.json").read_text(encoding="utf-8")
)["vectors"]
_ENVELOPES = {
    vector["name"]: vector
    for vector in json.loads(
        (_FIXTURES / "cardano" / "tx-envelope-encodings.json").read_text(encoding="utf-8")
    )["vectors"]
}


def report_with(**members: Any) -> VerifyReport:
    return VerifyReport(
        **{
            "verdict": "valid",
            "exit_code": 0,
            "issues": (),
            "items": (),
            "merkle": (),
            "audit_trail": (),
            "network": "cardano:mainnet",
            "tx_hash": "00" * 32,
            "profile": "recipient-sealed",
            "confirmation_threshold": 15,
            **members,
        }
    )


def as_text(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


# -- the values of a record --------------------------------------------------------


@pytest.mark.parametrize("vector", _PROJECTION, ids=lambda v: cast("str", v["name"]))
def test_a_record_value_is_written_as_the_shared_vectors_pin_it(vector: dict[str, Any]) -> None:
    decoded = decode_canonical_cbor(bytes.fromhex(vector["cbor"]))
    written = verify_report_to_dict(report_with(record=cast("PoeRecord", decoded)))["record"]
    # Compared as text: the order of the members is part of what is pinned.
    assert as_text(written) == as_text(vector["expected"])


def test_nothing_makes_serialising_fail() -> None:
    odd = {
        "not_a_number": float("nan"),
        "infinite": float("-inf"),
        "fraction": 1.5,
        "unsafe": 2**60,
        "in_list": [None],
        "a_set": frozenset(),
        "a_type": int,
    }
    written = verify_report_to_dict(report_with(record=cast("PoeRecord", odd)))["record"]
    assert json.loads(json.dumps(written, allow_nan=False)) == {
        "not_a_number": "NaN",
        "infinite": "-Infinity",
        "fraction": 1.5,
        "unsafe": "1152921504606846976",
        "in_list": [None],
        "a_set": "frozenset()",
        "a_type": "<class 'int'>",
    }


# -- the members of a report -------------------------------------------------------


def test_leaves_out_what_is_absent_and_never_writes_null_for_it() -> None:
    written = verify_report_to_dict(
        report_with(
            confirmation_depth=20,
            block_time=1700000000,
            chain_fact_sources=(CallerChainFacts(confirmation_depth=20, block_time=1700000000),),
            signatures=(
                VerifyRecordSignature(
                    index=0, verdict="unsupported", reason="SIGNATURE_UNSUPPORTED"
                ),
            ),
        )
    )
    assert "block_slot" not in written
    assert "record" not in written
    assert written["chainFactSources"] == [
        {"source": "caller", "confirmationDepth": 20, "block_time": 1700000000}
    ]
    assert written["signatures"] == [
        {"index": 0, "verdict": "unsupported", "reason": "SIGNATURE_UNSUPPORTED"}
    ]
    assert "null" not in json.dumps(written)


def test_keeps_the_null_status_of_a_request_that_got_no_answer() -> None:
    written = verify_report_to_dict(
        report_with(
            audit_trail=(
                HttpCallRecord(
                    url="https://example.com",
                    method="GET",
                    status=None,
                    bytes=0,
                    duration_ms=0,
                    purpose="cardano",
                ),
            )
        )
    )
    assert written["auditTrail"] == [
        {
            "url": "https://example.com",
            "method": "GET",
            "status": None,
            "bytes": 0,
            "durationMs": 0,
            "purpose": "cardano",
        }
    ]


def test_names_and_orders_the_members_as_the_schema_spells_them() -> None:
    written = verify_report_to_dict(
        report_with(
            confirmation_depth=20,
            block_time=1700000000,
            block_slot=99,
            tx_summary=VerifyTxSummary(
                fee_lovelace="170000",
                input_count=1,
                output_count=1,
                outputs=(VerifyTxOutput(address="addr1xyz", lovelace="5"),),
                total_output_lovelace="5",
                script_witness_count=0,
            ),
        )
    )
    assert list(written) == [
        "verdict",
        "exitCode",
        "issues",
        "items",
        "merkle",
        "auditTrail",
        "network",
        "txHash",
        "profile",
        "confirmationThreshold",
        "confirmationDepth",
        "block_time",
        "block_slot",
        "txSummary",
    ]
    assert written["txSummary"] == {
        "fee_lovelace": "170000",
        "input_count": 1,
        "output_count": 1,
        "outputs": [{"address": "addr1xyz", "lovelace": "5"}],
        "total_output_lovelace": "5",
        "script_witness_count": 0,
    }


def test_writes_a_slot_or_a_label_a_json_reader_would_round_as_its_decimal_digits() -> None:
    summary = VerifyTxSummary(
        fee_lovelace="0",
        input_count=0,
        output_count=0,
        outputs=(),
        total_output_lovelace="0",
        script_witness_count=0,
        invalid_before=2**53 - 1,
        invalid_hereafter=2**53,
    )
    written = verify_report_to_dict(report_with(tx_summary=summary))["txSummary"]
    assert (written["invalid_before"], written["invalid_hereafter"]) == (
        9007199254740991,
        "9007199254740992",
    )

    # A transaction whose auxiliary data hold a label of 64 bits beside 309.
    vector = _ENVELOPES["metadata-label-above-2-pow-53"]
    report = asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=vector["expected"]["transaction_body_blake2b256"],
                metadata_cbor=bytes.fromhex(vector["expected"]["record_body_hex"]),
                tx_cbor=bytes.fromhex(vector["transaction_cbor_hex"]),
                confirmation_depth=50,
                block_time=1700000000,
            )
        )
    )
    assert report.verdict == "valid"
    assert report.metadata_labels == (309, 18446744073709551615)
    written = verify_report_to_dict(report)
    assert written["metadataLabels"] == [309, "18446744073709551615"]
    jsonschema.validate(written, _SCHEMA)


# -- every report of a run is one the published schema describes --------------------

CONTENT = utf8("schema test")
HASH_ONLY = carry({"items": [{"hashes": {"sha2-256": sha256(CONTENT)}}]})
WITH_URI = carry(
    {"items": [{"hashes": {"sha2-256": sha256(CONTENT)}, "uris": [f"ar://{AR_TXID}"]}]}
)


async def _no_gateway(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
    return FetchOutboundResult(status=500, body=b"")


@pytest.mark.parametrize(
    ("verdict", "exit_code", "members"),
    [
        pytest.param(
            "valid",
            0,
            {"metadata_cbor": HASH_ONLY.metadata_cbor, "confirmation_depth": 42},
            id="valid",
        ),
        pytest.param(
            "pending",
            3,
            {"metadata_cbor": HASH_ONLY.metadata_cbor, "confirmation_depth": 1},
            id="pending",
        ),
        pytest.param(
            "failed",
            1,
            {"metadata_cbor": utf8("not a record"), "confirmation_depth": 42},
            id="failed",
        ),
        pytest.param(
            "unverifiable",
            2,
            {
                "metadata_cbor": WITH_URI.metadata_cbor,
                "confirmation_depth": 42,
                "fetch_outbound": _no_gateway,
            },
            id="unverifiable",
        ),
    ],
)
def test_the_report_of_a_run_is_one_the_published_schema_describes(
    verdict: str, exit_code: int, members: dict[str, Any]
) -> None:
    report = asyncio.run(
        verify_resolved(VerifyResolvedInput(tx_hash="0" * 64, block_time=1700000000, **members))
    )
    assert (report.verdict, report.exit_code) == (verdict, exit_code)
    jsonschema.validate(verify_report_to_dict(report), _SCHEMA)

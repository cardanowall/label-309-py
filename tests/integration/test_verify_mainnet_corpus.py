"""The reports of the corpus, byte for byte.

Every record of the shared corpus is replayed through the verifier, and the
report it gives is compared with the reference file of that transaction under
``tests/fixtures/verify-reports/``. The TypeScript and Rust verifiers are held
to the same files, which is what keeps the three in exact agreement.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

from cardanowall.verifier import (
    DecryptionRecipient,
    VerifyReport,
    VerifyTxInput,
    verify_report_to_dict,
    verify_tx,
)

from ._corpus_schema import CorpusRecord, validate_corpus
from ._stub_fetch import stub_fetch_from_record

# The corpus is synthetic and byte-deterministic.

CORPUS_PATH = Path(
    os.environ.get(
        "CARDANOWALL_NXDOMAIN_CORPUS_PATH",
        str(Path(__file__).resolve().parents[1] / "fixtures" / "mainnet-corpus.json"),
    )
)
FIXTURES_DIR = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "verify-reports"

CONFORMANCE_DENY: tuple[str, ...] = (
    "operator.example",
    "*.operator.example",
    "localhost",
    "127.0.0.1",
)


def _load_corpus() -> list[CorpusRecord]:
    if not CORPUS_PATH.exists():
        return []
    return validate_corpus(json.loads(CORPUS_PATH.read_text(encoding="utf-8")))["records"]


CORPUS: list[CorpusRecord] = _load_corpus()


def _is_denied_operator_host(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip("[]").rstrip(".").lower()
    return host == "operator.example" or host.endswith(".operator.example")


def test_corpus_has_at_least_100_records() -> None:
    assert len(CORPUS) >= 100, f"mainnet corpus has {len(CORPUS)} records; require >= 100"


def test_corpus_exercises_the_surfaces_of_a_report() -> None:
    # Signatures, sealed items, fetched content, Merkle commitments and the
    # description of the transaction must all occur, or the reference files
    # would never hold those members.
    reports = [
        json.loads((FIXTURES_DIR / f"{record['tx_hash']}.json").read_text(encoding="utf-8"))
        for record in CORPUS
    ]

    def some(holds: Callable[[dict[str, Any]], bool]) -> bool:
        return any(holds(report) for report in reports)

    assert some(lambda report: len(report.get("signatures", [])) > 0)
    assert some(
        lambda report: any(
            item.get("decryption", {}).get("decrypted") is True for item in report["items"]
        )
    )
    assert some(lambda report: any(item["contentCheck"] == "checked" for item in report["items"]))
    assert some(
        lambda report: any(entry["contentCheck"] == "checked" for entry in report["merkle"])
    )
    assert some(lambda report: len(report.get("txWitnesses", [])) > 0)
    assert some(lambda report: "fee_lovelace" in report.get("txSummary", {}))
    assert all(isinstance(report.get("metadataLabels"), list) for report in reports)


_PARAMETRIZED_CORPUS = CORPUS or [{"tx_hash": "0" * 64}]


def _reference_text(report: VerifyReport) -> str:
    """A report as the reference files hold it. The time a call took is
    measured, so it is the one member no two runs share: it is written as 0."""
    written = verify_report_to_dict(report)
    for call in written["auditTrail"]:
        call["durationMs"] = 0
    return json.dumps(written, sort_keys=True, indent=2, ensure_ascii=False) + "\n"


def _verify_input(record: CorpusRecord) -> VerifyTxInput:
    # As the writer of the reference files runs it: a record of the Blockfrost
    # provider is resolved through Blockfrost, and the recipient keys of the
    # record are the keyring of the run.
    use_blockfrost = record.get("provider") == "blockfrost"
    decryption = tuple(
        DecryptionRecipient(recipient_secret_key=bytes.fromhex(r["secret_key"]))
        for r in record.get("recipient_secret_keys", [])
    )
    return VerifyTxInput(
        tx_hash=record["tx_hash"],
        cardano_gateway_chain=() if use_blockfrost else ("https://api.koios.rest/api/v1",),
        # One Arweave gateway, so that the audit trail does not depend on the
        # default list of gateways and its order.
        arweave_gateway_chain=("https://arweave.net",),
        blockfrost_project_id="corpus" if use_blockfrost else None,
        decryption=decryption if len(decryption) > 0 else None,
        deny_hosts=CONFORMANCE_DENY,
        fetch_outbound=stub_fetch_from_record(record),
    )


@pytest.mark.parametrize(
    "record", _PARAMETRIZED_CORPUS, ids=[r["tx_hash"] for r in _PARAMETRIZED_CORPUS]
)
def test_verify_report_matches_expected_fixture(record: CorpusRecord) -> None:
    result = asyncio.run(verify_tx(_verify_input(record)))
    actual = _reference_text(result)
    expected = (FIXTURES_DIR / f"{record['tx_hash']}.json").read_text(encoding="utf-8")
    assert actual == expected, (
        f"VerifyReport diverged from expected fixture for tx {record['tx_hash']}"
    )
    assert result.verdict == record["expected_verdict"]
    assert all(not _is_denied_operator_host(c.url) for c in result.audit_trail)

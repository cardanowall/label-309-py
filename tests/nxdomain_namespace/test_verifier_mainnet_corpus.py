"""The verifier needs no operator: the corpus under a deny list, and DNS.

Layer 1 (the parametrised tests): every record of the corpus resolves to its
expected verdict with the conformance deny list and with an empty one, and
no request goes to an ``operator.example`` host either way. Independence of
the service is a property of the verifier, not of the deny list.

Layer 2 (the last test, run only in a container whose resolver answers
NXDOMAIN for ``operator.example``): the default transport fails to reach that
host.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from urllib.parse import urlparse

import pytest

from cardanowall.verifier import (
    DecryptionRecipient,
    FetchOutboundOptions,
    OutboundFailedError,
    VerifyTxInput,
    default_fetch_outbound,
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

_PLACEHOLDER: list[CorpusRecord] = [{"tx_hash": "0" * 64}]
_CORPUS_OR_PLACEHOLDER = CORPUS or _PLACEHOLDER


def _is_denied_operator_host(url: str) -> bool:
    host = (urlparse(url).hostname or "").strip("[]").rstrip(".").lower()
    return host == "operator.example" or host.endswith(".operator.example")


def _verify_input(record: CorpusRecord, deny_hosts: tuple[str, ...]) -> VerifyTxInput:
    # A record of the Blockfrost provider is resolved through Blockfrost, and
    # the recipient keys of the record are the keyring of the run.
    use_blockfrost = record.get("provider") == "blockfrost"
    decryption = tuple(
        DecryptionRecipient(recipient_secret_key=bytes.fromhex(r["secret_key"]))
        for r in record.get("recipient_secret_keys", [])
    )
    return VerifyTxInput(
        tx_hash=record["tx_hash"],
        cardano_gateway_chain=() if use_blockfrost else ("https://api.koios.rest/api/v1",),
        # One Arweave gateway, so that the run does not depend on the default
        # list of gateways and its order.
        arweave_gateway_chain=("https://arweave.net",),
        blockfrost_project_id="corpus" if use_blockfrost else None,
        decryption=decryption if len(decryption) > 0 else None,
        deny_hosts=deny_hosts,
        fetch_outbound=stub_fetch_from_record(record),
    )


@pytest.mark.nxdomain
@pytest.mark.parametrize(
    "record", _CORPUS_OR_PLACEHOLDER, ids=[r["tx_hash"] for r in _CORPUS_OR_PLACEHOLDER]
)
def test_verifies_record_with_conformance_deny_hosts(record: CorpusRecord) -> None:
    result = asyncio.run(verify_tx(_verify_input(record, CONFORMANCE_DENY)))
    assert result.verdict == record["expected_verdict"]
    assert all(not _is_denied_operator_host(c.url) for c in result.audit_trail)


@pytest.mark.nxdomain
@pytest.mark.parametrize(
    "record", _CORPUS_OR_PLACEHOLDER, ids=[r["tx_hash"] for r in _CORPUS_OR_PLACEHOLDER]
)
def test_verifies_record_with_empty_deny_hosts(record: CorpusRecord) -> None:
    result = asyncio.run(verify_tx(_verify_input(record, ())))
    assert result.verdict == record["expected_verdict"]
    assert all(not _is_denied_operator_host(c.url) for c in result.audit_trail)


@pytest.mark.nxdomain
@pytest.mark.skipif(
    not os.environ.get("CARDANOWALL_NXDOMAIN_LAYER2"),
    reason="Layer 2 requires Docker container with NXDOMAIN resolver",
)
def test_rejects_direct_fetch_to_cardanowall_via_dns_nxdomain() -> None:
    async def go() -> None:
        with pytest.raises(OutboundFailedError):
            await default_fetch_outbound(
                "https://operator.example/probe",
                FetchOutboundOptions(method="GET", purpose="cardano"),
            )

    asyncio.run(go())

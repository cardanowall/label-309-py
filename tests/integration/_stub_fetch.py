"""A transport that replays the answers a corpus record captured.

An address is routed to its captured answer; one the record has no answer for
fails the test with the address named.

Two explorers are served: Koios (``/tx_cbor``, ``/tx_info``, ``/tip``) and
Blockfrost (``/txs/{hash}/cbor``, ``/txs/{hash}``, ``/blocks/latest``). On
both, the depth is the tip height less the block height, plus one.

JSON is written without spaces, so that the byte counts of the audit trail
are those of every other implementation.
"""

from __future__ import annotations

import json
from typing import Any

from cardanowall.verifier import (
    FetchOutbound,
    FetchOutboundOptions,
    FetchOutboundResult,
)

from ._corpus_schema import CorpusRecord


def _json_response(value: Any) -> FetchOutboundResult:
    return FetchOutboundResult(
        status=200, body=json.dumps(value, separators=(",", ":")).encode("utf-8")
    )


def stub_fetch_from_record(record: CorpusRecord) -> FetchOutbound:
    captures = record["captured_gateway_responses"]
    arweave = captures.get("arweave_responses", {})

    async def stub(url: str, opts: FetchOutboundOptions) -> FetchOutboundResult:
        if url.endswith("/tx_cbor"):
            return _json_response(captures.get("koios_tx_cbor", []))
        if url.endswith("/tx_info"):
            return _json_response(captures.get("koios_tx_info", []))
        if url.endswith("/tip"):
            return _json_response(captures.get("koios_tip", []))
        if url.endswith("/blocks/latest"):
            return _json_response(captures.get("blockfrost_blocks_latest", {}))
        if url.endswith("/cbor") and "/txs/" in url:
            return _json_response(captures.get("blockfrost_tx_cbor", {}))
        if "/txs/" in url:
            return _json_response(captures.get("blockfrost_tx", {}))
        # Captured content (item bytes, leaves lists, ciphertext) is served by
        # its transaction id, whichever gateway the verifier asks for it.
        for ar_tx_id, hex_str in arweave.items():
            if url.endswith(f"/{ar_tx_id}"):
                return FetchOutboundResult(status=200, body=bytes.fromhex(hex_str))
        raise RuntimeError(f"stub_fetch: no captured response for {opts.method} {url}")

    return stub

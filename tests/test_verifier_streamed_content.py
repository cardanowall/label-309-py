"""Content of a plain item is hashed while it arrives and never held, so the
byte ceiling of a fetch is a policy and not a memory bound.

The gateway of these tests hands out every piece in one and the same buffer,
which it overwrites for the next piece. A verifier that kept pieces to hash
them later would hash the last piece many times over and could not arrive at
the digests of the content.
"""

from __future__ import annotations

import asyncio
import tracemalloc
from typing import Any

import pytest

from cardanowall._crypto.hash import blake2b_256, sha256
from cardanowall.verifier import (
    VerifyItemEntry,
    VerifyLimits,
    VerifyReport,
    VerifyResolvedInput,
    verify_resolved,
)

from ._records import AR_TXID, ARWEAVE, IPFS, carry, codes_at, raw_cid
from ._streamed import MIB, PIECE_BYTES, Streamed, content_of_streamed, sha256_of_streamed


def run(members: dict[str, Any], gateway: Streamed, **options: Any) -> VerifyReport:
    carried = carry(members)
    return asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=carried.tx_hash,
                metadata_cbor=carried.metadata_cbor,
                confirmation_depth=50,
                block_time=1700000000,
                arweave_gateway_chain=[ARWEAVE],
                ipfs_gateway_chain=[IPFS],
                fetch_outbound=gateway.transport,
                **options,
            )
        )
    )


PIECES_200_MIB = 200 * MIB // PIECE_BYTES


@pytest.fixture(scope="module")
def item_of_200_mib() -> dict[str, Any]:
    return {
        "items": [
            {
                "hashes": {"sha2-256": sha256_of_streamed(PIECES_200_MIB)},
                "uris": [f"ar://{AR_TXID}"],
            }
        ]
    }


def test_200_mib_are_checked_under_a_ceiling_that_admits_them_and_are_never_in_memory(
    item_of_200_mib: dict[str, Any],
) -> None:
    gateway = Streamed(PIECES_200_MIB)
    tracemalloc.start()
    try:
        report = run(
            item_of_200_mib,
            gateway,
            limits=VerifyLimits(max_fetch_bytes=256 * MIB, max_total_fetch_bytes=None),
        )
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert report.verdict == "valid"
    assert report.items == (VerifyItemEntry(content_check="checked"),)
    assert report.issues == ()
    assert [(call.status, call.bytes) for call in report.audit_trail] == [(200, 200 * MIB)]
    # All that the run allocated while 200 MiB went through it.
    assert peak < 8 * MIB


def test_200_mib_are_cut_at_the_default_ceiling_and_the_gateway_is_not_read_further(
    item_of_200_mib: dict[str, Any],
) -> None:
    gateway = Streamed(PIECES_200_MIB)
    report = run(item_of_200_mib, gateway)
    assert report.verdict == "unverifiable"
    assert report.items == (VerifyItemEntry(content_check="not_checked"),)
    assert codes_at(report) == [
        "CONTENT_UNAVAILABLE error items.0",
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
    ]
    # 64 MiB and the one piece that crossed them.
    assert gateway.handed_out == 64 * MIB // PIECE_BYTES + 1
    assert gateway.closed_early


def test_every_digest_the_item_names_is_computed_on_the_one_pass() -> None:
    content = content_of_streamed(5)
    hashes = {"sha2-256": sha256(content), "blake2b-256": blake2b_256(content)}
    uris = [f"ar://{AR_TXID}"]

    both = run({"items": [{"hashes": hashes, "uris": uris}]}, Streamed(5))
    assert both.items == (VerifyItemEntry(content_check="checked"),)

    wrong = {**hashes, "blake2b-256": blake2b_256(content[1:])}
    one = run({"items": [{"hashes": wrong, "uris": uris}]}, Streamed(5))
    assert one.items == (VerifyItemEntry(content_check="not_checked"),)
    assert codes_at(one) == [
        "CONTENT_UNAVAILABLE error items.0",
        "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
    ]


@pytest.mark.parametrize("alg", ["sha2-256", "blake2b-256"])
def test_the_content_is_checked_against_its_address_on_the_same_pass(alg: str) -> None:
    content = content_of_streamed(5)
    address = f"ipfs://{raw_cid(content, alg)}"

    # The bytes are what the address names, and not what the record commits to.
    other = {"sha2-256": sha256(content[1:])}
    condemned = run({"items": [{"hashes": other, "uris": [address]}]}, Streamed(5))
    assert condemned.verdict == "failed"
    assert codes_at(condemned) == ["URI_INTEGRITY_MISMATCH error items.0"]

    # The bytes are not what the address names: the gateway is at fault.
    served = run({"items": [{"hashes": other, "uris": [address]}]}, Streamed(4))
    assert served.verdict == "unverifiable"
    assert codes_at(served) == [
        "CONTENT_UNAVAILABLE error items.0",
        "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
    ]

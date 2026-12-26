"""Confirming a certificate against the chain, through the public function
and a scripted explorer: every state, every reason, and what a run asks."""

from __future__ import annotations

import asyncio
import dataclasses
import threading
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from cardanowall._crypto.cbor import encode_canonical_cbor
from cardanowall._crypto.hash import blake2b_256, sha256
from cardanowall._crypto.merkle_sha2_256 import merkle_sha2_256_root
from cardanowall.certificate import (
    CertificateAnchor,
    CertificateMerkle,
    CertificateTarget,
    InclusionCertificateConfirmResult,
    InclusionCertificateRejection,
    InclusionCertificateV1,
    InclusionCertificateVerifyResult,
    build_inclusion_certificate,
    confirm_inclusion_certificate,
)
from cardanowall.verifier import (
    ExplorerChainFacts,
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifierInputError,
    VerifyLimits,
)

from ._cancelled import cancelled
from ._records import KOIOS, CarriedTx, Route, answer_json, carry, koios, network, tx_carrying

LEAVES = [sha256(bytes([i])) for i in range(4)]
ROOT = merkle_sha2_256_root(LEAVES)
COMMIT = {"alg": "rfc9162-sha256", "root": ROOT, "leaf_count": 4}
OTHER_ROOT = {**COMMIT, "root": sha256(b"\x09")}
# The block the scripted explorer puts every transaction in.
BLOCK_TIME = 1_700_000_000
BLOCK_SLOT = 99

ANCHORED = carry({"merkle": [COMMIT]})


def certificate_for(
    tx_hash: str, *, network_name: str = "mainnet", block_time: int = BLOCK_TIME
) -> InclusionCertificateV1:
    return build_inclusion_certificate(
        anchor=CertificateAnchor(
            network=network_name,
            tx_hash=tx_hash,
            block_time=block_time,
            # A link the producer chose: no run may follow it.
            explorer_urls=("https://explorer.invalid/tx/1",),
        ),
        merkle=CertificateMerkle(tree_alg="rfc9162-sha256", root=ROOT, tree_size=4),
        leaves=LEAVES,
        targets=[CertificateTarget(leaf=LEAVES[2])],
    )


CERTIFICATE = certificate_for(ANCHORED.tx_hash)


def confirm(file: object, *routes: Route, **options: Any) -> InclusionCertificateConfirmResult:
    return asyncio.run(
        confirm_inclusion_certificate(file, fetch_outbound=network(*routes).transport, **options)
    )


def test_a_file_the_chain_agrees_with_is_confirmed_with_the_facts_of_the_chain() -> None:
    net = network(koios(ANCHORED))
    result = asyncio.run(confirm_inclusion_certificate(CERTIFICATE, fetch_outbound=net.transport))

    assert result.state == "confirmed"
    assert result.reason is None
    assert result.math.ok
    assert [(verdict.index, verdict.verified) for verdict in result.math.items] == [(2, True)]
    assert result.chain is not None
    assert dataclasses.asdict(result.chain) == {
        "tx_hash": ANCHORED.tx_hash,
        "network": "mainnet",
        "merkle_index": 0,
        "block_time": BLOCK_TIME,
        "block_slot": BLOCK_SLOT,
        "confirmation_depth": 50,
        "sources": (
            dataclasses.asdict(
                ExplorerChainFacts(
                    provider="koios",
                    url=KOIOS,
                    confirmation_depth=50,
                    block_time=BLOCK_TIME,
                    block_slot=BLOCK_SLOT,
                )
            ),
        ),
    }
    assert [(call.purpose, call.url, call.status) for call in result.audit_trail] == [
        ("cardano", f"{KOIOS}/tx_cbor", 200),
        ("cardano", f"{KOIOS}/tx_info", 200),
        ("cardano", f"{KOIOS}/tip", 200),
    ]
    # Only the explorer of the run was asked, never a link from the file.
    assert all(url.startswith(KOIOS) for url in net.asked)


def test_the_commitment_is_found_among_several_and_its_position_named() -> None:
    tx = carry({"merkle": [OTHER_ROOT, COMMIT]})
    result = confirm(certificate_for(tx.tx_hash), koios(tx))
    assert result.state == "confirmed"
    assert result.chain is not None
    assert result.chain.merkle_index == 1


def test_a_root_committed_twice_is_confirmed_at_the_commitment_of_the_file_s_size() -> None:
    tx = carry({"merkle": [{**COMMIT, "leaf_count": 5}, COMMIT]})
    result = confirm(certificate_for(tx.tx_hash), koios(tx))
    assert result.state == "confirmed"
    assert result.chain is not None
    assert result.chain.merkle_index == 1


def test_the_proofs_of_a_large_file_are_hashed_off_the_thread_of_the_event_loop() -> None:
    readers: list[int] = []

    class Watched(list[Any]):
        def __iter__(self) -> Any:
            readers.append(threading.get_ident())
            return super().__iter__()

    # 6000 items of three tree nodes each: more than a megabyte to hash.
    large = {**CERTIFICATE, "items": Watched(CERTIFICATE["items"] * 6000)}
    result = confirm(large, koios(ANCHORED))
    assert result.state == "confirmed"
    assert len(result.math.items) == 6000
    # The file is sized up where the run runs; it is read and hashed elsewhere.
    assert readers[-1] != threading.get_ident()


# -- rejected without a call: the file itself is wrong -----------------------------


def test_a_value_that_is_not_a_certificate_is_rejected_without_a_call() -> None:
    net = network()
    result = asyncio.run(
        confirm_inclusion_certificate({"format": "something else"}, fetch_outbound=net.transport)
    )
    assert result == InclusionCertificateConfirmResult(
        state="rejected",
        math=InclusionCertificateVerifyResult(
            ok=False,
            items=(),
            anchor_claim=None,
            rejection=InclusionCertificateRejection("UNSUPPORTED_FORMAT", ("format",)),
        ),
    )
    assert net.asked == []


def test_a_proof_that_does_not_fold_is_rejected_without_a_call_whatever_the_file_says() -> None:
    net = network(koios(ANCHORED))
    item = CERTIFICATE["items"][0]
    broken = {
        **CERTIFICATE,
        "items": [{**item, "proof": [sha256(b"\x07").hex(), *item["proof"][1:]]}],
    }
    result = asyncio.run(confirm_inclusion_certificate(broken, fetch_outbound=net.transport))
    assert (result.state, result.reason, result.chain) == ("rejected", None, None)
    assert [dataclasses.asdict(verdict) for verdict in result.math.items] == [
        {"index": 2, "leaf": LEAVES[2].hex(), "verified": False, "reason": "ROOT_MISMATCH"}
    ]
    assert result.audit_trail == ()
    assert net.asked == []


# -- rejected: the chain contradicts the file ---------------------------------------


def rejected_with(file: InclusionCertificateV1, tx: CarriedTx) -> InclusionCertificateConfirmResult:
    result = confirm(file, koios(tx))
    assert result.state == "rejected"
    assert result.math.ok
    return result


def test_metadata_not_found_the_transaction_carries_no_label_309() -> None:
    tx = tx_carrying(None)
    result = rejected_with(certificate_for(tx.tx_hash), tx)
    assert (result.reason, result.chain) == ("METADATA_NOT_FOUND", None)


def test_record_invalid_its_label_309_metadata_is_not_a_valid_record() -> None:
    tx = tx_carrying(encode_canonical_cbor({"v": 1}))
    result = rejected_with(certificate_for(tx.tx_hash), tx)
    assert (result.reason, result.chain) == ("RECORD_INVALID", None)


@pytest.mark.parametrize(
    "aux",
    [
        pytest.param(
            {309: "not chunks"}, id="a label 309 value that is not the chunks of a record"
        ),
        pytest.param([1, 2, 3], id="auxiliary data that cannot be walked"),
    ],
)
def test_record_invalid_the_auxiliary_data_carries_no_record_that_can_be_read(aux: Any) -> None:
    body: Any = {0: [[bytes(32), 0]], 1: [], 2: 170000, 7: blake2b_256(encode_canonical_cbor(aux))}
    tx = CarriedTx(
        blake2b_256(encode_canonical_cbor(body)).hex(),
        encode_canonical_cbor([body, {}, True, aux]),
    )
    result = rejected_with(certificate_for(tx.tx_hash), tx)
    assert (result.reason, result.chain) == ("RECORD_INVALID", None)


def test_root_not_in_record_the_record_commits_to_other_roots_only() -> None:
    tx = carry({"merkle": [OTHER_ROOT]})
    result = rejected_with(certificate_for(tx.tx_hash), tx)
    assert (result.reason, result.chain) == ("ROOT_NOT_IN_RECORD", None)


def test_tree_size_mismatch_the_root_is_committed_for_a_tree_of_another_size() -> None:
    tx = carry({"merkle": [{**COMMIT, "leaf_count": 5}]})
    result = rejected_with(certificate_for(tx.tx_hash), tx)
    assert (result.reason, result.chain) == ("TREE_SIZE_MISMATCH", None)


def test_block_time_mismatch_the_block_is_final_and_has_another_time_than_the_file() -> None:
    result = rejected_with(
        certificate_for(ANCHORED.tx_hash, block_time=BLOCK_TIME - 3600), ANCHORED
    )
    assert result.reason == "BLOCK_TIME_MISMATCH"
    # The time shown is the chain's, not the earlier one the file claims.
    assert result.chain is not None
    assert (result.chain.block_time, result.chain.confirmation_depth) == (BLOCK_TIME, 50)


def test_network_mismatch_the_transaction_is_on_another_network_than_the_file_names() -> None:
    result = rejected_with(certificate_for(ANCHORED.tx_hash, network_name="preprod"), ANCHORED)
    assert (result.reason, result.chain) == ("NETWORK_MISMATCH", None)


def test_a_file_of_another_network_is_confirmed_when_the_run_reads_that_network() -> None:
    preprod = "https://preprod.koios.rest/api/v1"
    testnet = carry({"merkle": [COMMIT]}, network_id=0)
    result = confirm(
        certificate_for(testnet.tx_hash, network_name="preprod"),
        koios(testnet, 50, preprod),
        cardano_network="preprod",
    )
    assert result.state == "confirmed"
    assert result.chain is not None
    assert result.chain.network == "preprod"


# -- unconfirmed: the run could not establish it --------------------------------------


def unconfirmed_with(*routes: Route, **options: Any) -> InclusionCertificateConfirmResult:
    result = confirm(CERTIFICATE, *routes, **options)
    assert result.state == "unconfirmed"
    assert result.math.ok
    return result


def test_tx_not_found_the_explorer_knows_no_such_transaction() -> None:
    result = unconfirmed_with(
        lambda url, _options: answer_json([]) if url == f"{KOIOS}/tx_cbor" else None
    )
    assert (result.reason, result.chain) == ("TX_NOT_FOUND", None)


def test_tx_not_found_the_transaction_belongs_to_another_network_than_the_run_reads() -> None:
    testnet = carry({"merkle": [COMMIT]}, network_id=0)
    result = confirm(certificate_for(testnet.tx_hash), koios(testnet))
    assert (result.state, result.reason) == ("unconfirmed", "TX_NOT_FOUND")


def test_provider_unavailable_no_explorer_gave_a_usable_answer() -> None:
    result = unconfirmed_with()
    assert result.reason == "PROVIDER_UNAVAILABLE"
    assert [call.status for call in result.audit_trail] == [500]


def test_provider_unavailable_two_explorers_that_must_agree_state_different_blocks() -> None:
    second = "https://koios.example/api/v1"

    def moved(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult | None:
        if url != f"{second}/tx_info":
            return None
        return answer_json(
            [
                {
                    "tx_hash": ANCHORED.tx_hash,
                    "tx_timestamp": BLOCK_TIME + 20,
                    "absolute_slot": BLOCK_SLOT + 1,
                    "block_height": 1000,
                }
            ]
        )

    result = unconfirmed_with(
        koios(ANCHORED),
        moved,
        koios(ANCHORED, 50, second),
        cardano_gateway_chain=[KOIOS, second],
        min_explorers=2,
    )
    assert result.reason == "PROVIDER_UNAVAILABLE"


def test_provider_unavailable_the_only_explorer_is_on_the_deny_list_and_is_not_asked() -> None:
    net = network(koios(ANCHORED))
    result = asyncio.run(
        confirm_inclusion_certificate(
            CERTIFICATE, fetch_outbound=net.transport, deny_hosts=["api.koios.rest"]
        )
    )
    assert (result.state, result.reason) == ("unconfirmed", "PROVIDER_UNAVAILABLE")
    assert net.asked == []
    assert [call.status for call in result.audit_trail] == [None]


def test_tx_integrity_mismatch_the_explorer_serves_bytes_of_another_transaction() -> None:
    other = carry({"merkle": [{**COMMIT, "leaf_count": 5}]})
    result = unconfirmed_with(koios(CarriedTx(ANCHORED.tx_hash, other.tx_cbor)))
    assert result.reason == "TX_INTEGRITY_MISMATCH"


def test_insufficient_confirmations_the_block_can_still_be_replaced() -> None:
    result = unconfirmed_with(koios(ANCHORED, 3))
    assert result.reason == "INSUFFICIENT_CONFIRMATIONS"
    assert result.chain is not None
    assert (result.chain.merkle_index, result.chain.confirmation_depth) == (0, 3)
    # The caller decides how deep is deep enough.
    lenient = confirm(CERTIFICATE, koios(ANCHORED, 3), confirmation_depth_threshold=3)
    assert lenient.state == "confirmed"


def test_a_block_that_can_still_be_replaced_says_nothing_about_its_time() -> None:
    # The block time of the file differs, but the block is not final yet:
    # the depth speaks first.
    earlier = certificate_for(ANCHORED.tx_hash, block_time=BLOCK_TIME - 3600)
    result = confirm(earlier, koios(ANCHORED, 14))
    assert (result.state, result.reason) == ("unconfirmed", "INSUFFICIENT_CONFIRMATIONS")
    assert confirm(earlier, koios(ANCHORED, 15)).reason == "BLOCK_TIME_MISMATCH"


def test_what_the_bytes_fix_rejects_the_file_at_any_depth() -> None:
    tx = carry({"merkle": [OTHER_ROOT]})
    result = confirm(certificate_for(tx.tx_hash), koios(tx, 1))
    assert (result.state, result.reason) == ("rejected", "ROOT_NOT_IN_RECORD")


# -- arguments and giving up ------------------------------------------------------------


@pytest.mark.parametrize(
    ("options", "field"),
    [
        ({"confirmation_depth_threshold": -1}, "confirmation_depth_threshold"),
        ({"min_explorers": 2}, "min_explorers"),
        ({"cardano_network": "preview"}, "cardano_network"),
        ({"cardano_gateway_chain": []}, "cardano_gateway_chain"),
        ({"deny_hosts": "api.koios.rest"}, "deny_hosts"),
        ({"limits": VerifyLimits(max_fetch_bytes=0)}, "limits.max_fetch_bytes"),
    ],
)
def test_an_argument_it_cannot_work_with_is_refused_before_anything_is_asked(
    options: dict[str, Any], field: str
) -> None:
    net = network(koios(ANCHORED))
    with pytest.raises(VerifierInputError) as refused:
        asyncio.run(
            confirm_inclusion_certificate(CERTIFICATE, fetch_outbound=net.transport, **options)
        )
    assert refused.value.field == field
    assert net.asked == []


def test_a_transport_that_is_no_function_is_refused() -> None:
    with pytest.raises(VerifierInputError) as refused:
        asyncio.run(confirm_inclusion_certificate(CERTIFICATE, fetch_outbound="curl"))  # type: ignore[arg-type]
    assert refused.value.field == "fetch_outbound"


def test_a_run_that_is_given_up_while_an_explorer_is_asked_has_no_result() -> None:
    asked: list[str] = []

    def start(cancel: Callable[[], object]) -> Awaitable[object]:
        served = koios(ANCHORED)

        async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
            asked.append(url)
            # The answer is there all the same: the run must not make a
            # result of it.
            cancel()
            answered = served(url, options)
            assert isinstance(answered, FetchOutboundResult)
            return answered

        return confirm_inclusion_certificate(CERTIFICATE, fetch_outbound=transport)

    cancelled(start)
    assert asked == [f"{KOIOS}/tx_cbor"]


def test_a_run_that_was_given_up_before_it_started_asks_nobody() -> None:
    net = network(koios(ANCHORED))

    async def main() -> None:
        task = asyncio.ensure_future(
            confirm_inclusion_certificate(CERTIFICATE, fetch_outbound=net.transport)
        )
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert net.asked == []

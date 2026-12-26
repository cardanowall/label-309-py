"""What a run makes of the bytes behind a record's claims: item content and
Merkle leaves lists, fetched from the record's URIs or supplied by the
caller. Whose fault wrong bytes are, what an unreachable source means, and
that none of it depends on the order sources are listed in."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any

import pytest

from cardanowall._crypto.hash import sha256
from cardanowall._crypto.merkle_leaves_list import encode_leaves_list
from cardanowall._crypto.merkle_sha2_256 import merkle_sha2_256_root
from cardanowall.fetch import FetchOutboundOptions, FetchOutboundResult
from cardanowall.verifier import (
    VerifyLimits,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxInput,
    verify_report_to_dict,
    verify_resolved,
    verify_tx,
)
from cardanowall.verifier.sources import Gateways, plan_sources

from ._records import (
    AR_TXID,
    AR_TXID_2,
    ARWEAVE,
    IPFS,
    Carried,
    CarriedTx,
    Route,
    answer,
    answer_json,
    answer_status,
    at,
    carry,
    codes_at,
    koios,
    network,
    permutations,
    raw_cid,
    utf8,
)

CONTENT = utf8("the content the record commits to")
OTHER = utf8("some other bytes")
HASHES = {"sha2-256": sha256(CONTENT)}

AR = f"ar://{AR_TXID}"
AR_2 = f"ar://{AR_TXID_2}"
AR_URL = f"{ARWEAVE}/{AR_TXID}"
AR_2_URL = f"{ARWEAVE}/{AR_TXID_2}"


def ipfs_uri(content: bytes) -> str:
    return f"ipfs://{raw_cid(content)}"


def ipfs_url(content: bytes) -> str:
    return f"{IPFS}/ipfs/{raw_cid(content)}"


def item_with(*uris: str) -> Carried:
    return carry({"items": [{"hashes": HASHES, "uris": list(uris)}]})


def run(carried: Carried, routes: list[Route], **options: Any) -> VerifyReport:
    members: dict[str, Any] = {
        "tx_hash": carried.tx_hash,
        "metadata_cbor": carried.metadata_cbor,
        "confirmation_depth": 50,
        "block_time": 1700000000,
        "arweave_gateway_chain": [ARWEAVE],
        "ipfs_gateway_chain": [IPFS],
        "fetch_outbound": network(*routes).transport,
        **options,
    }
    return asyncio.run(verify_resolved(VerifyResolvedInput(**members)))


def checks(report: VerifyReport) -> list[str]:
    return [entry.content_check for entry in report.items]


def merkle_checks(report: VerifyReport) -> list[str]:
    return [entry.content_check for entry in report.merkle]


# -- item content ------------------------------------------------------------------


def test_bytes_verified_against_their_address_that_do_not_match_condemn_the_record() -> None:
    report = run(item_with(ipfs_uri(OTHER)), [at(ipfs_url(OTHER), OTHER)])
    assert report.verdict == "failed"
    assert checks(report) == ["mismatched"]
    assert codes_at(report) == ["URI_INTEGRITY_MISMATCH error items.0"]


def test_bytes_that_cannot_be_attributed_speak_against_the_gateway() -> None:
    report = run(item_with(AR), [at(AR_URL, OTHER)])
    assert report.verdict == "unverifiable"
    assert checks(report) == ["not_checked"]
    assert codes_at(report) == [
        "CONTENT_UNAVAILABLE error items.0",
        "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
    ]


def test_a_gateway_that_serves_other_bytes_for_a_content_address_is_the_one_at_fault() -> None:
    report = run(item_with(ipfs_uri(CONTENT)), [at(ipfs_url(CONTENT), OTHER)])
    assert report.verdict == "unverifiable"
    assert codes_at(report) == [
        "CONTENT_UNAVAILABLE error items.0",
        "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
    ]


def test_gateways_that_do_not_answer_leave_the_claim_unchecked() -> None:
    report = run(
        item_with(AR), [], arweave_gateway_chain=["https://one.example", "https://two.example"]
    )
    assert report.verdict == "unverifiable"
    assert codes_at(report) == [
        "CONTENT_UNAVAILABLE error items.0",
        "URI_FETCH_FAILED warning items.0.uris.0",
        "URI_FETCH_FAILED warning items.0.uris.0",
    ]


def test_asks_an_address_once_however_often_the_record_lists_it() -> None:
    net = network(at(AR_URL, OTHER))
    run(item_with(AR, AR), [], fetch_outbound=net.transport)
    assert net.asked == [AR_URL]


def test_with_fetching_off_a_claim_is_not_looked_at_and_nothing_is_said_about_it() -> None:
    net = network(at(AR_URL, CONTENT))
    report = run(item_with(AR), [], fetch_content=False, fetch_outbound=net.transport)
    assert report.verdict == "valid"
    assert checks(report) == ["not_checked"]
    assert report.issues == ()
    assert net.asked == []


# -- a fetch that is cut at the byte ceiling ---------------------------------------
#
# A source the run passes over for a reason of its own: what that is worth is
# known when the claim has ended, and never depends on where the source stands
# in the record.

TOO_LARGE = bytes(64)
CEILING = VerifyLimits(max_fetch_bytes=48)


# A source that is not needed any more is not asked, so the warning is there
# only when the cut fetch came first.
def test_a_cut_fetch_is_one_more_failed_attempt_once_another_source_satisfied_the_claim() -> None:
    for uris in permutations([AR, AR_2]):
        report = run(
            item_with(*uris), [at(AR_URL, TOO_LARGE), at(AR_2_URL, CONTENT)], limits=CEILING
        )
        assert report.verdict == "valid"
        assert checks(report) == ["checked"]
        assert codes_at(report) == (
            ["URI_FETCH_FAILED warning items.0.uris.0"] if uris[0] == AR else []
        )


def test_a_cut_fetch_is_an_error_at_its_uri_when_it_leaves_the_claim_open() -> None:
    report = run(
        item_with(AR),
        [lambda _url, _options: answer(TOO_LARGE)],
        limits=CEILING,
        arweave_gateway_chain=["https://one.example", "https://two.example"],
    )
    assert report.verdict == "unverifiable"
    assert checks(report) == ["not_checked"]
    assert codes_at(report) == [
        "CONTENT_UNAVAILABLE error items.0",
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
    ]
    # Once for each gateway, each naming the limit that cut it.
    assert [issue.message for issue in report.issues[1:]] == [
        f'the fetch of "{AR}" from https://{name}.example was aborted at the 48-byte ceiling '
        "(limits.max_fetch_bytes)"
        for name in ("one", "two")
    ]


def test_a_cut_fetch_is_an_error_beside_copies_that_prove_nothing_whichever_comes_first() -> None:
    for uris in permutations([AR, AR_2]):
        report = run(item_with(*uris), [at(AR_URL, TOO_LARGE), at(AR_2_URL, OTHER)], limits=CEILING)
        assert report.verdict == "unverifiable"
        at_uri = ["", ""]
        at_uri[uris.index(AR)] = f"CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.{uris.index(AR)}"
        at_uri[uris.index(AR_2)] = (
            f"URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.{uris.index(AR_2)}"
        )
        assert codes_at(report) == ["CONTENT_UNAVAILABLE error items.0", *at_uri]


def test_a_cut_fetch_does_not_stand_as_an_error_beside_a_record_that_is_condemned() -> None:
    for uris in permutations([AR, ipfs_uri(OTHER)]):
        report = run(
            item_with(*uris), [at(AR_URL, TOO_LARGE), at(ipfs_url(OTHER), OTHER)], limits=CEILING
        )
        assert report.verdict == "failed"
        assert codes_at(report) == [
            "URI_INTEGRITY_MISMATCH error items.0",
            *(["URI_FETCH_FAILED warning items.0.uris.0"] if uris[0] == AR else []),
        ]


# -- limits of the whole run -------------------------------------------------------

TWO = carry(
    {
        "items": [
            {"hashes": HASHES, "uris": [AR]},
            {"hashes": HASHES, "uris": [AR_2]},
        ]
    }
)


def test_once_the_attempts_are_used_up_every_later_claim_ends_on_the_limit() -> None:
    net = network(at(AR_URL, CONTENT), at(AR_2_URL, CONTENT))
    report = run(TWO, [], limits=VerifyLimits(max_fetch_attempts=1), fetch_outbound=net.transport)
    # Without a request.
    assert net.asked == [AR_URL]
    assert report.verdict == "unverifiable"
    assert checks(report) == ["checked", "not_checked"]
    assert codes_at(report) == ["CONTENT_FETCH_LIMIT_EXCEEDED error items.1"]


def test_the_bytes_of_all_fetches_together_are_limited_too() -> None:
    net = network(at(AR_URL, CONTENT), at(AR_2_URL, CONTENT))
    report = run(
        TWO,
        [],
        limits=VerifyLimits(max_fetch_bytes=len(CONTENT), max_total_fetch_bytes=len(CONTENT) + 1),
        fetch_outbound=net.transport,
    )
    assert checks(report) == ["checked", "not_checked"]
    assert codes_at(report) == ["CONTENT_FETCH_LIMIT_EXCEEDED error items.1"]


class _BreaksOff:
    """A body that hands out ``size`` bytes and then loses its connection."""

    def __init__(self, size: int) -> None:
        self._left = [bytes(size)]

    def __aiter__(self) -> _BreaksOff:
        return self

    async def __anext__(self) -> bytes:
        if self._left:
            return self._left.pop()
        raise ConnectionResetError("the connection was reset")

    async def aclose(self) -> None:
        self._left.clear()


def test_the_bytes_of_a_fetch_that_failed_count_towards_the_run_and_stand_in_its_row() -> None:
    # A gateway that sends almost the whole ceiling and breaks off, for one
    # URI after another, would otherwise be read without end.
    uris = [f"ar://{chr(ord('C') + index) * 43}" for index in range(8)]

    def breaks_off(_url: str, _options: FetchOutboundOptions) -> FetchOutboundResult:
        return FetchOutboundResult(status=200, body=_BreaksOff(1900))

    net = network(breaks_off)
    report = run(
        item_with(*uris),
        [],
        limits=VerifyLimits(max_fetch_bytes=2000, max_total_fetch_bytes=2500),
        fetch_outbound=net.transport,
    )
    # The second request was already over the total when 600 bytes of it had
    # arrived, and no third one was made.
    assert len(net.asked) == 2
    assert [(call.status, call.bytes) for call in report.audit_trail] == [
        (None, 1900),
        (None, 601),
    ]
    assert report.verdict == "unverifiable"
    assert codes_at(report) == [
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0",
        "URI_FETCH_FAILED warning items.0.uris.0",
    ]


# -- sources this run declines -----------------------------------------------------


def test_an_ipfs_address_without_a_gateway_is_reported_when_it_leaves_the_claim_open() -> None:
    report = run(item_with(ipfs_uri(CONTENT)), [], ipfs_gateway_chain=[])
    assert report.verdict == "unverifiable"
    assert codes_at(report) == [
        "CONTENT_UNAVAILABLE error items.0",
        "URI_TARGET_FORBIDDEN error items.0.uris.0",
    ]


def test_a_declined_source_is_of_no_interest_once_another_satisfies_the_claim() -> None:
    for uris in permutations([AR, ipfs_uri(CONTENT)]):
        report = run(item_with(*uris), [at(AR_URL, CONTENT)], ipfs_gateway_chain=[])
        assert report.verdict == "valid"
        assert report.issues == ()


def test_a_path_a_gateway_could_resolve_outside_the_content_is_never_requested() -> None:
    net = network(lambda _url, _options: answer(CONTENT))
    report = run(item_with(f"{ipfs_uri(CONTENT)}/a/../../b"), [], fetch_outbound=net.transport)
    assert net.asked == []
    assert report.verdict == "unverifiable"
    assert "URI_TARGET_FORBIDDEN error items.0.uris.0" in codes_at(report)


def test_the_plan_of_sources_declines_an_address_whose_cid_a_record_may_not_carry() -> None:
    # A record with such a URI does not pass validation, so only a caller that
    # plans sources for URIs of its own meets this.
    plan = plan_sources(
        ["ipfs://notacid/x", f"IPFS://{raw_cid(CONTENT)}", "https://example.com/x"],
        Gateways(arweave=(ARWEAVE,), ipfs=(IPFS,)),
    )
    assert [(source.uri_index, source.requests[0].url) for source in plan.sources] == [
        (1, ipfs_url(CONTENT))
    ]
    assert [(declined.uri_index, declined.why) for declined in plan.declined] == [
        (0, "it names no CID a record may carry"),
        (2, "it is not an ar:// or ipfs:// content address"),
    ]


# -- the deny list -----------------------------------------------------------------


def test_a_denied_explorer_fails_the_run_before_anything_is_sent_to_it() -> None:
    carried = item_with(AR)
    net = network(koios(carried, 50, "https://denied.example/api/v1"))
    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                tx_hash=carried.tx_hash,
                cardano_gateway_chain=["https://denied.example/api/v1"],
                deny_hosts=["denied.example"],
                fetch_outbound=net.transport,
            )
        )
    )
    assert report.verdict == "failed"
    assert codes_at(report) == ["SERVICE_INDEPENDENCE_VIOLATION error "]
    assert net.asked == []
    assert [(call.url, call.status) for call in report.audit_trail] == [
        ("https://denied.example/api/v1/tx_cbor", None)
    ]


def test_a_denied_explorer_is_reported_wherever_it_stands_in_the_chain() -> None:
    carried = item_with(AR)
    for chain in permutations(["https://denied.example/api/v1", "https://good.example"]):
        report = asyncio.run(
            verify_tx(
                VerifyTxInput(
                    tx_hash=carried.tx_hash,
                    cardano_gateway_chain=chain,
                    deny_hosts=["denied.example"],
                    fetch_outbound=network(koios(carried, 50, "https://good.example")).transport,
                )
            )
        )
        assert report.verdict == "failed"
        assert codes_at(report) == ["SERVICE_INDEPENDENCE_VIOLATION error "]


def test_a_denied_gateway_is_reported_and_the_claim_is_still_checked_elsewhere() -> None:
    for chain in permutations(["https://denied.example", ARWEAVE]):
        net = network(at(AR_URL, CONTENT), at(f"https://denied.example/{AR_TXID}", CONTENT))
        report = run(
            item_with(AR),
            [],
            arweave_gateway_chain=chain,
            deny_hosts=["*.example"],
            fetch_outbound=net.transport,
        )
        assert net.asked == [AR_URL]
        assert report.verdict == "failed"
        assert checks(report) == ["checked"]
        assert codes_at(report) == ["SERVICE_INDEPENDENCE_VIOLATION error items.0.uris.0"]
        assert [(call.url, call.purpose) for call in report.audit_trail if call.status is None] == [
            (f"https://denied.example/{AR_TXID}", "arweave")
        ]


# -- the verdict does not depend on order ------------------------------------------


def verdict_of(report: VerifyReport) -> dict[str, Any]:
    return {
        "verdict": report.verdict,
        "items": checks(report),
        "merkle": merkle_checks(report),
        "errors": [issue.code for issue in report.issues if issue.severity == "error"],
    }


def test_the_order_of_the_uris_when_one_satisfies_the_claim_beside_sources_that_fail() -> None:
    routes = [at(AR_URL, CONTENT), at(AR_2_URL, OTHER)]
    seen = {
        json.dumps(verdict_of(run(item_with(*uris), routes)))
        for uris in permutations([AR, AR_2, ipfs_uri(CONTENT)])
    }
    assert seen == {
        json.dumps({"verdict": "valid", "items": ["checked"], "merkle": [], "errors": []})
    }


def test_the_order_of_the_uris_when_one_of_them_provably_names_other_content() -> None:
    routes = [at(AR_URL, CONTENT), at(ipfs_url(OTHER), OTHER)]
    seen = {
        json.dumps(verdict_of(run(item_with(*uris), routes)))
        for uris in permutations([AR, AR_2, ipfs_uri(OTHER)])
    }
    assert seen == {
        json.dumps(
            {
                "verdict": "failed",
                "items": ["mismatched"],
                "merkle": [],
                "errors": ["URI_INTEGRITY_MISMATCH"],
            }
        )
    }


def test_the_order_of_the_gateways() -> None:
    gateways = ["https://good.example", "https://wrong.example", "https://down.example"]
    routes = [
        at(f"https://good.example/{AR_TXID}", CONTENT),
        at(f"https://wrong.example/{AR_TXID}", OTHER),
    ]
    for chain in permutations(gateways):
        report = run(item_with(AR), routes, arweave_gateway_chain=chain)
        assert verdict_of(report) == {
            "verdict": "valid",
            "items": ["checked"],
            "merkle": [],
            "errors": [],
        }


def test_the_order_of_the_gateways_of_an_address_that_names_other_bytes_than_the_record() -> None:
    # One gateway serves the content of the record for an address that names
    # something else, and one serves what the address names.
    routes = [
        at(f"https://kind.example/ipfs/{raw_cid(OTHER)}", CONTENT),
        at(f"https://exact.example/ipfs/{raw_cid(OTHER)}", OTHER),
    ]
    for chain in permutations(["https://kind.example", "https://exact.example"]):
        report = run(item_with(ipfs_uri(OTHER)), routes, ipfs_gateway_chain=chain)
        assert verdict_of(report) == {
            "verdict": "failed",
            "items": ["mismatched"],
            "merkle": [],
            "errors": ["URI_INTEGRITY_MISMATCH"],
        }


def test_the_order_of_the_explorers() -> None:
    carried = carry({"items": [{"hashes": HASHES}]})
    other = carry({"items": [{"hashes": {"sha2-256": sha256(OTHER)}}]})
    serves = koios(carried, 50, "https://serves.example")
    lies = koios(CarriedTx(carried.tx_hash, other.tx_cbor), 50, "https://lies.example")

    def unaware(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult | None:
        return answer_json([]) if url.startswith("https://unaware.example") else None

    def down(url: str, _options: FetchOutboundOptions) -> FetchOutboundResult | None:
        return answer_status(503) if url.startswith("https://down.example") else None

    def outcomes(chain: list[str]) -> set[str]:
        seen: set[str] = set()
        for order in permutations(chain):
            report = asyncio.run(
                verify_tx(
                    VerifyTxInput(
                        tx_hash=carried.tx_hash,
                        cardano_gateway_chain=order,
                        fetch_outbound=network(serves, lies, unaware, down).transport,
                    )
                )
            )
            seen.add(" ".join([report.verdict, *(issue.code for issue in report.issues)]))
        return seen

    s, lying, u, d = (
        "https://serves.example",
        "https://lies.example",
        "https://unaware.example",
        "https://down.example",
    )
    assert outcomes([s, lying, u, d]) == {"valid"}
    assert outcomes([lying, u, d]) == {"unverifiable TX_INTEGRITY_MISMATCH"}
    assert outcomes([u, d]) == {"unverifiable TX_NOT_FOUND"}
    assert outcomes([d]) == {"unverifiable PROVIDER_UNAVAILABLE"}


# -- Merkle commitments ------------------------------------------------------------

LEAVES = [bytes([1]) * 32, bytes([2]) * 32, bytes([3]) * 32]
ROOT = merkle_sha2_256_root(LEAVES)
DOCUMENT = encode_leaves_list(leaves=LEAVES, root=ROOT)


def commit(**over: Any) -> dict[str, Any]:
    return {"alg": "rfc9162-sha256", "root": ROOT, "leaf_count": len(LEAVES), **over}


def merkle_only(**over: Any) -> Carried:
    return carry({"merkle": [commit(**over)]})


def test_a_supplied_leaves_list_that_folds_to_the_root_on_chain_is_checked() -> None:
    report = run(merkle_only(), [], merkle_leaves={0: DOCUMENT})
    assert report.verdict == "valid"
    assert merkle_checks(report) == ["checked"]


def test_a_fetched_leaves_list_is_checked_too() -> None:
    report = run(merkle_only(uris=[AR]), [at(AR_URL, DOCUMENT)])
    assert report.verdict == "valid"
    assert merkle_checks(report) == ["checked"]


def test_a_supplied_list_for_other_leaves_condemns_the_record() -> None:
    others = [bytes([7]) * 32, bytes([8]) * 32, bytes([9]) * 32]
    report = run(
        merkle_only(),
        [],
        merkle_leaves={0: encode_leaves_list(leaves=others, root=merkle_sha2_256_root(others))},
    )
    assert report.verdict == "failed"
    assert merkle_checks(report) == ["mismatched"]
    assert codes_at(report) == ["MERKLE_ROOT_MISMATCH error merkle.0"]


def test_the_number_of_leaves_is_compared_with_the_chain_before_the_root() -> None:
    report = run(merkle_only(leaf_count=4, root=bytes(32)), [], merkle_leaves={0: DOCUMENT})
    assert report.verdict == "failed"
    assert codes_at(report) == ["SCHEMA_MERKLE_LEAF_COUNT_MISMATCH error merkle.0"]


@pytest.mark.parametrize(
    "supplied",
    [utf8("not a leaves list"), DOCUMENT + b"\x00"],
    ids=["bytes that are not CBOR", "a list followed by one more byte"],
)
def test_a_supplied_document_that_is_no_leaves_list_is_a_malformed_list(supplied: bytes) -> None:
    report = run(merkle_only(), [], merkle_leaves={0: supplied})
    assert report.verdict == "failed"
    assert codes_at(report) == ["SCHEMA_MERKLE_LEAVES_MALFORMED error merkle.0"]


def test_a_malformed_list_from_a_gateway_speaks_against_the_gateway() -> None:
    report = run(merkle_only(uris=[AR]), [at(AR_URL, utf8("an error page"))])
    assert report.verdict == "unverifiable"
    assert merkle_checks(report) == ["not_checked"]
    assert codes_at(report) == [
        "MERKLE_LEAVES_UNAVAILABLE error merkle.0",
        "URI_PROVIDER_INTEGRITY_MISMATCH warning merkle.0.uris.0",
    ]


# A checkpoint of a tiled log instead of a leaves list.
CHECKPOINT = utf8(f"log.example/tree\n{len(LEAVES)}\n{base64.b64encode(ROOT).decode('ascii')}\n")


def test_a_checkpoint_cannot_be_read_which_fails_a_record_that_commits_to_nothing_else() -> None:
    report = run(merkle_only(), [], merkle_leaves={0: CHECKPOINT})
    assert report.verdict == "failed"
    assert merkle_checks(report) == ["not_checked"]
    assert codes_at(report) == ["MERKLE_UNSUPPORTED error merkle.0"]


def test_a_checkpoint_is_only_noted_beside_an_item_claim() -> None:
    both = carry({"items": [{"hashes": HASHES}], "merkle": [commit()]})
    report = run(both, [], merkle_leaves={0: CHECKPOINT})
    assert report.verdict == "valid"
    assert codes_at(report) == ["MERKLE_UNSUPPORTED info merkle.0"]


def test_a_list_that_cannot_be_obtained_leaves_a_merkle_only_record_unverifiable() -> None:
    report = run(merkle_only(uris=[AR]), [])
    assert report.verdict == "unverifiable"
    assert codes_at(report) == [
        "MERKLE_LEAVES_UNAVAILABLE error merkle.0",
        "URI_FETCH_FAILED warning merkle.0.uris.0",
    ]


def test_a_list_that_cannot_be_obtained_is_a_warning_beside_a_verified_content_claim() -> None:
    both = carry({"items": [{"hashes": HASHES, "uris": [AR]}], "merkle": [commit(uris=[AR_2])]})
    report = run(both, [at(AR_URL, CONTENT)])
    assert report.verdict == "valid"
    assert checks(report) == ["checked"]
    assert merkle_checks(report) == ["not_checked"]
    assert codes_at(report) == [
        "MERKLE_LEAVES_UNAVAILABLE warning merkle.0",
        "URI_FETCH_FAILED warning merkle.0.uris.0",
    ]


def test_with_fetching_off_and_nothing_supplied_the_commitment_is_not_looked_at() -> None:
    report = run(merkle_only(uris=[AR]), [at(AR_URL, DOCUMENT)], fetch_content=False)
    assert report.verdict == "valid"
    assert merkle_checks(report) == ["not_checked"]
    assert report.issues == ()


def test_a_list_supplied_for_a_commitment_the_record_does_not_have_is_reported_as_unused() -> None:
    report = run(merkle_only(), [], merkle_leaves={0: DOCUMENT, 3: DOCUMENT})
    assert report.verdict == "valid"
    assert codes_at(report) == ["OUT_OF_PROFILE_SKIPPED info merkle.3"]


# -- what the run reports about its requests ---------------------------------------


def test_lists_every_request_with_its_purpose_in_the_order_made() -> None:
    carried = item_with(AR, ipfs_uri(CONTENT))
    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                tx_hash=carried.tx_hash,
                arweave_gateway_chain=[ARWEAVE],
                ipfs_gateway_chain=[IPFS],
                fetch_outbound=network(
                    koios(carried), at(AR_URL, CONTENT), at(ipfs_url(CONTENT), CONTENT)
                ).transport,
            )
        )
    )
    assert report.verdict == "valid"
    assert [
        f"{call['purpose']} {call['method']} {call['status']}"
        for call in verify_report_to_dict(report)["auditTrail"]
    ] == [
        "cardano POST 200",
        "cardano POST 200",
        "cardano GET 200",
        "arweave GET 200",
        "ipfs GET 200",
    ]

"""The verification pipeline through its two entry points: what a run reports
for a record on chain, the four verdicts, the binding of caller-supplied
transaction bytes, and the conformance profiles."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.cose_sign1 import cose_sign1_label309_build
from cardanowall._crypto.hash import sha256
from cardanowall._crypto.kem import x25519_public_key
from cardanowall._crypto.sealed_poe import ecies_sealed_poe_wrap
from cardanowall._crypto.sig import get_public_key_ed25519
from cardanowall.poe_standard import PoeRecord, encode_record_body_for_signing
from cardanowall.verifier import (
    CallerChainFacts,
    DecryptionOutcome,
    DecryptionRecipient,
    ExplorerChainFacts,
    VerifyItemEntry,
    VerifyRecordSignature,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxInput,
    slice_tx_components,
    verify_resolved,
    verify_tx,
)
from cardanowall.verifier.tx_record import CarriedRecordBody, record_body_carried_by

from ._records import (
    AR_TXID,
    ARWEAVE,
    KOIOS,
    Carried,
    CarriedTx,
    answer_json,
    answer_status,
    at,
    carry,
    codes_at,
    koios,
    network,
    seed,
    slots_enc,
    tx_carrying,
    utf8,
)

CONTENT = utf8("exact bytes")
PLAIN_ITEM = {"hashes": {"sha2-256": sha256(CONTENT)}}
AR_URL = f"{ARWEAVE}/{AR_TXID}"


def signed(
    members: dict[str, Any], *, alg: int = -8, break_it: bool = False
) -> tuple[Carried, str]:
    key = seed(11)
    pub = get_public_key_ed25519(key)
    cose = cose_sign1_label309_build(
        protected_header={1: alg, 4: pub},
        unprotected_header={},
        record_body_cbor=encode_record_body_for_signing(cast("PoeRecord", {"v": 1, **members})),
        signer_secret_key=key,
    )
    if break_it:
        damaged = bytearray(cose)
        damaged[-30] ^= 0x01
        cose = bytes(damaged)
    return carry({**members, "sigs": [{"cose_sign1": cose}]}), pub.hex()


def sealed_to(recipient_secret: bytes, plaintext: bytes) -> tuple[dict[str, Any], bytes]:
    hashes = {"sha2-256": sha256(plaintext)}
    sealed = ecies_sealed_poe_wrap(
        plaintext=plaintext,
        hashes=hashes,
        recipient_public_keys=[x25519_public_key(recipient_secret)],
        kem="x25519",
    )
    item = {"hashes": hashes, "uris": [f"ar://{AR_TXID}"], "enc": slots_enc(sealed.envelope)}
    return item, sealed.ciphertext


def stated(carried: Carried) -> dict[str, Any]:
    return {
        "tx_hash": carried.tx_hash,
        "metadata_cbor": carried.metadata_cbor,
        "confirmation_depth": 50,
        "block_time": 1700000000,
    }


def run_tx(**members: Any) -> VerifyReport:
    return asyncio.run(verify_tx(VerifyTxInput(**members)))


def run_resolved(**members: Any) -> VerifyReport:
    return asyncio.run(verify_resolved(VerifyResolvedInput(**members)))


def codes(report: VerifyReport) -> list[str]:
    return [issue.code for issue in report.issues]


# -- verify_tx: a record on chain --------------------------------------------------


def test_reports_a_signed_record_as_valid_with_the_chain_facts_and_who_stated_them() -> None:
    carried, signer_pub = signed({"items": [PLAIN_ITEM]})
    report = run_tx(tx_hash=carried.tx_hash, fetch_outbound=network(koios(carried)).transport)

    assert (report.verdict, report.exit_code) == ("valid", 0)
    assert report.profile == "recipient-sealed"
    assert report.network == "cardano:mainnet"
    assert report.tx_hash == carried.tx_hash
    assert (report.confirmation_depth, report.confirmation_threshold) == (50, 15)
    assert (report.block_time, report.block_slot) == (1700000000, 99)
    assert report.chain_fact_sources == (
        ExplorerChainFacts(
            provider="koios",
            url=KOIOS,
            confirmation_depth=50,
            block_time=1700000000,
            block_slot=99,
        ),
    )
    assert report.signatures == (
        VerifyRecordSignature(
            index=0, verdict="valid", signer_type="in-signature-kid", signer_pub=signer_pub
        ),
    )
    # A hash-only item names no place to fetch from: nothing to check.
    assert report.items == (VerifyItemEntry(content_check="not_checked"),)
    assert report.merkle == ()
    assert report.issues == ()
    assert report.record == carried.record
    assert [(call.purpose, call.url, call.status) for call in report.audit_trail] == [
        ("cardano", f"{KOIOS}/tx_cbor", 200),
        ("cardano", f"{KOIOS}/tx_info", 200),
        ("cardano", f"{KOIOS}/tip", 200),
    ]


def test_accepts_the_transaction_hash_in_upper_case_and_reports_it_in_lower_case() -> None:
    carried = carry({"items": [PLAIN_ITEM]})
    report = run_tx(
        tx_hash=carried.tx_hash.upper(), fetch_outbound=network(koios(carried)).transport
    )
    assert report.verdict == "valid"
    assert report.tx_hash == carried.tx_hash


def test_fetches_the_content_of_an_item_and_compares_it_with_the_digests() -> None:
    carried = carry({"items": [{**PLAIN_ITEM, "uris": [f"ar://{AR_TXID}"]}]})
    report = run_tx(
        tx_hash=carried.tx_hash,
        arweave_gateway_chain=[ARWEAVE],
        fetch_outbound=network(koios(carried), at(AR_URL, CONTENT)).transport,
    )
    assert report.verdict == "valid"
    assert report.items == (VerifyItemEntry(content_check="checked"),)


def test_decrypts_a_sealed_item_for_a_recipient_and_checks_the_plaintext() -> None:
    recipient = seed(50)
    item, ciphertext = sealed_to(recipient, utf8("hello-world"))
    carried = carry({"items": [item]})
    report = run_tx(
        tx_hash=carried.tx_hash,
        arweave_gateway_chain=[ARWEAVE],
        decryption=[DecryptionRecipient(recipient_secret_key=recipient)],
        fetch_outbound=network(koios(carried), at(AR_URL, ciphertext)).transport,
    )
    assert report.verdict == "valid"
    assert report.items == (
        VerifyItemEntry(
            content_check="checked",
            decryption=DecryptionOutcome(decrypted=True, plaintext_hash_ok=True),
        ),
    )


# -- verify_tx: the four verdicts --------------------------------------------------

WITH_URI = carry({"items": [{**PLAIN_ITEM, "uris": [f"ar://{AR_TXID}"]}]})


def test_is_pending_below_the_confirmation_threshold_and_checks_nothing_further() -> None:
    net = network(koios(WITH_URI, 14), at(AR_URL, CONTENT))
    report = run_tx(tx_hash=WITH_URI.tx_hash, fetch_outbound=net.transport)
    assert (report.verdict, report.exit_code) == ("pending", 3)
    assert codes_at(report) == ["INSUFFICIENT_CONFIRMATIONS info "]
    assert report.items == (VerifyItemEntry(content_check="not_checked"),)
    assert [url for url in net.asked if url.startswith(ARWEAVE)] == []


def test_is_not_pending_at_exactly_the_threshold() -> None:
    report = run_tx(
        tx_hash=WITH_URI.tx_hash,
        confirmation_depth_threshold=14,
        arweave_gateway_chain=[ARWEAVE],
        fetch_outbound=network(koios(WITH_URI, 14), at(AR_URL, CONTENT)).transport,
    )
    assert report.verdict == "valid"
    assert report.confirmation_threshold == 14


def test_is_unverifiable_when_no_explorer_answers() -> None:
    report = run_tx(
        tx_hash=WITH_URI.tx_hash,
        fetch_outbound=network(lambda _url, _options: answer_status(503)).transport,
    )
    assert (report.verdict, report.exit_code) == ("unverifiable", 2)
    assert codes(report) == ["PROVIDER_UNAVAILABLE"]
    assert report.record is None
    assert report.confirmation_depth is None


def test_is_unverifiable_when_the_explorer_does_not_know_the_transaction() -> None:
    report = run_tx(
        tx_hash=WITH_URI.tx_hash,
        fetch_outbound=network(lambda _url, _options: answer_json([])).transport,
    )
    assert (report.verdict, report.exit_code) == ("unverifiable", 2)
    assert codes(report) == ["TX_NOT_FOUND"]


def test_is_unverifiable_when_the_served_bytes_are_another_transaction() -> None:
    other = carry({"items": [{"hashes": {"sha2-256": sha256(utf8("other"))}}]})
    report = run_tx(
        tx_hash=WITH_URI.tx_hash,
        fetch_outbound=network(koios(CarriedTx(WITH_URI.tx_hash, other.tx_cbor))).transport,
    )
    assert (report.verdict, report.exit_code) == ("unverifiable", 2)
    assert codes(report) == ["TX_INTEGRITY_MISMATCH"]
    assert report.record is None


def test_fails_a_transaction_that_carries_no_label_309() -> None:
    # The bound bytes prove the absence.
    bare = tx_carrying(None)
    report = run_tx(tx_hash=bare.tx_hash, fetch_outbound=network(koios(bare)).transport)
    assert (report.verdict, report.exit_code) == ("failed", 1)
    assert report.metadata_labels == (674,)
    assert codes(report) == ["METADATA_NOT_FOUND"]


def test_fails_a_record_whose_signature_does_not_verify() -> None:
    broken, _ = signed({"items": [PLAIN_ITEM]}, break_it=True)
    report = run_tx(tx_hash=broken.tx_hash, fetch_outbound=network(koios(broken)).transport)
    assert (report.verdict, report.exit_code) == ("failed", 1)
    assert codes_at(report) == ["SIGNATURE_INVALID error sigs.0"]
    assert report.signatures is not None
    assert report.signatures[0].verdict == "invalid"


# -19 is registered and not implemented; -7 is outside the registry.
@pytest.mark.parametrize("alg", [-19, -7])
def test_an_algorithm_that_is_not_checked_is_said_once_and_never_fails_the_record(
    alg: int,
) -> None:
    carried, _ = signed({"items": [PLAIN_ITEM]}, alg=alg)
    report = run_tx(tx_hash=carried.tx_hash, fetch_outbound=network(koios(carried)).transport)
    assert report.verdict == "valid"
    assert report.signatures is not None
    assert report.signatures[0].verdict == "unsupported"
    assert codes_at(report) == ["SIGNATURE_UNSUPPORTED info sigs.0"]


# -- verify_resolved: a record body and chain facts from the caller ----------------

HASH_ONLY = carry({"items": [PLAIN_ITEM]})


def test_verifies_the_body_without_a_request_and_says_the_chain_facts_are_the_callers() -> None:
    net = network()
    report = run_resolved(**stated(HASH_ONLY), block_slot=7, fetch_outbound=net.transport)
    assert report.verdict == "valid"
    assert (report.confirmation_depth, report.block_time, report.block_slot) == (
        50,
        1700000000,
        7,
    )
    assert report.chain_fact_sources == (
        CallerChainFacts(confirmation_depth=50, block_time=1700000000, block_slot=7),
    )
    assert report.tx_summary is None
    assert net.asked == []


def test_fails_a_body_the_structural_validator_refuses_with_its_issues() -> None:
    report = run_resolved(**{**stated(HASH_ONLY), "metadata_cbor": b"\xa0"})
    assert report.verdict == "failed"
    assert len(report.issues) > 0
    assert all(issue.severity == "error" for issue in report.issues)
    assert report.record is None


def test_is_pending_when_the_caller_states_a_depth_below_the_threshold() -> None:
    report = run_resolved(**{**stated(HASH_ONLY), "confirmation_depth": 3})
    assert report.verdict == "pending"


def test_refuses_a_slot_the_transaction_cannot_be_in() -> None:
    # As it refuses an explorer that states one. The transaction of the
    # vectors is valid in the slots from 1000 to 1999.
    vector = json.loads(
        (Path(__file__).parent / "fixtures" / "verifier" / "explorers.json").read_text(
            encoding="utf-8"
        )
    )["vectors"][0]
    tx_cbor = bytes.fromhex(vector["responses"][0]["json"][0]["cbor"])
    carried_body = record_body_carried_by(slice_tx_components(tx_cbor))
    assert isinstance(carried_body, CarriedRecordBody)

    def in_slot(block_slot: int) -> VerifyReport:
        return run_resolved(
            tx_hash=vector["input"]["txHash"],
            tx_cbor=tx_cbor,
            metadata_cbor=carried_body.body,
            confirmation_depth=50,
            block_time=1700000000,
            block_slot=block_slot,
        )

    assert in_slot(1999).verdict == "valid"
    for slot in (999, 2000):
        report = in_slot(slot)
        assert report.verdict == "unverifiable"
        assert codes(report) == ["TX_INTEGRITY_MISMATCH"]
        assert report.record is None
        assert report.tx_summary is None


def test_binds_the_body_to_the_transaction_and_describes_the_transaction() -> None:
    report = run_resolved(**stated(HASH_ONLY), tx_cbor=HASH_ONLY.tx_cbor)
    assert report.verdict == "valid"
    assert report.metadata_labels == (309,)
    assert report.tx_summary is not None
    assert report.chain_fact_sources is not None
    assert [facts.source for facts in report.chain_fact_sources] == ["caller"]


def test_is_unverifiable_when_the_supplied_bytes_are_another_transaction() -> None:
    other = carry({"items": [{"hashes": {"sha2-256": sha256(utf8("other"))}}]})
    report = run_resolved(**stated(HASH_ONLY), tx_cbor=other.tx_cbor)
    assert report.verdict == "unverifiable"
    assert codes(report) == ["TX_INTEGRITY_MISMATCH"]
    assert (report.record, report.tx_summary, report.metadata_labels) == (None, None, None)


def test_is_unverifiable_when_the_transaction_carries_another_record_than_the_body() -> None:
    other = carry({"items": [{"hashes": {"sha2-256": sha256(utf8("other"))}}]})
    report = run_resolved(
        **{**stated(other), "metadata_cbor": HASH_ONLY.metadata_cbor}, tx_cbor=other.tx_cbor
    )
    assert report.verdict == "unverifiable"
    assert codes(report) == ["TX_INTEGRITY_MISMATCH"]
    assert (report.record, report.tx_summary, report.metadata_labels) == (None, None, None)


def test_fails_when_the_supplied_transaction_carries_no_label_309() -> None:
    bare = tx_carrying(None)
    report = run_resolved(**{**stated(HASH_ONLY), "tx_hash": bare.tx_hash}, tx_cbor=bare.tx_cbor)
    assert report.verdict == "failed"
    assert codes(report) == ["METADATA_NOT_FOUND"]


def test_is_unverifiable_when_the_transaction_belongs_to_another_network() -> None:
    testnet = carry({"items": [PLAIN_ITEM]}, network_id=0)
    mainnet_run = run_resolved(**stated(testnet), tx_cbor=testnet.tx_cbor)
    assert mainnet_run.verdict == "unverifiable"
    assert codes(mainnet_run) == ["TX_INTEGRITY_MISMATCH"]

    preprod_run = run_resolved(
        **stated(testnet), tx_cbor=testnet.tx_cbor, cardano_network="preprod"
    )
    assert (preprod_run.verdict, preprod_run.network) == ("valid", "cardano:preprod")


# -- conformance profiles ----------------------------------------------------------


def test_a_core_run_skips_signatures_and_says_so() -> None:
    carried, _ = signed({"items": [PLAIN_ITEM]}, break_it=True)
    report = run_resolved(**stated(carried), profile="core")
    assert report.verdict == "valid"
    assert report.signatures is None
    assert codes_at(report) == ["OUT_OF_PROFILE_SKIPPED info sigs"]


def test_a_run_without_a_keyring_never_fetches_the_ciphertext_of_a_sealed_item() -> None:
    item, ciphertext = sealed_to(seed(50), utf8("secret"))
    carried = carry({"items": [item]})
    net = network(at(AR_URL, ciphertext))
    report = run_resolved(**stated(carried), fetch_outbound=net.transport)
    assert report.verdict == "valid"
    assert report.items == (VerifyItemEntry(content_check="not_checked"),)
    assert net.asked == []


@pytest.mark.parametrize("profile", ["signed", "sealed"])
def test_a_keyring_under_a_profile_that_does_not_decrypt_is_reported_as_unused(
    profile: str,
) -> None:
    recipient = seed(50)
    item, ciphertext = sealed_to(recipient, utf8("secret"))
    carried = carry({"items": [item]})
    net = network(at(AR_URL, ciphertext))
    report = run_resolved(
        **stated(carried),
        profile=profile,
        decryption=[DecryptionRecipient(recipient_secret_key=recipient)],
        fetch_outbound=net.transport,
    )
    assert report.verdict == "valid"
    assert report.items == (VerifyItemEntry(content_check="not_checked"),)
    assert codes_at(report) == ["OUT_OF_PROFILE_SKIPPED info items.0.enc"]
    assert net.asked == []

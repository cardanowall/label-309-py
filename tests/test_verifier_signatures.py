"""Record signatures: the two paths a signer's key arrives on, and the order
an entry is judged in (leaked private key, algorithm, key, signature, wallet
address)."""

from __future__ import annotations

import hashlib
from typing import Any, cast

import pytest

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.cose_sign1 import (
    build_sig_structure,
    cose_sign1_label309_build,
    encode_cose_sign1,
)
from cardanowall._crypto.sig import get_public_key_ed25519, sign_ed25519
from cardanowall.poe_standard import PoeRecord, encode_record_body_for_signing
from cardanowall.verifier import IssueSink, VerifyRecordSignature, verify_record_signatures

from ._records import seed

MAINNET_STAKE_ADDRESS_HEADER = 0xE1


def cbor(value: object) -> bytes:
    return encode_canonical_cbor(cast("CanonicalCborValue", value))


def stake_address(public_key: bytes, header: int = MAINNET_STAKE_ADDRESS_HEADER) -> bytes:
    return bytes([header]) + hashlib.blake2b(public_key, digest_size=28).digest()


def record_of(fill: int) -> PoeRecord:
    return cast("PoeRecord", {"v": 1, "items": [{"hashes": {"sha2-256": bytes([fill]) * 32}}]})


def signed(base: PoeRecord, protected: dict[Any, Any], signer: bytes) -> bytes:
    return cose_sign1_label309_build(
        protected_header=protected,
        unprotected_header={},
        record_body_cbor=encode_record_body_for_signing(base),
        signer_secret_key=signer,
    )


def with_sigs(base: PoeRecord, *entries: dict[str, bytes]) -> PoeRecord:
    return cast("PoeRecord", {**base, "sigs": list(entries)})


def judged(record: PoeRecord) -> tuple[tuple[VerifyRecordSignature, ...], list[str]]:
    """The findings on every entry, and the issues as ``CODE severity path``."""
    issues = IssueSink()
    results = verify_record_signatures(record=record, cardano_network="mainnet", issues=issues)
    return results, [
        f"{issue.code} {issue.severity} {'.'.join(str(segment) for segment in issue.path)}"
        for issue in issues.sorted()
    ]


# -- the key in the signature itself -----------------------------------------------

SIGNER = seed(11)
SIGNER_PUB = get_public_key_ed25519(SIGNER)


def test_a_signature_whose_protected_kid_is_the_key_is_valid() -> None:
    base = record_of(0x77)
    cose = signed(base, {1: -8, 4: SIGNER_PUB}, SIGNER)
    assert judged(with_sigs(base, {"cose_sign1": cose})) == (
        (
            VerifyRecordSignature(
                index=0,
                verdict="valid",
                signer_pub=SIGNER_PUB.hex(),
                signer_type="in-signature-kid",
            ),
        ),
        [],
    )


def test_a_signature_with_one_byte_altered_is_invalid() -> None:
    base = record_of(0x77)
    cose = bytearray(signed(base, {1: -8, 4: SIGNER_PUB}, SIGNER))
    cose[-30] = (cose[-30] + 1) & 0xFF
    results, issues = judged(with_sigs(base, {"cose_sign1": bytes(cose)}))
    assert (results[0].verdict, results[0].reason) == ("invalid", "SIGNATURE_INVALID")
    assert issues == ["SIGNATURE_INVALID error sigs.0"]


def test_a_signature_over_another_record_body_is_invalid() -> None:
    cose = signed(record_of(0x01), {1: -8, 4: SIGNER_PUB}, SIGNER)
    results, _ = judged(with_sigs(record_of(0x02), {"cose_sign1": cose}))
    assert (results[0].verdict, results[0].reason) == ("invalid", "SIGNATURE_INVALID")


def test_a_payload_that_is_attached_is_malformed() -> None:
    # The format signs a detached payload; one that travels inside the
    # COSE_Sign1 is not an entry of it, though its signature holds.
    base = record_of(0x00)
    body = encode_record_body_for_signing(base)
    protected: dict[int | str, object] = {1: -8, 4: SIGNER_PUB}
    signature = sign_ed25519(
        SIGNER,
        build_sig_structure(
            context="Signature1",
            body_protected_bytes=cbor(protected),
            external_aad=b"",
            payload=body,
        ),
    )
    cose = encode_cose_sign1(
        protected_header=protected, unprotected_header={}, payload=body, signature=signature
    )
    results, _ = judged(with_sigs(base, {"cose_sign1": cose}))
    assert (results[0].verdict, results[0].reason) == ("invalid", "MALFORMED_SIG_COSE_SIGN1")


def test_bytes_that_are_no_cose_sign1_are_malformed() -> None:
    results, _ = judged(with_sigs(record_of(0x55), {"cose_sign1": b"\xff" * 10}))
    assert (results[0].verdict, results[0].reason) == ("invalid", "MALFORMED_SIG_COSE_SIGN1")


def test_a_kid_that_is_no_key_and_no_cose_key_leave_the_signer_unresolved() -> None:
    base = record_of(0x66)
    cose = signed(base, {1: -8, 4: b"\xaa" * 16}, seed(8))
    results, issues = judged(with_sigs(base, {"cose_sign1": cose}))
    assert (results[0].verdict, results[0].reason) == ("unresolved", "SIGNER_KEY_UNRESOLVED")
    assert issues == ["SIGNER_KEY_UNRESOLVED error sigs.0"]


# -- the key of a wallet, beside the signature -------------------------------------

WALLET = seed(20)
WALLET_PUB = get_public_key_ed25519(WALLET)


def wallet_entry(address: bytes) -> PoeRecord:
    base = record_of(0x88)
    cose = signed(base, {1: -8, "address": address}, WALLET)
    return with_sigs(
        base, {"cose_sign1": cose, "cose_key": cbor({1: 1, 3: -8, -1: 6, -2: WALLET_PUB})}
    )


def test_a_wallet_signature_whose_address_is_that_of_its_key_is_valid() -> None:
    results, issues = judged(wallet_entry(stake_address(WALLET_PUB)))
    assert results == (
        VerifyRecordSignature(
            index=0,
            verdict="valid",
            signer_pub=WALLET_PUB.hex(),
            signer_type="wallet-inline-key",
        ),
    )
    assert issues == []


@pytest.mark.parametrize(
    "address",
    [
        pytest.param(
            bytes([MAINNET_STAKE_ADDRESS_HEADER]) + b"\x55" * 28, id="the hash of another key"
        ),
        pytest.param(stake_address(WALLET_PUB, 0x12), id="another network"),
        pytest.param(stake_address(WALLET_PUB)[:20], id="too short for an address"),
    ],
)
def test_a_wallet_signature_under_an_address_that_is_not_its_keys_is_invalid(
    address: bytes,
) -> None:
    results, issues = judged(wallet_entry(address))
    assert (results[0].verdict, results[0].reason) == ("invalid", "WALLET_ADDRESS_MISMATCH")
    assert issues == ["WALLET_ADDRESS_MISMATCH error sigs.0"]


# One wallet entry with the given algorithm and COSE_Key, judged.
ABSENT = object()


def judge(cose_key: dict[Any, Any], alg: object = -8) -> tuple[VerifyRecordSignature, list[str]]:
    base = record_of(0x88)
    protected: dict[Any, Any] = {"address": stake_address(WALLET_PUB)}
    if alg is not ABSENT:
        protected[1] = alg
    results, issues = judged(
        with_sigs(base, {"cose_sign1": signed(base, protected, WALLET), "cose_key": cbor(cose_key)})
    )
    return results[0], issues


# -- a cose_key that holds private key material ------------------------------------


@pytest.mark.parametrize("alg", [-8, -19, -7])
@pytest.mark.parametrize(
    "cose_key",
    [
        pytest.param(
            {1: 1, -1: 6, -2: WALLET_PUB, -4: bytes(32)},
            id="the private scalar of an Ed25519 key",
        ),
        pytest.param({1: 99, -4: 1}, id="label -4 under a key type this verifier does not know"),
        pytest.param({1: 3, -1: 1, -2: 1, -3: 1}, id="the private exponent of an RSA key"),
        pytest.param({1: 3, -1: 1, -2: 1, -7: 1}, id="a CRT value of an RSA key"),
        pytest.param({1: 3, -1: 1, -2: 1, -12: []}, id="the other primes of an RSA key"),
        pytest.param({1: 4, -1: bytes(32)}, id="a symmetric key"),
        pytest.param({1: 7, -1: 1, -2: 1}, id="the private key of an algorithm key pair"),
    ],
)
def test_private_key_material_makes_the_entry_invalid_whatever_else_it_says(
    cose_key: dict[Any, Any], alg: int
) -> None:
    result, issues = judge(cose_key, alg)
    assert result == VerifyRecordSignature(
        index=0, verdict="invalid", reason="SIG_PRIVATE_KEY_LEAKED"
    )
    assert issues == ["SIG_PRIVATE_KEY_LEAKED error sigs.0.cose_key"]


def test_the_public_members_of_a_key_are_not_taken_for_private_ones() -> None:
    # Labels -1 and -2 are the curve and the public key of an Ed25519 key,
    # and the modulus and public exponent of an RSA key.
    assert judge({1: 1, -1: 6, -2: WALLET_PUB})[0].verdict == "valid"
    rsa, _ = judge({1: 3, -1: 1, -2: 1}, alg=-257)
    assert rsa == VerifyRecordSignature(
        index=0, verdict="unsupported", reason="SIGNATURE_UNSUPPORTED"
    )


# -- the algorithm of an entry is read before its key -------------------------------

NO_KEY = {1: 2, -1: 1}


@pytest.mark.parametrize(
    "alg",
    [
        pytest.param(-7, id="an algorithm outside the registry"),
        pytest.param("ES256", id="an algorithm given as text"),
        pytest.param([1], id="an algorithm that is neither a number nor text"),
        pytest.param(ABSENT, id="no algorithm at all"),
    ],
)
def test_an_algorithm_this_verifier_does_not_check_is_unsupported_and_the_key_is_not_looked_for(
    alg: object,
) -> None:
    result, issues = judge(NO_KEY, alg)
    assert result == VerifyRecordSignature(
        index=0, verdict="unsupported", reason="SIGNATURE_UNSUPPORTED"
    )
    assert issues == ["SIGNATURE_UNSUPPORTED info sigs.0"]


def test_an_algorithm_this_verifier_checks_needs_a_key() -> None:
    result, issues = judge(NO_KEY, alg=-8)
    assert result == VerifyRecordSignature(
        index=0, verdict="unresolved", reason="SIGNER_KEY_UNRESOLVED"
    )
    assert issues == ["SIGNER_KEY_UNRESOLVED error sigs.0"]


@pytest.mark.parametrize("alg", [-8, -19])
def test_a_key_that_names_another_algorithm_is_not_used(alg: int) -> None:
    result, _ = judge({1: 1, -1: 6, -2: WALLET_PUB, 3: -19}, alg)
    assert result == VerifyRecordSignature(
        index=0, verdict="unresolved", reason="SIGNER_KEY_UNRESOLVED"
    )


def test_ed25519_named_as_minus_19_has_its_key_resolved_and_is_reported_as_unsupported() -> None:
    result, _ = judge({1: 1, -1: 6, -2: WALLET_PUB, 3: -8}, alg=-19)
    assert result == VerifyRecordSignature(
        index=0,
        verdict="unsupported",
        reason="SIGNATURE_UNSUPPORTED",
        signer_type="wallet-inline-key",
        signer_pub=WALLET_PUB.hex(),
    )

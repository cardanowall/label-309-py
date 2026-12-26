"""Sealed items through the public entry points: the two key paths, what each
way of failing says about the record, that the order of the keyring does not
matter, and when plaintext is handed to the caller."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mlkem

from cardanowall._crypto.hash import sha256
from cardanowall._crypto.kem import x25519_public_key
from cardanowall._crypto.mlkem768x25519 import MlKemUnavailableError, xwing_keygen
from cardanowall._crypto.sealed_poe import (
    Argon2idParams,
    derive_passphrase_cek,
    ecies_sealed_poe_wrap,
    passphrase_sealed_poe_seal,
)
from cardanowall.testing import (
    ecies_sealed_poe_wrap_deterministic,
    passphrase_sealed_poe_seal_deterministic,
)
from cardanowall.verifier import (
    DecryptionOutcome,
    DecryptionPassphrase,
    DecryptionRecipient,
    VerifyItemEntry,
    VerifyLimits,
    VerifyReport,
    VerifyResolvedInput,
    sealed_open,
    verify_resolved,
)

from ._records import (
    AR_TXID,
    AR_TXID_2,
    ARWEAVE,
    IPFS,
    Carried,
    Route,
    at,
    carry,
    codes_at,
    network,
    passphrase_enc,
    permutations,
    raw_cid,
    seed,
    slots_enc,
    utf8,
)

PLAINTEXT = utf8("for the recipient only")
HASHES = {"sha2-256": sha256(PLAINTEXT)}
AR = f"ar://{AR_TXID}"
AR_URL = f"{ARWEAVE}/{AR_TXID}"

RECIPIENT = seed(50)
STRANGER = seed(51)
ANOTHER_STRANGER = seed(52)

# What a dishonest sender publishes: an envelope bound to the digests of one
# content beside a body that holds another. Sealing refuses to produce that,
# so it is put together from two seals under the same secrets: every chunk
# authenticates, and the content is not the one the record names.
OTHER_PLAINTEXT = utf8("not the content the record names")
OTHER_HASHES = {"sha2-256": sha256(OTHER_PLAINTEXT)}

OPENED = VerifyItemEntry(
    content_check="checked",
    decryption=DecryptionOutcome(decrypted=True, plaintext_hash_ok=True),
)
OTHER_CONTENT = VerifyItemEntry(
    content_check="mismatched",
    decryption=DecryptionOutcome(
        decrypted=True, plaintext_hash_ok=False, code="URI_INTEGRITY_MISMATCH"
    ),
)


def unopened(code: str | None, content_check: str = "not_checked") -> VerifyItemEntry:
    return VerifyItemEntry(
        content_check=content_check,  # type: ignore[arg-type]
        decryption=DecryptionOutcome(decrypted=False, code=code),
    )


def run(carried: Carried, routes: list[Route] | None = None, **options: Any) -> VerifyReport:
    members: dict[str, Any] = {
        "tx_hash": carried.tx_hash,
        "metadata_cbor": carried.metadata_cbor,
        "confirmation_depth": 50,
        "block_time": 1700000000,
        "arweave_gateway_chain": [ARWEAVE],
        "ipfs_gateway_chain": [IPFS],
        "fetch_outbound": network(*(routes or [])).transport,
        **options,
    }
    return asyncio.run(verify_resolved(VerifyResolvedInput(**members)))


def broken(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 0x01])


def keys(*secret_keys: bytes) -> list[DecryptionRecipient]:
    return [DecryptionRecipient(recipient_secret_key=key) for key in secret_keys]


def passphrases(*texts: str) -> list[DecryptionPassphrase]:
    return [DecryptionPassphrase(passphrase=text) for text in texts]


# -- an item sealed to recipient keys ----------------------------------------------

SEALED = ecies_sealed_poe_wrap(
    plaintext=PLAINTEXT,
    hashes=HASHES,
    recipient_public_keys=[x25519_public_key(RECIPIENT)],
    kem="x25519",
)
ENC = slots_enc(SEALED.envelope)
CIPHERTEXT = SEALED.ciphertext
CARRIED = carry({"items": [{"hashes": HASHES, "uris": [AR], "enc": ENC}]})


def test_opens_for_a_recipient_from_the_supplied_ciphertext_and_without_a_request() -> None:
    net = network(at(AR_URL, CIPHERTEXT))
    report = run(
        CARRIED,
        decryption=keys(RECIPIENT),
        ciphertext_bytes={0: CIPHERTEXT},
        fetch_outbound=net.transport,
    )
    assert report.verdict == "valid"
    assert report.items == (OPENED,)
    assert net.asked == []


def test_opens_whichever_place_the_right_key_has_in_the_keyring() -> None:
    for order in permutations([STRANGER, RECIPIENT, ANOTHER_STRANGER]):
        report = run(CARRIED, [at(AR_URL, CIPHERTEXT)], decryption=keys(*order))
        assert report.verdict == "valid"
        assert report.issues == ()


def test_a_key_that_is_no_recipient_leaves_the_run_without_a_verdict_on_the_record() -> None:
    report = run(CARRIED, decryption=keys(STRANGER), ciphertext_bytes={0: CIPHERTEXT})
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("WRONG_RECIPIENT_KEY"),)
    assert codes_at(report) == ["WRONG_RECIPIENT_KEY error items.0.enc"]


def test_supplied_ciphertext_that_the_right_key_cannot_open_condemns_the_record() -> None:
    report = run(CARRIED, decryption=keys(RECIPIENT), ciphertext_bytes={0: broken(CIPHERTEXT)})
    assert report.verdict == "failed"
    assert report.items == (unopened("TAMPERED_CIPHERTEXT", "mismatched"),)
    assert codes_at(report) == ["TAMPERED_CIPHERTEXT error items.0.enc"]


def test_the_same_from_a_gateway_speaks_against_the_gateway() -> None:
    report = run(CARRIED, [at(AR_URL, broken(CIPHERTEXT))], decryption=keys(RECIPIENT))
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("CIPHERTEXT_UNAVAILABLE"),)
    assert codes_at(report) == [
        "CIPHERTEXT_UNAVAILABLE error items.0",
        "URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0",
    ]


def test_and_condemns_the_record_when_the_bytes_are_verified_against_their_address() -> None:
    altered = broken(CIPHERTEXT)
    bound = carry(
        {"items": [{"hashes": HASHES, "uris": [f"ipfs://{raw_cid(altered)}"], "enc": ENC}]}
    )
    report = run(
        bound, [at(f"{IPFS}/ipfs/{raw_cid(altered)}", altered)], decryption=keys(RECIPIENT)
    )
    assert report.verdict == "failed"
    assert codes_at(report) == ["TAMPERED_CIPHERTEXT error items.0.enc"]


def test_a_good_copy_is_found_behind_a_bad_one_in_either_order_of_the_uris() -> None:
    routes = [at(AR_URL, broken(CIPHERTEXT)), at(f"{ARWEAVE}/{AR_TXID_2}", CIPHERTEXT)]
    for uris in permutations([AR, f"ar://{AR_TXID_2}"]):
        report = run(
            carry({"items": [{"hashes": HASHES, "uris": uris, "enc": ENC}]}),
            routes,
            decryption=keys(RECIPIENT),
        )
        assert report.verdict == "valid"
        assert report.items[0].content_check == "checked"


def test_plaintext_without_the_digests_of_the_item_fails_the_record_whoever_served_it() -> None:
    secrets: dict[str, Any] = {
        "recipient_public_keys": [x25519_public_key(RECIPIENT)],
        "kem": "x25519",
        "cek": b"\xc1" * 32,
        "nonce": b"\x24" * 24,
        "ephemeral_secrets": [seed(41)],
    }
    claimed = ecies_sealed_poe_wrap_deterministic(**secrets, plaintext=PLAINTEXT, hashes=HASHES)
    other = ecies_sealed_poe_wrap_deterministic(
        **secrets, plaintext=OTHER_PLAINTEXT, hashes=OTHER_HASHES
    )
    seen: list[int] = []
    report = run(
        carry({"items": [{"hashes": HASHES, "uris": [AR], "enc": slots_enc(claimed.envelope)}]}),
        [at(AR_URL, other.ciphertext)],
        decryption=keys(RECIPIENT),
        on_plaintext=lambda index, _plaintext: seen.append(index),
    )
    assert seen == []
    assert report.verdict == "failed"
    assert report.items == (OTHER_CONTENT,)
    assert codes_at(report) == ["URI_INTEGRITY_MISMATCH error items.0"]


def test_ciphertext_that_cannot_be_obtained_leaves_the_item_unchecked() -> None:
    report = run(CARRIED, decryption=keys(RECIPIENT))
    assert report.verdict == "unverifiable"
    assert codes_at(report) == [
        "CIPHERTEXT_UNAVAILABLE error items.0",
        "URI_FETCH_FAILED warning items.0.uris.0",
    ]


def test_ciphertext_above_the_byte_ceiling_leaves_the_item_unchecked_and_its_uri_says_why() -> None:
    report = run(
        CARRIED,
        [at(AR_URL, CIPHERTEXT)],
        decryption=keys(RECIPIENT),
        limits=VerifyLimits(max_fetch_bytes=len(CIPHERTEXT) - 1),
    )
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("CIPHERTEXT_UNAVAILABLE"),)
    assert codes_at(report) == [
        "CIPHERTEXT_UNAVAILABLE error items.0",
        "CONTENT_FETCH_LIMIT_EXCEEDED error items.0.uris.0",
    ]


def test_with_fetching_off_and_nothing_supplied_the_item_is_not_looked_at() -> None:
    report = run(CARRIED, decryption=keys(RECIPIENT), fetch_content=False)
    assert report.verdict == "valid"
    assert report.items == (unopened(None),)
    assert report.issues == ()


def test_a_keyring_of_passphrases_cannot_open_it_and_supplied_ciphertext_is_reported_unused() -> (
    None
):
    report = run(CARRIED, decryption=passphrases("a passphrase"), ciphertext_bytes={0: CIPHERTEXT})
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("WRONG_DECRYPTION_INPUT_SHAPE"),)
    assert codes_at(report) == [
        "WRONG_DECRYPTION_INPUT_SHAPE error items.0.enc",
        "OUT_OF_PROFILE_SKIPPED info items.0.enc",
    ]


def test_ciphertext_supplied_for_an_item_that_is_not_sealed_is_reported_as_unused() -> None:
    mixed = carry({"items": [{"hashes": HASHES, "uris": [AR], "enc": ENC}, {"hashes": HASHES}]})
    report = run(
        mixed,
        decryption=keys(RECIPIENT),
        ciphertext_bytes={0: CIPHERTEXT, 1: CIPHERTEXT, 5: CIPHERTEXT},
    )
    assert report.verdict == "valid"
    assert codes_at(report) == [
        "OUT_OF_PROFILE_SKIPPED info items.1.enc",
        "OUT_OF_PROFILE_SKIPPED info items.5.enc",
    ]


def test_an_openssl_without_ml_kem_is_not_a_verdict_on_the_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    public_key, secret_seed = xwing_keygen(seed(81))
    hybrid = ecies_sealed_poe_wrap(
        plaintext=PLAINTEXT, hashes=HASHES, recipient_public_keys=[public_key], kem="mlkem768x25519"
    )
    carried = carry({"items": [{"hashes": HASHES, "enc": slots_enc(hybrid.envelope)}]})
    assert run(
        carried, decryption=keys(secret_seed), ciphertext_bytes={0: hybrid.ciphertext}
    ).items == (OPENED,)

    def unsupported(*_args: object, **_kwargs: object) -> None:
        raise UnsupportedAlgorithm("ML-KEM-768 is not supported by this version of OpenSSL")

    # Nothing is known about the record or the key where the installation
    # cannot run the hybrid KEM, so the run ends with the error that names the
    # installation and writes no report.
    monkeypatch.setattr(mlkem.MLKEM768PrivateKey, "from_seed_bytes", unsupported)
    with pytest.raises(MlKemUnavailableError):
        run(carried, decryption=keys(secret_seed), ciphertext_bytes={0: hybrid.ciphertext})


# -- an item sealed to a passphrase ------------------------------------------------

# The registry floor of Argon2id; one worker keeps the suite quick.
PARAMS = Argon2idParams(m=65536, t=3, p=1)
PASSPHRASE = "correct horse battery staple"


@pytest.fixture(scope="module")
def sealed() -> Any:
    return passphrase_sealed_poe_seal(
        plaintext=PLAINTEXT, hashes=HASHES, passphrase=PASSPHRASE, params=PARAMS
    )


@pytest.fixture(scope="module")
def carried(sealed: Any) -> Carried:
    return carry(
        {"items": [{"hashes": HASHES, "uris": [AR], "enc": passphrase_enc(sealed.envelope)}]}
    )


def test_opens_with_the_passphrase_whichever_place_it_has_in_the_keyring(
    sealed: Any, carried: Carried
) -> None:
    for keyring in permutations(["not the passphrase", PASSPHRASE]):
        report = run(carried, [at(AR_URL, sealed.ciphertext)], decryption=passphrases(*keyring))
        assert report.verdict == "valid"
        assert report.items == (OPENED,)
        assert report.issues == ()


def test_cannot_tell_a_wrong_passphrase_from_altered_ciphertext_and_does_not_blame_the_record(
    sealed: Any, carried: Carried
) -> None:
    report = run(
        carried,
        decryption=passphrases("not the passphrase"),
        ciphertext_bytes={0: sealed.ciphertext},
    )
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("TAMPERED_CIPHERTEXT"),)
    assert codes_at(report) == ["TAMPERED_CIPHERTEXT error items.0.enc"]


def test_blames_the_record_once_the_passphrase_is_proven_right_and_the_stream_is_broken(
    sealed: Any, carried: Carried
) -> None:
    report = run(
        carried,
        decryption=passphrases(PASSPHRASE),
        ciphertext_bytes={0: broken(sealed.ciphertext)},
    )
    assert report.verdict == "failed"
    assert report.items == (unopened("TAMPERED_CIPHERTEXT", "mismatched"),)


def test_a_copy_at_its_own_content_address_stands_against_the_record_once_another_one_opened(
    sealed: Any,
) -> None:
    # No passphrase opens bytes with another key commitment. Alone they leave
    # the item undecided; beside a copy that opened they are wrong bytes, and
    # the address says that the record itself names them.
    foreign = b"\x37" * 100
    cid = raw_cid(foreign)

    def item(*uris: str) -> Carried:
        enc = passphrase_enc(sealed.envelope)
        return carry({"items": [{"hashes": HASHES, "uris": list(uris), "enc": enc}]})

    for uris in permutations([AR, f"ipfs://{cid}"]):
        report = run(
            item(*uris),
            [at(AR_URL, sealed.ciphertext), at(f"{IPFS}/ipfs/{cid}", foreign)],
            decryption=passphrases(PASSPHRASE),
        )
        assert report.verdict == "failed"
        assert codes_at(report) == ["TAMPERED_CIPHERTEXT error items.0.enc"]

    # Where nothing shows that the address names them, the gateway is at fault.
    report = run(
        item(f"ar://{AR_TXID_2}", AR),
        [at(f"{ARWEAVE}/{AR_TXID_2}", foreign), at(AR_URL, sealed.ciphertext)],
        decryption=passphrases(PASSPHRASE),
    )
    assert report.verdict == "valid"
    assert codes_at(report) == ["URI_PROVIDER_INTEGRITY_MISMATCH warning items.0.uris.0"]


def test_plaintext_without_the_digests_of_the_item_fails_the_record() -> None:
    # The commitment of the honest seal in front of the stream of another
    # content under the same key: the passphrase is proven right, every chunk
    # authenticates, and the content is not the one the record names.
    secrets: dict[str, Any] = {
        "passphrase": PASSPHRASE,
        "params": PARAMS,
        "salt": b"\x42" * 16,
        "nonce": b"\x24" * 24,
    }
    claimed = passphrase_sealed_poe_seal_deterministic(
        **secrets, plaintext=PLAINTEXT, hashes=HASHES
    )
    other = passphrase_sealed_poe_seal_deterministic(
        **secrets, plaintext=OTHER_PLAINTEXT, hashes=OTHER_HASHES
    )
    of_other = claimed.ciphertext[:32] + other.ciphertext[32:]
    seen: list[int] = []
    report = run(
        carry(
            {"items": [{"hashes": HASHES, "uris": [AR], "enc": passphrase_enc(claimed.envelope)}]}
        ),
        [at(AR_URL, of_other)],
        decryption=passphrases("not the passphrase", PASSPHRASE),
        on_plaintext=lambda index, _plaintext: seen.append(index),
    )
    assert seen == []
    assert report.verdict == "failed"
    assert report.items == (OTHER_CONTENT,)
    assert codes_at(report) == ["URI_INTEGRITY_MISMATCH error items.0"]


def test_a_passphrase_that_is_empty_once_normalised_is_refused_before_anything_is_fetched(
    sealed: Any, carried: Carried
) -> None:
    net = network(at(AR_URL, sealed.ciphertext))
    report = run(carried, decryption=passphrases("  \u3000 "), fetch_outbound=net.transport)
    assert net.asked == []
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("ENC_PASSPHRASE_EMPTY"),)
    assert codes_at(report) == ["ENC_PASSPHRASE_EMPTY error items.0.enc"]


def test_and_is_of_no_interest_beside_a_passphrase_that_opens_the_item(
    sealed: Any, carried: Carried
) -> None:
    report = run(
        carried, decryption=passphrases(" ", PASSPHRASE), ciphertext_bytes={0: sealed.ciphertext}
    )
    assert report.verdict == "valid"
    assert report.issues == ()


@pytest.fixture
def derivations(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The passphrases a key was derived from, in order. The derivation itself
    is the real one."""
    derived: list[str] = []

    def counted(*, envelope: Any, passphrase: str) -> bytes:
        derived.append(passphrase)
        return derive_passphrase_cek(envelope=envelope, passphrase=passphrase)

    monkeypatch.setattr(sealed_open, "derive_passphrase_cek", counted)
    return derived


def test_derives_no_key_for_bytes_that_are_too_short_to_be_a_ciphertext(
    sealed: Any, carried: Carried, derivations: list[str]
) -> None:
    # A key costs 64 MiB and a good part of a second; 47 bytes hold no
    # ciphertext at all, so they are judged without one.
    report = run(
        carried,
        [at(AR_URL, sealed.ciphertext[:47])],
        decryption=passphrases("not the passphrase", PASSPHRASE),
    )
    assert derivations == []
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("CIPHERTEXT_UNAVAILABLE"),)

    run(carried, [at(AR_URL, sealed.ciphertext[:48])], decryption=passphrases(PASSPHRASE))
    assert derivations == [PASSPHRASE]


def test_derives_a_key_once_for_an_item_however_many_copies_of_it_are_judged(
    sealed: Any, derivations: list[str]
) -> None:
    second = f"ar://{AR_TXID_2}"
    record = carry(
        {
            "items": [
                {"hashes": HASHES, "uris": [AR, second], "enc": passphrase_enc(sealed.envelope)}
            ]
        }
    )
    # Two copies, each damaged in another place: the keys of the first serve
    # the second.
    damaged_elsewhere = sealed.ciphertext[:-2] + bytes([sealed.ciphertext[-2] ^ 0x01]) + b"\x00"
    report = run(
        record,
        [at(AR_URL, broken(sealed.ciphertext)), at(f"{ARWEAVE}/{AR_TXID_2}", damaged_elsewhere)],
        decryption=passphrases("not the passphrase", PASSPHRASE),
    )
    assert [(call.status, call.bytes) for call in report.audit_trail] == [
        (200, len(sealed.ciphertext)),
        (200, len(sealed.ciphertext)),
    ]
    assert derivations == ["not the passphrase", PASSPHRASE]
    assert report.verdict == "unverifiable"
    assert report.items == (unopened("CIPHERTEXT_UNAVAILABLE"),)


def test_a_keyring_of_recipient_keys_cannot_open_it(sealed: Any, carried: Carried) -> None:
    report = run(carried, [at(AR_URL, sealed.ciphertext)], decryption=keys(RECIPIENT))
    assert report.verdict == "unverifiable"
    assert codes_at(report) == ["WRONG_DECRYPTION_INPUT_SHAPE error items.0.enc"]

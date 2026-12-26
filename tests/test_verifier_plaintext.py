"""The plaintext of a sealed item reaches the caller in one way: the callback
of a run, after the item was decrypted and matched the record."""

from __future__ import annotations

import asyncio
import json
from typing import Any, NoReturn

import pytest

from cardanowall._crypto.hash import sha256
from cardanowall._crypto.kem import x25519_public_key
from cardanowall._crypto.sealed_poe import (
    Argon2idParams,
    ecies_sealed_poe_wrap,
    passphrase_sealed_poe_seal,
)
from cardanowall.verifier import (
    DecryptionOutcome,
    DecryptionPassphrase,
    DecryptionRecipient,
    FetchOutboundOptions,
    FetchOutboundResult,
    VerifyItemEntry,
    VerifyReport,
    VerifyResolvedInput,
    VerifyTxInput,
    verify_report_to_dict,
    verify_resolved,
    verify_tx,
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
    koios,
    network,
    passphrase_enc,
    raw_cid,
    seed,
    slots_enc,
    utf8,
)

RECIPIENT = seed(60)
KEYRING = [DecryptionRecipient(recipient_secret_key=RECIPIENT)]


class Sealed:
    def __init__(self, text: str) -> None:
        self.plaintext = utf8(text)
        self.hashes = {"sha2-256": sha256(self.plaintext)}
        sealed = ecies_sealed_poe_wrap(
            plaintext=self.plaintext,
            hashes=self.hashes,
            recipient_public_keys=[x25519_public_key(RECIPIENT)],
            kem="x25519",
        )
        self.enc = slots_enc(sealed.envelope)
        self.ciphertext = sealed.ciphertext


FIRST = Sealed("the first sealed item")
SECOND = Sealed("the second sealed item")
PLAIN = utf8("an item anybody may read")
AR_URL = f"{ARWEAVE}/{AR_TXID}"
AR_2_URL = f"{ARWEAVE}/{AR_TXID_2}"
PLAIN_URL = f"{IPFS}/ipfs/{raw_cid(PLAIN)}"

# Two sealed items around a plain one.
RECORD = carry(
    {
        "items": [
            {"hashes": FIRST.hashes, "uris": [f"ar://{AR_TXID}"], "enc": FIRST.enc},
            {"hashes": {"sha2-256": sha256(PLAIN)}, "uris": [f"ipfs://{raw_cid(PLAIN)}"]},
            {"hashes": SECOND.hashes, "uris": [f"ar://{AR_TXID_2}"], "enc": SECOND.enc},
        ]
    }
)
ROUTES: list[Route] = [
    at(AR_URL, FIRST.ciphertext),
    at(PLAIN_URL, PLAIN),
    at(AR_2_URL, SECOND.ciphertext),
]
OPENED = VerifyItemEntry(
    content_check="checked",
    decryption=DecryptionOutcome(decrypted=True, plaintext_hash_ok=True),
)


def run(carried: Carried, routes: list[Route] | None = None, **options: Any) -> VerifyReport:
    members: dict[str, Any] = {
        "tx_hash": carried.tx_hash,
        "metadata_cbor": carried.metadata_cbor,
        "confirmation_depth": 50,
        "block_time": 1700000000,
        "arweave_gateway_chain": [ARWEAVE],
        "ipfs_gateway_chain": [IPFS],
        "fetch_outbound": network(*(ROUTES if routes is None else routes)).transport,
        "decryption": KEYRING,
        **options,
    }
    return asyncio.run(verify_resolved(VerifyResolvedInput(**members)))


def altered(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 0x01])


def test_receives_each_sealed_item_once_in_order_and_the_run_waits_for_it() -> None:
    net = network(*ROUTES)
    events: list[str] = []
    received: list[tuple[int, bytes]] = []

    async def transport(url: str, options: FetchOutboundOptions) -> FetchOutboundResult:
        events.append(f"fetch {url}")
        return await net.transport(url, options)

    async def on_plaintext(index: int, plaintext: bytes) -> None:
        events.append(f"begin {index}")
        await asyncio.sleep(0.02)
        received.append((index, plaintext))
        events.append(f"end {index}")

    report = run(RECORD, fetch_outbound=transport, on_plaintext=on_plaintext)
    assert report.verdict == "valid"
    assert received == [(0, FIRST.plaintext), (2, SECOND.plaintext)]
    # Nothing of a later item happens before the callback of an earlier one
    # has finished.
    assert events == [
        f"fetch {AR_URL}",
        "begin 0",
        "end 0",
        f"fetch {PLAIN_URL}",
        f"fetch {AR_2_URL}",
        "begin 2",
        "end 2",
    ]


def test_is_the_only_place_plaintext_appears_the_report_carries_none() -> None:
    report = run(RECORD, on_plaintext=lambda _index, _plaintext: None)
    written = json.dumps(verify_report_to_dict(report))
    for item in (FIRST, SECOND):
        assert item.plaintext.hex() not in written
        assert item.plaintext.decode("utf-8") not in written
    assert report.items == (OPENED, VerifyItemEntry(content_check="checked"), OPENED)


def test_is_called_by_the_run_that_starts_from_a_transaction_hash_as_well() -> None:
    seen: list[int] = []
    report = asyncio.run(
        verify_tx(
            VerifyTxInput(
                tx_hash=RECORD.tx_hash,
                arweave_gateway_chain=[ARWEAVE],
                ipfs_gateway_chain=[IPFS],
                fetch_outbound=network(koios(RECORD), *ROUTES).transport,
                decryption=KEYRING,
                on_plaintext=lambda index, _plaintext: seen.append(index),
            )
        )
    )
    assert report.verdict == "valid"
    assert seen == [0, 2]


def test_receives_the_plaintext_of_an_item_sealed_to_a_passphrase() -> None:
    plaintext = utf8("opened by a passphrase")
    hashes = {"sha2-256": sha256(plaintext)}
    sealed = passphrase_sealed_poe_seal(
        plaintext=plaintext,
        hashes=hashes,
        passphrase="correct horse battery staple",
        params=Argon2idParams(m=65536, t=3, p=1),
    )
    received: list[bytes] = []
    report = run(
        carry({"items": [{"hashes": hashes, "enc": passphrase_enc(sealed.envelope)}]}),
        decryption=[DecryptionPassphrase(passphrase="correct horse battery staple")],
        ciphertext_bytes={0: sealed.ciphertext},
        on_plaintext=lambda _index, opened: received.append(opened),
    )
    assert report.verdict == "valid"
    assert received == [plaintext]


# -- it is not called --------------------------------------------------------------


def never(_index: int, _plaintext: bytes) -> NoReturn:
    raise AssertionError("the callback must not be called")


def test_is_not_called_while_the_transaction_is_not_deep_enough() -> None:
    assert run(RECORD, confirmation_depth=3, on_plaintext=never).verdict == "pending"


def test_is_not_called_for_a_key_that_is_not_a_recipient() -> None:
    report = run(
        RECORD, decryption=[DecryptionRecipient(recipient_secret_key=seed(61))], on_plaintext=never
    )
    assert [entry.decryption.code if entry.decryption else None for entry in report.items] == [
        "WRONG_RECIPIENT_KEY",
        None,
        "WRONG_RECIPIENT_KEY",
    ]


def test_is_not_called_for_a_ciphertext_that_does_not_open() -> None:
    single = carry(
        {"items": [{"hashes": FIRST.hashes, "uris": [f"ar://{AR_TXID}"], "enc": FIRST.enc}]}
    )
    report = run(single, [at(AR_URL, altered(FIRST.ciphertext))], on_plaintext=never)
    assert report.items[0].content_check == "not_checked"


def test_is_not_called_when_one_copy_opens_and_another_bound_to_its_address_does_not() -> None:
    other = altered(FIRST.ciphertext)
    two_copies = carry(
        {
            "items": [
                {
                    "hashes": FIRST.hashes,
                    "uris": [f"ar://{AR_TXID}", f"ipfs://{raw_cid(other)}"],
                    "enc": FIRST.enc,
                }
            ]
        }
    )
    report = run(
        two_copies,
        [at(AR_URL, FIRST.ciphertext), at(f"{IPFS}/ipfs/{raw_cid(other)}", other)],
        on_plaintext=never,
    )
    assert report.verdict == "failed"
    assert report.items[0].content_check == "mismatched"


def test_is_not_called_without_decryption_under_a_lower_profile_or_without_a_keyring() -> None:
    lower = run(RECORD, profile="core", on_plaintext=never)
    no_keyring = run(RECORD, decryption=[], on_plaintext=never)
    for report in (lower, no_keyring):
        assert [entry.decryption for entry in report.items] == [None, None, None]


# -- it fails ----------------------------------------------------------------------


@pytest.mark.parametrize("how", ["at once", "after a wait"])
def test_a_callback_that_fails_ends_the_run_with_its_error_and_no_later_item_is_touched(
    how: str,
) -> None:
    error = OSError("the disk is full")

    def at_once(_index: int, _plaintext: bytes) -> None:
        raise error

    async def after_a_wait(_index: int, _plaintext: bytes) -> None:
        await asyncio.sleep(0)
        raise error

    net = network(*ROUTES)
    with pytest.raises(OSError, match="the disk is full") as raised:
        run(
            RECORD,
            fetch_outbound=net.transport,
            on_plaintext=at_once if how == "at once" else after_a_wait,
        )
    assert raised.value is error
    assert net.asked == [AR_URL]

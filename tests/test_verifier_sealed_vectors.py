"""The shared sealed vectors at the level of a verification run.

``passphrase-n1.json``: the pinned blob opens with the pinned passphrase, and
the plaintext has the pinned digests. ``construction-negative.json``
(``cross_path_vectors``): an item of one key path is not opened with a
credential of the other.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall.verifier import (
    Decryption,
    DecryptionOutcome,
    DecryptionPassphrase,
    DecryptionRecipient,
    VerifyItemEntry,
    VerifyReport,
    VerifyResolvedInput,
    verify_resolved,
)

from ._records import carry

_FIXTURES = Path(__file__).parent / "fixtures" / "sealed-poe"


def _load(name: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads((_FIXTURES / name).read_text(encoding="utf-8")))


_CROSS_PATH = _load("construction-negative.json")["cross_path_vectors"]
_REFUSED = (
    VerifyItemEntry(
        content_check="not_checked",
        decryption=DecryptionOutcome(decrypted=False, code="WRONG_DECRYPTION_INPUT_SHAPE"),
    ),
)


def open_item(item: dict[str, Any], decryption: list[Decryption], blob: bytes) -> VerifyReport:
    carried = carry({"items": [item]})
    return asyncio.run(
        verify_resolved(
            VerifyResolvedInput(
                tx_hash=carried.tx_hash,
                metadata_cbor=carried.metadata_cbor,
                confirmation_depth=50,
                block_time=1700000000,
                decryption=decryption,
                ciphertext_bytes={0: blob},
                fetch_content=False,
            )
        )
    )


def test_the_pinned_passphrase_vector_opens_in_a_verification_run() -> None:
    vector = _load("passphrase-n1.json")["vector"]
    report = open_item(
        {
            "hashes": {alg: bytes.fromhex(digest) for alg, digest in vector["hashes"].items()},
            "enc": {
                "scheme": 1,
                "aead": "chacha20-poly1305-stream64k",
                "nonce": bytes.fromhex(vector["nonce_hex"]),
                "passphrase": {
                    "alg": "argon2id",
                    "salt": bytes.fromhex(vector["salt_hex"]),
                    "params": vector["params"],
                },
            },
        },
        [DecryptionPassphrase(passphrase=vector["passphrase"])],
        bytes.fromhex(vector["expected_ciphertext_hex"]),
    )
    assert report.verdict == "valid"
    assert report.items == (
        VerifyItemEntry(
            content_check="checked",
            decryption=DecryptionOutcome(decrypted=True, plaintext_hash_ok=True),
        ),
    )


@pytest.mark.parametrize("vector", _CROSS_PATH, ids=lambda v: cast("str", v["name"]))
def test_a_passphrase_does_not_open_an_item_sealed_to_recipient_keys(
    vector: dict[str, Any],
) -> None:
    envelope = vector["slots_envelope"]
    report = open_item(
        {
            "hashes": {"sha2-256": bytes(32)},
            "enc": {
                "scheme": envelope["scheme"],
                "aead": envelope["aead"],
                "kem": envelope["kem"],
                "nonce": bytes.fromhex(envelope["nonce_hex"]),
                "slots": [
                    {"epk": bytes.fromhex(slot["epk_hex"]), "wrap": bytes.fromhex(slot["wrap_hex"])}
                    for slot in envelope["slots"]
                ],
                "slots_mac": bytes.fromhex(envelope["slots_mac_hex"]),
            },
        },
        [DecryptionPassphrase(passphrase="anything")],
        bytes(16),
    )
    assert report.verdict == "unverifiable"
    assert report.items == _REFUSED


@pytest.mark.parametrize("vector", _CROSS_PATH, ids=lambda v: cast("str", v["name"]))
def test_a_recipient_key_does_not_open_an_item_sealed_to_a_passphrase(
    vector: dict[str, Any],
) -> None:
    envelope = vector["passphrase_envelope"]
    report = open_item(
        {
            "hashes": {"sha2-256": bytes(32)},
            "enc": {
                "scheme": envelope["scheme"],
                "aead": envelope["aead"],
                "nonce": bytes.fromhex(envelope["nonce_hex"]),
                "passphrase": {
                    "alg": envelope["passphrase"]["alg"],
                    "salt": bytes.fromhex(envelope["passphrase"]["salt_hex"]),
                    "params": envelope["passphrase"]["params"],
                },
            },
        },
        [DecryptionRecipient(recipient_secret_key=b"\x11" * 32)],
        bytes(16),
    )
    assert report.verdict == "unverifiable"
    assert report.items == _REFUSED

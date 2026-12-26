"""Record signatures in both forms of the signed structure, against the shared
vector ``cose/sign1-label309-modes.json``: what the build helper signs is what
the verify helper checks, with and without ``"hashed": true`` in the
unprotected header.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.cose_sign1 import (
    CoseHeader,
    build_label309_sig_structure,
    cose_sign1_label309_build,
    cose_sign1_label309_verify,
    decode_cose_sign1,
)
from cardanowall.client.off_host_sign import (
    assemble_cose_sign1,
    assemble_cose_sign1_hashed,
    prepare_sig_structure,
    prepare_sig_structure_hashed,
)
from cardanowall.poe_standard import PoeRecord

_CORPUS: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures" / "cose" / "sign1-label309-modes.json").read_text(
        encoding="utf-8"
    )
)
_BUILD_VECTORS: list[dict[str, Any]] = _CORPUS["build_vectors"]
_VERIFY_VECTORS: list[dict[str, Any]] = _CORPUS["verify_vectors"]


def _headers(vector: dict[str, Any]) -> tuple[CoseHeader, CoseHeader]:
    protected: CoseHeader = {}
    for label, value in vector["protected_header_int_int_pairs"]:
        protected[label] = value
    for label, value in vector["protected_header_int_bytes_pairs"]:
        protected[label] = bytes.fromhex(value)
    unprotected: CoseHeader = dict(vector["unprotected_header_text_bool_pairs"])
    return protected, unprotected


@pytest.mark.parametrize("vector", _BUILD_VECTORS, ids=lambda v: cast(str, v["name"]))
def test_signs_the_pinned_structure(vector: dict[str, Any]) -> None:
    protected, unprotected = _headers(vector)
    record_body_cbor = bytes.fromhex(vector["record_body_cbor_hex"])

    structure = build_label309_sig_structure(
        body_protected_bytes=encode_canonical_cbor(cast(CanonicalCborValue, protected)),
        record_body_cbor=record_body_cbor,
        hashed=unprotected.get("hashed") is True,
    )
    assert structure.hex() == vector["expected_sig_structure_hex"]

    cose = cose_sign1_label309_build(
        protected_header=protected,
        unprotected_header=unprotected,
        record_body_cbor=record_body_cbor,
        signer_secret_key=bytes.fromhex(vector["signer_secret_key_hex"]),
    )
    assert cose.hex() == vector["expected_cose_sign1_hex"]
    assert decode_cose_sign1(cose)["signature"].hex() == vector["expected_signature_hex"]

    # What the helper signs, the helper verifies.
    result = cose_sign1_label309_verify(message=cose, detached_record_body_cbor=record_body_cbor)
    assert result["ok"] is True


@pytest.mark.parametrize("vector", _BUILD_VECTORS, ids=lambda v: cast(str, v["name"]))
def test_hands_an_injected_signer_the_structure_of_the_same_form(vector: dict[str, Any]) -> None:
    protected, unprotected = _headers(vector)
    seen: list[bytes] = []

    def signer(structure: bytes) -> bytes:
        seen.append(structure)
        return bytes.fromhex(vector["expected_signature_hex"])

    cose_sign1_label309_build(
        protected_header=protected,
        unprotected_header=unprotected,
        record_body_cbor=bytes.fromhex(vector["record_body_cbor_hex"]),
        signer=signer,
    )
    assert [structure.hex() for structure in seen] == [vector["expected_sig_structure_hex"]]


@pytest.mark.parametrize("vector", _VERIFY_VECTORS, ids=lambda v: cast(str, v["name"]))
def test_verifies_as_pinned(vector: dict[str, Any]) -> None:
    result = cose_sign1_label309_verify(
        message=bytes.fromhex(vector["message_hex"]),
        detached_record_body_cbor=bytes.fromhex(vector["detached_record_body_cbor_hex"]),
    )
    if result["ok"]:
        observed: dict[str, Any] = {
            "ok": True,
            "signer_key_hex": result["signer_key"].hex(),
            "alg": result["alg"],
        }
    else:
        observed = {"ok": False, "error_code": result["error"]["code"]}
    assert observed == vector["expected_result"]


@pytest.mark.parametrize("vector", _BUILD_VECTORS, ids=lambda v: cast(str, v["name"]))
def test_the_off_host_helpers_prepare_and_assemble_the_same_bytes(vector: dict[str, Any]) -> None:
    # The helpers for a signer that lives elsewhere take the record, not its
    # encoded body, and always write the path-1 header these vectors use.
    record = cast(
        PoeRecord,
        {"v": 1, "items": [{"hashes": {"sha2-256": bytes.fromhex(_ITEM_DIGEST_HEX)}}]},
    )
    hashed = dict(vector["unprotected_header_text_bool_pairs"]).get("hashed") is True
    pubkey = bytes.fromhex(vector["signer_public_key_hex"])
    signature = bytes.fromhex(vector["expected_signature_hex"])
    if hashed:
        structure, _, _ = prepare_sig_structure_hashed(record=record, signer_pubkey=pubkey)
        cose, _ = assemble_cose_sign1_hashed(
            record=record, signer_pubkey=pubkey, signature=signature
        )
    else:
        structure, _ = prepare_sig_structure(record=record, signer_pubkey=pubkey)
        cose, _ = assemble_cose_sign1(record=record, signer_pubkey=pubkey, signature=signature)
    assert structure.hex() == vector["expected_sig_structure_hex"]
    if dict(vector["unprotected_header_text_bool_pairs"]).get("hashed") is not False:
        # The helpers write no "hashed" key for the plain form.
        assert cose.hex() == vector["expected_cose_sign1_hex"]


# The one item of the record body every build vector signs.
_ITEM_DIGEST_HEX = "97a7881ce48f5bf457261797e06e3387a904f0ee70488d3c03090635800320ee"

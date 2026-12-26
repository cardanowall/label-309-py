from __future__ import annotations

from typing import Any

from cardanowall._crypto.cbor import decode_canonical_cbor
from cardanowall._crypto.cose_sign1 import cose_sign1_label309_build
from cardanowall._crypto.sig import get_public_key_ed25519
from cardanowall.poe_standard import (
    PoeRecord,
    ValidateOk,
    encode_poe_record,
    encode_record_body_for_signing,
    validate,
)


def _minimal() -> PoeRecord:
    return {"v": 1, "items": [{"hashes": {"sha2-256": b"\x00" * 32}}]}


def test_encode_minimal_roundtrip_via_validator() -> None:
    record = _minimal()
    encoded = encode_poe_record(record)
    res = validate(encoded)
    assert isinstance(res, ValidateOk)
    assert res.record == record


def test_encode_uri_as_single_text_string() -> None:
    # A URI longer than 64 bytes is still ONE text string in the record body —
    # the ledger's per-string cap applies to the transport chunk array, never
    # to fields inside the reassembled body.
    cid = "bafybeic2hiuay76opamgipoxa6vnru4qol25hkjjdrgmvycupcofjfltqi"
    long_uri = f"ipfs://{cid}/release/file.bin"
    record: PoeRecord = {
        "v": 1,
        "items": [
            {
                "hashes": {"sha2-256": b"\x11" * 32},
                "uris": [long_uri],
            }
        ],
    }
    encoded = encode_poe_record(record)
    decoded = decode_canonical_cbor(encoded)
    assert isinstance(decoded, dict)
    assert decoded["items"][0]["uris"] == [long_uri]
    assert isinstance(validate(encoded), ValidateOk)


def _path1_signature(record: PoeRecord, seed: bytes) -> bytes:
    """A real path-1 COSE_Sign1 over ``record``: the encoder refuses an entry
    that is not one."""
    return cose_sign1_label309_build(
        protected_header={1: -8, 4: get_public_key_ed25519(seed)},
        unprotected_header={},
        record_body_cbor=encode_record_body_for_signing(record),
        signer_secret_key=seed,
    )


def test_encode_sigs_entry_as_single_byte_string() -> None:
    # A COSE_Sign1 is longer than the ledger's 64-byte string cap and still ONE
    # byte string in the record body.
    record: PoeRecord = {"v": 1, "items": [{"hashes": {"sha2-256": b"\x22" * 32}}]}
    blob = _path1_signature(record, b"\x07" * 32)
    assert len(blob) > 64
    encoded = encode_poe_record({**record, "sigs": [{"cose_sign1": blob}]})
    decoded = decode_canonical_cbor(encoded)
    assert isinstance(decoded, dict)
    sigs = decoded["sigs"]
    assert isinstance(sigs, list) and len(sigs) == 1
    assert sigs[0]["cose_sign1"] == blob


def test_encode_with_cose_key_sidecar() -> None:
    seed = b"\x09" * 32
    record: PoeRecord = {"v": 1, "items": [{"hashes": {"sha2-256": b"\x33" * 32}}]}
    cose_key_blob = b"\xa4\x01\x01\x03\x27\x20\x06\x21\x58\x20" + get_public_key_ed25519(seed)
    # Path 2: the key travels next to the signature, not in its header.
    cose_sign1 = cose_sign1_label309_build(
        protected_header={1: -8},
        unprotected_header={},
        record_body_cbor=encode_record_body_for_signing(record),
        signer_secret_key=seed,
    )
    encoded = encode_poe_record(
        {**record, "sigs": [{"cose_sign1": cose_sign1, "cose_key": cose_key_blob}]}
    )
    decoded = decode_canonical_cbor(encoded)
    assert isinstance(decoded, dict)
    assert decoded["sigs"][0]["cose_key"] == cose_key_blob


def test_encode_omits_optional_fields_when_absent() -> None:
    encoded = encode_poe_record(_minimal())
    decoded = decode_canonical_cbor(encoded)
    assert isinstance(decoded, dict)
    for absent in ("sigs", "supersedes", "merkle", "crit"):
        assert absent not in decoded


def test_encode_with_merkle_commit() -> None:
    record: PoeRecord = {
        "v": 1,
        "merkle": [
            {
                "alg": "rfc9162-sha256",
                "root": b"\x00" * 32,
                "leaf_count": 4,
            }
        ],
    }
    encoded = encode_poe_record(record)
    res = validate(encoded)
    assert isinstance(res, ValidateOk)
    assert res.record == record


def test_signing_body_strips_sigs_and_nothing_else() -> None:
    record: PoeRecord = {
        "v": 1,
        "items": [{"hashes": {"sha2-256": b"\x22" * 32}}],
        "sigs": [{"cose_sign1": b"\x00" * 64}],
    }
    body = decode_canonical_cbor(encode_record_body_for_signing(record))
    assert isinstance(body, dict)
    assert "sigs" not in body
    assert body["v"] == 1
    assert body["items"][0]["hashes"]["sha2-256"] == b"\x22" * 32


def test_a_validated_record_encodes_to_its_own_bytes_whatever_its_extensions_hold() -> None:
    # {0: "int", false: "bool", 1: true, h'00': null, [1]: 1} under "x-data". A
    # signature covers the record after this round trip, so no key may merge into
    # another: in Python ``0 == False`` and ``1 == True``.
    extension = bytes.fromhex("a5 00 63696e74 01f5 4100f6 8101 01 f4 64626f6f6c")
    data = (
        b"\xa3" + b"\x61v\x01"
        b"\x65items\x81\xa1\x66hashes\xa1\x68sha2-256\x58\x20"
        + bytes(32)
        + b"\x66x-data"
        + extension
    )
    result = validate(data)
    assert isinstance(result, ValidateOk)
    record: Any = result.record
    assert len(record["x-data"]) == 5
    assert encode_poe_record(record) == data

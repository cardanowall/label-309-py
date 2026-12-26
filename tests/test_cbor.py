from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.cbor import (
    CanonicalCborError,
    CanonicalCborValue,
    EncodedMapKey,
    decode_canonical_cbor,
    decode_cbor_any_encoding,
    encode_canonical_cbor,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "cbor"


def _load_corpus(name: str) -> list[dict[str, Any]]:
    data = json.loads((FIXTURES_DIR / name).read_text())
    vectors = cast(list[dict[str, Any]], data["vectors"])
    return vectors


def _reify_value(vector: dict[str, Any]) -> Any:
    spec = vector.get("input_value_spec")
    if isinstance(spec, dict):
        if spec.get("type") == "bytes":
            return bytes.fromhex(str(spec["hex"]))
        if spec.get("type") == "bigint":
            return int(str(spec["decimal"]))
    return json.loads(str(vector["input_json"]))


def test_canonical_encode_rfc8949_kat() -> None:
    vectors = _load_corpus("canonical-encode-rfc8949-kat.json")
    assert len(vectors) > 0
    for vector in vectors:
        value = _reify_value(vector)
        encoded = encode_canonical_cbor(value)
        assert encoded.hex() == vector["expected_cbor_hex"], (
            f"{vector['name']}: encoded hex mismatch"
        )


def test_canonical_encode_roundtrip() -> None:
    vectors = _load_corpus("canonical-encode-roundtrip.json")
    assert len(vectors) > 0
    for vector in vectors:
        value = _reify_value(vector)
        encoded = encode_canonical_cbor(value)
        assert encoded.hex() == vector["expected_cbor_hex"]
        decoded = decode_canonical_cbor(bytes.fromhex(str(vector["expected_cbor_hex"])))
        recovered = cast(CanonicalCborValue, decoded)
        assert encode_canonical_cbor(recovered).hex() == vector["expected_cbor_hex"]


def test_decode_indefinite_length_rejected() -> None:
    # Indefinite-length items reject under the single public taxonomy code
    # MALFORMED_CBOR; the specific cause survives in the human-readable message.
    vectors = [
        v
        for v in _load_corpus("canonical-decode-negative.json")
        if str(v.get("name", "")).startswith("indefinite-")
    ]
    assert len(vectors) >= 4
    for vector in vectors:
        with pytest.raises(CanonicalCborError) as exc_info:
            decode_canonical_cbor(bytes.fromhex(str(vector["cbor_hex"])))
        assert exc_info.value.code == "MALFORMED_CBOR", f"{vector['name']}: wrong error code"
        assert "indefinite" in str(exc_info.value).lower(), (
            f"{vector['name']}: message should name the indefinite-length cause"
        )


def test_decode_noncanonical_map_rejected() -> None:
    # A canonical decoder MUST reject BOTH duplicate keys AND non-canonical
    # (distinct-but-unsorted) key ordering (RFC 8949 §4.2.1). Both fold into the
    # single MALFORMED_CBOR code; the unsorted-distinct case is the one the
    # prior `MAP_DUPLICATE_KEY` pre-scan silently let through.
    vectors = [
        v
        for v in _load_corpus("canonical-decode-negative.json")
        if v.get("expected_error_code") == "MALFORMED_CBOR"
        and (
            str(v.get("name", "")).startswith("duplicate-keys")
            or str(v.get("name", "")).startswith("unsorted-distinct-keys")
        )
    ]
    dup = [v for v in vectors if str(v["name"]).startswith("duplicate-keys")]
    unsorted = [v for v in vectors if str(v["name"]).startswith("unsorted-distinct-keys")]
    assert len(dup) >= 3
    assert len(unsorted) >= 2
    for vector in vectors:
        with pytest.raises(CanonicalCborError) as exc_info:
            decode_canonical_cbor(bytes.fromhex(str(vector["cbor_hex"])))
        assert exc_info.value.code == "MALFORMED_CBOR", f"{vector['name']}: wrong error code"


def test_decode_malformed_rejected() -> None:
    vectors = [
        v
        for v in _load_corpus("canonical-decode-negative.json")
        if v.get("expected_error_code") == "MALFORMED_CBOR"
    ]
    assert len(vectors) >= 1
    for vector in vectors:
        with pytest.raises(CanonicalCborError) as exc_info:
            decode_canonical_cbor(bytes.fromhex(str(vector["cbor_hex"])))
        assert exc_info.value.code == "MALFORMED_CBOR", f"{vector['name']}: wrong error code"


_REENCODE = _load_corpus("canonical-reencode.json")


@pytest.mark.parametrize("vector", _REENCODE, ids=[v["name"] for v in _REENCODE])
def test_decoding_and_encoding_give_the_same_bytes(vector: dict[str, Any]) -> None:
    data = bytes.fromhex(vector["cbor_hex"])
    decoded = cast(CanonicalCborValue, decode_canonical_cbor(data))
    assert encode_canonical_cbor(decoded) == data


@pytest.mark.parametrize(
    "value",
    [
        1.5,
        2**64,
        -(2**64) - 1,
        {1, 2},
        object(),
        "\ud83d",
        {"\ud83d": 1},
        "\ufeffa",
        {(1.5,): 0},
        {EncodedMapKey(b"\x01"): 0},
        {EncodedMapKey(b"\x61a"): 0},
        {EncodedMapKey(b"\x41a"): 0},
    ],
    ids=repr,
)
def test_encoder_refuses_what_the_decoder_would_not_read_back(value: Any) -> None:
    with pytest.raises(CanonicalCborError):
        encode_canonical_cbor(value)


def test_encoder_tells_booleans_from_integers() -> None:
    # ``True == 1`` in Python, but the two are different CBOR values.
    assert encode_canonical_cbor([True, 1, False, 0]).hex() == "84f501f400"


def test_any_encoding_reads_the_value_and_not_its_spelling() -> None:
    # {1: [1, 2], "a": h'0102'} with an indefinite-length map, array, and byte
    # string, the keys out of order, and the integer 1 in two bytes.
    spelled = bytes.fromhex("bf 6161 5f41014102ff 1801 9f0102ff ff")
    assert decode_cbor_any_encoding(spelled) == {1: [1, 2], "a": b"\x01\x02"}
    with pytest.raises(CanonicalCborError):
        decode_canonical_cbor(spelled)

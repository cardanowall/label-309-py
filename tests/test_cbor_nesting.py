"""Nesting in untrusted CBOR.

A recursive reader answers deep nesting with ``RecursionError``, which callers
that expect a ``MALFORMED_CBOR`` report do not handle.
"""

from __future__ import annotations

import hashlib
from typing import Any

import pytest
from nacl.signing import SigningKey

from cardanowall._crypto.cbor import (
    MAX_NESTING_DEPTH,
    CanonicalCborError,
    decode_canonical_cbor,
    encode_canonical_cbor,
)
from cardanowall.poe_standard import validate
from cardanowall.verifier import (
    MalformedTxCborError,
    slice_tx_components,
    unwrap_auxiliary_data,
)
from cardanowall.verifier.tx_witnesses import decode_tx_summary, decode_tx_witnesses

_ARRAY_OF_ONE = b"\x81"
_MAP_OF_ONE = b"\xa1\x00"
# Written out, not read from the constant: the three SDKs must agree on it.
_LIMIT = 64
_HOSTILE_DEPTHS = (16_385, 100_000)


def _nested(head: bytes, levels: int) -> bytes:
    return head * levels + b"\x00"


@pytest.mark.parametrize("head", [_ARRAY_OF_ONE, _MAP_OF_ONE])
def test_strict_codec_accepts_exactly_the_maximum_depth(head: bytes) -> None:
    assert MAX_NESTING_DEPTH == _LIMIT
    at_limit = _nested(head, _LIMIT)
    value: Any = decode_canonical_cbor(at_limit)
    assert encode_canonical_cbor(value) == at_limit

    with pytest.raises(CanonicalCborError):
        decode_canonical_cbor(_nested(head, _LIMIT + 1))
    # The encoder refuses what the decoder would not read back.
    with pytest.raises(CanonicalCborError):
        encode_canonical_cbor([value])


def test_siblings_do_not_count_as_nesting() -> None:
    siblings: Any = [[] for _ in range(1_000)]
    assert decode_canonical_cbor(encode_canonical_cbor(siblings)) == siblings


@pytest.mark.parametrize("depth", _HOSTILE_DEPTHS)
@pytest.mark.parametrize("head", [_ARRAY_OF_ONE, _MAP_OF_ONE])
def test_hostile_depth_is_a_malformed_record(head: bytes, depth: int) -> None:
    result = validate(_nested(head, depth))
    assert not result.ok
    assert [issue.code for issue in result.issues] == ["MALFORMED_CBOR"]


@pytest.mark.parametrize("depth", _HOSTILE_DEPTHS)
def test_transaction_walk_survives_any_depth(depth: int) -> None:
    # A label may hold any well-formed value, so the walk passes over one of any
    # depth and still reports what is beside it: {1: <nested>, 309: []}.
    for head in (_ARRAY_OF_ONE, _MAP_OF_ONE, b"\xc1"):
        metadata = b"\xa2\x01" + _nested(head, depth) + b"\x19\x01\x35\x80"
        unwrapped = unwrap_auxiliary_data(metadata)
        assert unwrapped.label_309 == b"\x80"
        assert slice_tx_components(b"\x83\xa0\xa0" + metadata).auxiliary_data == metadata
    # Unfinished items: a map that nests through its key, and indefinite-length
    # containers with no break.
    for head in (b"\xa1", b"\x9f", b"\xbf"):
        with pytest.raises(MalformedTxCborError):
            unwrap_auxiliary_data(_nested(head, depth))
        with pytest.raises(MalformedTxCborError):
            slice_tx_components(b"\x83" + _nested(head, depth))


@pytest.mark.parametrize("tag", [b"", b"\xd9\x01\x02"], ids=["array", "tagged-set"])
def test_signers_are_reported_beside_deep_plutus_data(tag: bytes) -> None:
    signers = [hashlib.blake2b(bytes([i]), digest_size=28).digest() for i in range(8)]
    tx_body = (
        b"\xa4\x00\x81\x82\x58\x20" + b"\x33" * 32 + b"\x00\x01\x80\x02\x1a\x00\x02\x98\x10"
        b"\x0e" + tag + b"\x88" + b"".join(b"\x58\x1c" + s for s in signers)
    )
    keys = [SigningKey(bytes([i]) * 32) for i in range(1, 9)]
    tx_hash = hashlib.blake2b(tx_body, digest_size=32).digest()
    vkeys = [bytes(key.verify_key) for key in keys]
    pairs = [
        b"\x82\x58\x20" + vkey + b"\x58\x40" + key.sign(tx_hash).signature
        for key, vkey in zip(keys, vkeys, strict=True)
    ]
    witness_set = (
        (b"\xa2\x00" + tag + b"\x88" + b"".join(pairs) + b"\x04" + tag + b"\x82")
        + _nested(_ARRAY_OF_ONE, 2_000)
        + b"\x00"
    )

    witnesses = decode_tx_witnesses(witness_set, tx_body)
    # In encoded order, which an unordered ``set`` would lose.
    assert [w.vkey for w in witnesses] == [vkey.hex() for vkey in vkeys]
    assert all(w.signature_valid for w in witnesses)

    summary = decode_tx_summary(tx_body, witness_set, "mainnet")
    assert summary.script_witness_count == 2
    assert summary.required_signer_key_hashes == tuple(s.hex() for s in signers)


def test_a_field_the_report_does_not_read_cannot_hide_the_ones_it_does() -> None:
    # {2: 170000, 9: <2000 nested arrays>}
    tx_body = b"\xa2\x02\x1a\x00\x02\x98\x10\x09" + _nested(_ARRAY_OF_ONE, 2_000)
    key = SigningKey(b"\x07" * 32)
    vkey = bytes(key.verify_key)
    signature = key.sign(hashlib.blake2b(tx_body, digest_size=32).digest()).signature
    # {0: [<text of invalid UTF-8>, [vkey, signature]], 5: {[0, 0]: 0, [0, 1]: 0}},
    # the redeemers in their map form.
    witness_set = (
        b"\xa2\x00\x82\x61\xff\x82\x58\x20" + vkey + b"\x58\x40" + signature
    ) + b"\x05\xa2\x82\x00\x00\x00\x82\x00\x01\x00"

    witnesses = decode_tx_witnesses(witness_set, tx_body)
    assert [(w.vkey, w.signature_valid) for w in witnesses] == [(vkey.hex(), True)]
    summary = decode_tx_summary(tx_body, witness_set, "mainnet")
    assert summary.fee_lovelace == "170000"
    assert summary.script_witness_count == 2


def test_bytes_after_the_transaction_or_the_auxiliary_data_are_refused() -> None:
    metadata = b"\xa1\x01\x00"
    tx = b"\x83\xa0\xa0" + metadata
    assert slice_tx_components(tx).auxiliary_data == metadata
    with pytest.raises(MalformedTxCborError):
        slice_tx_components(tx + b"\x00")
    with pytest.raises(MalformedTxCborError):
        unwrap_auxiliary_data(metadata + b"\x00")


# {0: [], 1: [], 2: 0}
_TX_BODY = b"\xa3\x00\x80\x01\x80\x02\x00"


@pytest.mark.parametrize("broken", [b"", b"\xa0\x00", b"\xa1\x00", b"\xa1\x00\x82\x00"])
def test_a_witness_set_that_is_not_one_item_is_an_error(broken: bytes) -> None:
    with pytest.raises(MalformedTxCborError):
        decode_tx_witnesses(broken, _TX_BODY)
    with pytest.raises(MalformedTxCborError):
        decode_tx_summary(_TX_BODY, broken, "mainnet")


def test_a_transaction_body_that_is_not_one_item_is_an_error() -> None:
    with pytest.raises(MalformedTxCborError):
        decode_tx_summary(_TX_BODY + b"\x00", b"\xa0", "mainnet")


def test_only_a_set_may_carry_the_set_tag() -> None:
    tag = b"\xd9\x01\x02"
    # The outputs are a list, so a tagged one has no elements to count.
    tagged_outputs = b"\xa3\x00" + tag + b"\x81\x00\x01" + tag + b"\x81\x00\x02\x00"
    summary = decode_tx_summary(tagged_outputs, b"\xa0", "mainnet")
    assert (summary.input_count, summary.output_count) == (1, 0)

    # The [vkey, signature] pair is a tuple, so a tagged one is no witness.
    pair = b"\x82\x58\x20" + b"\x01" * 32 + b"\x58\x40" + bytes(64)
    assert len(decode_tx_witnesses(b"\xa1\x00\x81" + pair, _TX_BODY)) == 1
    assert decode_tx_witnesses(b"\xa1\x00\x81" + tag + pair, _TX_BODY) == ()


def test_only_the_redeemers_are_counted_in_map_form() -> None:
    assert decode_tx_summary(_TX_BODY, b"\xa1\x05\xa1\x00\x00", "mainnet").script_witness_count == 1
    assert decode_tx_summary(_TX_BODY, b"\xa1\x04\xa1\x00\x00", "mainnet").script_witness_count == 0


def test_the_redeemers_are_no_set() -> None:
    for tag, count in ((b"", 1), (b"\xd9\x01\x02", 0)):
        witness_set = b"\xa1\x05" + tag + b"\x81\x00"
        assert decode_tx_summary(_TX_BODY, witness_set, "mainnet").script_witness_count == count


@pytest.mark.parametrize(("network_id", "reported"), [(0, 0), (1, 1), (2, None)])
def test_only_a_network_id_the_ledger_defines_is_reported(
    network_id: int, reported: int | None
) -> None:
    body = b"\xa4" + _TX_BODY[1:] + b"\x0f" + bytes([network_id])
    assert decode_tx_summary(body, b"\xa0", "mainnet").network_id == reported

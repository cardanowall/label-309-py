"""Behaviour of the inclusion-certificate module: reading and recomputing a
file (driven by the shared reading vectors), building one, and the CBOR proof
whose bytes every implementation must reproduce."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import math
from pathlib import Path
from typing import Any

import pytest

from cardanowall._crypto.cbor import decode_canonical_cbor
from cardanowall._crypto.merkle_sha2_256 import merkle_sha2_256_root
from cardanowall.certificate import (
    CertificateAnchor,
    CertificateMerkle,
    CertificateTarget,
    InclusionCertificateRejection,
    build_inclusion_certificate,
    encode_cose_inclusion_proof,
    encode_ietf_inclusion_proof,
    read_inclusion_certificate,
    verify_inclusion_certificate,
)

_FIXTURES = Path(__file__).parent / "fixtures" / "certificate"

TX_HASH = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"


def _fixture(name: str) -> Any:
    return json.loads((_FIXTURES / name).read_text(encoding="utf-8"))


def _leaves(count: int) -> list[bytes]:
    # A leaf is the SHA-256 of one byte, as in the shared vectors.
    return [hashlib.sha256(bytes([i])).digest() for i in range(count)]


def _anchor(**over: Any) -> CertificateAnchor:
    return CertificateAnchor(
        **{"network": "mainnet", "tx_hash": TX_HASH, "block_time": 1_718_539_200, **over}
    )


def _merkle(leaves: list[bytes]) -> CertificateMerkle:
    return CertificateMerkle(
        tree_alg="rfc9162-sha256", root=merkle_sha2_256_root(leaves), tree_size=len(leaves)
    )


# -----------------------------------------------------------------------------
# Shared reading vectors
# -----------------------------------------------------------------------------

_READING = _fixture("inclusion-certificate-reading.json")


def _patched(base: Any, steps: list[dict[str, Any]]) -> Any:
    patched = copy.deepcopy(base)
    for step in steps:
        parent = patched
        for segment in step["path"][:-1]:
            parent = parent[segment]
        last = step["path"][-1]
        if step["op"] == "set":
            parent[last] = step["value"]
        else:
            del parent[last]
    return patched


def _input_of(vector: dict[str, Any]) -> Any:
    if "certificate" in vector:
        return vector["certificate"]
    return _patched(_READING["base"], vector.get("patch", []))


def _shown(result: Any) -> dict[str, Any]:
    """A verify result in the words of the vectors."""
    items = []
    for verdict in result.items:
        item = {"index": verdict.index, "leaf": verdict.leaf, "verified": verdict.verified}
        if verdict.reason is not None:
            item["reason"] = verdict.reason
        items.append(item)
    rejection = result.rejection
    return {
        "ok": result.ok,
        "items": items,
        "rejection": None
        if rejection is None
        else {"reason": rejection.reason, "path": list(rejection.path)},
    }


@pytest.mark.parametrize(
    "vector",
    _READING["vectors"],
    ids=[f"{i} {vector['name']}" for i, vector in enumerate(_READING["vectors"])],
)
def test_reading_vector(vector: dict[str, Any]) -> None:
    result = verify_inclusion_certificate(_input_of(vector))
    expected = vector["expected"]
    assert _shown(result) == {
        "ok": expected["ok"],
        "items": expected.get("items", []),
        "rejection": expected.get("rejection"),
    }
    # The anchor is echoed exactly when the file could be read.
    assert (result.anchor_claim is None) == ("rejection" in expected)


def test_the_anchor_of_a_readable_file_is_echoed_field_for_field() -> None:
    assert verify_inclusion_certificate(_READING["base"]).anchor_claim == CertificateAnchor(
        chain="cardano",
        network="mainnet",
        tx_hash=TX_HASH,
        metadata_label=309,
        block_time=1_718_539_200,
        block_height=10_452_000,
        slot=126_972_909,
        confirmations_at_generation=40,
        explorer_urls=("https://explorer.example/tx/1",),
    )


# -----------------------------------------------------------------------------
# The reader, beyond what the vectors can express
# -----------------------------------------------------------------------------


def _rejection_of(steps: list[dict[str, Any]]) -> InclusionCertificateRejection | None:
    outcome = read_inclusion_certificate(_patched(_READING["base"], steps))
    return outcome if isinstance(outcome, InclusionCertificateRejection) else None


def test_reader_hands_back_only_the_known_members() -> None:
    clean = read_inclusion_certificate(_READING["base"])
    noisy = read_inclusion_certificate(
        _patched(
            _READING["base"],
            [
                {"op": "set", "path": ["x"], "value": 1},
                {"op": "set", "path": ["anchor", "x"], "value": {}},
                {"op": "set", "path": ["items", 1, "label"], "value": None},
                {"op": "set", "path": ["merkle", "leaves_list_url"], "value": None},
            ],
        )
    )
    assert clean == _READING["base"]
    assert noisy == clean
    assert not isinstance(noisy, InclusionCertificateRejection)
    assert "label" not in noisy["items"][1]


def test_reader_finds_the_first_defect_in_the_order_the_fields_are_written() -> None:
    # Inside the anchor: the rendering comes before the slot.
    assert _rejection_of(
        [
            {"op": "set", "path": ["anchor", "slot"], "value": "1"},
            {
                "op": "set",
                "path": ["anchor", "block_time_iso"],
                "value": "2024-06-16T12:00:01.000Z",
            },
        ]
    ) == InclusionCertificateRejection("INVALID_FIELD", ("anchor", "block_time_iso"))
    # The first item is read whole before the second one.
    assert _rejection_of(
        [
            {"op": "remove", "path": ["items", 1, "leaf"]},
            {"op": "set", "path": ["items", 0, "error"], "value": 1},
        ]
    ) == InclusionCertificateRejection("INVALID_FIELD", ("items", 0, "error"))
    # `generated_at` sits between `format` and `anchor`.
    assert _rejection_of(
        [
            {"op": "remove", "path": ["anchor"]},
            {"op": "set", "path": ["generated_at"], "value": 1},
        ]
    ) == InclusionCertificateRejection("INVALID_FIELD", ("generated_at",))


@pytest.mark.parametrize(
    ("path", "value"),
    [
        pytest.param(["merkle", "tree_size"], math.inf, id="a number that is not finite"),
        pytest.param(["anchor", "block_time"], math.nan, id="a number that is not a number"),
        pytest.param(["items", 0, "index"], 2**53, id="an index past what JSON carries exactly"),
        pytest.param(["anchor", "metadata_label"], 309.5, id="a fractional metadata label"),
        pytest.param(["anchor", "slot"], -1, id="a negative slot"),
        pytest.param(["anchor", "slot"], True, id="a flag where a number belongs"),
        pytest.param(["items", 0, "proof"], [None], id="a null list element"),
    ],
)
def test_reader_rejects_as_an_invalid_field(path: list[str | int], value: object) -> None:
    rejection = _rejection_of([{"op": "set", "path": path, "value": value}])
    assert rejection is not None
    assert rejection.reason == "INVALID_FIELD"
    assert list(rejection.path[: len(path)]) == path


@pytest.mark.parametrize("value", [None, (), b"{}", 1 + 2j, object(), {1, 2}])
def test_reader_answers_values_that_json_cannot_carry(value: object) -> None:
    assert read_inclusion_certificate(value) == InclusionCertificateRejection("NOT_AN_OBJECT", ())


def test_reader_takes_a_number_by_its_value() -> None:
    result = verify_inclusion_certificate(
        _patched(
            _READING["base"],
            [
                {"op": "set", "path": ["items", 1, "index"], "value": -0.0},
                {"op": "set", "path": ["merkle", "tree_size"], "value": 4.0},
            ],
        )
    )
    assert result.ok
    index = result.items[1].index
    assert type(index) is int
    assert index == 0


# -----------------------------------------------------------------------------
# Building
# -----------------------------------------------------------------------------

_EIGHT = _leaves(8)
_TREE = _merkle(_EIGHT)


def test_builder_emits_a_file_its_own_reader_accepts_unchanged() -> None:
    certificate = build_inclusion_certificate(
        anchor=_anchor(block_height=12_345_678, slot=123_456_789, explorer_urls=("x",)),
        merkle=dataclasses.replace(_TREE, leaves_list_uri="ar://x"),
        leaves=_EIGHT,
        targets=[
            CertificateTarget(leaf=_EIGHT[0], label="first"),
            CertificateTarget(leaf=_EIGHT[3], leaf_alg="sha2-256"),
            CertificateTarget(leaf=_EIGHT[7]),
        ],
        generated_at="2026-06-16T12:00:00.000Z",
    )

    via_json = json.loads(json.dumps(certificate))
    assert read_inclusion_certificate(via_json) == certificate
    assert certificate["anchor"]["block_time_iso"] == "2024-06-16T12:00:00.000Z"
    assert list(certificate["items"][0]) == ["leaf", "index", "proof", "verified", "label"]
    assert list(certificate["items"][1]) == ["leaf", "leaf_alg", "index", "proof", "verified"]

    result = verify_inclusion_certificate(via_json)
    assert result.ok
    assert [(verdict.index, verdict.leaf, verdict.verified) for verdict in result.items] == [
        (index, _EIGHT[index].hex(), True) for index in (0, 3, 7)
    ]


def test_builder_records_a_target_that_is_not_in_the_tree() -> None:
    stranger = hashlib.sha256(b"\xaa\xbb").digest()
    certificate = build_inclusion_certificate(
        anchor=_anchor(),
        merkle=_TREE,
        leaves=_EIGHT,
        targets=[
            CertificateTarget(leaf=_EIGHT[1]),
            CertificateTarget(leaf=stranger, label="missing.pdf"),
        ],
    )
    miss = certificate["items"][1]
    assert (miss["verified"], miss["proof"], miss["label"]) == (False, [], "missing.pdf")
    assert isinstance(miss["error"], str)

    result = verify_inclusion_certificate(certificate)
    assert not result.ok
    assert _shown(result)["items"] == [
        {"index": 1, "leaf": _EIGHT[1].hex(), "verified": True},
        {"index": -1, "leaf": stranger.hex(), "verified": False, "reason": "NOT_IN_TREE"},
    ]


def test_builder_certifies_the_leaf_the_target_points_at_among_equal_leaves() -> None:
    twin = _EIGHT[2]
    leaves = [twin, _EIGHT[0], twin, twin]

    def certified(index: Any = None) -> Any:
        return build_inclusion_certificate(
            anchor=_anchor(),
            merkle=_merkle(leaves),
            leaves=leaves,
            targets=[CertificateTarget(leaf=twin, index=index)],
        )

    # Without an index it is the first of them, as it always was.
    assert certified()["items"][0]["index"] == 0
    for index in (0, 2, 3):
        certificate = certified(index)
        assert certificate["items"][0]["index"] == index
        assert verify_inclusion_certificate(certificate).ok
    # Another leaf stands there, or none.
    for elsewhere in (1, 4, -1, 0.5, True):
        miss = certified(elsewhere)["items"][0]
        assert (miss["index"], miss["proof"], miss["verified"]) == (-1, [], False)


def test_builder_proves_the_only_leaf_of_a_one_leaf_tree_with_an_empty_proof() -> None:
    one = _leaves(1)
    certificate = build_inclusion_certificate(
        anchor=_anchor(), merkle=_merkle(one), leaves=one, targets=[CertificateTarget(leaf=one[0])]
    )
    assert certificate["items"][0]["proof"] == []
    assert verify_inclusion_certificate(certificate).ok


def test_builder_renders_the_last_second_it_accepts() -> None:
    certificate = build_inclusion_certificate(
        anchor=_anchor(block_time=253_402_300_799),
        merkle=_TREE,
        leaves=_EIGHT,
        targets=[CertificateTarget(leaf=_EIGHT[0])],
    )
    assert certificate["anchor"]["block_time_iso"] == "9999-12-31T23:59:59.000Z"
    assert read_inclusion_certificate(json.loads(json.dumps(certificate))) == certificate


@pytest.mark.parametrize(
    "over",
    [
        pytest.param({"targets": []}, id="an empty target list"),
        pytest.param(
            {"merkle": dataclasses.replace(_TREE, root=bytes(31))},
            id="a root that is not 32 bytes",
        ),
        pytest.param(
            {"merkle": dataclasses.replace(_TREE, tree_size=9)},
            id="a tree size other than the leaf count",
        ),
        pytest.param(
            {
                "merkle": dataclasses.replace(_merkle(_EIGHT[:1]), tree_size=True),
                "leaves": _EIGHT[:1],
            },
            id="a flag for a tree size",
        ),
        pytest.param(
            {"merkle": dataclasses.replace(_TREE, tree_alg="blake2b-merkle")},
            id="another tree algorithm",
        ),
        pytest.param({"anchor": _anchor(slot=-1)}, id="a negative slot"),
        pytest.param({"anchor": _anchor(block_height=1.5)}, id="a fraction of a block height"),
        pytest.param({"anchor": _anchor(block_height=True)}, id="a flag for a block height"),
        pytest.param(
            {"anchor": _anchor(confirmations_at_generation=2**53)},
            id="a number of confirmations above 2^53 - 1",
        ),
        pytest.param(
            {"merkle": dataclasses.replace(_TREE, root=merkle_sha2_256_root(_leaves(4)))},
            id="a root of other leaves",
        ),
        pytest.param(
            {"anchor": _anchor(tx_hash=TX_HASH.upper())}, id="an upper-case transaction hash"
        ),
        pytest.param({"anchor": _anchor(tx_hash="ab")}, id="a short transaction hash"),
        pytest.param({"anchor": _anchor(block_time=-1)}, id="a negative block time"),
        pytest.param(
            {"anchor": _anchor(block_time=253_402_300_800)}, id="a block time in the year 10000"
        ),
        pytest.param({"anchor": _anchor(block_time=1.5)}, id="a fractional block time"),
    ],
)
def test_builder_refuses(over: dict[str, Any]) -> None:
    arguments: dict[str, Any] = {
        "anchor": _anchor(),
        "merkle": _TREE,
        "leaves": _EIGHT,
        "targets": [CertificateTarget(leaf=_EIGHT[0])],
        **over,
    }
    with pytest.raises(ValueError, match="build_inclusion_certificate"):
        build_inclusion_certificate(**arguments)


# -----------------------------------------------------------------------------
# The CBOR proof
# -----------------------------------------------------------------------------

_BUILT = build_inclusion_certificate(
    anchor=_anchor(),
    merkle=_TREE,
    leaves=_EIGHT,
    targets=[
        CertificateTarget(leaf=_EIGHT[6], leaf_alg="sha2-256"),
        CertificateTarget(leaf=hashlib.sha256(b"\x09\x09").digest()),
    ],
)
_PROVEN = _BUILT["items"][0]
_MISS = _BUILT["items"][1]


def test_proof_is_a_decodable_ietf_inclusion_proof_inside_the_anchored_map() -> None:
    bstr = encode_ietf_inclusion_proof(_PROVEN, _TREE)
    array_bytes = decode_canonical_cbor(bstr)
    assert isinstance(array_bytes, bytes)
    inner = decode_canonical_cbor(array_bytes)
    assert isinstance(inner, list)
    assert inner[:2] == [8, 6]
    assert [sibling.hex() for sibling in inner[2]] == _PROVEN["proof"]

    cose_bytes = encode_cose_inclusion_proof(_PROVEN, _TREE, _anchor())
    cose = decode_canonical_cbor(cose_bytes)
    assert cose == {
        "vds": 1,
        "inclusion_proof": array_bytes,
        "root": _TREE.root,
        "anchor": {
            "chain": "cardano",
            "network": "mainnet",
            "tx_hash": bytes.fromhex(TX_HASH),
            "metadata_label": 309,
        },
        "leaf": _EIGHT[6],
        "leaf_alg": "sha2-256",
    }
    assert bstr in cose_bytes


def test_proof_is_decided_by_recomputing_never_by_the_stored_verdict() -> None:
    anchor = _anchor()
    reference = encode_cose_inclusion_proof(_PROVEN, _TREE, anchor)
    # A sound proof marked as failed, or spelled in upper case, is the same proof.
    relabelled: Any = {**_PROVEN, "verified": False, "error": "x"}
    upper: Any = {
        **_PROVEN,
        "leaf": _PROVEN["leaf"].upper(),
        "proof": [text.upper() for text in _PROVEN["proof"]],
    }
    assert encode_cose_inclusion_proof(relabelled, _TREE, anchor) == reference
    assert encode_cose_inclusion_proof(upper, _TREE, anchor) == reference

    # A proof that does not fold is refused, however the file labels it.
    forged: Any = {**_PROVEN, "verified": True, "proof": list(reversed(_PROVEN["proof"]))}
    past_the_tree: Any = {**_PROVEN, "index": 8}
    no_digest: Any = {**_PROVEN, "leaf": "zz"}
    for item in (_MISS, forged, past_the_tree, no_digest):
        with pytest.raises(TypeError):
            encode_cose_inclusion_proof(item, _TREE, anchor)
        with pytest.raises(TypeError):
            encode_ietf_inclusion_proof(item, _TREE)


@pytest.mark.parametrize(
    ("merkle", "anchor"),
    [
        pytest.param(_TREE, _anchor(tx_hash=TX_HASH.upper()), id="an upper-case transaction hash"),
        pytest.param(_TREE, _anchor(tx_hash=""), id="an empty transaction hash"),
        pytest.param(
            dataclasses.replace(_TREE, tree_alg="rfc9162-sha512"),
            _anchor(),
            id="another tree algorithm",
        ),
        pytest.param(
            dataclasses.replace(_TREE, root=bytes(31)), _anchor(), id="a root that is not 32 bytes"
        ),
        pytest.param(
            dataclasses.replace(_TREE, tree_size=2**32 + 8),
            _anchor(),
            id="a tree larger than a tree can be",
        ),
    ],
)
def test_proof_refuses(merkle: CertificateMerkle, anchor: CertificateAnchor) -> None:
    with pytest.raises(TypeError):
        encode_cose_inclusion_proof(_PROVEN, merkle, anchor)


def test_proof_reproduces_the_shared_known_answer_bytes() -> None:
    vector = _fixture("inclusion-certificate-kat.json")["vectors"][0]
    leaves = [bytes.fromhex(text) for text in vector["input"]["leaves"]]
    merkle = _merkle(leaves)
    anchor = _anchor(
        network=vector["input"]["anchor"]["network"],
        tx_hash=vector["input"]["anchor"]["tx_hash"],
        block_time=vector["input"]["anchor"]["block_time"],
    )
    target = vector["input"]["target"]
    certificate = build_inclusion_certificate(
        anchor=anchor,
        merkle=merkle,
        leaves=leaves,
        targets=[CertificateTarget(leaf=leaves[target["index"]], leaf_alg=target.get("leaf_alg"))],
    )
    item = certificate["items"][0]
    expected = vector["expected"]
    assert certificate["merkle"]["root"] == expected["root"]
    assert item["leaf"] == expected["leaf"]
    assert item["proof"] == expected["inclusion_path"]
    ietf = encode_ietf_inclusion_proof(item, merkle)
    assert ietf.hex() == expected["ietf_inclusion_proof_cbor_hex"]
    cose = encode_cose_inclusion_proof(item, merkle, anchor)
    assert cose.hex() == expected["cose_inclusion_proof_cbor_hex"]

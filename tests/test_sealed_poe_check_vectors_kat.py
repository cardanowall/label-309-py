"""What sealing and opening refuse, and in which order, against the shared
vectors: ``sealed-poe/check-order.json``, ``sealed-poe/content-hashes.json``,
``sealed-poe/resource-bounds.json``, ``sealed-poe/stream-endings.json`` and the
envelope-fault groups of ``construction-negative.json``.

Every vector is run through the buffered function and its stream twin, which
must agree: a mistake in the arguments is a typed error from the call, anything
decided by keys or content is a reason (returned by the buffered opener, raised
from the iteration of the stream).

A stream twin is also held to the stage of its answer: a mistake in the
arguments is answered by the call with the source untouched, never later from
the iteration, and what the keys and the envelope decide is answered before the
body is read.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Iterator
from functools import cache
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor
from cardanowall._crypto.sealed_poe import (
    MAX_DECODED_ENVELOPE_BYTES,
    MAX_SLOTS,
    PASSPHRASE_ARGON2_CEILING,
    Argon2idParams,
    EciesSealedPoeError,
    PassphraseEnvelope,
    PassphraseOpenLimits,
    SealedEnvelope,
    SealedSlot,
    SealedStreamError,
    content_matches_hashes,
    derive_passphrase_cek,
    ecies_sealed_poe_seal_stream,
    ecies_sealed_poe_trial_decrypt,
    ecies_sealed_poe_unwrap,
    ecies_sealed_poe_unwrap_stream,
    ecies_sealed_poe_wrap,
    item_hashes_hash,
    open_with_passphrase_cek,
    passphrase_sealed_poe_open,
    passphrase_sealed_poe_open_stream,
    passphrase_sealed_poe_seal,
    passphrase_sealed_poe_seal_stream,
    sealed_envelope_encoded_length,
)
from cardanowall.testing import (
    ecies_sealed_poe_wrap_deterministic,
    passphrase_sealed_poe_seal_deterministic,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "sealed-poe"

Vector = dict[str, Any]
# What a call came to, in the words of the vectors.
Outcome = dict[str, Any]


def _load(filename: str) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((FIXTURES_DIR / filename).read_text()))


def _vectors(filename: str, *groups: str) -> list[Any]:
    corpus: Any = _load(filename)
    out: list[Any] = []
    for group in groups:
        node = corpus
        for step in group.split("."):
            node = node[step]
        out.extend(pytest.param(vector, id=f"{group}:{vector['name']}") for vector in node)
    return out


def _hashes_of(hashes_hex: dict[str, str]) -> dict[str, bytes]:
    return {name: bytes.fromhex(digest) for name, digest in hashes_hex.items()}


# The envelope as the record carries it, faults included: a slot keeps the
# fields it has, whatever its KEM would want.
def _envelope_of(env: Vector) -> SealedEnvelope:
    return SealedEnvelope(
        scheme=env["scheme"],
        aead=env["aead"],
        kem=env["kem"],
        nonce=bytes.fromhex(env["nonce_hex"]),
        slots=tuple(
            SealedSlot(
                wrap=bytes.fromhex(slot["wrap_hex"]),
                epk=bytes.fromhex(slot["epk_hex"]) if "epk_hex" in slot else None,
                kem_ct=bytes.fromhex(slot["kem_ct_hex"]) if "kem_ct_hex" in slot else None,
            )
            for slot in env["slots"]
        ),
        slots_mac=bytes.fromhex(env["slots_mac_hex"]),
    )


def _params_of(params: Vector) -> Argon2idParams:
    return Argon2idParams(m=params["m"], t=params["t"], p=params["p"])


def _passphrase_envelope_of(env: Vector) -> PassphraseEnvelope:
    block = env["passphrase"]
    return PassphraseEnvelope(
        scheme=env["scheme"],
        aead=env["aead"],
        nonce=bytes.fromhex(env["nonce_hex"]),
        alg=block["alg"],
        salt=bytes.fromhex(block["salt_hex"]),
        params=_params_of(block["params"]),
    )


def _limits_of(limits: Vector | None) -> PassphraseOpenLimits | None:
    return None if limits is None else PassphraseOpenLimits(**limits)


def _reads(source: bytes, size: int) -> Iterator[bytes]:
    for off in range(0, len(source), size):
        yield source[off : off + size]


def _raised(error: Exception) -> Outcome:
    if isinstance(error, SealedStreamError):
        return {"reason": error.reason}
    if isinstance(error, EciesSealedPoeError):
        return {"error_code": error.code} | ({} if error.index is None else {"index": error.index})
    raise error


def _outcome_of(run: Callable[[], Any]) -> Outcome:
    try:
        result = run()
    except (EciesSealedPoeError, SealedStreamError) as error:
        return _raised(error)
    return {"plaintext": result.plaintext.hex()} if result.matched else {"reason": result.reason}


def _drained(open_stream: Callable[[], Iterable[bytes]]) -> tuple[bytes, Outcome | None]:
    """Drains a stream: the bytes handed out, and how it ended."""
    parts: list[bytes] = []
    try:
        for part in open_stream():
            parts.append(part)
    except (EciesSealedPoeError, SealedStreamError) as error:
        return b"".join(parts), _raised(error)
    return b"".join(parts), None


class _CountedReads:
    """A source in reads of ``size`` bytes that counts how often it was asked
    for the next one."""

    def __init__(self, source: bytes, size: int) -> None:
        self.asked = 0
        self._pieces = _reads(source, size)

    def __iter__(self) -> _CountedReads:
        return self

    def __next__(self) -> bytes:
        self.asked += 1
        return next(self._pieces)


# Reasons a slots opener gives from the keys and the envelope alone.
_DECIDED_BEFORE_THE_BODY = frozenset({"WRONG_RECIPIENT_KEY", "TAMPERED_HEADER"})
# The one typed error that only the whole content can give.
_DECIDED_BY_THE_CONTENT = frozenset({"CONTENT_HASH_MISMATCH"})


def _check_stream(
    expected: Outcome,
    source: bytes,
    make: Callable[[_CountedReads], Iterable[bytes]],
    *,
    by_content: frozenset[str] = frozenset(),
    before_the_body: frozenset[str] = frozenset(),
) -> None:
    """A stream entry point answers as the vector says, and at the stage the
    answer belongs to."""
    reads = _CountedReads(source, 4096)
    try:
        stream = make(reads)
    except EciesSealedPoeError as error:
        # Answered by the call: nothing may have been read for it.
        assert _raised(error) == expected
        assert reads.asked == 0
        return
    released, ending = _drained(lambda: stream)
    assert (ending or {"plaintext": released.hex()}) == expected
    code = expected.get("error_code")
    # A mistake in the arguments or the envelope does not arrive this late.
    assert code is None or code in by_content, code
    if expected.get("reason") in before_the_body:
        assert reads.asked == 0
    else:
        assert reads.asked > 0


def _expected_of(vector: Vector) -> Outcome:
    if isinstance(vector.get("expected_error_code"), str):
        index = {"index": vector["expected_index"]} if "expected_index" in vector else {}
        return {"error_code": vector["expected_error_code"]} | index
    if isinstance(vector.get("expected_reason"), str):
        return {"reason": vector["expected_reason"]}
    return {"plaintext": vector.get("expected_plaintext_hex", "")}


# ---------------------------------------------------------------------------
# Slots path
# ---------------------------------------------------------------------------


def _secrets_of(vector: Vector) -> list[bytes]:
    secrets = vector.get("recipient_secrets_hex")
    if secrets is None:
        secrets = [vector["recipient_secret_hex"]]
    return [bytes.fromhex(secret) for secret in secrets]


def _check_open(vector: Vector) -> None:
    envelope = _envelope_of(vector["envelope"])
    ciphertext = bytes.fromhex(vector["ciphertext_hex"])
    hashes = _hashes_of(vector["hashes"])
    keys = _secrets_of(vector)
    expected = _expected_of(vector)

    assert (
        _outcome_of(
            lambda: ecies_sealed_poe_unwrap(
                envelope=envelope, ciphertext=ciphertext, hashes=hashes, recipient_secret_keys=keys
            )
        )
        == expected
    )
    _check_stream(
        expected,
        ciphertext,
        lambda reads: ecies_sealed_poe_unwrap_stream(
            envelope=envelope, ciphertext=reads, hashes=hashes, recipient_secret_keys=keys
        ),
        before_the_body=_DECIDED_BEFORE_THE_BODY,
    )


def _check_seal(vector: Vector) -> None:
    hashes = _hashes_of(vector["hashes"])
    publics = [bytes.fromhex(key) for key in vector["recipient_publics_hex"]]
    plaintext = bytes.fromhex(vector["plaintext_hex"])
    expected = _expected_of(vector)

    with pytest.raises(EciesSealedPoeError) as buffered:
        ecies_sealed_poe_wrap(
            plaintext=plaintext, recipient_public_keys=publics, hashes=hashes, kem=vector["kem"]
        )
    assert _raised(buffered.value) == expected

    _check_stream(
        expected,
        plaintext,
        lambda reads: ecies_sealed_poe_seal_stream(
            plaintext=reads, recipient_public_keys=publics, hashes=hashes, kem=vector["kem"]
        )[1],
        by_content=_DECIDED_BY_THE_CONTENT,
    )


# ---------------------------------------------------------------------------
# Passphrase path
# ---------------------------------------------------------------------------


def _check_passphrase_open(vector: Vector) -> None:
    envelope = _passphrase_envelope_of(vector["envelope"])
    blob = bytes.fromhex(vector["ciphertext_hex"])
    hashes = _hashes_of(vector["hashes"])
    limits = _limits_of(vector.get("limits"))
    expected = _expected_of(vector)

    assert (
        _outcome_of(
            lambda: passphrase_sealed_poe_open(
                envelope=envelope,
                ciphertext=blob,
                passphrase=vector["passphrase"],
                hashes=hashes,
                limits=limits,
            )
        )
        == expected
    )
    _check_stream(
        expected,
        blob,
        lambda reads: passphrase_sealed_poe_open_stream(
            envelope=envelope,
            ciphertext=reads,
            passphrase=vector["passphrase"],
            hashes=hashes,
            limits=limits,
        ),
    )


def _check_passphrase_seal(vector: Vector) -> None:
    hashes = _hashes_of(vector["hashes"])
    params = _params_of(vector["params"])
    plaintext = bytes.fromhex(vector["plaintext_hex"])
    expected = _expected_of(vector)

    with pytest.raises(EciesSealedPoeError) as buffered:
        passphrase_sealed_poe_seal(
            plaintext=plaintext, passphrase=vector["passphrase"], hashes=hashes, params=params
        )
    assert _raised(buffered.value) == expected

    _check_stream(
        expected,
        plaintext,
        lambda reads: passphrase_sealed_poe_seal_stream(
            plaintext=reads, passphrase=vector["passphrase"], hashes=hashes, params=params
        )[1],
        by_content=_DECIDED_BY_THE_CONTENT,
    )


# ---------------------------------------------------------------------------
# construction-negative.json and check-order.json
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vector",
    _vectors(
        "construction-negative.json", "header_flip_vectors", "hybrid_duplicate_kem_ct_vectors"
    ),
)
def test_one_envelope_fault_is_named(vector: Vector) -> None:
    _check_open(vector)


@pytest.mark.parametrize("vector", _vectors("check-order.json", "open_vectors"))
def test_opening_names_the_first_of_two_faults(vector: Vector) -> None:
    _check_open(vector)


@pytest.mark.parametrize("vector", _vectors("check-order.json", "seal_vectors"))
def test_sealing_names_the_first_of_two_faults(vector: Vector) -> None:
    _check_seal(vector)


@pytest.mark.parametrize("vector", _vectors("check-order.json", "passphrase_open_vectors"))
def test_passphrase_opening_names_the_first_of_two_faults(vector: Vector) -> None:
    _check_passphrase_open(vector)


@pytest.mark.parametrize("vector", _vectors("check-order.json", "passphrase_seal_vectors"))
def test_passphrase_sealing_names_the_first_of_two_faults(vector: Vector) -> None:
    _check_passphrase_seal(vector)


# ---------------------------------------------------------------------------
# content-hashes.json
# ---------------------------------------------------------------------------


def _judged(run: Callable[[], object]) -> str | None:
    try:
        run()
    except EciesSealedPoeError as error:
        return error.code
    return None


@pytest.mark.parametrize("vector", _vectors("content-hashes.json", "hashes_vectors"))
def test_the_hashes_map_is_judged_the_same_everywhere(vector: Vector) -> None:
    hashes = _hashes_of(vector["hashes"])
    # An envelope whose only possible complaint is about the hashes it is read
    # against.
    any_open = _load("content-hashes.json")["open_vectors"][0]
    envelope = _envelope_of(any_open["envelope"])
    key = bytes.fromhex(any_open["recipient_secrets_hex"][0])

    assert _judged(lambda: item_hashes_hash(hashes)) == vector["expected_error_code"]
    assert (
        _judged(
            lambda: ecies_sealed_poe_trial_decrypt(
                envelope=envelope, hashes=hashes, recipient_secret_keys=[key]
            )
        )
        == vector["expected_error_code"]
    )
    # Sealing judges the map before its other arguments: here, no recipient.
    assert _judged(
        lambda: ecies_sealed_poe_wrap(
            plaintext=b"", recipient_public_keys=[], hashes=hashes, kem="x25519"
        )
    ) == (vector["expected_error_code"] or "ENC_SLOTS_EMPTY")


@pytest.mark.parametrize("vector", _vectors("content-hashes.json", "content_vectors"))
def test_content_is_held_against_every_digest(vector: Vector) -> None:
    matches = content_matches_hashes(
        _hashes_of(vector["hashes"]), bytes.fromhex(vector["content_hex"])
    )
    assert matches is vector["expected_matches"]


@pytest.mark.parametrize("vector", _vectors("content-hashes.json", "seal_vectors"))
def test_content_that_is_not_the_one_named_is_not_sealed(vector: Vector) -> None:
    _check_seal(vector)
    # Fixed secrets change nothing about what is refused.
    with pytest.raises(EciesSealedPoeError) as exc:
        ecies_sealed_poe_wrap_deterministic(
            plaintext=bytes.fromhex(vector["plaintext_hex"]),
            recipient_public_keys=[bytes.fromhex(key) for key in vector["recipient_publics_hex"]],
            hashes=_hashes_of(vector["hashes"]),
            kem=vector["kem"],
            cek=bytes.fromhex(vector["cek_hex"]),
            nonce=bytes.fromhex(vector["nonce_hex"]),
            ephemeral_secrets=[bytes.fromhex(s) for s in vector["ephemeral_secrets_hex"]],
        )
    assert exc.value.code == vector["expected_error_code"]


@pytest.mark.parametrize("vector", _vectors("content-hashes.json", "passphrase_seal_vectors"))
def test_content_that_is_not_the_one_named_is_not_sealed_under_a_passphrase(
    vector: Vector,
) -> None:
    _check_passphrase_seal(vector)
    with pytest.raises(EciesSealedPoeError) as exc:
        passphrase_sealed_poe_seal_deterministic(
            plaintext=bytes.fromhex(vector["plaintext_hex"]),
            passphrase=vector["passphrase"],
            hashes=_hashes_of(vector["hashes"]),
            params=_params_of(vector["params"]),
            salt=bytes.fromhex(vector["salt_hex"]),
            nonce=bytes.fromhex(vector["nonce_hex"]),
        )
    assert exc.value.code == vector["expected_error_code"]


@pytest.mark.parametrize("vector", _vectors("content-hashes.json", "open_vectors"))
def test_only_the_content_named_opens(vector: Vector) -> None:
    _check_open(vector)


@pytest.mark.parametrize("vector", _vectors("content-hashes.json", "passphrase_open_vectors"))
def test_only_the_content_named_opens_under_a_passphrase(vector: Vector) -> None:
    _check_passphrase_open(vector)


# ---------------------------------------------------------------------------
# resource-bounds.json
# ---------------------------------------------------------------------------


def test_the_vectors_name_the_bounds_the_code_enforces() -> None:
    ceiling = PASSPHRASE_ARGON2_CEILING
    assert _load("resource-bounds.json")["reference"] == {
        "max_slots": MAX_SLOTS,
        "max_envelope_bytes": MAX_DECODED_ENVELOPE_BYTES,
        "argon2id_ceiling": {"m": ceiling.m, "t": ceiling.t, "p": ceiling.p},
    }


def _slot_as_map(slot: SealedSlot) -> CanonicalCborValue:
    fields = {"wrap": slot.wrap, "epk": slot.epk, "kem_ct": slot.kem_ct}
    return {name: value for name, value in fields.items() if value is not None}


def _envelope_as_cbor(envelope: SealedEnvelope) -> bytes:
    return encode_canonical_cbor(
        {
            "scheme": envelope.scheme,
            "aead": envelope.aead,
            "kem": envelope.kem,
            "nonce": envelope.nonce,
            "slots": [_slot_as_map(slot) for slot in envelope.slots],
            "slots_mac": envelope.slots_mac,
        }
    )


@pytest.mark.parametrize("vector", _vectors("resource-bounds.json", "open_vectors"))
def test_an_envelope_is_bounded_by_slot_count_then_by_encoded_size(vector: Vector) -> None:
    # The size the vector states is the canonical encoding of the envelope, and
    # the size the code counts without building that encoding.
    envelope = _envelope_of(vector["envelope"])
    assert len(envelope.slots) == vector["slot_count"]
    assert len(_envelope_as_cbor(envelope)) == vector["envelope_bytes"]
    assert sealed_envelope_encoded_length(envelope) == vector["envelope_bytes"]
    _check_open(vector)


@pytest.mark.parametrize("vector", _vectors("resource-bounds.json", "seal_vectors"))
def test_the_number_of_recipients_is_bounded_like_the_envelope(vector: Vector) -> None:
    hashes = _hashes_of(vector["hashes"])
    publics = [bytes.fromhex(vector["recipient_public_hex"])] * vector["recipient_count"]
    plaintext = bytes.fromhex(vector["plaintext_hex"])
    expected: Outcome = (
        {"error_code": vector["expected_error_code"]}
        if "expected_error_code" in vector
        else {"slots": vector["recipient_count"]}
    )

    def sealed(seal: Callable[[], SealedEnvelope]) -> Outcome:
        try:
            return {"slots": len(seal().slots)}
        except EciesSealedPoeError as error:
            return {"error_code": error.code}

    assert (
        sealed(
            lambda: (
                ecies_sealed_poe_wrap(
                    plaintext=plaintext,
                    recipient_public_keys=publics,
                    hashes=hashes,
                    kem=vector["kem"],
                ).envelope
            )
        )
        == expected
    )
    reads = _CountedReads(plaintext, 4096)
    assert (
        sealed(
            lambda: ecies_sealed_poe_seal_stream(
                plaintext=reads, recipient_public_keys=publics, hashes=hashes, kem=vector["kem"]
            )[0]
        )
        == expected
    )
    # The envelope, or the refusal, comes before the plaintext is touched.
    assert reads.asked == 0


@pytest.mark.parametrize("vector", _vectors("resource-bounds.json", "passphrase_open_vectors"))
def test_argon2id_cost_is_bounded_when_opening(vector: Vector) -> None:
    _check_passphrase_open(vector)
    # Deriving the key alone enforces the same limits.
    if "expected_error_code" in vector:
        with pytest.raises(EciesSealedPoeError) as exc:
            derive_passphrase_cek(
                envelope=_passphrase_envelope_of(vector["envelope"]),
                passphrase=vector["passphrase"],
                limits=_limits_of(vector.get("limits")),
            )
        assert exc.value.code == vector["expected_error_code"]


@pytest.mark.parametrize("vector", _vectors("resource-bounds.json", "passphrase_seal_vectors"))
def test_argon2id_cost_is_bounded_when_sealing(vector: Vector) -> None:
    _check_passphrase_seal(vector)


# ---------------------------------------------------------------------------
# stream-endings.json
# ---------------------------------------------------------------------------


def _transformed(source: bytes, transforms: list[Vector]) -> bytes:
    out = source
    for transform in transforms:
        if transform["kind"] == "flip_byte":
            at = transform["offset"]
            out = out[:at] + bytes([out[at] ^ 0x01]) + out[at + 1 :]
        elif transform["kind"] == "truncate_to":
            out = out[: transform["length"]]
        else:
            assert transform["kind"] == "append_hex"
            out = out + bytes.fromhex(transform["bytes_hex"])
    return out


@cache
def _endings() -> dict[str, Any]:
    return _load("stream-endings.json")


def _endings_plaintext() -> bytes:
    return bytes.fromhex(_endings()["plaintext_hex"])


# How the stream is expected to end, and with how much plaintext handed out.
def _expected_ending(vector: Vector) -> tuple[bytes, Outcome | None]:
    ending = None if vector["expected_reason"] is None else {"reason": vector["expected_reason"]}
    return _endings_plaintext()[: vector["expected_plaintext_released"]], ending


# The buffered opener: the same reason, and no plaintext unless it is whole.
def _expected_buffered(vector: Vector) -> Outcome:
    if vector["expected_reason"] is None:
        return {"plaintext": _endings()["plaintext_hex"]}
    return {"reason": vector["expected_reason"]}


@pytest.mark.parametrize("vector", _vectors("stream-endings.json", "slots.vectors"))
def test_a_slots_stream_ends_as_the_vector_says(vector: Vector) -> None:
    corpus = _endings()["slots"]
    hashes = _hashes_of(_endings()["hashes"])
    envelope = _envelope_of(
        corpus["envelope"]
        | ({"slots_mac_hex": vector["slots_mac_hex"]} if "slots_mac_hex" in vector else {})
    )
    keys = [
        bytes.fromhex(secret)
        for secret in vector.get("recipient_secrets_hex", corpus["recipient_secrets_hex"])
    ]
    ciphertext = _transformed(bytes.fromhex(corpus["ciphertext_hex"]), vector["transforms"])

    # The result must not depend on how the source cuts its reads.
    for read_size in (1024, 65_536, 65_537, 1 << 20):
        assert _drained(
            lambda size=read_size: ecies_sealed_poe_unwrap_stream(  # type: ignore[misc]
                envelope=envelope,
                ciphertext=_reads(ciphertext, size),
                hashes=hashes,
                recipient_secret_keys=keys,
            )
        ) == _expected_ending(vector), read_size
    assert _outcome_of(
        lambda: ecies_sealed_poe_unwrap(
            envelope=envelope, ciphertext=ciphertext, hashes=hashes, recipient_secret_keys=keys
        )
    ) == _expected_buffered(vector)


_PASSPHRASE_READ_SIZES = (47, 1024, 65_537, 1 << 20)


@cache
def _right_passphrase_cek() -> bytes:
    corpus = _endings()["passphrase"]
    return derive_passphrase_cek(
        envelope=_passphrase_envelope_of(corpus["envelope"]), passphrase=corpus["passphrase"]
    )


@pytest.mark.parametrize(
    ("position", "vector"),
    [
        pytest.param(i, vector, id=vector["name"])
        for i, vector in enumerate(_endings()["passphrase"]["vectors"])
    ],
)
def test_a_passphrase_stream_ends_as_the_vector_says(position: int, vector: Vector) -> None:
    corpus = _endings()["passphrase"]
    hashes = _hashes_of(_endings()["hashes"])
    envelope = _passphrase_envelope_of(corpus["envelope"])
    passphrase = vector.get("passphrase", corpus["passphrase"])
    blob = _transformed(bytes.fromhex(corpus["ciphertext_hex"]), vector["transforms"])
    read_size = _PASSPHRASE_READ_SIZES[position % len(_PASSPHRASE_READ_SIZES)]

    assert _drained(
        lambda: passphrase_sealed_poe_open_stream(
            envelope=envelope,
            ciphertext=_reads(blob, read_size),
            passphrase=passphrase,
            hashes=hashes,
        )
    ) == _expected_ending(vector)

    if "passphrase" in vector:
        buffered = _outcome_of(
            lambda: passphrase_sealed_poe_open(
                envelope=envelope, ciphertext=blob, passphrase=passphrase, hashes=hashes
            )
        )
    else:
        # Opening under the key derived once from the right passphrase is the
        # same decision as opening under the passphrase.
        buffered = _outcome_of(
            lambda: open_with_passphrase_cek(
                envelope=envelope, cek=_right_passphrase_cek(), ciphertext=blob, hashes=hashes
            )
        )
    assert buffered == _expected_buffered(vector)


@pytest.mark.parametrize("vector", _vectors("stream-endings.json", "seal_vectors"))
def test_a_sealing_stream_of_other_content_holds_back_its_last_chunk(vector: Vector) -> None:
    wrong = _hashes_of(vector["hashes"])
    plaintext = _reads(_endings_plaintext(), 5000)

    def seal() -> Iterator[bytes]:
        if vector["path"] == "slots":
            return ecies_sealed_poe_seal_stream(
                plaintext=plaintext,
                recipient_public_keys=[bytes.fromhex(k) for k in vector["recipient_publics_hex"]],
                hashes=wrong,
                kem=vector["kem"],
            )[1]
        return passphrase_sealed_poe_seal_stream(
            plaintext=plaintext,
            passphrase=vector["passphrase"],
            hashes=wrong,
            params=_params_of(vector["params"]),
        )[1]

    released, ending = _drained(seal)
    assert ending == {"error_code": vector["expected_error_code"]}
    assert len(released) == vector["expected_ciphertext_released"]

"""Byte-parity and ending tests for the streaming sealed-PoE seal and open.

The streaming pair must be byte-identical to the buffered pair, so the same
pinned vectors (``wrap-*``, ``unwrap-*``, ``stream-layout``, ``passphrase-n1``)
validate it. The seal is fed its plaintext in odd-sized reads, whose boundaries
are not STREAM chunk boundaries, and the concatenated output must equal the
pinned ciphertext across the empty, 1-byte, exact-64-KiB, exact-2x-64-KiB and
just-over-64-KiB sizes; the open is fed the pinned ciphertext in odd reads.

How a stream ends when the item does not open is pinned by the shared
``stream-endings`` vectors; here are the endings no vector can state: what
happens to the source.
"""

from __future__ import annotations

import hashlib
import json
import tracemalloc
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.kem import x25519_public_key
from cardanowall._crypto.sealed_poe import (
    Argon2idParams,
    PassphraseEnvelope,
    RecipientKeyBundle,
    SealedEnvelope,
    SealedPoeStream,
    SealedSlot,
    SealedStreamError,
    ecies_sealed_poe_seal_stream,
    ecies_sealed_poe_unwrap_stream,
    passphrase_sealed_poe_open_stream,
    passphrase_sealed_poe_seal_stream,
)
from cardanowall._crypto.sealed_poe.stream_body import seal_body
from cardanowall._crypto.stream import CHUNK_SIZE, stream_seal
from cardanowall.testing import (
    ecies_sealed_poe_seal_stream_deterministic,
    ecies_sealed_poe_wrap_deterministic,
    passphrase_sealed_poe_seal_deterministic,
    passphrase_sealed_poe_seal_stream_deterministic,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "sealed-poe"


def _load(filename: str) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((FIXTURES_DIR / filename).read_text()))


def _chunked(data: bytes, sizes: list[int]) -> list[bytes]:
    """Split ``data`` into a list of slices cycling through ``sizes``.

    The read boundaries deliberately do not align to CHUNK_SIZE or
    SEALED_CHUNK_SIZE, so the re-chunking and its end-of-input lookahead are
    what the byte parity proves.
    """
    out: list[bytes] = []
    pos = 0
    i = 0
    while pos < len(data):
        n = sizes[i % len(sizes)]
        out.append(data[pos : pos + n])
        pos += n
        i += 1
    return out


def _sha256_of(plaintext: bytes) -> dict[str, bytes]:
    return {"sha2-256": hashlib.sha256(plaintext).digest()}


def _hashes_from_fixture(hashes_hex: dict[str, str]) -> dict[str, bytes]:
    return {alg: bytes.fromhex(h) for alg, h in hashes_hex.items()}


def _envelope_from_fixture(env: dict[str, Any]) -> SealedEnvelope:
    slots: list[SealedSlot] = []
    for s in env["slots"]:
        if "epk_hex" in s:
            slots.append(
                SealedSlot(epk=bytes.fromhex(s["epk_hex"]), wrap=bytes.fromhex(s["wrap_hex"]))
            )
        else:
            slots.append(
                SealedSlot(kem_ct=bytes.fromhex(s["kem_ct_hex"]), wrap=bytes.fromhex(s["wrap_hex"]))
            )
    return SealedEnvelope(
        scheme=int(env["scheme"]),
        aead=str(env["aead"]),
        kem=str(env["kem"]),
        nonce=bytes.fromhex(str(env["nonce_hex"])),
        slots=tuple(slots),
        slots_mac=bytes.fromhex(str(env["slots_mac_hex"])),
    )


# Odd producer chunkings whose boundaries straddle the 64 KiB STREAM grid: a tiny
# 1-byte trickle, sizes one short of / one over a full chunk, and a multi-chunk
# stride that never lands on a boundary.
_PLAINTEXT_CHUNKINGS = [
    [1],
    [CHUNK_SIZE - 1],
    [CHUNK_SIZE + 1],
    [7, CHUNK_SIZE, 3],
]
# Sealed-chunkings whose strides straddle the 65552-byte sealed-chunk grid.
_SEALED_CHUNKINGS = [
    [1],
    [65551],
    [65553],
    [7, 65552, 11],
]


# ---------------------------------------------------------------------------
# Seal stream byte parity against the pinned wrap-* envelope vectors.
# ---------------------------------------------------------------------------


def _check_seal_stream_matches_wrap(filename: str) -> None:
    vector = _load(filename)["vector"]
    recipient_publics = [bytes.fromhex(h) for h in vector["recipient_publics_hex"]]
    ephemeral_secrets = [bytes.fromhex(h) for h in vector["ephemeral_secrets_hex"]]
    cek = bytes.fromhex(str(vector["cek_hex"]))
    nonce = bytes.fromhex(str(vector["nonce_hex"]))
    plaintext = bytes.fromhex(str(vector["plaintext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])

    reference = ecies_sealed_poe_wrap_deterministic(
        plaintext=plaintext,
        recipient_public_keys=recipient_publics,
        hashes=hashes,
        kem="x25519",
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=ephemeral_secrets,
    )

    for sizes in _PLAINTEXT_CHUNKINGS:
        envelope, body_gen = ecies_sealed_poe_seal_stream_deterministic(
            plaintext=_chunked(plaintext, sizes),
            recipient_public_keys=recipient_publics,
            hashes=hashes,
            kem="x25519",
            cek=cek,
            nonce=nonce,
            ephemeral_secrets=ephemeral_secrets,
        )
        body = b"".join(body_gen)
        # The envelope is byte-identical to the buffered wrap, and the streamed
        # body equals the pinned cross-SDK ciphertext regardless of producer
        # chunking.
        assert envelope == reference.envelope, (filename, sizes)
        assert body.hex() == vector["expected_ciphertext_hex"], (filename, sizes)
        assert body == reference.ciphertext, (filename, sizes)


def test_seal_stream_matches_wrap_n1_empty() -> None:
    _check_seal_stream_matches_wrap("wrap-n1-empty.json")


def test_seal_stream_matches_wrap_n3() -> None:
    _check_seal_stream_matches_wrap("wrap-n3.json")


def test_seal_stream_matches_wrap_n32() -> None:
    _check_seal_stream_matches_wrap("wrap-n32.json")


def test_seal_stream_matches_wrap_hybrid() -> None:
    # The X-Wing hybrid path uses eseeds, not ephemeral_secrets.
    vector = _load("wrap-hybrid-n3.json")["vector"]
    recipient_publics = [bytes.fromhex(h) for h in vector["recipient_publics_hex"]]
    eseeds = [bytes.fromhex(h) for h in vector["eseeds_hex"]]
    cek = bytes.fromhex(str(vector["cek_hex"]))
    nonce = bytes.fromhex(str(vector["nonce_hex"]))
    plaintext = bytes.fromhex(str(vector["plaintext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])

    reference = ecies_sealed_poe_wrap_deterministic(
        plaintext=plaintext,
        recipient_public_keys=recipient_publics,
        hashes=hashes,
        kem="mlkem768x25519",
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=eseeds,
    )
    envelope, body_gen = ecies_sealed_poe_seal_stream_deterministic(
        plaintext=_chunked(plaintext, [7, 11]),
        recipient_public_keys=recipient_publics,
        hashes=hashes,
        kem="mlkem768x25519",
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=eseeds,
    )
    assert envelope == reference.envelope
    assert b"".join(body_gen).hex() == vector["expected_ciphertext_hex"]


# ---------------------------------------------------------------------------
# The sealed body against the stream-layout vectors and the constructed
# boundary sizes (empty, 1 byte, 64 KiB, 2 x 64 KiB, 65537), all in odd reads:
# what proves the end-of-input lookahead.
# ---------------------------------------------------------------------------


def test_seal_stream_body_matches_stream_layout_vectors() -> None:
    corpus = _load("stream-layout.json")
    payload_key = bytes.fromhex(corpus["payload_key_hex"])
    for vector in corpus["positive_vectors"]:
        plaintext = bytes.fromhex(vector["plaintext_hex"])
        for sizes in _PLAINTEXT_CHUNKINGS:
            pieces = _chunked(plaintext, sizes)
            body = b"".join(seal_body(payload_key, iter(pieces), _sha256_of(plaintext)))
            assert body.hex() == vector["expected_ciphertext_hex"], (vector["name"], sizes)


def test_seal_stream_body_boundary_sizes_match_stream_seal() -> None:
    # The exact boundary sizes of the lookahead, exact-2x-64-KiB included (the
    # pinned fixture does not carry it): the streamed body equals the
    # whole-buffer stream_seal, itself validated by vectors, for every way of
    # cutting the reads.
    payload_key = bytes(range(32))
    boundary_sizes = [
        0,
        1,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        2 * CHUNK_SIZE,
        2 * CHUNK_SIZE + 5,
    ]
    for size in boundary_sizes:
        plaintext = bytes((i * 7) & 0xFF for i in range(size))
        reference = stream_seal(payload_key, plaintext)
        for sizes in _PLAINTEXT_CHUNKINGS:
            pieces = _chunked(plaintext, sizes) if size else []
            body = b"".join(seal_body(payload_key, iter(pieces), _sha256_of(plaintext)))
            assert body == reference, (size, sizes)


# ---------------------------------------------------------------------------
# Unwrap stream byte parity against the pinned unwrap-* vectors.
# ---------------------------------------------------------------------------


def _check_unwrap_stream(filename: str) -> None:
    vector = _load(filename)["vector"]
    envelope = _envelope_from_fixture(vector["envelope"])
    ciphertext = bytes.fromhex(str(vector["ciphertext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])
    expected = bytes.fromhex(str(vector["expected_plaintext_hex"]))
    for priv_hex in vector["recipient_secrets_hex"]:
        priv = bytes.fromhex(priv_hex)
        for sizes in _SEALED_CHUNKINGS:
            pieces = _chunked(ciphertext, sizes) if ciphertext else []
            plaintext = b"".join(
                ecies_sealed_poe_unwrap_stream(
                    envelope=envelope,
                    ciphertext=pieces,
                    hashes=hashes,
                    recipient_secret_key=priv,
                )
            )
            assert plaintext == expected, (filename, sizes)


def test_unwrap_stream_n1_empty() -> None:
    _check_unwrap_stream("unwrap-n1-empty.json")


def test_unwrap_stream_n3() -> None:
    _check_unwrap_stream("unwrap-n3.json")


def test_unwrap_stream_n32() -> None:
    _check_unwrap_stream("unwrap-n32.json")


# ---------------------------------------------------------------------------
# Seal then unwrap across the boundary sizes.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "size", [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE, 2 * CHUNK_SIZE + 5]
)
def test_seal_then_unwrap_roundtrip_via_envelope(size: int) -> None:
    priv = bytes((100 + i) & 0xFF for i in range(32))
    pub = x25519_public_key(priv)
    cek = bytes(range(32))
    nonce = bytes(range(24))
    eph = [bytes((7 + i) & 0xFF for i in range(32))]
    plaintext = bytes((i * 13) & 0xFF for i in range(size))
    hashes = _sha256_of(plaintext)

    reference = ecies_sealed_poe_wrap_deterministic(
        plaintext=plaintext,
        recipient_public_keys=[pub],
        hashes=hashes,
        kem="x25519",
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=eph,
    )
    envelope, body_gen = ecies_sealed_poe_seal_stream_deterministic(
        plaintext=_chunked(plaintext, [1, CHUNK_SIZE - 1, CHUNK_SIZE + 1]) if size else [],
        recipient_public_keys=[pub],
        hashes=hashes,
        kem="x25519",
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=eph,
    )
    body = b"".join(body_gen)
    assert body == reference.ciphertext

    opened = ecies_sealed_poe_unwrap_stream(
        envelope=envelope,
        ciphertext=_chunked(body, [1, 65551, 65553]) if body else [],
        hashes=hashes,
        recipient_secret_key=priv,
    )
    assert b"".join(opened) == plaintext


# ---------------------------------------------------------------------------
# The key bundle form.
# ---------------------------------------------------------------------------


def test_unwrap_stream_bundle_form_decrypts() -> None:
    vector = _load("unwrap-n3.json")["vector"]
    envelope = _envelope_from_fixture(vector["envelope"])
    ciphertext = bytes.fromhex(str(vector["ciphertext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])
    expected = bytes.fromhex(str(vector["expected_plaintext_hex"]))
    priv = bytes.fromhex(vector["recipient_secrets_hex"][0])
    # The x25519 envelope selects x25519_private_keys; the hybrid seed list is
    # empty and irrelevant.
    bundle = RecipientKeyBundle(x25519_private_keys=[priv], mlkem768x25519_secret_seeds=[])
    opened = ecies_sealed_poe_unwrap_stream(
        envelope=envelope,
        ciphertext=[ciphertext],
        hashes=hashes,
        recipient_key_bundle=bundle,
    )
    assert b"".join(opened) == expected


def test_a_bundle_without_a_key_for_the_envelopes_kem_opens_nothing() -> None:
    vector = _load("unwrap-n3.json")["vector"]
    envelope = _envelope_from_fixture(vector["envelope"])
    ciphertext = bytes.fromhex(str(vector["ciphertext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])
    # An x25519 envelope and an empty x25519 list: the recipient holds no key
    # for this KEM, which is "not a recipient", not a mistake in the call.
    bundle = RecipientKeyBundle(x25519_private_keys=[], mlkem768x25519_secret_seeds=[])
    opened = ecies_sealed_poe_unwrap_stream(
        envelope=envelope,
        ciphertext=[ciphertext],
        hashes=hashes,
        recipient_key_bundle=bundle,
    )
    released: list[bytes] = []
    with pytest.raises(SealedStreamError) as exc:
        released.extend(opened)
    assert exc.value.reason == "WRONG_RECIPIENT_KEY"
    assert released == []


# ---------------------------------------------------------------------------
# The envelope comes first.
# ---------------------------------------------------------------------------


def _never_read() -> Iterator[bytes]:
    raise AssertionError("the plaintext was read before the body was asked for")
    yield b""  # pragma: no cover


def test_streaming_seal_returns_envelope_before_body_consumed() -> None:
    pub = x25519_public_key(bytes((100 + i) & 0xFF for i in range(32)))
    envelope, _body = ecies_sealed_poe_seal_stream(
        plaintext=_never_read(),
        recipient_public_keys=[pub],
        hashes=_sha256_of(b"lazy"),
        kem="x25519",
    )
    assert len(envelope.slots) == 1


def test_passphrase_streaming_seal_returns_envelope_before_body_consumed() -> None:
    envelope, _body = passphrase_sealed_poe_seal_stream(
        plaintext=_never_read(),
        passphrase=_PW,
        hashes=_sha256_of(b"lazy"),
        params=_PW_PARAMS,
    )
    assert len(envelope.salt) == 16


# ---------------------------------------------------------------------------
# What happens to the source: closed when the stream is stopped or fails, and
# its own error is the one the consumer sees.
# ---------------------------------------------------------------------------

_PW = "correct horse battery staple"
_PW_SALT = b"\x55" * 16
_PW_NONCE = b"\x66" * 24
_PW_PARAMS = Argon2idParams(m=65536, t=3, p=1)
_THREE_CHUNKS = bytes((i * 5) & 0xFF for i in range(2 * CHUNK_SIZE + 100))
_RECIPIENT_SECRET = bytes((100 + i) & 0xFF for i in range(32))


class _Source:
    """A source that counts its reads and its closes, and can fail on its own."""

    def __init__(self, pieces: list[bytes], *, fail_after: int | None = None) -> None:
        self.closes = 0
        self.reads = 0
        self._pieces = iter(pieces)
        self._fail_after = fail_after

    def __iter__(self) -> _Source:
        return self

    def __next__(self) -> bytes:
        if self.reads == self._fail_after:
            raise ConnectionResetError("the source broke off")
        self.reads += 1
        return next(self._pieces)

    def close(self) -> None:
        self.closes += 1


@dataclass(frozen=True)
class _Case:
    """One of the four streams over a plaintext: the bytes its source hands
    over, and the stream that reads a source of them."""

    feed: bytes
    stream: Callable[[Iterable[bytes]], SealedPoeStream]


def _open_slots(plaintext: bytes) -> _Case:
    hashes = _sha256_of(plaintext)
    sealed = ecies_sealed_poe_wrap_deterministic(
        plaintext=plaintext,
        recipient_public_keys=[x25519_public_key(_RECIPIENT_SECRET)],
        hashes=hashes,
        kem="x25519",
        cek=bytes(range(32)),
        nonce=bytes(range(24)),
        ephemeral_secrets=[bytes((7 + i) & 0xFF for i in range(32))],
    )
    return _Case(
        sealed.ciphertext,
        lambda source: ecies_sealed_poe_unwrap_stream(
            envelope=sealed.envelope,
            ciphertext=source,
            hashes=hashes,
            recipient_secret_key=_RECIPIENT_SECRET,
        ),
    )


def _open_passphrase(plaintext: bytes) -> _Case:
    hashes = _sha256_of(plaintext)
    sealed = passphrase_sealed_poe_seal_deterministic(
        plaintext=plaintext,
        passphrase=_PW,
        hashes=hashes,
        params=_PW_PARAMS,
        salt=_PW_SALT,
        nonce=_PW_NONCE,
    )
    return _Case(
        sealed.ciphertext,
        lambda source: passphrase_sealed_poe_open_stream(
            envelope=sealed.envelope, ciphertext=source, passphrase=_PW, hashes=hashes
        ),
    )


def _seal_slots(plaintext: bytes) -> _Case:
    hashes = _sha256_of(plaintext)
    return _Case(
        plaintext,
        lambda source: ecies_sealed_poe_seal_stream(
            plaintext=source,
            recipient_public_keys=[x25519_public_key(_RECIPIENT_SECRET)],
            hashes=hashes,
            kem="x25519",
        )[1],
    )


def _seal_passphrase(plaintext: bytes) -> _Case:
    hashes = _sha256_of(plaintext)
    return _Case(
        plaintext,
        lambda source: passphrase_sealed_poe_seal_stream(
            plaintext=source, passphrase=_PW, hashes=hashes, params=_PW_PARAMS
        )[1],
    )


_MakeCase = Callable[[bytes], _Case]
_OPENING: list[Any] = [
    pytest.param(_open_slots, id="open-slots"),
    pytest.param(_open_passphrase, id="open-passphrase"),
]
_STREAMS: list[Any] = [
    *_OPENING,
    pytest.param(_seal_slots, id="seal-slots"),
    pytest.param(_seal_passphrase, id="seal-passphrase"),
]


@pytest.mark.parametrize("make", _STREAMS)
def test_a_stream_read_to_its_end_closes_its_source_once(make: _MakeCase) -> None:
    case = make(_THREE_CHUNKS)
    source = _Source(_chunked(case.feed, [4096]))
    assert len(b"".join(case.stream(source))) > CHUNK_SIZE
    assert source.closes == 1


@pytest.mark.parametrize("make", _STREAMS)
def test_a_stream_that_is_stopped_closes_its_source_once(make: _MakeCase) -> None:
    case = make(_THREE_CHUNKS)
    source = _Source(_chunked(case.feed, [4096]))
    stream = case.stream(source)
    next(stream)
    assert source.closes == 0
    stream.close()
    assert source.closes == 1
    assert list(stream) == []
    stream.close()
    assert source.closes == 1


@pytest.mark.parametrize("make", _STREAMS)
def test_a_stream_closed_before_it_was_read_closes_its_source_once(make: _MakeCase) -> None:
    # Giving a stream up before asking for a chunk is the ordinary way out of a
    # caller that fails between making the stream and reading it.
    case = make(_THREE_CHUNKS)
    source = _Source(_chunked(case.feed, [4096]))
    unread = case.stream(source)
    assert source.closes == 0
    unread.close()
    assert source.closes == 1
    assert source.reads == 0
    assert list(unread) == []
    unread.close()
    assert source.closes == 1


@pytest.mark.parametrize("make", _STREAMS)
def test_the_error_of_the_source_passes_through_as_it_is(make: _MakeCase) -> None:
    case = make(_THREE_CHUNKS)
    source = _Source(_chunked(case.feed, [4096]), fail_after=3)
    with pytest.raises(ConnectionResetError):
        list(case.stream(source))
    assert source.closes == 1


@pytest.mark.parametrize("make", _OPENING)
def test_an_item_that_does_not_open_closes_its_source_once(make: _MakeCase) -> None:
    case = make(_THREE_CHUNKS)
    altered = bytearray(case.feed)
    altered[-1] ^= 0x01
    # More reads than the failure needs: the rest is never asked for.
    source = _Source([*_chunked(bytes(altered), [4096]), b"never read"])
    with pytest.raises(SealedStreamError) as exc:
        list(case.stream(source))
    assert exc.value.reason == "TAMPERED_CIPHERTEXT"
    assert source.closes == 1


# ---------------------------------------------------------------------------
# Memory: an element of the source is read where it lies.
# ---------------------------------------------------------------------------

_ONE_LARGE_ELEMENT = 32 << 20


@pytest.mark.parametrize("make", _STREAMS)
def test_one_large_element_of_the_source_is_not_copied(make: _MakeCase) -> None:
    # A source may hand over a whole file as one element. The stream cuts its
    # chunks out of it and holds a few of them at a time, never the element
    # again: a megabyte is far more than that and far less than the element.
    case = make(bytes(_ONE_LARGE_ELEMENT))
    stream = case.stream(iter([case.feed]))
    tracemalloc.start()
    try:
        held_before, _ = tracemalloc.get_traced_memory()
        tracemalloc.reset_peak()
        read = 0
        for chunk in stream:
            read += len(chunk)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert read >= _ONE_LARGE_ELEMENT
    assert peak - held_before < 1 << 20


# ---------------------------------------------------------------------------
# The passphrase path: streaming twin of the buffered pair, against the same
# pinned passphrase-n1 vector.
# ---------------------------------------------------------------------------


def test_passphrase_seal_stream_matches_the_pinned_vector() -> None:
    # Stream-sealing the vector plaintext in odd reads must reproduce the
    # pinned blob (commitment || STREAM) byte for byte.
    vector = _load("passphrase-n1.json")["vector"]
    plaintext = bytes.fromhex(str(vector["plaintext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])
    params = Argon2idParams(
        m=int(vector["params"]["m"]), t=int(vector["params"]["t"]), p=int(vector["params"]["p"])
    )
    for sizes in ([1], [7], [31], [max(len(plaintext), 1)]):
        envelope, gen = passphrase_sealed_poe_seal_stream_deterministic(
            plaintext=_chunked(plaintext, sizes),
            passphrase=str(vector["passphrase"]),
            hashes=hashes,
            params=params,
            salt=bytes.fromhex(str(vector["salt_hex"])),
            nonce=bytes.fromhex(str(vector["nonce_hex"])),
        )
        blob = b"".join(gen)
        assert blob.hex() == vector["expected_ciphertext_hex"], sizes
        assert blob[:32].hex() == vector["expected_commitment_hex"], sizes
        assert envelope.alg == "argon2id"


def test_passphrase_open_stream_recovers_the_pinned_vector() -> None:
    vector = _load("passphrase-n1.json")["vector"]
    blob = bytes.fromhex(str(vector["expected_ciphertext_hex"]))
    hashes = _hashes_from_fixture(vector["hashes"])
    envelope = PassphraseEnvelope(
        scheme=1,
        aead="chacha20-poly1305-stream64k",
        nonce=bytes.fromhex(str(vector["nonce_hex"])),
        alg="argon2id",
        salt=bytes.fromhex(str(vector["salt_hex"])),
        params=Argon2idParams(
            m=int(vector["params"]["m"]),
            t=int(vector["params"]["t"]),
            p=int(vector["params"]["p"]),
        ),
    )
    # 47 and 48 straddle the lookahead floor; the rest cut across the STREAM grid.
    for sizes in ([1], [7], [47], [48], [len(blob)]):
        opened = passphrase_sealed_poe_open_stream(
            envelope=envelope,
            ciphertext=_chunked(blob, sizes),
            passphrase=str(vector["passphrase"]),
            hashes=hashes,
        )
        assert b"".join(opened).hex() == vector["expected_plaintext_hex"], sizes


@pytest.mark.parametrize("size", [0, 1, CHUNK_SIZE, 2 * CHUNK_SIZE, 2 * CHUNK_SIZE + 4242])
def test_passphrase_stream_seal_equals_buffered_across_the_chunk_matrix(size: int) -> None:
    # The chunk-boundary size matrix against the buffered seal: empty (the only
    # empty last chunk), one byte, an exact 64 KiB chunk (a full-size last
    # chunk), an exact multiple (no trailing empty chunk) and an odd
    # multi-chunk length, each streamed in reads that cut across the 64 KiB
    # grid.
    plaintext = bytes((i * 7) & 0xFF for i in range(size))
    hashes = _sha256_of(plaintext)
    buffered = passphrase_sealed_poe_seal_deterministic(
        plaintext=plaintext,
        passphrase=_PW,
        hashes=hashes,
        params=_PW_PARAMS,
        salt=_PW_SALT,
        nonce=_PW_NONCE,
    )
    for sizes in ([1], [65537], [CHUNK_SIZE]):
        envelope, gen = passphrase_sealed_poe_seal_stream_deterministic(
            plaintext=_chunked(plaintext, sizes),
            passphrase=_PW,
            hashes=hashes,
            params=_PW_PARAMS,
            salt=_PW_SALT,
            nonce=_PW_NONCE,
        )
        assert envelope == buffered.envelope, (size, sizes)
        assert b"".join(gen) == buffered.ciphertext, (size, sizes)

    # And the streamed open recovers the plaintext from the buffered blob in
    # reads that straddle the grid.
    opened = passphrase_sealed_poe_open_stream(
        envelope=buffered.envelope,
        ciphertext=_chunked(buffered.ciphertext, [65537]),
        passphrase=_PW,
        hashes=hashes,
    )
    assert b"".join(opened) == plaintext, size

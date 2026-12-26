"""Fixture-consumption gates for the shared sealed-PoE conformance vectors that
the inline construction tests exercise only as self-generated properties.

Pinned files, loaded from this package's ``tests/fixtures/sealed-poe`` (the
same bytes mirrored into the TypeScript and Rust twins):

* ``x25519-kek-salt.json`` / ``hybrid-kek-salt.json`` — the per-slot KEK HKDF
  salt is ``SHA-256(label || enc.nonce || <slot KEM material> || pub_R)`` and
  the KEK its HKDF leaf; both pins carry the envelope nonce in the input.
* ``construction-negative.json``: the all-zero X25519 shared-secret fold, the
  hybrid header-binding nonce swap and the X-Wing invalid-recipient-key seal
  rejection (its envelope-fault groups are read next to the check-order
  vectors).
* ``transcript-bytes.json`` — the exact canonicalEncode bytes of
  SLOTS_TRANSCRIPT (both KEMs) and PASSPHRASE_TRANSCRIPT plus the labelled
  item-hashes digests they bind.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from cardanowall._crypto.kdf import hkdf_sha256
from cardanowall._crypto.kem import x25519_ecdh, x25519_public_key
from cardanowall._crypto.mlkem768x25519 import xwing_decapsulate, xwing_keygen
from cardanowall._crypto.sealed_poe import (
    CARDANO_POE_HKDF_INFO_KEK,
    CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519,
    Argon2idParams,
    EciesSealedPoeError,
    SealedEnvelope,
    SealedSlot,
    ecies_sealed_poe_unwrap,
    ecies_sealed_poe_wrap,
    item_hashes_hash,
)
from cardanowall._crypto.sealed_poe.transcript import (
    compute_pw_hash,
    compute_slots_hash,
    passphrase_transcript,
    slots_transcript,
    x25519_kek_salt,
    xwing_kek_salt,
)
from cardanowall.testing import xwing_encapsulate_deterministic

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "sealed-poe"


def _load(filename: str) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((FIXTURES_DIR / filename).read_text()))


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


def test_x25519_kek_salt_matches_pinned_vector() -> None:
    vector = _load("x25519-kek-salt.json")["vector"]
    nonce = bytes.fromhex(str(vector["enc_nonce_hex"]))
    priv = bytes.fromhex(str(vector["recipient_secret_hex"]))
    eph = bytes.fromhex(str(vector["ephemeral_secret_hex"]))

    pub = x25519_public_key(priv)
    assert pub.hex() == vector["recipient_public_hex"]
    epk = x25519_public_key(eph)
    assert epk.hex() == vector["epk_hex"]

    salt = x25519_kek_salt(nonce, epk, pub)
    assert salt.hex() == vector["expected_kek_salt_hex"]

    shared = x25519_ecdh(eph, pub)
    kek = hkdf_sha256(ikm=shared, salt=salt, info=CARDANO_POE_HKDF_INFO_KEK, length=32)
    assert kek.hex() == vector["expected_kek_hex"]


def test_hybrid_kek_salt_matches_pinned_vector() -> None:
    vector = _load("hybrid-kek-salt.json")["vector"]
    nonce = bytes.fromhex(str(vector["enc_nonce_hex"]))
    seed = bytes.fromhex(str(vector["recipient_seed_hex"]))
    eseed = bytes.fromhex(str(vector["eseed_hex"]))

    # pub_R is recomputed from the recipient seed, exactly as the unwrap path
    # does once per private key. xwing_keygen returns (public_key, secret_seed).
    public_key, _ = xwing_keygen(seed)
    assert public_key.hex() == vector["recipient_public_hex"]
    assert len(public_key) == 1216

    kem_ct, shared = xwing_encapsulate_deterministic(public_key, eseed)
    assert kem_ct.hex() == vector["kem_ct_hex"]
    assert len(kem_ct) == 1120

    salt = xwing_kek_salt(nonce, kem_ct, public_key)
    assert salt.hex() == vector["expected_kek_salt_hex"]

    kek = hkdf_sha256(
        ikm=shared, salt=salt, info=CARDANO_POE_HKDF_INFO_KEK_MLKEM768X25519, length=32
    )
    assert kek.hex() == vector["expected_kek_hex"]


def test_all_zero_x25519_shared_secret_is_a_failed_slot() -> None:
    corpus = _load("construction-negative.json")
    for vector in corpus["all_zero_shared_vectors"]:
        result = ecies_sealed_poe_unwrap(
            envelope=_envelope_from_fixture(vector["envelope"]),
            ciphertext=bytes.fromhex(str(vector["ciphertext_hex"])),
            hashes=_hashes_from_fixture(vector["hashes"]),
            recipient_secret_key=bytes.fromhex(str(vector["recipient_secret_hex"])),
        )
        assert result.matched is False, vector["name"]
        assert result.reason == vector["expected_reason"], vector["name"]


def test_hybrid_nonce_swap_breaks_header_binding() -> None:
    corpus = _load("construction-negative.json")
    for vector in corpus["hybrid_header_binding_vectors"]:
        result = ecies_sealed_poe_unwrap(
            envelope=_envelope_from_fixture(vector["envelope"]),
            ciphertext=bytes.fromhex(str(vector["ciphertext_hex"])),
            hashes=_hashes_from_fixture(vector["hashes"]),
            recipient_secret_key=bytes.fromhex(str(vector["recipient_secret_hex"])),
        )
        assert result.matched is False, vector["name"]
        assert result.reason == vector["expected_reason"], vector["name"]


def test_low_order_x25519_half_is_a_defined_xwing_decapsulation() -> None:
    for vector in _load("low-order-points.json")["decapsulation_vectors"]:
        shared = xwing_decapsulate(
            bytes.fromhex(str(vector["sk_seed_hex"])), bytes.fromhex(str(vector["enc_hex"]))
        )
        assert shared.hex() == vector["expected_ss_hex"], vector["name"]


def test_a_low_order_slot_decides_nothing_about_the_other_slots() -> None:
    for vector in _load("low-order-points.json")["envelope_vectors"]:
        result = ecies_sealed_poe_unwrap(
            envelope=_envelope_from_fixture(vector["envelope"]),
            ciphertext=bytes.fromhex(str(vector["ciphertext_hex"])),
            hashes=_hashes_from_fixture(vector["hashes"]),
            recipient_secret_key=bytes.fromhex(str(vector["recipient_secret_hex"])),
        )
        assert result.matched is vector["expected_matched"], vector["name"]
        if result.matched:
            assert result.plaintext is not None, vector["name"]
            assert result.plaintext.hex() == vector["expected_plaintext_hex"], vector["name"]
        else:
            assert result.reason == vector["expected_reason"], vector["name"]


def test_an_invalid_recipient_key_is_refused_at_seal_time() -> None:
    # A small-order X25519 point (either KEM) and an X-Wing key whose ML-KEM
    # half fails the modulus check. The content does not match the hashes
    # either: the key is judged first, and nothing is drawn or derived for it.
    vectors = [
        *_load("low-order-points.json")["recipient_key_vectors"],
        *_load("construction-negative.json")["xwing_invalid_recipient_pk_vectors"],
    ]
    for vector in vectors:
        with pytest.raises(EciesSealedPoeError) as exc:
            ecies_sealed_poe_wrap(
                plaintext=b"never sealed",
                recipient_public_keys=[bytes.fromhex(str(vector["recipient_public_hex"]))],
                hashes={"sha2-256": bytes(32)},
                kem=str(vector.get("kem", "mlkem768x25519")),
            )
        assert exc.value.code == vector["expected_error_code"], vector["name"]
        assert exc.value.index == 0, vector["name"]


def _slots_from_wrap(filename: str, kem: str) -> tuple[bytes, tuple[SealedSlot, ...], bytes]:
    """Load (nonce, slots, hashes_hash) inputs from a committed wrap fixture."""
    wrap = _load(filename)["vector"]
    if kem == "x25519":
        slots = tuple(
            SealedSlot(epk=bytes.fromhex(s["epk_hex"]), wrap=bytes.fromhex(s["wrap_hex"]))
            for s in wrap["expected_slots"]
        )
    else:
        slots = tuple(
            SealedSlot(kem_ct=bytes.fromhex(s["kem_ct_hex"]), wrap=bytes.fromhex(s["wrap_hex"]))
            for s in wrap["expected_slots"]
        )
    hashes_hash = item_hashes_hash(_hashes_from_fixture(wrap["hashes"]))
    return bytes.fromhex(wrap["nonce_hex"]), slots, hashes_hash


def test_transcript_bytes_match_pinned_vectors() -> None:
    # Pins the exact canonicalEncode output of SLOTS_TRANSCRIPT (both KEMs),
    # PASSPHRASE_TRANSCRIPT, and the item-hashes digests, so a canonical-
    # encoding divergence is caught directly, not only via a downstream
    # slots_mac / commitment mismatch.
    corpus = _load("transcript-bytes.json")
    saw_hashes = saw_x25519 = saw_hybrid = saw_passphrase = False
    for vector in corpus["vectors"]:
        name = str(vector["name"])
        if name.startswith("item-hashes-hash"):
            hashes = _hashes_from_fixture(vector["hashes"])
            assert item_hashes_hash(hashes).hex() == vector["expected_hashes_hash_hex"], name
            saw_hashes = True
        elif name.startswith("slots-transcript"):
            kem = str(vector["kem"])
            source = "wrap-n3.json" if kem == "x25519" else "wrap-hybrid-n1.json"
            nonce, slots, hashes_hash = _slots_from_wrap(source, kem)
            assert nonce.hex() == vector["nonce_hex"], name
            assert hashes_hash.hex() == vector["expected_hashes_hash_hex"], name

            transcript = slots_transcript(nonce, slots, kem, hashes_hash)
            assert transcript.hex() == vector["expected_slots_transcript_canonical_hex"], name

            slots_hash = compute_slots_hash(nonce, slots, kem, hashes_hash)
            assert slots_hash.hex() == vector["expected_slots_hash_hex"], name
            saw_x25519 = saw_x25519 or kem == "x25519"
            saw_hybrid = saw_hybrid or kem == "mlkem768x25519"
        else:
            nonce = bytes.fromhex(str(vector["nonce_hex"]))
            salt = bytes.fromhex(str(vector["salt_hex"]))
            params = Argon2idParams(
                m=int(vector["params"]["m"]),
                t=int(vector["params"]["t"]),
                p=int(vector["params"]["p"]),
            )
            hashes_hash = item_hashes_hash(_hashes_from_fixture(vector["hashes"]))
            assert hashes_hash.hex() == vector["expected_hashes_hash_hex"], name

            transcript = passphrase_transcript(nonce, salt, params, hashes_hash)
            assert transcript.hex() == vector["expected_passphrase_transcript_canonical_hex"], name
            pw_hash = compute_pw_hash(nonce, salt, params, hashes_hash)
            assert pw_hash.hex() == vector["expected_pw_hash_hex"], name
            saw_passphrase = True
    assert saw_hashes and saw_x25519 and saw_hybrid and saw_passphrase

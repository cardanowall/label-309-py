from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from typing import Final

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

# X-Wing hybrid KEM (ML-KEM-768 + X25519), per draft-connolly-cfrg-xwing-kem-10
# / IACR ePrint 2024/039. The construction combines a post-quantum KEM
# (ML-KEM-768) with a classical one (X25519): an attacker must break BOTH to
# recover the shared secret, so the hybrid is no weaker than either part.
#
# Byte layout is fixed by the standard and is verified byte-for-byte against the
# upstream interoperability vectors. ML-KEM is always FIRST, X25519 LAST.

# Component lengths (bytes). ML-KEM-768 sizes are fixed by FIPS 203; X25519 by
# RFC 7748; the seed/secret-key length and combiner label by the X-Wing draft.
_SEED_LENGTH: Final[int] = 32
_PUBLIC_KEY_LENGTH: Final[int] = 1216
_ENC_LENGTH: Final[int] = 1120
_SHARED_SECRET_LENGTH: Final[int] = 32

_MLKEM_EK_LENGTH: Final[int] = 1184
_MLKEM_CT_LENGTH: Final[int] = 1088
_X25519_LENGTH: Final[int] = 32

# FIPS 203: an encapsulation key is 768 coefficients of 12 bits each (the
# first 1152 bytes), every one of them below the modulus q, then a 32-byte seed.
_MLKEM_Q: Final[int] = 3329
_MLKEM_COEFFICIENT_BYTES: Final[int] = 1152

# Seed expansion: SHAKE256(seed, 96) splits into ML-KEM keygen coins d||z (the
# first 64 bytes) and the X25519 secret scalar (the last 32 bytes). The X25519
# scalar is stored RAW: X25519 clamps internally at multiply time, so we must
# not pre-clamp here or we would diverge from the standard's vectors.
_EXPANDED_SEED_LENGTH: Final[int] = 96

# The combiner's domain-separation label: ASCII rb"\.//^\". Concatenated LAST
# into the SHA3-256 preimage, it binds the derived secret to the X-Wing
# construction so the same component secrets cannot be replayed in another KEM.
_COMBINER_LABEL: Final[bytes] = bytes.fromhex("5c2e2f2f5e5c")


class XWingLengthError(ValueError):
    """A public key, ciphertext, seed, or eseed had the wrong byte length."""


class MlKemUnavailableError(RuntimeError):
    """The OpenSSL this interpreter's ``cryptography`` is linked against has no
    ML-KEM-768, so nothing of the hybrid KEM ``mlkem768x25519`` can run here.

    It says nothing about a key or a record: the same call succeeds on an
    installation whose OpenSSL has ML-KEM (it arrived in OpenSSL 3.5; the
    wheels that ``cryptography`` publishes include one that has it).
    """

    def __init__(self) -> None:
        super().__init__(
            "ML-KEM-768 is not available: the OpenSSL that the 'cryptography' package is "
            "linked against does not provide it (ML-KEM arrived in OpenSSL 3.5), so the hybrid "
            "KEM mlkem768x25519 cannot be used on this installation"
        )


def _mlkem_private_key(d: bytes, z: bytes) -> MLKEM768PrivateKey:
    try:
        return MLKEM768PrivateKey.from_seed_bytes(d + z)
    except UnsupportedAlgorithm as cause:
        raise MlKemUnavailableError from cause


def _mlkem_encapsulate(encapsulation_key: bytes) -> tuple[bytes, bytes]:
    """ML-KEM-768 encapsulation with fresh randomness: ``(shared_secret, ciphertext)``."""
    try:
        return MLKEM768PublicKey.from_public_bytes(encapsulation_key).encapsulate()
    except UnsupportedAlgorithm as cause:
        raise MlKemUnavailableError from cause


def mlkem768x25519_public_key_is_valid(public_key: bytes) -> bool:
    """Whether a 1216-byte X-Wing public key passes the FIPS 203 modulus check
    (section 7.2): every coefficient of the ML-KEM encapsulation key is below q.

    A key that fails was not produced by key generation. The check is made here,
    over the bytes, so that a refused key is named as one before any library is
    asked to use it.
    """
    if len(public_key) != _PUBLIC_KEY_LENGTH:
        return False
    packed = public_key[:_MLKEM_COEFFICIENT_BYTES]
    for offset in range(0, _MLKEM_COEFFICIENT_BYTES, 3):
        b0, b1, b2 = packed[offset], packed[offset + 1], packed[offset + 2]
        if (b0 | ((b1 & 0x0F) << 8)) >= _MLKEM_Q or ((b1 >> 4) | (b2 << 4)) >= _MLKEM_Q:
            return False
    return True


def _expand_seed(seed: bytes) -> tuple[bytes, bytes, bytes]:
    """Expand the 32-byte root seed into (ml_kem_d, ml_kem_z, x25519_scalar)."""
    expanded = hashlib.shake_256(seed).digest(_EXPANDED_SEED_LENGTH)
    return expanded[0:32], expanded[32:64], expanded[64:96]


def _x25519_public_key(secret_scalar: bytes) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(secret_scalar)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _x25519_ecdh(secret_scalar: bytes, peer_public_key: bytes) -> bytes:
    # Unlike the closed-catalogue x25519_ecdh helper, X-Wing must NOT reject
    # small-order peer points: the combiner mixes ss_X with the PQ secret ss_M,
    # and an all-zero ss_X still yields a defined hybrid secret. PyCA refuses to
    # return an all-zero result, and with both lengths fixed that is the only
    # reason `exchange` raises, so the refusal is mapped back to the value.
    priv = X25519PrivateKey.from_private_bytes(secret_scalar)
    pub = X25519PublicKey.from_public_bytes(peer_public_key)
    try:
        return priv.exchange(pub)
    except ValueError:
        return bytes(_X25519_LENGTH)


# Clamping makes every X25519 scalar a multiple of the cofactor, so any scalar
# sends a small-order point, and only such a point, to zero.
_PROBE_SCALAR: Final[bytes] = b"\x01" * _X25519_LENGTH


def is_low_order_x25519_public_key(public_key: bytes) -> bool:
    """Whether a 32-byte X25519 key is a small-order point no key generation produces."""
    return _x25519_ecdh(_PROBE_SCALAR, public_key) == bytes(_X25519_LENGTH)


def _combine(ss_mlkem: bytes, ss_x25519: bytes, ct_x25519: bytes, pk_x25519: bytes) -> bytes:
    """X-Wing shared-secret combiner: SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)."""
    return hashlib.sha3_256(ss_mlkem + ss_x25519 + ct_x25519 + pk_x25519 + _COMBINER_LABEL).digest()


def xwing_keygen(seed: bytes) -> tuple[bytes, bytes]:
    """Derive an X-Wing keypair from a 32-byte root seed.

    Returns ``(public_key, secret_seed)`` where ``public_key`` is 1216 bytes
    (ML-KEM-768 encapsulation key ‖ X25519 public key) and ``secret_seed`` is
    the 32-byte root seed itself: the X-Wing secret key IS the seed; the secret
    material is re-expanded on demand during decapsulation.
    """
    if len(seed) != _SEED_LENGTH:
        raise XWingLengthError(f"seed must be {_SEED_LENGTH} bytes, got {len(seed)}")

    d, z, x_scalar = _expand_seed(seed)
    ek_mlkem = _mlkem_private_key(d, z).public_key().public_bytes_raw()
    pk_x25519 = _x25519_public_key(x_scalar)

    public_key = ek_mlkem + pk_x25519
    if len(public_key) != _PUBLIC_KEY_LENGTH:
        raise XWingLengthError(
            f"derived public key is {len(public_key)} bytes, expected {_PUBLIC_KEY_LENGTH}"
        )
    return public_key, seed


def xwing_encapsulate_with(
    public_key: bytes,
    x25519_ephemeral_scalar: bytes,
    mlkem_encapsulate: Callable[[bytes], tuple[bytes, bytes]],
) -> tuple[bytes, bytes]:
    """X-Wing encapsulation over the two component steps given.

    ``mlkem_encapsulate`` maps the ML-KEM-768 encapsulation key to
    ``(shared_secret, ciphertext)``. :func:`xwing_encapsulate` passes the
    library's, which draws its own randomness; a test vector passes one that
    takes the randomness the vector fixes. Returns ``(enc, shared_secret)``.
    """
    if len(public_key) != _PUBLIC_KEY_LENGTH:
        raise XWingLengthError(
            f"public key must be {_PUBLIC_KEY_LENGTH} bytes, got {len(public_key)}"
        )
    if len(x25519_ephemeral_scalar) != _X25519_LENGTH:
        raise XWingLengthError(
            f"X25519 ephemeral scalar must be {_X25519_LENGTH} bytes, "
            f"got {len(x25519_ephemeral_scalar)}"
        )
    # Refused here, by name: the library reports a key that fails the modulus
    # check as one of the wrong length.
    if not mlkem768x25519_public_key_is_valid(public_key):
        raise ValueError("public key fails the ML-KEM modulus check")

    pk_x25519 = public_key[_MLKEM_EK_LENGTH:]
    ss_mlkem, ct_mlkem = mlkem_encapsulate(public_key[:_MLKEM_EK_LENGTH])
    ct_x25519 = _x25519_public_key(x25519_ephemeral_scalar)
    ss_x25519 = _x25519_ecdh(x25519_ephemeral_scalar, pk_x25519)

    enc = ct_mlkem + ct_x25519
    if len(enc) != _ENC_LENGTH:
        raise XWingLengthError(f"enc is {len(enc)} bytes, expected {_ENC_LENGTH}")
    return enc, _combine(ss_mlkem, ss_x25519, ct_x25519, pk_x25519)


def xwing_encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate to an X-Wing public key, with fresh randomness.

    Returns ``(enc, shared_secret)``: ``enc`` is 1120 bytes (ML-KEM-768
    ciphertext ‖ X25519 ephemeral public key) and ``shared_secret`` is 32
    bytes. Raises ``ValueError`` for a key that fails the ML-KEM modulus check
    and :class:`MlKemUnavailableError` on an OpenSSL without ML-KEM.
    """
    return xwing_encapsulate_with(
        public_key, secrets.token_bytes(_X25519_LENGTH), _mlkem_encapsulate
    )


def xwing_decapsulate(secret_seed: bytes, enc: bytes) -> bytes:
    """Decapsulate an X-Wing ciphertext, returning the 32-byte shared secret.

    Constant work: ML-KEM-768 implicit rejection means a corrupted ciphertext
    yields a pseudorandom (but deterministic) secret rather than an error, so
    this NEVER raises on bad ciphertext content. It only raises on a structurally
    wrong-length ``secret_seed`` or ``enc`` (caller misuse), and
    :class:`MlKemUnavailableError` on an OpenSSL without ML-KEM.
    """
    if len(secret_seed) != _SEED_LENGTH:
        raise XWingLengthError(f"secret seed must be {_SEED_LENGTH} bytes, got {len(secret_seed)}")
    if len(enc) != _ENC_LENGTH:
        raise XWingLengthError(f"enc must be {_ENC_LENGTH} bytes, got {len(enc)}")

    d, z, x_scalar = _expand_seed(secret_seed)
    pk_x25519 = _x25519_public_key(x_scalar)

    ct_mlkem = enc[:_MLKEM_CT_LENGTH]
    ct_x25519 = enc[_MLKEM_CT_LENGTH:]

    # Both lengths are fixed above, so the library has no input to refuse.
    ss_mlkem = _mlkem_private_key(d, z).decapsulate(ct_mlkem)
    ss_x25519 = _x25519_ecdh(x_scalar, ct_x25519)

    return _combine(ss_mlkem, ss_x25519, ct_x25519, pk_x25519)

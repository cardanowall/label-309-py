"""Sealing with fixed secrets, FOR TEST VECTORS ONLY.

Every public sealing function draws its content key, nonce, KEM randomness and
salt fresh on each call, and offers no way to supply them. The functions here
take them from the caller instead, which is what a reproducible test vector
needs and what nothing else may do: a content key and nonce used for two files
reveal both of them, and a repeated passphrase salt makes equal passphrases
yield equal keys. Do not call these from code that seals real content.

Apart from where the secrets come from, each function is its public twin: the
same checks in the same order and the same bytes for the same secrets. On the
slots path the slots also keep the order of the recipients (the public
functions shuffle them).

The two ``..._prepare_with_rng`` functions are the same thing one level up:
the client's prepare step with every secret drawn from a byte source the caller
supplies. A seal prepared that way is predictable to anyone who knows the
source, so it never belongs in a published record.

Fixing the randomness of an ML-KEM encapsulation (``kem="mlkem768x25519"``)
needs the ``kyber-py`` package, which is not installed with ``cardanowall-sdk``:
the library the SDK runs on encapsulates with its own randomness only. Install
it next to the SDK (``pip install kyber-py``) to produce or check such vectors.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence

from cardanowall._crypto.mlkem768x25519 import XWingLengthError, xwing_encapsulate_with
from cardanowall._crypto.sealed_poe.envelope import (
    CEK_LENGTH,
    KEM_X25519,
    NONCE_LENGTH,
    Argon2idParams,
    PassphraseEnvelope,
    PassphraseSealedPoeOutput,
    SealedEnvelope,
    SealedPoeOutput,
)
from cardanowall._crypto.sealed_poe.passphrase import (
    PASSPHRASE_SALT_MIN_BYTES,
    FixedPassphraseSecrets,
    passphrase_seal_buffered,
    passphrase_seal_stream_with,
)
from cardanowall._crypto.sealed_poe.stream_body import SealedPoeStream
from cardanowall._crypto.sealed_poe.stream_seal import seal_stream_with
from cardanowall._crypto.sealed_poe.wrap import FixedSealSecrets, seal_buffered
from cardanowall.client.publish import SupportedHashAlg, SupportedKem
from cardanowall.client.sealed import (
    PassphraseKdfParams,
    PreparedPassphraseSeal,
    PreparedSeal,
    SealPrepareError,
    _prepare,
    _prepare_passphrase,
)

_ESEED_LENGTH = 64
_MLKEM_MESSAGE_LENGTH = 32
_X25519_EPHEMERAL_SECRET_LENGTH = 32

#: A byte source for the ``..._prepare_with_rng`` functions: called with a byte
#: count, returns exactly that many bytes.
RngFill = Callable[[int], bytes]


def xwing_encapsulate_deterministic(public_key: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """X-Wing encapsulation with the randomness given, for test vectors only.

    ``eseed`` is the 64-byte encapsulation randomness: the ML-KEM message, then
    the X25519 ephemeral scalar. Returns ``(enc, shared_secret)`` as
    ``xwing_encapsulate`` does. Raises ``ImportError`` naming ``kyber-py`` when
    that package is not installed.
    """
    if len(eseed) != _ESEED_LENGTH:
        raise XWingLengthError(f"eseed must be {_ESEED_LENGTH} bytes, got {len(eseed)}")
    try:
        from kyber_py.ml_kem import ML_KEM_768
    except ImportError as cause:
        raise ImportError(
            "cardanowall.testing needs the 'kyber-py' package to fix the randomness of an "
            "ML-KEM-768 encapsulation; it is not installed with cardanowall-sdk "
            "(pip install kyber-py)"
        ) from cause
    message = eseed[:_MLKEM_MESSAGE_LENGTH]

    def encapsulate(encapsulation_key: bytes) -> tuple[bytes, bytes]:
        shared_secret, ciphertext = ML_KEM_768._encaps_internal(encapsulation_key, message)
        return bytes(shared_secret), bytes(ciphertext)

    return xwing_encapsulate_with(public_key, eseed[_MLKEM_MESSAGE_LENGTH:], encapsulate)


def _fixed(cek: bytes, nonce: bytes, ephemeral_secrets: Sequence[bytes]) -> FixedSealSecrets:
    return FixedSealSecrets(
        cek=cek,
        nonce=nonce,
        ephemeral_secrets=ephemeral_secrets,
        xwing_encapsulate=xwing_encapsulate_deterministic,
    )


def ecies_sealed_poe_wrap_deterministic(
    *,
    plaintext: bytes,
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
    cek: bytes,
    nonce: bytes,
    ephemeral_secrets: Sequence[bytes],
) -> SealedPoeOutput:
    """``ecies_sealed_poe_wrap`` with the content key, nonce and KEM randomness
    given. For test vectors only: a repeated content key and nonce reveal both
    files.

    ``ephemeral_secrets`` holds one per recipient, in recipient order: a 32-byte
    X25519 ephemeral scalar under ``x25519``, the 64 bytes of X-Wing
    encapsulation randomness under ``mlkem768x25519``.
    """
    return seal_buffered(
        plaintext=plaintext,
        recipient_public_keys=recipient_public_keys,
        hashes=hashes,
        kem=kem,
        fixed=_fixed(cek, nonce, ephemeral_secrets),
    )


def ecies_sealed_poe_seal_stream_deterministic(
    *,
    plaintext: Iterable[bytes],
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
    cek: bytes,
    nonce: bytes,
    ephemeral_secrets: Sequence[bytes],
) -> tuple[SealedEnvelope, SealedPoeStream]:
    """``ecies_sealed_poe_seal_stream`` with the content key, nonce and KEM
    randomness given. For test vectors only: a repeated content key and nonce
    reveal both files."""
    return seal_stream_with(
        plaintext=plaintext,
        recipient_public_keys=recipient_public_keys,
        hashes=hashes,
        kem=kem,
        fixed=_fixed(cek, nonce, ephemeral_secrets),
    )


def passphrase_sealed_poe_seal_deterministic(
    *,
    plaintext: bytes,
    passphrase: str,
    hashes: Mapping[str, bytes],
    salt: bytes,
    nonce: bytes,
    params: Argon2idParams | None = None,
) -> PassphraseSealedPoeOutput:
    """``passphrase_sealed_poe_seal`` with the salt and nonce given. For test
    vectors only: a repeated salt makes equal passphrases yield equal keys."""
    return passphrase_seal_buffered(
        plaintext=plaintext,
        passphrase=passphrase,
        hashes=hashes,
        params=params,
        fixed=FixedPassphraseSecrets(salt=salt, nonce=nonce),
    )


def passphrase_sealed_poe_seal_stream_deterministic(
    *,
    plaintext: Iterable[bytes],
    passphrase: str,
    hashes: Mapping[str, bytes],
    salt: bytes,
    nonce: bytes,
    params: Argon2idParams | None = None,
) -> tuple[PassphraseEnvelope, SealedPoeStream]:
    """``passphrase_sealed_poe_seal_stream`` with the salt and nonce given. For
    test vectors only: a repeated salt makes equal passphrases yield equal
    keys."""
    return passphrase_seal_stream_with(
        plaintext=plaintext,
        passphrase=passphrase,
        hashes=hashes,
        params=params,
        fixed=FixedPassphraseSecrets(salt=salt, nonce=nonce),
    )


def seal_prepare_with_rng(
    *,
    items: Sequence[bytes | str],
    recipients: Sequence[bytes],
    kem: SupportedKem = "mlkem768x25519",
    hash_algs: Sequence[SupportedHashAlg] = (),
    rng: RngFill,
) -> PreparedSeal:
    """``cardanowall.client.seal_prepare`` with every secret drawn from ``rng``.
    For test vectors only: whoever knows ``rng`` knows every content key, so a
    seal prepared here never belongs in a published record.

    The draws, per item and in this order, are the same in every SDK: the
    content key (32 bytes), the envelope nonce (24), one KEM secret per
    recipient in recipient order (a 32-byte X25519 ephemeral scalar, or 64
    bytes of X-Wing encapsulation randomness), then the index draws of the slot
    shuffle (4 bytes each, little-endian, redrawn until unbiased).

    ``rng(count)`` must return exactly ``count`` bytes. Raises the
    :class:`~cardanowall.client.SealPrepareError` cases of ``seal_prepare``,
    and ``ImportError`` naming ``kyber-py`` under ``kem="mlkem768x25519"``
    when that package is not installed.
    """

    def seal_item(
        content: bytes,
        recipient_keys: Sequence[bytes],
        hashes: Mapping[str, bytes],
        kem: SupportedKem,
    ) -> SealedPoeOutput:
        cek = _draw(rng, CEK_LENGTH)
        nonce = _draw(rng, NONCE_LENGTH)
        secret_length = _X25519_EPHEMERAL_SECRET_LENGTH if kem == KEM_X25519 else _ESEED_LENGTH
        slot_secrets = [_draw(rng, secret_length) for _ in recipient_keys]
        # The public seal shuffles the slots after wrapping them. A slot depends
        # only on its own recipient and secret, so ordering both lists by the
        # same permutation first gives the same envelope, and keeps the draws
        # in the order above.
        order = _shuffled_order(len(recipient_keys), rng)
        return ecies_sealed_poe_wrap_deterministic(
            plaintext=content,
            recipient_public_keys=[recipient_keys[i] for i in order],
            hashes=hashes,
            kem=kem,
            cek=cek,
            nonce=nonce,
            ephemeral_secrets=[slot_secrets[i] for i in order],
        )

    return _prepare(
        items=items, recipients=recipients, kem=kem, hash_algs=hash_algs, seal_item=seal_item
    )


def passphrase_seal_prepare_with_rng(
    *,
    items: Sequence[bytes | str],
    passphrase: str,
    hash_algs: Sequence[SupportedHashAlg] = (),
    params: PassphraseKdfParams | None = None,
    rng: RngFill,
) -> PreparedPassphraseSeal:
    """``cardanowall.client.passphrase_seal_prepare`` with every salt and nonce
    drawn from ``rng``, per item the salt (16 bytes) before the nonce (24). For
    test vectors only: a predictable salt makes equal passphrases yield equal
    keys, so a seal prepared here never belongs in a published record.

    Raises the :class:`~cardanowall.client.SealPrepareError` cases of
    ``passphrase_seal_prepare``.
    """

    def seal_item(
        content: bytes, passphrase: str, hashes: Mapping[str, bytes], params: Argon2idParams
    ) -> PassphraseSealedPoeOutput:
        salt = _draw(rng, PASSPHRASE_SALT_MIN_BYTES)
        nonce = _draw(rng, NONCE_LENGTH)
        return passphrase_sealed_poe_seal_deterministic(
            plaintext=content,
            passphrase=passphrase,
            hashes=hashes,
            params=params,
            salt=salt,
            nonce=nonce,
        )

    return _prepare_passphrase(
        items=items, passphrase=passphrase, hash_algs=hash_algs, params=params, seal_item=seal_item
    )


def _draw(rng: RngFill, count: int) -> bytes:
    out = bytes(rng(count))
    if len(out) != count:
        raise SealPrepareError(
            SealPrepareError.CRYPTO_FAILURE,
            f"rng returned {len(out)} byte(s), expected {count}",
        )
    return out


def _uniform_index_below(rng: RngFill, modulus: int) -> int:
    """An unbiased index in ``[0, modulus)``. A plain ``draw % modulus`` leans
    toward low residues whenever the modulus does not divide 2^32, so a 4-byte
    little-endian draw at or above the largest multiple of the modulus is
    discarded and drawn again."""
    ceiling = (1 << 32) - ((1 << 32) % modulus)
    while True:
        draw = int.from_bytes(_draw(rng, 4), "little")
        if draw < ceiling:
            return draw % modulus


def _shuffled_order(count: int, rng: RngFill) -> list[int]:
    """The Fisher-Yates permutation of ``count`` slots, from index draws of
    ``rng``. Fewer than two slots draw nothing."""
    order = list(range(count))
    for i in range(count - 1, 0, -1):
        j = _uniform_index_below(rng, i + 1)
        order[i], order[j] = order[j], order[i]
    return order


__all__ = [
    "RngFill",
    "ecies_sealed_poe_seal_stream_deterministic",
    "ecies_sealed_poe_wrap_deterministic",
    "passphrase_seal_prepare_with_rng",
    "passphrase_sealed_poe_seal_deterministic",
    "passphrase_sealed_poe_seal_stream_deterministic",
    "seal_prepare_with_rng",
    "xwing_encapsulate_deterministic",
]

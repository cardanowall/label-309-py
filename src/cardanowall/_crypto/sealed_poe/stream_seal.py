"""Streaming seal and open on the slots path: a payload of any size is sealed
or opened without ever holding the whole plaintext or ciphertext.

The output is byte-identical to the buffered pair for the same content key and
nonce: the envelope is produced up front (it depends only on the content key,
the nonce, the recipients and the hashes, never on the plaintext), then the
body is cut into CHUNK_SIZE blocks and driven through the same per-chunk AEAD.

What a stream promises, in both directions, is stated in ``stream_body.py``.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence

from .envelope import SealedEnvelope
from .errors import UNWRAP_REASON_WRONG_RECIPIENT_KEY, SealedStreamError
from .stream_body import SealedPoeStream, open_body, seal_body
from .transcript import slots_payload_key
from .unwrap import RecipientKeyBundle, prepare_open, scan_keys
from .wrap import FixedSealSecrets, plan_seal, wrap_content_key


def seal_stream_with(
    *,
    plaintext: Iterable[bytes],
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
    fixed: FixedSealSecrets | None = None,
) -> tuple[SealedEnvelope, SealedPoeStream]:
    """The streaming seal behind :func:`ecies_sealed_poe_seal_stream` and its
    vector twin."""
    built = wrap_content_key(
        plan_seal(recipient_public_keys=recipient_public_keys, hashes=hashes, kem=kem, fixed=fixed)
    )

    def body(source: Iterator[bytes]) -> Iterator[bytes]:
        return seal_body(built.payload_key, source, hashes)

    return built.envelope, SealedPoeStream(plaintext, body)


def ecies_sealed_poe_seal_stream(
    *,
    plaintext: Iterable[bytes],
    recipient_public_keys: Sequence[bytes],
    hashes: Mapping[str, bytes],
    kem: str,
) -> tuple[SealedEnvelope, SealedPoeStream]:
    """Seal an item while streaming its body.

    Returns ``(envelope, ciphertext)``. The envelope (slots and ``slots_mac``)
    is built at once, from fresh randomness; the ``ciphertext`` stream seals
    the body as it is consumed, one CHUNK_SIZE block at a time.

    Typed input errors are raised by this call, in the order
    :func:`ecies_sealed_poe_wrap` gives them. A plaintext that does not match
    ``hashes`` fails the ``ciphertext`` iteration with
    ``EciesSealedPoeError(CONTENT_HASH_MISMATCH)`` in place of its last chunk,
    so the ciphertext is publishable only once the stream has been consumed to
    its end without an error. ``ciphertext.close()`` closes ``plaintext``,
    whether or not a chunk was ever asked for.
    """
    return seal_stream_with(
        plaintext=plaintext, recipient_public_keys=recipient_public_keys, hashes=hashes, kem=kem
    )


def ecies_sealed_poe_unwrap_stream(
    *,
    envelope: SealedEnvelope,
    ciphertext: Iterable[bytes],
    hashes: Mapping[str, bytes],
    recipient_secret_key: bytes | None = None,
    recipient_secret_keys: Sequence[bytes] | None = None,
    recipient_key_bundle: RecipientKeyBundle | None = None,
) -> SealedPoeStream:
    """Open a sealed item while streaming its body; returns the plaintext
    stream.

    There is no separate outcome to check: the iteration either reaches its
    end, which confirms the whole item, or raises. Every chunk is TENTATIVE
    until then: write the chunks to a private temporary file and rename it into
    place only after the iteration finished without an error, and delete it
    otherwise. Nothing read before the end has been confirmed to be the content
    the record names.

    A mistake in the call or in the envelope (an unsupported identifier, a
    malformed slot, a key of the wrong length, a ``hashes`` map that cannot
    stand) raises its typed :class:`EciesSealedPoeError` from this call, in the
    order :func:`ecies_sealed_poe_unwrap` gives them, before anything is read.
    Everything that depends on the keys or on the ciphertext is raised by the
    iteration as a :class:`SealedStreamError`: ``WRONG_RECIPIENT_KEY`` or
    ``TAMPERED_HEADER`` when no slot opens, before the ciphertext is read,
    ``TAMPERED_CIPHERTEXT`` for a body that is altered, cut or extended, and
    ``CONTENT_HASH_MISMATCH`` when the plaintext is not the one ``hashes``
    names. An error of the ``ciphertext`` source itself passes through as it
    is. ``close()`` on the stream, like every one of these endings, closes
    ``ciphertext``, whether or not a chunk was ever asked for.
    """
    prepared = prepare_open(
        envelope=envelope,
        hashes=hashes,
        recipient_secret_key=recipient_secret_key,
        recipient_secret_keys=recipient_secret_keys,
        recipient_key_bundle=recipient_key_bundle,
    )

    def body(source: Iterator[bytes]) -> Iterator[bytes]:
        scan = scan_keys(
            envelope,
            prepared,
            count_per_key=False,
            _slots_attempted_out=None,
            _privs_attempted_out=None,
        )
        if scan.cek is None or scan.reason is not None:
            reason = scan.reason or UNWRAP_REASON_WRONG_RECIPIENT_KEY
            raise SealedStreamError(
                reason,
                "no slot opens under the supplied keys"
                if reason == UNWRAP_REASON_WRONG_RECIPIENT_KEY
                else "a slot opens, but the envelope header does not hold together",
            )
        yield from open_body(slots_payload_key(scan.cek, envelope.nonce), source, hashes)

    return SealedPoeStream(ciphertext, body)

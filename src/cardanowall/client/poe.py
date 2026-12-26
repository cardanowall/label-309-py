"""Wraps the mutating ``/poe/*`` REST surface (suffixes appended to the
configured versioned ``base_url``):

- POST ``/poe/quote`` — lock a USD price for an upcoming publish
- POST ``/poe/uploads`` — multipart binary upload to a backend
- POST ``/poe/publish`` — single finalised record (JSON)
- POST ``/poe/publish-batch`` — 1..50 finalised records (JSON)

Plus high-level helpers that compose the above into common flows:

- :py:meth:`PoeNamespace.upload_resumable` — one file of any size
- :py:meth:`PoeNamespace.publish_content` — hash-only
- :py:meth:`PoeNamespace.publish_prehashed` — caller already holds digest
- :py:meth:`PoeNamespace.publish_merkle` — internal quote + uploads +
  publish, Merkle root
- the two-phase sealed flow — :func:`cardanowall.client.sealed.seal_prepare`
  (pure, offline) feeding :py:meth:`PoeNamespace.quote_prepared_seal` /
  :py:meth:`PoeNamespace.submit_sealed`, with
  :py:meth:`PoeNamespace.publish_sealed` as the one-shot wrapper, and the same
  three for a passphrase seal

What is repeated and what is not. The four raw calls above are each sent once:
a quote, a publish and a raw upload spend or reserve something on the gateway,
so sending one again is the caller's decision. The helpers repeat the upload
requests they make themselves (a single-file upload, a chunk, a session status
read, a completion, an attempt poll) when they fail for a passing reason,
because the gateway stores the same bytes once however often they arrive.

``Idempotency-Key``. The SDK never invents one. Where a method takes
``idempotency_key`` it forwards the caller's value on the one request that
spends; the helpers that quote for themselves take none.

Reads live under :class:`cardanowall.client.records.RecordsNamespace`;
verification runs locally via :mod:`cardanowall.verifier`.

All methods are coroutines (async). Use ``asyncio.run(...)`` for sync use.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal, cast

from . import poe_events, poe_wire, resumable_upload, sealed
from . import publish as publish_helpers
from .publish import PublishMerkleResponse, Signer, SupportedHashAlg, SupportedKem
from .resumable_source import ResumableSourceInput
from .resumable_upload import Cancel, OnProgress, OnSessionCreated
from .sealed import (
    OnUploaded,
    OnUploadSession,
    PassphraseKdfParams,
    PreparedPassphraseSeal,
    PreparedSeal,
    SealedSubmission,
    SealedUploadSession,
    SubmitSealedError,
    UploadReceipt,
)
from .transport import ResolvedConfig
from .types import (
    PoeStatusSnapshot,
    PublishBatchResponse,
    PublishResponse,
    QuoteResponse,
    StorageTarget,
    UploadResumableResult,
    UploadsResponse,
)


class PoeNamespace:
    """Low-level mutating PoE surface plus high-level publish helpers.

    Async-canonical: every method is a coroutine. Wrap in ``asyncio.run(...)``
    for synchronous use.
    """

    def __init__(self, config: ResolvedConfig) -> None:
        self._config = config

    async def quote(
        self,
        *,
        record_bytes: int,
        recipient_count: int,
        file_sizes: Sequence[int],
    ) -> QuoteResponse:
        """Request an opaque price lock for an upcoming /publish call. The
        gateway prices the described publish from the supplied byte counts,
        records the lock, and returns a sealed price token: ``quote_id``, the
        total ``amount`` in ``currency``, and an ``expires_at``. The gateway's
        pricing internals are deliberately NOT part of the response.

        ``file_sizes`` holds the size in bytes of each file the publish stores
        (empty for a hash-only record). Storage is charged per file, and a
        gateway can store small files free of charge, so several files need
        their own sizes for an exact price.

        ``amount`` is a decimal string; promote it to ``int`` at the
        application boundary if you need exact arithmetic.

        Pass the returned ``quote_id`` to ``publish()`` or the high-level
        ``publish_content`` / ``publish_prehashed`` helpers. The internally
        quoting helpers (``publish_merkle``, ``submit_sealed``,
        ``publish_sealed``) take no quote id — they price their exact shape
        themselves.
        """
        return await poe_wire.request_quote(
            self._config,
            poe_wire.QuoteInput(
                record_bytes=record_bytes,
                recipient_count=recipient_count,
                file_sizes=file_sizes,
            ),
        )

    async def uploads(
        self,
        *,
        target: StorageTarget,
        data: Sequence[bytes],
        idempotency_key: str | None = None,
    ) -> UploadsResponse:
        """Upload 1..32 binary files to a storage backend in one request.
        Returns one entry per file, of three kinds:

        - stored (``ok: true``) — carries the ``ar://`` URI and content hash;
        - refused (``ok: false``) — carries an error code and detail, so the
          caller can send just those files again;
        - accepted (``accepted: true``) — the same bytes are already being
          stored; ``GET /poe/uploads/attempts/{attempt_id}`` tells how it
          ended.

        The entries are returned exactly as the gateway gave them, and the
        request is sent once. To upload one file and get its URI whatever the
        gateway answers first, use :py:meth:`upload_resumable`, which follows
        an accepted upload to its end, repeats a passing failure and raises a
        refused file as :class:`PartialUploadError`.

        Billing: an upload is not free. Storage is charged when the bytes are
        stored; the publish that references them charges the rest. The same
        bytes are stored and charged once per account.

        On HTTP-level failure (auth, rate limit, malformed request) this
        raises a typed :class:`Label309HttpError` subclass; an answer that is
        not a list of such entries raises :class:`MalformedResponseError`.
        """
        return await poe_wire.post_uploads(
            self._config, target=target, data=data, idempotency_key=idempotency_key
        )

    async def upload_resumable(
        self,
        *,
        source: ResumableSourceInput,
        target: StorageTarget | None = None,
        threshold: int | None = None,
        chunk_bytes: int | None = None,
        parallelism: int | None = None,
        max_retries: int | None = None,
        idempotency_key: str | None = None,
        content_type: str | None = None,
        session_id: str | None = None,
        expected_sha256: str | None = None,
        cancel: Cancel | None = None,
        on_progress: OnProgress | None = None,
        on_session_created: OnSessionCreated | None = None,
    ) -> UploadResumableResult:
        """Upload one file, in one request or as a chunked session depending on
        its size.

        A file at or below ``threshold`` (~48 MiB by default) is sent in one
        multipart request; a larger one is uploaded as a content-addressed
        resumable session (create → PUT chunks in parallel → complete). Both
        end in one ``ar://`` URI, and both follow an upload the gateway is
        still storing to its end. ``source`` may be ``bytes``, a filesystem
        path, an open binary file, or a ``ResumableSource``.

        ``max_retries`` (4 by default) is how often a request that failed for a
        passing reason (a network error, a timeout, HTTP 408/429/5xx, a storage
        backend that is momentarily unavailable) is sent again. It applies to
        each chunk PUT, the session status read, the completion, the attempt
        poll and the single-request upload alike; creating a session is never
        repeated. The waits are 250 ms, 500 ms, 1 s and 2 s, never shorter than
        a ``Retry-After`` the gateway sent.

        ``idempotency_key`` is sent as ``Idempotency-Key`` on the request that
        makes the gateway store the bytes: the single-request upload, or the
        session completion. The helper never invents one. Like every
        idempotency key the client takes, it may contain visible ASCII
        characters only; any other value is a ``ValueError`` before anything
        is sent.

        Resume an interrupted upload by passing the ``session_id`` an earlier
        call left behind (:func:`session_left_by`): the helper adopts the
        server's status and sends only the missing chunks, WITHOUT hashing the
        local source again. A source of another size than the session was
        created for is refused before anything is sent.

        A caller that knows the SHA-256 of the source passes it as
        ``expected_sha256`` (hex). A new upload compares it with the bytes it
        is about to send, a resume with the digest the session was created
        for: a source that changed since the caller hashed it, or a session of
        other content of the same size, is refused before anything is sent
        (``SOURCE_MISMATCH``) instead of being stored and charged.

        When an upload fails, the session stays on the gateway whenever it can
        still be finished (retries used up, the source could not be read, a
        callback raised) and the :class:`ResumableUploadError`, code
        ``INTERRUPTED``, names it. It is deleted only when it can serve no
        later call: the caller cancelled, or the gateway said that the session
        itself is over (it expired, it is unknown, or its bytes did not match
        the digest it was created for), in which case the typed
        :class:`Label309HttpError` is raised as it is.

        A request the gateway refuses for another reason (the key, its scope,
        the balance, a reused idempotency key) is no verdict on the session. It
        is raised at once as the typed error and the session stays:
        :func:`session_left_by` names it for either kind of error. Put the
        request right, then call again with that session id and nothing is
        uploaded twice, or hand it to :py:meth:`abandon_upload_session` when
        the upload will not be continued.

        Cancellation: a cooperative ``cancel`` callable is checked at every phase,
        and a cancelled task (``asyncio.CancelledError``) is honoured too.
        ``on_session_created(session_id)`` fires the instant the session is
        created (before any chunk PUT) so a caller can persist it for crash-resume;
        an awaitable it returns is awaited first;
        ``on_progress(UploadProgress)`` fires after each stored chunk. A callback
        that raises stops the upload and leaves the session in place.

        A file the gateway refuses on the single-request path raises
        :class:`PartialUploadError`.
        """
        return await resumable_upload.upload_resumable(
            self._config,
            source=source,
            target=target,
            threshold=threshold,
            chunk_bytes=chunk_bytes,
            parallelism=parallelism,
            max_retries=max_retries,
            idempotency_key=idempotency_key,
            content_type=content_type,
            session_id=session_id,
            expected_sha256=expected_sha256,
            cancel=cancel,
            on_progress=on_progress,
            on_session_created=on_session_created,
        )

    async def abandon_upload_session(self, session_id: str) -> None:
        """Discard an in-progress resumable upload session.

        ``DELETE /poe/uploads/sessions/{session_id}``. Idempotent — a session the
        gateway has already reclaimed (404/410) is treated as success — so a
        caller can safely abandon a session it is unsure still exists (e.g. after
        a crash, before re-trying).
        """
        await resumable_upload.abandon_session(self._config, session_id)

    async def wait(
        self,
        poe_id: str,
        *,
        target: Literal["submitted", "confirmed"] = "confirmed",
        timeout: float = poe_events.DEFAULT_WAIT_TIMEOUT_SECONDS,
    ) -> PoeStatusSnapshot:
        """Wait for a published record to reach a lifecycle target by
        streaming ``GET /poe/events/{poe_id}`` (server-sent events).

        ``poe_id`` is the ``poe_<crockford>`` id returned by ``publish()``.
        ``target="submitted"`` resolves once the transaction left the gateway
        for the chain (status ``confirming``, or ``confirmed`` directly);
        ``target="confirmed"`` resolves only on ``confirmed``. Either way the
        final normalised :class:`~cardanowall.client.types.PoeStatusSnapshot`
        is returned.

        The stream reconnects transparently on network drops and after 90
        seconds without a byte from the gateway (resuming from the last seen
        frame id, so no status change is lost), and waits out the gateway's
        concurrent-stream cap (429). A failure that reconnecting cannot fix (a
        configuration or certificate error) is raised at once. A terminal
        publish failure raises
        :class:`~cardanowall.client.poe_failed_error.PoeFailedError` carrying
        the failure snapshot.

        ``timeout`` is the deadline of the whole wait in seconds, 30 minutes
        when omitted. When it elapses first,
        :class:`~cardanowall.client.poe_wait_timeout_error.PoeWaitTimeoutError`
        is raised carrying the last snapshot seen.
        """
        return await poe_events.wait_for_poe(self._config, poe_id, target=target, timeout=timeout)

    async def publish(
        self,
        *,
        record: bytes | str,
        quote_id: str,
        idempotency_key: str | None = None,
    ) -> PublishResponse:
        """Submit a single finalised canonical-CBOR record to Cardano.

        ``record`` is either raw bytes or a lowercase hex string; the SDK
        hex-encodes ``bytes`` for the wire. A signature travels inside the
        record (its ``sigs`` member), so there is nothing else to send.

        ``quote_id`` is the UUID returned by a prior ``quote()`` call. The
        server consumes it atomically with the poe_record insert; expired or
        already-consumed quotes raise ``QuoteExpiredError`` /
        ``QuoteAlreadyConsumedError``.

        Returns 202 (``dedup_hit=False``) on freshly enqueued records, or
        200 (``dedup_hit=True``) when the same record bytes were previously
        submitted by this account. When the gateway reports the record as
        failed for good, :class:`PoeFailedError` is raised rather than a
        response that would pass for a publish.

        The request is sent once; the SDK never repeats a publish.
        """
        return await poe_wire.submit_record(
            self._config, record=record, quote_id=quote_id, idempotency_key=idempotency_key
        )

    async def publish_batch(
        self,
        *,
        records: Sequence[Mapping[str, Any]],
        idempotency_key: str | None = None,
    ) -> PublishBatchResponse:
        """Submit 1..50 finalised records as independent Cardano transactions.

        Each entry of ``records`` is a mapping with shape
        ``{"record": bytes | str, "quote_id": str}``. Each entry carries its
        own ``quote_id`` — call ``quote()`` per record ahead of time.
        Per-record outcomes, failed ones included, land in ``results[]``
        without rolling back the batch.
        """
        return await poe_wire.submit_record_batch(
            self._config, records=records, idempotency_key=idempotency_key
        )

    async def publish_content(
        self,
        *,
        content: bytes | str,
        quote_id: str,
        signer: Signer | None = None,
        hash_alg: SupportedHashAlg | None = None,
        hash_algs: Sequence[SupportedHashAlg] = (),
        uris: Sequence[str] | None = None,
        supersedes: str | None = None,
        idempotency_key: str | None = None,
    ) -> PublishResponse:
        """High-level hash-only publish: hash the supplied content, build a
        single-item Label 309 record, optionally sign with the caller-supplied
        signer, and submit. No Arweave, no /uploads — anchors the digest only.

        ``hash_alg`` plus ``hash_algs`` co-hash the content under the union of
        the named algorithms (default sha2-256). ``uris`` are optional
        ``{ar://, ipfs://}`` retrieval pointers; ``supersedes`` links this
        record to the transaction it replaces.
        """
        return await publish_helpers.publish_content(
            self._config,
            content=content,
            quote_id=quote_id,
            signer=signer,
            hash_alg=hash_alg,
            hash_algs=hash_algs,
            uris=uris,
            supersedes=supersedes,
            idempotency_key=idempotency_key,
        )

    async def publish_prehashed(
        self,
        *,
        hashes: dict[SupportedHashAlg, str],
        quote_id: str,
        signer: Signer | None = None,
        uris: Sequence[str] | None = None,
        supersedes: str | None = None,
        idempotency_key: str | None = None,
    ) -> PublishResponse:
        """Hash-already-computed PoE — anchor a precomputed content digest
        (hex-encoded) with optional path-1 signature. No Arweave, no
        /uploads, no client-side hashing. ``uris`` are optional
        ``{ar://, ipfs://}`` retrieval pointers; ``supersedes`` links this
        record to the transaction it replaces.
        """
        return await publish_helpers.publish_prehashed(
            self._config,
            hashes=hashes,
            quote_id=quote_id,
            signer=signer,
            uris=uris,
            supersedes=supersedes,
            idempotency_key=idempotency_key,
        )

    async def quote_prepared_seal(
        self,
        *,
        prepared: PreparedSeal,
        signer: Signer | None = None,
        supersedes: str | None = None,
    ) -> QuoteResponse:
        """Price a prepared seal without uploading anything — the preview UIs
        show before the user commits to storage.

        ``prepared`` comes from :func:`cardanowall.client.sealed.seal_prepare`.
        ``signer`` and ``supersedes`` affect the price only through their
        presence (a signed or superseding record is larger); the signer is
        not invoked. The returned quote may later be passed to
        :py:meth:`submit_sealed` via its ``quote`` argument: a still-fresh
        preview is consumed as the price lock, a stale one is replaced by a
        new quote, and the previewed amount is the most that will be spent
        unless ``max_usd_micros`` says otherwise.
        """
        return await sealed.quote_prepared_seal(
            self._config, prepared=prepared, signer=signer, supersedes=supersedes
        )

    async def submit_sealed(
        self,
        *,
        prepared: PreparedSeal,
        signer: Signer | None = None,
        max_usd_micros: int | None = None,
        quote: QuoteResponse | None = None,
        supersedes: str | None = None,
        chunk_bytes: int | None = None,
        uploaded: Sequence[UploadReceipt] = (),
        upload_session: SealedUploadSession | None = None,
        record_bytes: bytes | bytearray | memoryview | None = None,
        on_uploaded: OnUploaded | None = None,
        on_upload_session: OnUploadSession | None = None,
    ) -> SealedSubmission:
        """Phase 2 of the sealed flow: submit a prepared seal — quote →
        price-cap check → per-item ciphertext upload (skipping items covered
        by validated ``uploaded`` receipts, continuing the ``upload_session``
        an earlier call left unfinished) → quote refresh if an upload outlived
        the price lock → price-cap check against what was charged → encode
        (optionally sign), or take the ``record_bytes`` an earlier call had
        assembled → publish.

        ``max_usd_micros`` caps what the submit spends. It is checked against
        the quote before anything is stored, and before each further upload and
        the publish against what storage was charged plus what the publish will
        charge.

        ``quote`` is a preview from :py:meth:`quote_prepared_seal`. Unless
        ``max_usd_micros`` is given, its amount is also the most the submit
        will spend: when the preview has expired and the new price is higher,
        :class:`MaxUsdExceededError` is raised and nothing is uploaded or
        published.

        ``on_uploaded(receipt)`` is called for each ciphertext this call
        stores, right after its upload is final and before the next upload or
        the publish starts, in item order; not for receipts passed in through
        ``uploaded``. It may return an awaitable, which is awaited. Persist the
        receipt there and neither a killed process nor a cancelled task loses
        a paid upload. If it raises, nothing more is uploaded or published,
        and the error carries every receipt so far, that one included.
        ``on_upload_session(session)`` does the same for the session of an
        upload that travels in chunks, before the first chunk is sent, so that
        a long one goes on from the chunks already stored.

        Raises :class:`cardanowall.client.sealed.SubmitSealedError`, which
        holds what already exists: the prepared seal, the receipts of the
        finished uploads, an unfinished upload session and, once assembled,
        the record bytes. The retry is the same call with those added::

            submit = functools.partial(
                client.poe.submit_sealed, prepared=prepared, signer=signer, max_usd_micros=cap
            )
            try:
                submission = await submit()
            except SubmitSealedError as error:
                submission = await submit(
                    uploaded=error.uploads,
                    upload_session=error.upload_session,
                    record_bytes=error.record_bytes,
                )

        Nothing is sealed or stored a second time, and with ``record_bytes``
        exactly those bytes are published: nothing is assembled or signed
        again, so a publish that got through with only its answer lost is
        recognised by the gateway and not paid for twice. Every item then
        needs its receipt in ``uploaded``. Without ``record_bytes`` the retry
        must run with the same ``signer``, ``supersedes`` and price cap as the
        first call. No ``Idempotency-Key`` is involved; storage is addressed
        by the content's hash and the gateway deduplicates the publish on the
        record bytes.

        A cancelled task raises ``asyncio.CancelledError`` as it is; what
        ``on_uploaded`` was given is then all there is to continue from.
        """
        return await sealed.submit_sealed(
            self._config,
            prepared=prepared,
            signer=signer,
            max_usd_micros=max_usd_micros,
            quote=quote,
            supersedes=supersedes,
            chunk_bytes=chunk_bytes,
            uploaded=uploaded,
            upload_session=upload_session,
            record_bytes=record_bytes,
            on_uploaded=on_uploaded,
            on_upload_session=on_upload_session,
        )

    async def publish_sealed(
        self,
        *,
        items: Sequence[bytes | str],
        recipients: Sequence[bytes],
        hash_algs: Sequence[SupportedHashAlg] = (),
        kem: SupportedKem = "mlkem768x25519",
        signer: Signer | None = None,
        max_usd_micros: int | None = None,
        supersedes: str | None = None,
        chunk_bytes: int | None = None,
        retry: SubmitSealedError | None = None,
    ) -> SealedSubmission:
        """One-shot sealed publish: seal every item to the recipient public
        keys (age-style sealed envelope), then quote internally, upload each
        ciphertext to Arweave, build the multi-item Label 309 record with the
        resulting ``ar://`` URIs, sign (optional), and submit via /publish.

        On failure the :class:`cardanowall.client.sealed.SubmitSealedError`
        holds the prepared seal and everything already stored, and the retry
        is this same call with that error added::

            publish = functools.partial(
                client.poe.publish_sealed, items=items, recipients=recipients, signer=signer
            )
            try:
                submission = await publish()
            except SubmitSealedError as error:
                submission = await publish(retry=error)

        With ``retry`` the call does not seal again, skips the uploads that
        finished, continues the one that was cut short, and publishes the
        record as it was assembled if it got that far. Every other argument
        must be what it was. Calling this method again without ``retry`` would
        seal afresh and store a second ciphertext.

        A cancelled task raises ``asyncio.CancelledError`` as it is, and the
        seal made inside this call and the receipts of what it stored are gone
        with it. A caller that may cancel (a timeout around the call, a task
        group that stops its tasks) uses the two phases instead:
        :func:`cardanowall.client.sealed.seal_prepare`, then
        :py:meth:`submit_sealed` with ``on_uploaded``.

        ``kem`` selects the key-encapsulation mechanism and defaults to
        ``'mlkem768x25519'`` — the post-quantum-safe X-Wing hybrid (ML-KEM-768
        + X25519). Pass ``'x25519'`` for the classical, higher-capacity path.
        The recipient public-key length MUST match the chosen KEM (32 bytes
        for ``'x25519'``, 1216 bytes for ``'mlkem768x25519'``); one KEM covers
        every item and mixing KEMs is not permitted.

        The sender SHOULD include their own recipient public key in
        ``recipients`` to retain decrypt access — the SDK does NOT inject
        the sender silently.

        ``max_usd_micros`` refuses to publish when the price exceeds the cap
        (USD micro-cents; 1 USD = 1,000,000): the internally fetched quote
        before anything is stored, and what storage was charged plus what the
        publish will charge once it is. A ciphertext above the resumable
        threshold (~48 MiB) is uploaded as a resumable session;
        ``chunk_bytes`` requests its chunk size (the server clamps to its
        ``max_chunk_bytes``).
        """
        return await sealed.publish_sealed(
            self._config,
            items=items,
            recipients=recipients,
            hash_algs=hash_algs,
            kem=kem,
            signer=signer,
            max_usd_micros=max_usd_micros,
            supersedes=supersedes,
            chunk_bytes=chunk_bytes,
            retry=retry,
        )

    async def publish_merkle(
        self,
        *,
        leaves: list[bytes | str],
        signer: Signer | None = None,
        hash_alg: str = "sha2-256",
        leaf_alg: str | None = None,
        max_usd_micros: int | None = None,
        supersedes: str | None = None,
        chunk_bytes: int | None = None,
    ) -> PublishMerkleResponse:
        """Merkle batch publish: compute the RFC 9162 §2.1.1 root over N
        caller-supplied 32-byte leaf hashes, upload the canonical leaves-list
        CBOR to Arweave, bind the root + leaf_count into ``merkle[0]`` of an
        on-chain record, optionally sign, and submit.

        The helper owns the whole priced flow: it quotes internally from the
        exact-width record-size estimate, enforces ``max_usd_micros`` (USD
        micro-cents), uploads the leaves-list, refreshes the price lock when
        the upload outlived it, holds what the storage was charged plus what
        the publish will charge to the same cap, and publishes. Storage is
        addressed by the content's hash, so a retry of the same batch never
        pays for its leaves-list twice. The response carries the exact
        published record bytes.

        ``leaf_alg`` is the advisory claim written into the uploaded
        leaves-list naming how the leaves were computed (e.g. ``'sha2-256'``);
        omitted when the leaves carry no such claim. Only ``'sha2-256'``
        leaves are supported in v1. ``supersedes`` links this batch to the
        transaction it replaces.

        A leaves-list above the resumable threshold (~48 MiB) is uploaded as a
        resumable session; ``chunk_bytes`` requests its chunk size (the server
        clamps to its ``max_chunk_bytes``).
        """
        # Cast at the boundary: the helper's signature pins `Literal['sha2-256']`,
        # while this wrapper takes `str` so callers don't have to import the
        # Literal alias.
        return await publish_helpers.publish_merkle(
            self._config,
            leaves=leaves,
            signer=signer,
            hash_alg=cast("Any", hash_alg),
            leaf_alg=leaf_alg,
            max_usd_micros=max_usd_micros,
            supersedes=supersedes,
            chunk_bytes=chunk_bytes,
        )

    async def quote_prepared_passphrase_seal(
        self,
        *,
        prepared: PreparedPassphraseSeal,
        signer: Signer | None = None,
        supersedes: str | None = None,
    ) -> QuoteResponse:
        """Price a prepared passphrase seal without uploading anything.

        ``prepared`` comes from
        :func:`cardanowall.client.sealed.passphrase_seal_prepare`. ``signer``
        and ``supersedes`` affect the price only through their presence; the
        returned quote may later be passed to
        :py:meth:`submit_passphrase_sealed` via its ``quote`` argument.
        """
        return await sealed.quote_prepared_passphrase_seal(
            self._config, prepared=prepared, signer=signer, supersedes=supersedes
        )

    async def submit_passphrase_sealed(
        self,
        *,
        prepared: PreparedPassphraseSeal,
        signer: Signer | None = None,
        max_usd_micros: int | None = None,
        quote: QuoteResponse | None = None,
        supersedes: str | None = None,
        chunk_bytes: int | None = None,
        uploaded: Sequence[UploadReceipt] = (),
        upload_session: SealedUploadSession | None = None,
        record_bytes: bytes | bytearray | memoryview | None = None,
        on_uploaded: OnUploaded | None = None,
        on_upload_session: OnUploadSession | None = None,
    ) -> SealedSubmission:
        """Phase 2 of the passphrase flow: submit a prepared passphrase seal.
        The steps, the arguments, the error and the retry are those of
        :py:meth:`submit_sealed`; a prepared passphrase seal persists through
        ``PreparedPassphraseSeal.to_json()`` / ``from_json()`` the same way.
        """
        return await sealed.submit_passphrase_sealed(
            self._config,
            prepared=prepared,
            signer=signer,
            max_usd_micros=max_usd_micros,
            quote=quote,
            supersedes=supersedes,
            chunk_bytes=chunk_bytes,
            uploaded=uploaded,
            upload_session=upload_session,
            record_bytes=record_bytes,
            on_uploaded=on_uploaded,
            on_upload_session=on_upload_session,
        )

    async def publish_passphrase_sealed(
        self,
        *,
        items: Sequence[bytes | str],
        passphrase: str,
        hash_algs: Sequence[SupportedHashAlg] = (),
        params: PassphraseKdfParams | None = None,
        signer: Signer | None = None,
        max_usd_micros: int | None = None,
        supersedes: str | None = None,
        chunk_bytes: int | None = None,
        retry: SubmitSealedError | None = None,
    ) -> SealedSubmission:
        """One-shot passphrase publish: seal every item under the shared
        ``passphrase`` (Argon2id-stretched content key, no per-recipient KEM
        slots), then quote internally, upload each ciphertext to Arweave, build
        the record with the resulting ``ar://`` URIs, sign (optional), and
        submit via /publish.

        On failure, retry with the same arguments and the
        :class:`cardanowall.client.sealed.SubmitSealedError` added as
        ``retry``, as described on :py:meth:`publish_sealed`. A caller that
        may cancel the task uses the two phases with ``on_uploaded`` instead,
        for the reason given there.

        ``hash_algs`` co-hashes each item under several content-hash algorithms
        (default sha2-256); ``params`` sets the Argon2id work factors (default
        m=65536, t=3, p=4). Anyone who knows the passphrase can decrypt, so
        share it out of band with care.
        """
        return await sealed.publish_passphrase_sealed(
            self._config,
            items=items,
            passphrase=passphrase,
            hash_algs=hash_algs,
            params=params,
            signer=signer,
            max_usd_micros=max_usd_micros,
            supersedes=supersedes,
            chunk_bytes=chunk_bytes,
            retry=retry,
        )


__all__ = ["PoeNamespace"]

# Changelog

All notable changes to `cardanowall-sdk` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> **Pre-1.0 notice.** `cardanowall-sdk` is a pre-1.0 release. The public API,
> the wire format it implements, and the conformance vectors it tracks may
> change in backward-incompatible ways until a 1.0 release. Pre-1.0 versions do
> not carry the stability guarantees of [Semantic Versioning](https://semver.org/).

## [0.13.0] - 2026-12-26

### Security

- The canonical decoder enforces the whole deterministic profile: integers and lengths in their shortest form, no semantic tags, and no bytes after the record. It also accepts at most 64 levels of nested arrays and maps, a bound of the three SDKs rather than of the standard. It used to accept all of these, so two different byte strings could read as one record, and a record of a few hundred bytes built from shared references (tags 28 and 29) could take hours and gigabytes to process. Every violation is `MALFORMED_CBOR`. The encoder refuses a value nested deeper than the decoder would read back.
- The transaction walk no longer recurses, so a hostile provider response is a reported error rather than a `RecursionError`.
- Decryption no longer fails on a hybrid slot whose X25519 half is a small-order point. One such slot, which anybody can put into a record, made the whole call raise, so a recipient could not open a record that also held an honest slot for them. The slot is now an ordinary non-match.
- `assemble_cose_sign1` and `assemble_cose_sign1_hashed` verify the signature against the record and the public key, and raise `OffHostSignError` with `SIGNATURE_INVALID` when it does not hold. A signer that answered for another key or other bytes used to produce a record signature nobody could verify.
- A sealed publish compares the digest and the length the gateway names for a stored ciphertext with the ciphertext itself, and the place it names with the form of an Arweave URI. It refuses to publish a record that would point at other bytes or nowhere.
- An API key or an idempotency key with a space, a control character or a letter outside ASCII is refused by an error that does not contain it.
- Requests to `localhost`, `127.0.0.0/8` and `::1` never go through a proxy from the environment, which could read the API key.
- Sealing and opening hold the content against the item's `hashes` themselves. Sealing a content that is not the one the record names is refused with `CONTENT_HASH_MISMATCH` before anything is encrypted, and opening returns no plaintext for one. The comparison used to be left to the caller, so a sender could publish digests of one file and deliver another.
- A stream seal holds its last chunk back until the whole input was hashed. A file that changed while it was sealed gives a ciphertext without an end, which no reader accepts, and an error.
- The public sealing functions take no content key, nonce, salt or ephemeral secret any more: these are drawn fresh on every call. A repeated one reveals the sealed content. The variants that reproduce published vectors are in `cardanowall.testing`.
- Opening with a passphrase refuses Argon2id parameters above a ceiling (2 GiB of memory, 16 passes, 8 lanes) before it allocates anything, with `ENC_PASSPHRASE_PARAMS_EXCEED_POLICY`. The record chooses these numbers, so a hostile one could exhaust the reader. `limits` changes the ceiling. A saved passphrase seal with such parameters is refused when it is read back.
- A verification is bounded as a whole. `limits` names seven bounds (`connect_timeout_ms`, `idle_timeout_ms`, `explorer_timeout_ms`, `run_timeout_ms`, `max_fetch_bytes`, `max_total_fetch_bytes` and `max_fetch_attempts`), each with a default. The record decides how many URIs it names, so it used to decide how long a run took and how much it read.
- Text that comes from a record, a certificate or a server is quoted in every message: control characters and marks that change the direction of text are written as escapes, and long text is cut. A record could rewrite the terminal or the log line that showed it. `quote_for_message` is public.
- The deny list compares hosts in one canonical form. An IPv4 address written as a number, in hex or octal, or as IPv6 (`::ffff:127.0.0.1`) is the address it stands for, and an entry `localhost` covers every loopback address and every name under it. The list judges names and IP literals: it does not resolve names.
- A compressed answer is decoded piece by piece and stops at the byte limit. A small answer could unpack to any size in memory.
- A Merkle leaves list with more values than a list of its size can hold is refused as `SCHEMA_MERKLE_LEAVES_MALFORMED` before it is decoded. A gateway could serve one made of one-byte values, and reading it took gigabytes of memory.

### Breaking

- `client.poe.quote()` takes the size of each file: `file_sizes` takes the place of `file_bytes_total`. For one file write `[size]`, for a hash-only record `[]`. The total is worked out from the list.
- `kem` is required when sealing. It used to be `x25519` when left out.
- The stream openers return the plaintext stream alone. The iteration ends normally only when the whole item opened and matched its `hashes`, and otherwise raises `SealedStreamError` with the reason. `StreamUnwrapResult` and `PassphraseStreamOpenResult` are gone, so an outcome nobody read can no longer be missed.
- A stream is a `SealedPoeStream`: `close()` gives it up and closes the source, whether or not a chunk was asked for. The `cancel` argument and the code `CANCELLED` are gone.
- `CONTENT_HASH_MISMATCH` is a new `reason` beside `WRONG_RECIPIENT_KEY`, `TAMPERED_HEADER` and `TAMPERED_CIPHERTEXT`.
- A name in `hashes` that the registry does not know (`UNSUPPORTED_HASH_ALG`), a digest of the wrong length (`HASH_DIGEST_LENGTH_MISMATCH`) and an empty map (`ENC_REQUIRES_CONTENT_HASH`) are refused on seal, open and trial decryption, before any key work.
- `encode_poe_record` and `encode_record_body_for_signing` validate what they wrote and raise `InvalidRecordError`, with the validator's issues, for a record a verifier would reject. The signing helpers do the same. A record with a critical extension is written when `supported_critical_extensions` names it.
- `seal_prepare_with_rng` and `passphrase_seal_prepare_with_rng` moved to `cardanowall.testing`, with the type `RngFill`. A seal prepared with a given random generator can be opened by whoever can repeat it, so they serve tests and vectors only.
- A key that does not open a sealed item no longer condemns the record. `WRONG_RECIPIENT_KEY`, a passphrase that does not fit, and a credential of the wrong shape end the run as `unverifiable`: they say something about the reader, not about the record. The verdict was `failed`.
- The arguments of `verify_tx` and `verify_resolved` are checked before the first request, and one that cannot be used is a `VerifierInputError` that names the `field`. A value the run could not use surfaced late, or changed the verdict.
- The byte ceiling of one fetch is `limits.max_fetch_bytes`; it was `max_fetch_bytes` on the input.
- A transport given as `fetch_outbound` performs one request and hands out the body as a stream. It never follows a redirect, never retries and enforces no byte limit: the verifier does all three around it, and records one audit row for each request, a followed or refused redirect included.
- `verify_inclusion_certificate` takes any JSON value and answers with a value for each: a file that is not a certificate has a `rejection` with a `reason` and a `path`, and a failed item has a `reason` from a closed list instead of free text. Fields the format calls optional may be absent.
- The parameter of `verify_inclusion_certificate` is `input`; it was `cert`. `anchor_claim` of the result is `None` when the file was rejected.
- `encode_cose_inclusion_proof` and `encode_ietf_inclusion_proof` recompute the item and refuse one that does not fold to the root. They believed the `verified` member of the file.
- `build_inclusion_certificate` refuses an empty list of targets, a transaction hash that is not 64 lowercase hex characters, and a block height, slot or number of confirmations that is not a whole number from 0 to 2^53 - 1. It wrote certificates no reader accepts.
- `verify_record_signatures` takes `record`, `cardano_network` and `issues`, all by name; it was `verify_record_signatures(record, network=..., sink=...)`. A `VerifyReport` you build yourself takes `tx_hash` and `confirmation_threshold`.
- In the JSON form of a report (`verify_report_to_dict`) a map with a key that is not text is a list of `[key, value]` pairs, and an integer above 2^53 - 1 is its decimal digits as text, metadata labels and the bounds of the validity interval included.
- The object a transport answers with has another shape: `FetchOutboundResult` has a `status` and a `body`, which is bytes or an asynchronous iterator of pieces, and optionally `location`, `content_range` and `content_length`. It had `status`, `bytes` and `duration_ms`. `FetchOutboundOptions` no longer has `max_bytes` and `deny_hosts`.
- `verify_record_bytes(record_body, block_info, input)` is `verify_resolved(input)`: a `VerifyResolvedInput` holds the record body (`metadata_cbor`) and the block facts as well, and its `tx_hash` is required. `network="cardano:mainnet"` of both inputs is `cardano_network="mainnet"`. The networks are `mainnet` and `preprod`; `cardano:preview` has no successor.
- `VerifierIssue` is `ValidationIssue`; `exit_code_for_verdict` is the table `EXIT_CODE_FOR_VERDICT`; `Method`, `Purpose` and `NetworkId` are `HttpMethod`, `HttpPurpose` and `CardanoNetwork`.
- The transport moved to the package `cardanowall.fetch`. Gone: `KOIOS_MAINNET_URL`, `BLOCKFROST_MAINNET_HOST`, `BlockInfo`, `OutboundExhaustedError`, `UnsupportedMethodError`, `UnsupportedProtocolError`, `DEFAULT_RETRIES`, `DEFAULT_RETRYABLE_STATUSES` and `DEFAULT_TIMEOUT_MS`. The bounds of a run are in `VerifyLimits`.
- The steps of the verifier changed with it. `iterate_blob_sources`, `ContentFetchContext`, `AcquiredBlob`, `BlobIterationFlags`, `MerkleUnavailableMarker` and `recompute_item_hashes` are gone; `content_matches_hashes` does what the last one did. `VerifierIssueCode` is `ErrorCode`, and `default_issue_class` takes the place of `NETWORK_CLASS_CODES`. `resolve_cardano_tx` takes the transaction hash and the settings of the run as arguments of its own, and a `ResolvedTx` has `sources` instead of `provider` and `provider_url`.
- `passphrase_params_ceiling` of the validator is an `Argon2idParams`; it was a dictionary. Its default is `PASSPHRASE_ARGON2_CEILING`, the former `DEFAULT_PASSPHRASE_PARAMS_CEILING`.
- `COSE_KEY_PRIVATE_MATERIAL_LABELS`, `RECOGNISED_CIDV1_CODECS` and `RECOGNISED_MULTIHASH`, tables of the validator's own, are no longer exported.
- `deny_hosts` is empty by default, as in the other SDKs.

### Changed

- `validate_cid_profile` returns a `bool`, as in the other two SDKs. `is_valid_cid` is gone.
- Sealing refuses a recipient key that fails validation with `INVALID_RECIPIENT_KEY` for both KEMs: an ML-KEM key outside the modulus, and an X25519 key that is a small-order point. The second used to raise `X25519LowOrderPointError`.
- The canonical codec is the package's own, and `cbor2` is no longer a dependency. A decoded map key that is not an integer, a text string, or a byte string is an `EncodedMapKey` holding its canonical bytes, so `False` stays apart from `0` and `True` from `1`.
- `publish_sealed`, `submit_sealed`, `quote_prepared_seal` and their passphrase twins are methods of `client.poe` only; the free functions of the same names are gone.
- The sealed and Merkle helpers take no `idempotency_key`, and `upload_idempotency_key` is gone. The SDK no longer invents idempotency keys: a key derived from the content made a gateway repeat its first answer for a day, a passing refusal included. The same bytes are stored and paid for once without a key.
- `signatures` is gone from `publish`, with the `RecordSignature` type. A record carries its signatures itself; no gateway read the field.
- `max_chunk_retries` of `upload_resumable` is now `max_retries` and covers every step of the upload. A chunk that runs out of retries is reported as `INTERRUPTED`, no longer as `CHUNK_UPLOAD_FAILED`.
- `tx_hash` of a record in the feed is `str | None`: a record that is not yet in a transaction has none.
- An upload answer can be "accepted" as well as stored or refused (`UploadAcceptedEntry`). The helpers follow it to the end; code that calls `uploads` itself has to handle it.
- `poe.wait` gives up after 30 minutes unless `timeout` says otherwise.
- A cancelled task always raises `asyncio.CancelledError`. When the upload session could not be deleted, `upload_resumable` raised `UploadCancelledError` instead, so a timeout or a task group did not get its own cancellation back. `on_session_created` gives the id of the session.
- `poe.publish` and the sealed helpers raise `PublishError` with `INVALID_QUOTE_AMOUNT` for a quote whose amount is not a decimal number, where they raised `ValueError`.
- A publish of several files tells the gateway the size of each one when it asks for a price. A gateway that stores small files free of charge applies that to every file, so a bare total, which counts as one file, was priced too high.
- The parts of a price are described as gateways compute them: `storage_usd_micros` is storage with the operator's margin on it, `service_usd_micros` is the margin on the network fee.
- ML-KEM comes from `cryptography`, the package that already provides the other primitives, instead of the pure-Python `kyber-py`, which is not a dependency any more. Where the linked OpenSSL has no ML-KEM, a hybrid operation raises `MlKemUnavailableError`.
- The content of an item that is not sealed is hashed while it arrives and is not held, so `limits.max_fetch_bytes` can be raised to any size. A download has no time limit of its own: a slow and steady one succeeds.
- Several copies of a passphrase-sealed item cost one key derivation for each passphrase, and none before a ciphertext that could be one is in hand.
- `cardanowall-sdk-conformance` exits with 4 for every failure of its own, output that could not be written included. An exception of the verifier was 2, the code of an unverifiable record. `--version` prints the version of the package.
- `merkle_sha2_256_verify_inclusion` answers `False` for an index or a tree size that is out of range. It raised `MerkleError`, although such a proof is simply not one.

### Added

- `cardanowall.poe_standard.EncodedMapKey`.
- `cardanowall.poe_standard.parse_cid` and `ParsedCid`, the parser behind the validator. `cardanowall.verifier` exports the same function instead of a second parser with rules of its own.
- `detach_cose_sign1` turns the result of a CIP-30 `signData` call into a record signature. It sets the payload to `null` and keeps the signed header bytes exactly as the wallet wrote them.
- `AccountInArrearsError`, raised when a gateway refuses a publish because the account owes money from a reversed payment. It carries the negative balance and the top-up URL.
- `ClientTimeouts` on the client: `request_seconds` (60) and `upload_seconds` (330). Every request has a limit, and one that carries a body gets more time in proportion to its size. A limit that elapses is a `RequestTimeoutError`.
- A failed sealed publish can be continued. `SubmitSealedError` carries the prepared seal, the receipts of what is stored, the unfinished upload session, and the record bytes; `submit_sealed` takes the receipts, the session and the record bytes back, and `publish_sealed` takes the error itself (`retry`). Bytes that were assembled once are published as they are, so a publish that got through and only lost its answer is not paid for twice. `on_uploaded` hands out each receipt before anything else is spent.
- `PreparedPassphraseSeal.to_json` and `from_json`: a passphrase seal can be saved between the two phases, as a recipient seal already could. The document never holds the passphrase.
- Filters of the record feed: signer, scheme, sealed, and block and time windows.
- `MalformedResponseError`, raised when a gateway answers with success but without what the call needs.
- `on_upload_session` of `submit_sealed` is told the upload session of a ciphertext that travels in chunks before its first chunk is sent, so a caller who stores it can go on with a long upload after the process was killed. It may return an awaitable, which is awaited; so may `on_session_created` of `upload_resumable`.
- `CertificateTarget` takes an `index`: of several leaves with one hash, as files with the same content have, it names the one that is meant. Without it the first is certified, as before.
- An upload takes `expected_sha256`. A new upload compares it with the bytes it is about to send, a resume with the digest the session was opened for, and a mismatch is refused with `SOURCE_MISMATCH` before any content is sent. A file that changed after the caller hashed it is therefore not stored and charged.
- Upload results carry the charge the gateway names, as `charged_usd_micros`.
- `derive_passphrase_cek` and `open_with_passphrase_cek` split opening with a passphrase in two, so that several copies of one ciphertext cost one key derivation.
- `content_matches_hashes`.
- An `INVALID_RECIPIENT_KEY` error has the `index` of the key in the list.
- `encode_signed_record_body`, the signed bytes of a record that was already validated.
- The plaintext of a sealed item reaches the caller through `on_plaintext`: once, after the item was decrypted and matched the `hashes` of the record. It never stands in the report.
- `download_content` fetches the content a record points to into storage of the caller. It checks the content while it arrives, goes on where a connection broke off or an earlier call ended, passes over a gateway that serves other bytes, and says how it ended. Content of any size is never held in memory.
- `confirm_inclusion_certificate` holds an inclusion certificate against the chain: the transaction it names must carry its root, for a tree of its size, in a block of its time, on the network of the run. `read_inclusion_certificate` turns any JSON value into a typed certificate or names the first thing that keeps it from being one.
- `min_explorers`: how many explorers must serve the transaction and agree on its block. `chain_fact_sources` in the report names everyone who stated the chain facts, or says that they are the caller's word.
- Cancelling the task ends a verification, a download or a confirmation: every request in flight is closed and no further one is made. `on_progress` is called for every piece of content that arrives.

### Fixed

- A record whose extension holds a map with `false` beside `0` or `true` beside `1` encodes to its own bytes. A Python `dict` treats each pair as one key, so an entry was lost and an honest record signature over such a record failed.
- A record signature whose protected header is not in canonical form verifies. The standard signs the header bytes exactly as published, and some wallets and signing devices write them in another valid form; such an honest signature was reported as `MALFORMED_SIG_COSE_SIGN1`. Labels must still be unique integers or text strings.
- Structural validation reports every problem of a record at once. A field of the wrong type used to hide all problems with algorithms, lengths, URIs, and signatures anywhere else in the record. An entry or an envelope of the wrong shape is still reported for its shape alone.
- An `ipfs://` URI is held to the CID profile exactly. A base32 CID with padding, a spare character or set trailing bits, a CID whose numbers are not in their shortest form, and a path after a CIDv0 are `INVALID_URI`; they used to pass.
- An optional field that holds CBOR `null` is an error. It used to pass as absent.
- The COSE_Sign1 builders refuse a header label that is neither an integer nor a text string. The decoder never read one, so the result was a signature nobody could verify.
- The leaves-list encoder reports a `leaf_alg` it cannot write as `SCHEMA_MERKLE_LEAVES_MALFORMED`, like every other bad field.
- A name or an identifier followed by a line break no longer passes for the name itself: extension keys, Arweave transaction ids, transaction hashes, and signer keys.
- The leaves-list decoder refuses a document with a key the format does not define and a `leaf_count` outside 1 to 4294967295, both as `SCHEMA_MERKLE_LEAVES_MALFORMED`.
- A text string that starts with a byte-order mark is `MALFORMED_CBOR`, as the canonical profile requires, and the encoder refuses to write one.
- The elements of the label 309 chunk array are judged in the order they stand, so all three SDKs report the same code for an array with more than one defect.
- The transaction summary accepts the set tag only where the ledger defines a set, counts a map only for the redeemers, and leaves out a `network_id` that is neither 0 nor 1.
- The verifier reads every transaction encoding the ledger accepts. A transaction carrying indefinite-length CBOR outside the record, which Plutus data and long lists commonly do, was reported as unreadable although its record was sound. The record itself must still be definite-length.
- `tx_witnesses` and the script count understand sets tagged 258, so the signers of a Conway transaction are listed, and count redeemers in their map form.
- The transaction summary and signers are read field by field. Deep Plutus data, or one malformed witness, no longer hides the rest.
- Bytes after the transaction are refused as `MALFORMED_CBOR`, and so are bytes after its auxiliary data.
- The signers in `tx_witnesses` and `required_signer_key_hashes` keep the order the transaction encodes; a tagged set used to come back in a different order on every run.
- The `insufficient-storage-credit` and `no-funding-grant` refusals raise `InsufficientFundsError`, as in the TypeScript and Rust SDKs.
- A dropped connection, a timeout, and HTTP 408, 429, and 5xx no longer end an upload. The step is repeated with growing pauses that respect `Retry-After`, and an upload that still fails keeps its session, so it continues from the missing chunks. HTTP 401, 402, and 403 keep the session too.
- A file whose storage the gateway finishes later is followed to its receipt instead of being reported as a failure.
- A quote that expired is not replaced by a more expensive one behind the caller's back. The quote passed in is the price cap unless `max_usd_micros` sets another. Before each upload of a sealed publish and again before the publish itself, the cap is compared with what storage was charged so far, plus a forecast for the files still to be stored, plus what the publish will charge; it used to be compared with the total of the new quote, which let the sum go over it. `price_while_storing` gives that sum to a caller who stores content himself, and `price_after_storing` the one after the last file.
- A quote in another currency than USD is refused with `INVALID_QUOTE_AMOUNT` wherever its numbers are compared: with `max_usd_micros`, with a quote passed in, in `price_while_storing` and in `price_after_storing`. Its amounts were read as micro-USD.
- `poe.wait` replaces a connection that has been silent for 90 seconds and waits out a gateway that is briefly unavailable.
- The API key does not appear in the printed form of the client's configuration.
- An upload session is deleted only when the gateway says the session itself is over. Any other refusal, a reused idempotency key included, leaves it in place, and the failure names it.
- An upload session is used only when its chunks add up to the file. A session that names other chunks than its own size gives, a chunk above 1 GiB or more than 1 000 000 chunks is refused before anything is sent into it, and so is an answer about the session that lists a chunk it does not have.
- The answer that says an upload is stored must name the digest and the length of what was sent and, on Arweave, a valid address; otherwise the upload ends with `INVALID_RECEIPT` and returns no address. The caller of the upload helper used to get whatever the gateway named.
- A page of the record feed that does not say whether more follow (`has_more`), or says so and gives no `next_cursor`, is a `MalformedResponseError`. It was read as the last page, which ended a scan early.
- A repeated upload request sends the bytes of the first attempt, even when the caller has changed the buffer.
- Content that the storage provider refuses (`storage-rejected`) ends the upload session: it is deleted and not offered for a resume, which could only end the same way.
- Sealing refuses what a reader would refuse, more than 1024 slots or more than 65536 bytes of envelope, before anything is encrypted (`ENC_SLOTS_TOO_MANY`, `ENC_ENVELOPE_TOO_LARGE`).
- The record signature builder signs the hashed form when the unprotected header says `"hashed": True`. It signed the plain form, which no verifier accepts under that header.
- White space around a seed or a recipient string is the Unicode set, the same in all three SDKs. Python's own set has four control characters more.
- A saved prepared seal whose envelope goes beyond 1024 slots or 65536 bytes is refused when it is read back. It used to be refused only after its files had been stored and paid for.
- Sealing and opening a stream take the memory of one chunk whatever the size of the pieces the source hands over. A piece used to be copied whole.
- The order of `uris` and of gateways no longer changes the verdict. A URI the run declines, such as an `ipfs://` one without `ipfs_gateway_chain`, used to make a record `unverifiable` although another URI had delivered the content.
- With `cardano_network` set to `preprod` the default explorers are those of preprod. They were those of mainnet, so a preprod record was not found and a mainnet one was reported as preprod. A transaction whose bytes belong to another network is `TX_NOT_FOUND`.
- A record signature under an algorithm this verifier does not check is `SIGNATURE_UNSUPPORTED` (info) and takes nothing from the record. It was judged by its key first and failed the record.
- `fetch_content=False` with a keyring leaves sealed items `not_checked`, without an error.
- `verify_resolved` with `tx_cbor` binds the record body to that transaction. The transaction of another record could stand in the report beside `valid`.
- A leaves list in the format of a transparency-log checkpoint is `MERKLE_UNSUPPORTED`, no longer a malformed list.
- The path of an `ipfs://` URI is encoded segment by segment, and a path that would leave its CID is declined.
- Ciphertext, leaves or credentials that were supplied and not used are named in the report as `OUT_OF_PROFILE_SKIPPED` (info).
- The confirmation depth is counted from the two heights an explorer states, as the standard defines it. A `num_confirmations` in the answer of a Koios endpoint used to take its place, and endpoints do not count it alike.
- An explorer that answers with incomplete or contradictory facts, or with those of another transaction, is passed over and the next one is asked.
- The status of a gateway error is the HTTP status of its answer. The `status` member of the error document was preferred, so a proxy that answered 503 with the document of a refusal made an outage look final.
- Verifying does not block the event loop while it hashes, decrypts or derives a key.

## [0.12.1] - 2026-09-10

### Security

- Raise the `cryptography` floor to `>=50.0.1,<51`. Releases from 44.0.0 up to 50.0.0 expose a Bleichenbacher oracle through distinguishable errors and timing when decrypting PKCS#7 `EnvelopedData` (GHSA-g6cj-pr64-35w5). `cardanowall-sdk` never calls that API, but a resolver was free to install an affected release alongside it, so the floor closes the exposure at the dependency edge. No public API, wire-format, or conformance-vector change.

## [0.12.0] - 2026-07-28

### Breaking

- The size estimator's `ItemShape` carries an explicit `enc` shape instead of a bare optional KEM, because a passphrase envelope and a KEM envelope encode to very different widths. A recipient-sealed item is now `KemEncShape(kem, recipient_count)` and a passphrase-sealed item is `PassphraseEncShape()`; an unsealed item still leaves `enc` as `None`.

### Added

- Streaming passphrase sealing and opening — `passphrase_sealed_poe_seal_stream` and `passphrase_sealed_poe_open_stream` (with `PassphraseStreamOpenResult`), the streaming twins of the buffered passphrase pair. They drive the same segmented-STREAM seam and the same KDF and commitment helpers as the buffered functions, so their output is byte-identical to the buffered path at any read granularity, and a multi-gigabyte payload never has to be held in memory. The open stream fills a 48-byte lookahead before running Argon2id, preserving the buffered path's pre-KDF rejection of a too-short blob, and compares the commitment in constant time before opening any chunk.
- The estimator prices the 4-key passphrase envelope, charged from the crypto layer's authoritative Argon2id and salt floor constants rather than numbers pinned in the estimator.

## [0.11.0] - 2026-07-06

### Added

- Passphrase two-phase sealed publishing on a dedicated surface — `passphrase_seal_prepare` then `submit_passphrase_sealed` (or the one-shot `publish_passphrase_sealed`), all exported from the package root. Every item's content-encryption key is wrapped by an Argon2id-derived key (`PassphraseKdfParams`, defaults `m=65536, t=3, p=4`) so anyone holding the passphrase can open the record, and `quote_prepared_passphrase_seal` / `passphrase_sealed_record` / `encode_passphrase_sealed_record` give the passphrase path the same quote-preview / offline-prepare / air-gap seams as the recipient path.
- Co-hash support. `resolve_hash_algs` accepts a plural set of hash algorithms so a prepared, content, or pre-hashed input can commit to the same content under more than one digest; the item record lists every co-hash. Sealed prepare accepts the same multi-hash set. The vector loader still accepts the singular `hash_alg`, so existing callers are unaffected.
- Plural `uris` and `supersedes` on content and pre-hashed inputs (`parse_supersedes_hex`, fetch-set URI validation), mirroring the fields already available on the sealed and Merkle inputs.

### Changed

- Secret-bearing values now self-redact: a recipient key bundle and the prepared-seal secrets render a count-only summary through `repr()`, so a stray log line or serialized error can no longer leak a recipient private key or a sealed plaintext. Mirrors the Rust SDK's redacting `Debug`.
- The structural validator accepts co-hash item records (an item carrying more than one hash of the same content), and the fetch-set URI predicates are single-sourced so the three SDKs validate URIs identically.

## [0.10.0] - 2026-07-05

### Breaking

- The sealed helper is now two-phase and the one-shot loses `quote_id`. `publish_sealed(items=[...], recipients=..., max_usd_micros=...)` seals a multi-item record and quotes the exact size internally under an optional USD cap; there is no separate quote step and no `quote_id`. `publish_merkle(leaves=..., leaf_alg=..., max_usd_micros=...)` likewise quotes internally (no `quote_id`) and returns the published record bytes.
- The inclusion-certificate `verification.requires_trust_in_cardanowall` field is renamed `requires_issuer_trust`.

### Added

- Two-phase sealed publishing. `seal_prepare` encrypts every item offline and returns the portable, fingerprinted `prepared_seal_json_v1` artifact (`PreparedSeal.to_json()` / `from_json()`); `submit_sealed` runs the online half (internal exact-size quote, refresh-if-stale, upload, publish). A publish that fails after a paid upload raises `SubmitSealedError` carrying validated `UploadReceipt`s, so a retry resumes without re-encrypting or re-paying storage. `quote_prepared_seal` previews the price; `sealed_record` / `encode_sealed_record` are the air-gap seams. `quote_prepared_seal`, `submit_sealed`, and `publish_sealed` are exported from the package root.
- `publish_merkle` carries an optional `leaf_alg` through to the leaves list.

### Changed

- `PreparedSeal.from_json` accepts only the exact canonical serialization of `prepared_seal_json_v1`; non-canonical encodings are rejected identically across the three SDKs. `seal_prepare` rejects a bare `str` for `items` (pass a list of items).

## [0.9.0] - 2026-07-03

### Added

- `client.poe.wait(poe_id, target=..., timeout=...)` — follows the gateway's `GET /poe/events/{poe_id}` SSE stream over the injected `httpx` client until the record reaches the requested state. Spec-correct SSE parsing (buffered `id` commits, 64 KiB line / 256 KiB event caps), reconnect backoff with `last-event-id` resume, `Retry-After` on 429, and status normalization; a failed record raises `PoeFailedError`, a deadline raises `PoeWaitTimeoutError` carrying the last snapshot.
- `cardanowall.estimate` — exact upper-bound record-size arithmetic for item, Merkle, and sealed record shapes, for quoting before the final record bytes exist. Strings are charged at UTF-8 byte length; the arithmetic is pinned to the same cross-SDK parity constants as the TypeScript and Rust implementations.
- `chunk_bytes` option on `publish_sealed` / `publish_merkle`, forwarded to the resumable upload session.

### Changed

- Large sealed ciphertexts and Merkle leaves lists now route through the resumable upload above the same size threshold as the TypeScript and Rust clients (previously always single-shot).

## [0.8.0] - 2026-07-02

### Changed

- Version alignment with the coordinated 0.8.0 release; no functional changes.

## [0.7.1] - 2026-06-18

### Fixed

- Arweave content retrieval now fetches through the `turbo-gateway.com` fast-finality gateway and follows the gateway's same-domain sandbox-subdomain redirects. The redirect follow is SSRF-safe: it only targets the same registrable domain, re-checks the deny-host list on every hop, requires `https`, and caps the chain at three hops. The dead default gateways `ar-io.net` and `g8way.io` are removed.

## [0.7.0] - 2026-06-16

### Added

- Label 309 **inclusion certificates**: `build_inclusion_certificate`, `verify_inclusion_certificate`, and the COSE / RFC 9162-aligned CBOR proof encoders (including the bare IETF inclusion-proof byte string), byte-identical with the TypeScript and Rust SDKs. An inclusion certificate is a self-contained, standalone-verifiable proof that a content hash was committed as a leaf of an RFC 9162 SHA-256 Merkle tree whose root was published on Cardano under metadata label 309.
- Streaming sealed-PoE: a streaming seal/open path for the segmented `chacha20-poly1305-stream64k` content layer, plus a resumable upload client with progress, cancel, and abandon.

### Breaking

- Client base URLs now carry the full versioned API root (e.g. `https://gateway.example.com/api/v1`); the client appends only bare resource suffixes. Update your configuration to include the version segment.
- `client.records.verify()` has been removed. A Label 309 verdict must never require trusting a gateway; use this SDK's standalone verifier instead.

### Security

- Require `cryptography>=48.0.1`, which bundles a patched OpenSSL — closing a high-severity advisory present in the OpenSSL shipped with earlier `cryptography` wheels.

## [0.6.0] - 2026-06-13

### Security

- `client.records.verify()` builds the request body field by field and transmits only `fetch_content`. An untyped call site (a raw dict) can no longer pass extra keys — including decryption credentials — through to the gateway.

## [0.5.0] - 2026-06-12

### Breaking

- `client.records.verify()` no longer accepts `decryption` entries. Recipient verification — decrypting sealed items and re-checking plaintext hashes — is a local operation of the verifier; the HTTP client never transmits decryption credentials to any gateway. Hosted verify endpoints act as public verifiers only.

### Fixed

- `verify_uris` was never accepted by conforming gateways; the verify request now carries the correct `fetch_content` flag.

## [0.4.0] - 2026-06-11

### Changed

- **BREAKING (wire format):** The sealed-PoE construction is finalized: nonce-salted key derivation, a content-hash-bound slot transcript, segmented STREAM content encryption (`chacha20-poly1305-stream64k`), an in-ciphertext passphrase commitment, and passphrase normalization pinned to Unicode 16.0 NFKC. Records sealed by earlier releases do not decrypt or verify under 0.4.0, and vice versa.
- **BREAKING (wire format):** Record fields are de-chunked: `kem_ct` is a single byte string, URIs are plain text strings, and COSE fields are single byte strings. The only remaining chunking is the ledger-imposed ≤64-byte segmentation of the whole record body for transport.
- **BREAKING (verifier):** The verifier returns a four-state verdict (`valid` | `pending` | `unverifiable` | `failed`) and a reworked report schema (camelCase fields, positional `items`/`merkle` results, severity-tagged issues). It enforces transaction-hash and auxiliary-data binding, never fabricates confirmation depth, never follows redirects, and treats a deny-host violation as terminal on the resolve path and per-attempt on the content path. Bytes that fail a URI's own content address are attributed to the provider as `URI_PROVIDER_INTEGRITY_MISMATCH`, distinct from a content-hash failure.
- The structural validator accepts options — supported critical extensions, verifier role, resource bounds, and a passphrase-parameter ceiling — and the error-code registry now holds 76 codes.
- Conformance vectors regenerated under the finalized wire format; transaction vectors are fully bound (transaction hash and auxiliary-data hash).

### Added

- Identity-seed string encoding: `encode_identity_seed` / `parse_identity_seed` for the checksummed `L309-SEED-1…` form (HRP `l309-seed-`, rendered uppercase), with raw-hex input accepted; pinned by a cross-SDK conformance vector.
- New conformance families: carriage, Cardano, KDF, Unicode normalization, seed encoding, and recipient-scan negatives.

## [0.3.0] - 2026-06-06

### Changed

- **BREAKING (wire format):** Implemented the finalized sealed-PoE scheme-1 construction: `slots_mac` now authenticates a header-bound slots transcript hash, content is encrypted under an HKDF-derived `payload_key` (never the CEK directly) with structured AAD on both the recipient-slots and passphrase paths, and the X-Wing per-slot KEK salt binds the reassembled `kem_ct` and the recipient public key. Envelopes sealed under 0.2.0 do not decrypt under 0.3.0.
- Hardened recipient decryption: explicit all-zero X25519 shared-secret rejection folded into a constant-time `kem_ok` bit, CEK-conflict detection across matching slots, per-slot KEK-uniqueness checks, and slot-count / envelope-size bounds enforced before any cryptographic work.
- Passphrase decryption pins the `cardano-poe-pw-norm-v1` normalization profile (NFKC, Unicode 16.0 `White_Space` collapse, trim) and enforces a 4096-byte pre-KDF input cap.

### Added

- Error codes `ENC_SLOTS_DUPLICATE_KEM_MATERIAL`, `ENC_SLOTS_TOO_MANY`, and `ENC_ENVELOPE_TOO_LARGE`, with structural-validator checks that mirror the decrypt-layer bounds.
- Conformance coverage for the finalized construction: transcript, hybrid-KEK-salt, and passphrase-path KATs plus duplicate-KEM-material negatives, byte-identical with the TypeScript and Rust SDKs.

## [0.2.0] - 2026-06-04

### Changed

- **BREAKING:** Public API renamed `Cip309*` → `Label309*` (e.g. `Cip309Client` → `Label309Client`) and `cose_sign1_cip309_*` → `cose_sign1_label309_*`, matching the standard's rename to **Label 309**. No wire-format changes.

## [0.1.0] - 2026-06-02

### Added

- Initial public release of the Label 309 Python SDK (`cardanowall-sdk`).
- A byte-identical parity twin of the TypeScript and Rust SDKs against the shared conformance vectors.

# cardanowall-sdk — the Python SDK for Label 309 Proof-of-Existence

A byte-identical parity twin of the TypeScript `@cardanowall/sdk-ts`: a
standalone Label 309 verifier, a gateway-agnostic HTTP client, off-host signing,
the structural validator, and the raw-seed identity surface — all in Pythonic,
mypy-strict form.

## What it is

Label 309 is an open standard for anchoring a content hash on the Cardano
blockchain under transaction metadata label 309, so anyone with the transaction
reference can later prove "this content existed on or before block time T" —
without trusting any server, domain, or issuer identity.

`cardanowall-sdk` is the Python member of a five-package family. It bundles the
**standalone verifier** (the three verifier roles), the **gateway-agnostic HTTP
client** for publishing and reading records against any Label 309 service, the
**structural validator** over canonical-CBOR record bytes, the **sealed-PoE**
wrap/unwrap primitives, and **raw-seed identity** helpers. Its cryptographic
core under `cardanowall._crypto` is a byte-for-byte parity twin of the
TypeScript `@cardanowall/crypto-core` and Rust references: every encoder,
digest, signature, and KEM is validated against the same shared known-answer
vectors, so a record produced or verified here is bit-identical to one produced
or verified by any sibling SDK. The whole package is type-checked under
`mypy --strict`.

## Install

```sh
pip install cardanowall-sdk
```

Requires **Python 3.11+**. The SDK is async-canonical (built on
`httpx.AsyncClient`); every client method returns a coroutine. For synchronous
use, wrap calls in `asyncio.run(...)`.

The hybrid KEM (`mlkem768x25519`) runs on the ML-KEM-768 of the `cryptography`
package, that is, of the OpenSSL it is linked against. The wheels `cryptography`
publishes include it. On an installation whose OpenSSL has no ML-KEM, every
hybrid operation raises `MlKemUnavailableError`, which says exactly that; it is
never reported as a wrong key or a damaged record, and `verify_tx` raises it
too instead of giving a verdict when it holds keys for a hybrid record. The
classical `x25519` path does not depend on it.

## Quick start

### Verify a record (standalone: no gateway, no issuer trust)

`verify_tx` reads the transaction from a public chain explorer, binds its bytes
to the hash, takes the label 309 metadata out of it, runs the structural
validator, compares the confirmation depth, verifies the record signatures, and
fetches and checks the content the record points to. It contacts the explorers
and storage gateways of the run and nothing else.

```python
import asyncio
from cardanowall import verify_tx, VerifyTxInput

report = asyncio.run(verify_tx(VerifyTxInput(tx_hash="<64 hex characters>")))

print(report.verdict)  # "valid" | "pending" | "unverifiable" | "failed"
print(report.exit_code)  # 0 valid, 1 failed, 2 unverifiable, 3 pending
print(report.record)  # the decoded Label 309 record
print(report.issues)  # every finding: code, severity, path, message
print(report.items, report.merkle)  # one content_check per claim
print(report.audit_trail)  # one row per network call of the run
```

`failed` says the record is wrong, whoever verifies it, with one exception:
beside `SERVICE_INDEPENDENCE_VIOLATION` it speaks of the hosts this run was set
up to use. `unverifiable` says this
run could not establish something (an explorer or a gateway did not answer, a
limit was reached, a key was not the right one) and another run may. `pending`
says the transaction is not yet as deep as `confirmation_depth_threshold`
(default 15). `verify_report_to_dict(report)` gives the report as plain JSON
values, under the member names every implementation writes.

Where the run goes is yours to say. Each list is asked in order:

| Option                  | Default                                                                                     |
| ----------------------- | ------------------------------------------------------------------------------------------- |
| `cardano_network`       | `"mainnet"` (or `"preprod"`)                                                                |
| `cardano_gateway_chain` | the public Koios endpoint of the network                                                    |
| `blockfrost_project_id` | none; when given, Blockfrost is asked after the Koios chain                                 |
| `min_explorers`         | 1; that many explorers must serve the transaction and agree on its block                    |
| `arweave_gateway_chain` | `ARWEAVE_GATEWAY_DEFAULTS`                                                                  |
| `ipfs_gateway_chain`    | none: without one, an `ipfs://` URI is declined                                             |
| `deny_hosts`            | none; hosts the run must not contact (see below)                                            |
| `fetch_content`         | `True`; `False` fetches no content: a claim whose bytes you did not supply is `not_checked` |

Nothing is sent to a host of `deny_hosts`, and a run that is set up to use one
is `failed` with `SERVICE_INDEPENDENCE_VIOLATION`. A listed explorer ends the
run before any explorer is asked. A listed storage gateway does not end it: it
is reported at each URI it would have served, and the other gateways and claims
are checked all the same. The list compares names and IP literals and does not
resolve names.

Every argument is checked before the first request. One that cannot be used
raises `VerifierInputError`, whose `field` names it, so a mistake of the caller
is never reported as a statement about a record.

When you already hold the record body and the facts of its block, for instance
from an index, `verify_resolved(VerifyResolvedInput(tx_hash=..., metadata_cbor=...,
confirmation_depth=..., block_time=...))` runs the same pipeline without asking
an explorer. The report says that the chain facts are the caller's word
(`chain_fact_sources`). Pass `tx_cbor` as well and the body is bound to the
transaction.

#### Sealed records: reading what was sent to you

A sealed item is opened with a keyring. The keyring belongs to the run: every
credential is tried on every sealed item, so there is no index to pair them.
The plaintext reaches you through `on_plaintext`, and only there: it is called
once for an item, after the item was decrypted and its plaintext matched the
hashes of the record, and never for any other outcome. It may be a coroutine
function; the run waits for it before it goes on, and when it raises, the run
ends with that error.

```python
from pathlib import Path
from cardanowall import verify_tx, VerifyTxInput
from cardanowall.verifier import DecryptionRecipient  # or DecryptionPassphrase

def keep(item_index: int, plaintext: bytes) -> None:
    Path(f"item-{item_index}.bin").write_bytes(plaintext)

report = await verify_tx(
    VerifyTxInput(
        tx_hash="<tx hash>",
        decryption=[DecryptionRecipient(recipient_secret_key=my_secret_key)],
        on_plaintext=keep,
    )
)
# report.items[0].decryption is DecryptionOutcome(decrypted=True, plaintext_hash_ok=True)
```

By then the transaction is bound to its hash and deep enough, the record is
well formed, and the plaintext has the hashes the record names. The verdict is
not in yet: a signature may not hold, and a later item may still fail. Where
you rely on more than the content of that one item, keep the plaintext apart
until the report says `valid`. The report never carries plaintext. Ciphertext
you already hold goes in as `ciphertext_bytes={item_index: data}`, a leaves
list as `merkle_leaves={merkle_index: data}`; supplied bytes are used instead
of the URIs.

#### Limits, stopping a run, following it

```python
from cardanowall import VerifyLimits

report = await verify_tx(
    VerifyTxInput(
        tx_hash=tx_hash,
        limits=VerifyLimits(
            max_fetch_bytes=8 * 1024**3, max_total_fetch_bytes=None, run_timeout_ms=None
        ),
        on_progress=lambda p: print(
            f"{p.claim}[{p.index}] {p.received}/{p.total or '?'} from {p.gateway}"
        ),
    )
)
```

| Limit                   | Default               | What it bounds                                       |
| ----------------------- | --------------------- | ---------------------------------------------------- |
| `connect_timeout_ms`    | 10 000                | reaching the server (see below)                      |
| `idle_timeout_ms`       | 30 000                | the longest silence inside one call                  |
| `explorer_timeout_ms`   | 30 000                | one whole call to an explorer                        |
| `run_timeout_ms`        | 600 000               | the whole run; `None` for no limit                   |
| `max_fetch_bytes`       | 64 MiB                | one fetch                                            |
| `max_total_fetch_bytes` | 8 x `max_fetch_bytes` | all content bytes of the run; `None` for no limit    |
| `max_fetch_attempts`    | 256                   | all content requests of the run; `None` for no limit |

A transport does not say when a connection stands, so the first two limits
bound the wait for the headers of an answer together, 40 seconds by default. A
server that stays silent longer has run into `connect_timeout_ms`.

A download has no time limit of its own: one that is slow and steady succeeds.
The content of an item without `enc` is hashed while it arrives and is never
held, so `max_fetch_bytes` can be raised to any size for it without a cost in
memory. A Merkle leaves list and the ciphertext of a sealed item are held in
memory whole, each up to `max_fetch_bytes`.

An answer that announces more than `max_fetch_bytes` is not read, and one that
turns out to have more is cut there. Neither ends the claim: the next
gateway and the next URI are asked. When nothing else settles the claim, that
fetch is reported at its URI as `CONTENT_FETCH_LIMIT_EXCEEDED`. A limit of
the whole run ends that claim and every later one with the same code.

A run is stopped by cancelling the task that runs it (`task.cancel()`, an
`asyncio.timeout` around the call, a task group that stops its tasks). It then
ends with `asyncio.CancelledError` and never with a report, every request in
flight is closed, no further one is made, and no thread or task of the run is
left behind. The one thing a cancel waits for is a step of a decryption that is
being computed at that moment, the longest of them the derivation of a key from
a passphrase: it runs in a thread and cannot be interrupted, so the run ends
when that step does.

`on_progress` is called after each piece of a content body (never for an
explorer, a redirect or supplied bytes); `received` starts again when another
source is read, and `total` is there when the source announced a size. A
callback that raises ends the run with that error. Neither changes anything in
the report.

### Download the content a record points to

`verify_tx` checks content and keeps none of it. `download_content` is for when
you want the bytes. It asks the `uris` of a claim at the same gateways and under
the same deny list, limits and audit trail as the verifier, writes what arrives
into a target of yours, and checks it against the `hashes` of the record while
it arrives. A connection that drops is continued where it stopped. A gateway
that serves other bytes is passed over, and so is one that keeps breaking off
after a few bytes: three requests in a row that each bring less than 64 KiB, or
a request that the gateways still to be asked would have to pay for out of
`limits.max_fetch_attempts`.

```python
from cardanowall import VerifyLimits, VerifyTxInput, download_content, verify_tx


class FileTarget:
    """A file as the target of a download."""

    def __init__(self, path: str, mode: str = "w+b") -> None:
        self._file = open(path, mode, buffering=0)

    def write(self, piece: bytes, position: int) -> None:
        self._file.seek(position)
        # A write may take a part of the piece: the rest is given again.
        rest = memoryview(piece)
        while len(rest) > 0:
            rest = rest[self._file.write(rest) :]

    def truncate(self, length: int) -> None:
        self._file.truncate(length)

    def read(self, position: int, length: int) -> bytes:
        self._file.seek(position)
        return self._file.read(length)

    def close(self) -> None:
        self._file.close()


report = await verify_tx(VerifyTxInput(tx_hash="<tx hash>", fetch_content=False))
items = report.record.get("items", []) if report.record is not None else []
if report.verdict != "valid" or len(items) == 0:
    raise SystemExit("nothing to download")
item = items[0]

target = FileTarget("content.bin")
try:
    result = await download_content(
        uris=item.get("uris", []),
        hashes=item["hashes"],
        target=target,
        limits=VerifyLimits(
            max_fetch_bytes=8 * 1024**3, max_total_fetch_bytes=None, run_timeout_ms=None
        ),
        on_progress=lambda p: print(f"{p.received}/{p.total or '?'} from {p.gateway}"),
    )
finally:
    target.close()

print(result.outcome, result.received)
```

The result is a value for everything you have to decide on:

| `outcome`         | What it says                                                                                                                                                                                                    | The target holds           |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `complete`        | The expected content arrived. `uri` and `gateway` name the source of its last byte.                                                                                                                             | the content                |
| `record_mismatch` | `uri` is an address that names its bytes (an `ipfs://` URI with a raw CID), a gateway delivered exactly those, and they do not have the `hashes` you passed. The record contradicts itself. Never with a judge. | nothing                    |
| `unavailable`     | No source delivered the content.                                                                                                                                                                                | the first `received` bytes |
| `limit`           | `limit` names it. `max_fetch_bytes`: no source delivered the content and at least one had more bytes than are accepted. `run_timeout_ms`, `max_total_fetch_bytes`, `max_fetch_attempts`: the call ended.        | the first `received` bytes |

Every `DownloadResult` also carries `failures`, one `DownloadFailure` (`uri`,
`gateway`, `reason`, `host`, `message`) for each source that did not deliver
(`declined`: the URI is not fetched at all; `denied`: the gateway is on the deny
list, `host` names it; `unreachable`; `refused`: complete content that is not
the expected one; `too_large`), and the `audit_trail` of the call. After
anything but `complete`, a later call with the same target and
`resume_from=result.received` goes on from there (open the file above with
`"r+b"` for it). The bytes of the earlier call are read back and hashed with the
rest, so nothing is taken on trust, and when they turn out to be wrong
everything is fetched again.

What is your own to fix is raised instead: `VerifierInputError` for an argument
that cannot be used, and the error of the target, of the judge or of
`on_progress` as it was raised. A call whose task is cancelled ends with
`asyncio.CancelledError`. `limits.max_fetch_bytes` is the largest content that
is accepted, however many requests it arrives in. The content is never held in
memory.

A target is three methods: `write(piece, position)` (stores the whole piece or
raises; pieces come in order, `position` is always the size so far),
`truncate(length)` and `read(position, length)` (at least one byte, at most
`length`; asked only for the bytes `resume_from` names and for a judge). Each
may be plain or `async`. A plain method is taken to block, as the file methods
above do, and is called on a thread the download keeps for its target, so the
event loop goes on meanwhile: one call at a time, in order, and none after the
download has ended, also when it was cancelled. An `async` method is awaited on
the event loop. In memory, for content that is small enough to hold:

```python
class MemoryTarget:
    def __init__(self) -> None:
        self.held = bytearray()

    def write(self, piece: bytes, position: int) -> None:
        self.held[position : position + len(piece)] = piece

    def truncate(self, length: int) -> None:
        del self.held[length:]

    def read(self, position: int, length: int) -> bytes:
        return bytes(self.held[position : position + length])
```

The ciphertext of a sealed item has no hash in the record. For it, pass a judge
in place of the hashes. It is called with each complete content a source
delivered, read back from the target as an async iterator of pieces, until it
accepts one, and answers with a `bool` or, as an `async` function does, with an
awaitable of one:

```python
from cardanowall.fetch import collect_body


async def is_the_ciphertext(content, length: int) -> bool:
    # True: this is the ciphertext. False: other bytes, ask the next source.
    # Raise when you cannot tell, for instance for want of the right key:
    # the call ends with your error and the target keeps the content.
    return opens_with_my_key(await collect_body(content), length)


sealed = await download_content(
    uris=item.get("uris", []), target=MemoryTarget(), judge=is_the_ciphertext
)
```

### Inclusion certificates

An inclusion certificate is a JSON file that proves that a content hash is a
leaf of a Merkle tree whose root a Label 309 record committed on chain. Checking
one takes two steps, and they answer different questions.

```python
import json
from datetime import UTC, datetime

from cardanowall import certificate

file = json.loads(text)

# 1. The file alone: is it a certificate, and does every proof fold to the
#    root it names?
math = certificate.verify_inclusion_certificate(file)
# math.ok, math.items (index, leaf, verified, reason), math.anchor_claim,
# math.rejection

# 2. The chain: does the transaction the file names carry that root, for a
#    tree of that size, in a block of that time, on that network?
confirmation = await certificate.confirm_inclusion_certificate(
    file, cardano_network="mainnet"
)
# confirmation.state ("confirmed" | "unconfirmed" | "rejected"), .reason, .math,
# .chain, .audit_trail
if confirmation.state == "confirmed" and confirmation.chain is not None:
    print(
        datetime.fromtimestamp(confirmation.chain.block_time, tz=UTC),
        confirmation.chain.confirmation_depth,
    )
```

`verify_inclusion_certificate` takes any JSON value, makes no network call and
raises for nothing a file can contain: a value that is not a certificate comes
back with `rejection` (its `reason` and the `path` of the member).
`read_inclusion_certificate` alone gives the certificate or that rejection.
Every item is recomputed. `ok` speaks about the arithmetic alone. Whatever the
file says about itself is the word of whoever produced it: the `verified` of an
item, and `anchor_claim` with its transaction, its block time and its
`explorer_urls`. Show these as claims, never as facts, and do not send anyone to
the links of the file to confirm it.

`confirm_inclusion_certificate` reads the transaction from explorers you choose,
with the options of `verify_tx` (`cardano_network`, `cardano_gateway_chain`,
`blockfrost_project_id`, `min_explorers`, `confirmation_depth_threshold`,
`deny_hosts`, `limits`, `fetch_outbound`), and is stopped like it, by cancelling
its task. It binds the bytes of the transaction to its hash, validates the
record it carries and looks for the commitment by root and algorithm.

| `state`       | What it says                                                 | `reason`                                                                                                                                         |
| ------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `confirmed`   | The math holds and the chain carries what the file names.    | none                                                                                                                                             |
| `rejected`    | The file is wrong: its math fails, or the chain contradicts. | none (see `math`), `NETWORK_MISMATCH`, `METADATA_NOT_FOUND`, `RECORD_INVALID`, `ROOT_NOT_IN_RECORD`, `TREE_SIZE_MISMATCH`, `BLOCK_TIME_MISMATCH` |
| `unconfirmed` | This run could not establish it. Another run may.            | `TX_NOT_FOUND`, `PROVIDER_UNAVAILABLE`, `TX_INTEGRITY_MISMATCH`, `INSUFFICIENT_CONFIRMATIONS`                                                    |

A file whose math fails is rejected without a network call. The time to show is
`chain.block_time`: it is read from the chain in this run, like
`chain.block_slot`, `chain.confirmation_depth` and `chain.sources` (what each
explorer said). `chain` is there once the commitment was found in the record.

A producer makes the file with
`certificate.build_inclusion_certificate(anchor=..., merkle=..., leaves=..., targets=...)`,
which refuses an empty list of targets and a root the leaves do not hash to. A
target with an `index` names one of several equal leaves.
`certificate.encode_cose_inclusion_proof(item, merkle, anchor)` gives the CBOR
proof of one item; it recomputes the item first and refuses one that does not
fold to the root.

### The conformance command

The package installs `cardanowall-sdk-conformance`, the verifier as a program:
one transaction in, the report as JSON on standard output, the verdict as the
exit code.

```sh
cardanowall-sdk-conformance <tx-hash> [--gateway <koios-url>]... [--threshold <blocks>]
# or:
python -m cardanowall.conformance <tx-hash>
```

| Exit code | Meaning                                                                                  |
| --------- | ---------------------------------------------------------------------------------------- |
| 0         | `valid`                                                                                  |
| 1         | `failed`                                                                                 |
| 2         | `unverifiable`                                                                           |
| 3         | `pending`                                                                                |
| 4         | the command itself failed: arguments it cannot use, or a run that ended without a report |

`--version` prints the version of the package.

### Validate raw record bytes — pure, no I/O

`validate_poe_record` (re-exported from `poe_standard`) is a pure function over
canonical-CBOR bytes. It returns a discriminated result: `ValidateOk` carries the
typed record, `ValidateFail` carries the structured issue list.

```python
from cardanowall import validate_poe_record
from cardanowall.poe_standard import ValidateOk

result = validate_poe_record(record_bytes)  # bytes
if isinstance(result, ValidateOk):
    print(result.record["v"])               # the parsed record
else:
    for issue in result.issues:
        print(issue.code, issue.path)        # e.g. "SCHEMA_MISSING_REQUIRED"
```

### Publish with the gateway-agnostic client

The client targets **any** Label 309 gateway. `base_url` is **required** and used
verbatim — it is the **full versioned base**, including the API version segment
(e.g. `https://gateway.example.com/api/v1`); each request appends only a resource
suffix (`/records`, `/poe/quote`, …) to it. `api_key` is an **opaque bearer
token** forwarded as `Authorization: Bearer <key>` with no format assumptions.
`gateway.example.com` below is only one example deployment — substitute any
conformant gateway, including a self-hosted one.

```python
import asyncio
from cardanowall import Label309Client, signer_from_seed

async def main() -> None:
    signer = signer_from_seed(seed=b"\x00" * 32)  # 32-byte seed; SDK never sees the private key persisted
    async with Label309Client(
        base_url="https://gateway.example.com/api/v1",
        api_key="<opaque-bearer>",
    ) as client:
        quote = await client.poe.quote(
            record_bytes=200, recipient_count=0, file_sizes=[],
        )
        out = await client.poe.publish_content(
            content="hello world",            # also accepts bytes
            quote_id=quote["quote_id"],
            signer=signer,
        )
        print(out["id"], out["status"])

asyncio.run(main())
```

The hash-only flows (`publish_content`, `publish_prehashed`) and the low-level
`publish` / `publish_batch` take a caller-supplied `quote_id`: request a quote
first (it locks the USD price for a 15-minute TTL) and pass the returned
`quote_id` to the call. The quote is consumed atomically with the record insert.
`publish_content` also co-hashes the content under several algorithms
(`hash_algs=["sha2-256", "blake2b-256"]`, bound into one item), and both content
flows accept optional `uris` (already-pinned `ar://` / `ipfs://` content mirrors)
and a `supersedes` link to an earlier record.

The internally-quoting helpers price their exact record shape themselves and
take **no** `quote_id`: `publish_merkle`, and the sealed flow's `submit_sealed`
/ `publish_sealed`. They quote, enforce an optional `max_usd_micros` cap, and
refresh the price lock if a slow upload outlived it. `quote_prepared_seal`
returns a price preview a caller may hand to `submit_sealed` via its `quote`
argument. A preview is a price the user has seen, so unless `max_usd_micros` is
given its amount is also the cap: an expired preview is re-quoted, and if the
new price is higher the submit fails with `MaxUsdExceededError` before anything
is uploaded. Storage is charged when the bytes are stored; the publish charges
the rest. So the cap is checked against the quote before anything is stored,
and then before each further upload and before the publish, against what storage
was charged so far, plus a forecast for the files still to be stored, plus what
the publish will charge. One upload can still cost more than was quoted for it,
because the gateway names its charge afterwards; nothing further is spent then.

### Publish a sealed PoE — encrypted to one or more recipients

`publish_sealed` is the one-shot sealed flow: it seals every item to the
recipient public keys (age-style sealed envelope), quotes internally, uploads
each ciphertext to Arweave, and publishes the multi-item record. `items` is a
**list** of `bytes`/`str` (one sealed item each — a bare `str` is rejected, so
wrap a lone value in a list); `recipients` are raw KEM public keys (the
post-quantum X-Wing hybrid by default, 1216 bytes each). It takes **no**
`quote_id` — pass `max_usd_micros` to cap the internally-fetched price. The
result is a `SealedSubmission` (the gateway `response`, the published
`record_bytes`, and the `ar://` `uris`).

```python
import asyncio
from cardanowall import Label309Client, derive_keys_from_seed

async def main() -> None:
    # In practice the recipient shares this key; here we derive it from a seed.
    recipient_pub = derive_keys_from_seed(b"\x11" * 32)["mlkem768x25519"]["public_key"]
    async with Label309Client(
        base_url="https://gateway.example.com/api/v1",
        api_key="<opaque-bearer>",
    ) as client:
        submission = await client.poe.publish_sealed(
            items=[b"secret report", "second attachment"],  # a LIST, one sealed item each
            recipients=[recipient_pub],                      # X-Wing public keys (1216 bytes)
            max_usd_micros=500_000,                          # refuse above $0.50
        )
        print(submission.response["id"], submission.response["status"])
        print(submission.uris)   # the ar:// URI of each item's ciphertext

asyncio.run(main())
```

If it fails, the `SubmitSealedError` carries the `prepared` seal the call made
and everything already stored, and the retry is the same call with that error
added: `publish_sealed(items=..., recipients=..., retry=err)`. It never
encrypts, stores or publishes twice. Nothing is persisted before the call, so a
flow that must survive a crash uses the two phases below. So does a caller that
may cancel the task (a timeout around the call, a task group that stops its
tasks): a cancelled call raises `asyncio.CancelledError`, which carries nothing,
while `submit_sealed` hands each receipt to `on_uploaded` before anything else
is awaited.

### Two-phase sealed publish with crash-safe resume

For flows that must survive a crash (CI jobs, multi-GB ciphertexts), split the
sealing from the network round-trips. `seal_prepare` is pure and offline: it
hashes and encrypts every item and returns a `PreparedSeal` that serializes to
the portable `prepared_seal_json_v1` artifact (`to_json()` / `from_json()`, the
latter re-verifying its fingerprint and holding the seal to the limits a fresh
one keeps: at most 1024 slots and 65,536 bytes of envelope, and Argon2id
parameters within the reference ceiling). Persist that artifact, then `submit_sealed`
quotes, uploads, and publishes. If it fails, the `SubmitSealedError` holds
everything a retry needs: `prepared` (the seal itself), `uploads` (an
`UploadReceipt` for every ciphertext already stored), `upload_session` (a
chunked upload that stopped part-way, if there is one) and `record_bytes` (the
encoded record, once it was assembled). Repeat the call with the last three
added (as `uploaded`, `upload_session` and `record_bytes`): nothing that is
already stored is uploaded or paid for twice, and a record that was already
assembled is published as it is. To lose nothing even if the process is killed
or the task is cancelled, pass `on_uploaded`: it is called with each receipt
the moment that upload is final, before the next upload or the publish starts.
A large ciphertext travels in chunks, and `on_upload_session` is called with its
session before the first one: passed back as `upload_session`, it continues the
upload from the chunks the gateway holds.

Always pass all three. When it is not known whether a publish went through,
`record_bytes` is what keeps the retry from paying twice: the gateway
recognises a record it already has, and a record assembled again may have other
bytes, because a signer need not sign the same way twice. Without
`record_bytes` the retry runs with the same `signer`, `supersedes` and price
cap as the first call.

A killed process leaves no error to read `record_bytes` from. The next run then
assembles the record again, which gives the same bytes as long as the signer
gives the same signature. If yours does not (a remote signer may randomise),
let it store each signature before it returns it, and return the stored one
when it is asked to sign the same bytes again.

Requests that can be repeated safely (chunk uploads, status reads, completing a
chunked upload) are retried up to four times on a network error, a timeout, or
HTTP 408, 429 and 5xx. A quote, a publish and the creation of an upload session
are sent once. HTTP 401, 402 and 403 are raised at once and leave a chunked
upload in place, so after a top-up the same call continues it.

```python
import asyncio
import functools
from cardanowall import Label309Client, derive_keys_from_seed
from cardanowall.client import PreparedSeal, SubmitSealedError, seal_prepare

async def main() -> None:
    recipient_pub = derive_keys_from_seed(b"\x11" * 32)["mlkem768x25519"]["public_key"]

    # Phase 1 — pure and offline: no network, nothing secret leaves the host.
    prepared = seal_prepare(items=[b"page one", b"page two"], recipients=[recipient_pub])

    # Persist the portable artifact; from_json re-verifies its fingerprint on load.
    prepared = PreparedSeal.from_json(prepared.to_json())

    async with Label309Client(
        base_url="https://gateway.example.com/api/v1",
        api_key="<opaque-bearer>",
    ) as client:
        # Phase 2 — online: quote → upload each ciphertext → publish.
        submit = functools.partial(
            client.poe.submit_sealed,
            prepared=prepared,
            max_usd_micros=1_000_000,  # refuse to spend more than $1
        )
        try:
            submission = await submit()
        except SubmitSealedError as err:
            # The same call plus what the error holds. Now, or in a later run
            # that restored the three from disk.
            submission = await submit(
                uploaded=err.uploads,
                upload_session=err.upload_session,
                record_bytes=err.record_bytes,
            )
        print(submission.response["id"], submission.uris)

asyncio.run(main())
```

### Publish a passphrase-sealed PoE

To deliver to someone who has no Label 309 identity, seal to a **shared
passphrase** instead of recipient keys: anyone who knows it can open the record,
with no delivery address involved. The passphrase surface mirrors the recipient
one — the pure `passphrase_seal_prepare(...)` feeding `submit_passphrase_sealed(...)`
(with `quote_prepared_passphrase_seal(...)` for a preview, and the same
receipts, upload session and record bytes on failure), and
`publish_passphrase_sealed(...)` as the one-shot wrapper with the same `retry`.
A `PreparedPassphraseSeal` serializes to the portable
`prepared_passphrase_seal_json_v1` artifact (`to_json()` / `from_json()`), which
holds the ciphertext and the public parts of the envelope, never the
passphrase, so another process can finish the publish without knowing it. Read
the passphrase from the environment or a prompt, never a source-embedded
literal:

```python
import asyncio
import os
from cardanowall import Label309Client

async def main() -> None:
    passphrase = os.environ["SEAL_PASSPHRASE"]
    async with Label309Client(
        base_url="https://gateway.example.com/api/v1",
        api_key="<opaque-bearer>",
    ) as client:
        submission = await client.poe.publish_passphrase_sealed(
            items=[b"quarterly numbers"],            # a LIST, one sealed item each
            passphrase=passphrase,
            hash_algs=["sha2-256", "blake2b-256"],   # co-hash the item under both
            max_usd_micros=500_000,                  # refuse above $0.50
        )
        print(submission.response["id"], submission.uris)

asyncio.run(main())
```

A recipient opens it by passing the passphrase to `verify_tx`: a
`DecryptionPassphrase` credential joins the same keyring as any recipient key
and is tried against every sealed item.

## API overview

### Verifier (`cardanowall.verifier`, top-level re-exports)

- `verify_tx(VerifyTxInput(...))` / `verify_resolved(VerifyResolvedInput(...))`:
  the full pipeline. Both return a `VerifyReport`, raise `VerifierInputError`
  for an argument they cannot work with, and end with `asyncio.CancelledError`
  when their task is cancelled.
- `download_content(uris=..., target=..., hashes=... or judge=...)`: the bytes
  of a claim into a target of yours. It returns a `DownloadResult` (`complete`,
  `record_mismatch`, `unavailable`, `limit`). Types: `DownloadTarget`,
  `DownloadJudge`, `DownloadProgress`, `DownloadFailure`.
- `resolve_cardano_tx(...)`: steps 1 and 2 alone, the transaction from the
  explorers, bound to its hash, with its chain facts (`ResolvedTx`), or a
  `ResolveFailure` with its code.
- `verify_record_signatures`, `bind_transaction_bytes`,
  `verify_ipfs_cid_binding`, `parse_cid`, `decode_tx_witnesses`,
  `decode_tx_summary`: single stages.
- `detect_conformance_profile`, `profile_at_least`, `out_of_profile_issues`: the
  four conformance profiles (`core`, `signed`, `sealed`, `recipient-sealed`).
- `CONFIRMATION_DEPTH_THRESHOLD_DEFAULT` (15), `ARWEAVE_GATEWAY_DEFAULTS`,
  `EXIT_CODE_FOR_VERDICT`, `verify_report_to_dict` (the report as plain JSON
  values).
- Types: `VerifyTxInput`, `VerifyResolvedInput`, `VerifyReport`, `VerifyLimits`,
  `VerifyProgress`, `OnPlaintext`, `OnProgress`, `DecryptionRecipient`,
  `DecryptionPassphrase`.

The three verifier roles:

- **Structural validator**: `validate_poe_record(data)`, a pure function over
  the CBOR bytes. No I/O, no signatures, no decryption. Returns
  `ValidateOk | ValidateFail`.
- **Public verifier**: `verify_tx` without a keyring, or under a profile below
  `recipient-sealed`. It fetches the metadata, runs the structural validator,
  verifies record signatures and checks the content of items that are not
  sealed. It does not decrypt.
- **Recipient verifier**: `verify_tx` under the profile `recipient-sealed` (the
  default) with a `decryption` keyring: the public verifier, and it opens sealed
  items, checks their plaintext against the hashes of the record and hands it
  to `on_plaintext`.

### Certificates (`cardanowall.certificate`)

- `verify_inclusion_certificate(value)`: the math of the file itself, no
  network. `confirm_inclusion_certificate(value, ...)`: the math and then the
  anchor on chain.
- `read_inclusion_certificate`, `build_inclusion_certificate`,
  `encode_cose_inclusion_proof`, `encode_ietf_inclusion_proof`, and the
  constants a certificate carries verbatim.
- Types: `InclusionCertificateV1`, `InclusionCertificateVerifyResult`,
  `InclusionCertificateItemVerdict`, `InclusionCertificateRejection`,
  `InclusionCertificateConfirmResult`, `InclusionCertificateChain`,
  `CertificateAnchor`, `CertificateMerkle`, `CertificateTarget`.

### Network layer (`cardanowall.fetch`)

- `wrap_fetch_outbound(transport, audit_trail, deny_hosts=..., limits=...)`
  gives the egress of a run. It refuses a denied host before anything is sent,
  follows the redirects of an Arweave gateway (https only, to the host the
  fetch started from or a subdomain of it, at most `MAX_REDIRECT_HOPS`), reads
  the body, counts it, stops at the byte ceiling and at the time limits, closes
  what it does not read to the end, and writes one `HttpCallRecord` (`url`,
  `method`, `status`, `bytes`, `duration_ms`, `purpose`) for every call, the
  failed ones included.
- A transport (`FetchOutbound`) makes exactly one request and follows no
  redirect: `async (url, FetchOutboundOptions) -> FetchOutboundResult`, whose
  `body` is an async iterator of `bytes` or, for a transport of your own, one
  `bytes`. `default_fetch_outbound` does this with `httpx`; it contacts a host
  of this machine directly, whatever proxy the environment names. Pass your own
  as `fetch_outbound` to decide how the run reaches the network; it needs no
  limits and no counting of its own.
- `collect_body(body)` gives a whole body in memory, `body_of_bytes(data)` a
  body from bytes.
- Errors, told apart by `code`: `DenyHostError`, `BodyTooLargeError`,
  `OutboundTimeoutError`, `RunLimitError`, `RedirectRefusedError`,
  `OutboundFailedError`, `UnsupportedTargetError`.
- `DENY_HOSTS_DEFAULT`, `matches_deny_list`, `canonical_host`: the deny list is
  a filter on names and IP literals. It does not resolve names, so it is no
  protection against a name that points at an internal address.

### Gateway-agnostic client (`cardanowall.client`)

`Label309Client(base_url=..., api_key=..., http_client=..., timeouts=...)`
exposes three namespaces. Every request has a time limit that the client keeps
itself, so it also holds with a caller-supplied `http_client`: 60 seconds for
an ordinary request, longer for requests that carry or store file bytes.
`timeouts=ClientTimeouts(request_seconds=..., upload_seconds=...)` changes the
two base limits; a request that runs out of time raises `RequestTimeoutError`.
`poe.wait(...)` gives up after 30 minutes unless told otherwise.

Without an `http_client` of your own, a proxy the environment names
(`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, less the hosts in `NO_PROXY`) is used
for every host except this machine: a request to `localhost`, to an address in
127.0.0.0/8 or to `::1` is always sent directly, so a gateway on the same
machine is never reached through a proxy. An `http_client` you pass in is used
as it is.

- `client.poe` — `quote(...)`, `publish_content(...)` (with `hash_algs`
  co-hashing + optional `uris`), `publish_merkle(...)` (one-call high-level
  flows), the two-phase sealed surface — the pure `seal_prepare(...)` (to
  recipients) / `passphrase_seal_prepare(...)` (to a shared passphrase), both
  from `cardanowall.client`, feeding `quote_prepared_seal(...)` /
  `submit_sealed(...)` and `quote_prepared_passphrase_seal(...)` /
  `submit_passphrase_sealed(...)`, with `publish_sealed(...)` /
  `publish_passphrase_sealed(...)` as the one-shot wrappers — plus the
  low-level `uploads(...)`, `publish(...)`, `publish_batch(...)` wire-shape
  methods. A `PreparedSeal` serializes to the portable `prepared_seal_json_v1`
  artifact (`to_json()` / `from_json()`), so a failed publish retries from
  persisted material without ever re-encrypting. `SubmitSealedError` carries
  the `prepared` seal, the `UploadReceipt`s, an unfinished `upload_session` and
  the `record_bytes`.
- `price_after_storing(uploaded_under=..., to_consume=..., charges=...)` (from
  `cardanowall.client`): the total price of a publish whose files you stored
  yourself with `upload_resumable`. Storage is charged when the bytes arrive,
  so compare this, not the total of a refreshed quote, with the price you
  agreed to. `price_while_storing(quote=..., files=...)` gives that price
  between two uploads: each file is a `FileToStore(bytes, charged_usd_micros)`,
  and one that is not stored yet, or was stored before this publish, counts
  with its share of the quoted storage.
- `client.records` — `get(tx_hash)` to read a record by transaction hash,
  `list(...)` to page through the feed and `count(...)` to count one
  publisher's records. Both take the filters `signer`, `scheme`, `sealed`,
  `from_block` / `to_block` and `from_time` / `to_time`. `sealed=True` means
  "sealed records", not "addressed to you": the feed does not know recipients,
  so a recipient lists sealed records and tries to open each one locally.
- `client.account` — `balance()` and account-scoped reads.

All client failures raise typed errors inheriting from `Label309HttpError`:
`RateLimitedError`, `InsufficientFundsError`, `AccountInArrearsError` (402, the
account owes money and may publish nothing until a top-up clears the debt;
carries the negative `balance_usd_micros` and `top_up_url`), `QuoteExpiredError`,
`QuoteAlreadyConsumedError`, `QuoteNotFoundError`,
`IdempotencyConflictError`, `UnauthenticatedError`, `InsufficientScopeError`,
`RecordNotFoundError`, `MalformedCborError`, `InvalidBodyError`,
`PartialUploadError`, and others. `InvalidClientConfigError` is raised eagerly if
`base_url` is missing. Two failures are not HTTP errors: `MalformedResponseError`
(the gateway answered with a success status and a body that is not the expected
shape; it carries the status and the endpoint) and `RequestTimeoutError`.

### Wire format (`cardanowall.poe_standard`)

- `encode_poe_record(record)`: canonical CBOR for chain submission, validated
  as a public verifier would validate it. It reads its own output back through
  the structural validator and raises `InvalidRecordError` (its `issues` are
  the validator's list) for a record a verifier would reject, so nothing
  invalid leaves as bytes. A record that lists a critical extension in `crit`
  is written only when the caller names that extension:
  `encode_poe_record(record, supported_critical_extensions={...})`.
- `encode_record_body_for_signing(record)`: the record body with `sigs`
  removed, which record-level signatures cover, for a producer about to sign.
  Checked the same way; signature entries are not judged, because `sigs` is
  removed first.
- `encode_signed_record_body(record)`: the same bytes without the check, for a
  verifier that re-encodes a record it has already validated under its own
  options.
- `validate(bytes)` (re-exported as `validate_poe_record`) — the structural
  validator; `ValidateOk` / `ValidateFail` / `ValidationIssue` / `ErrorCode` /
  `SEVERITY`.
- `PoeRecord` and the schema TypedDicts (`Item`, `Slot`, `EncryptionEnvelope`,
  `MerkleCommit`, …).

### Primitives, identity, and signing

- `cardanowall.hash` — `sha2_256`, `blake2b_256`, `dual_hash`, `dual_hash_stream`.
- `cardanowall.merkle` — `merkle_sha2_256_root`,
  `merkle_sha2_256_inclusion_proof`, `merkle_sha2_256_verify_inclusion`,
  `encode_leaves_list` / `decode_leaves_list`.
- Sealed PoE: `ecies_sealed_poe_wrap` / `ecies_sealed_poe_unwrap`, their
  stream twins `ecies_sealed_poe_seal_stream` / `ecies_sealed_poe_unwrap_stream`,
  and the passphrase pair `passphrase_sealed_poe_seal` /
  `passphrase_sealed_poe_open` with its stream twins (see "Seal and open
  directly" below).
- Recipients: `encode_age_x25519_recipient`, `encode_age_xwing_recipient`,
  `parse_age_recipient`. White space around a recipient string or an encoded
  seed is ignored (exactly the Unicode White_Space set); a byte order mark is
  refused.
- Seed derivation — `derive_ed25519_keypair_from_seed`,
  `derive_x25519_keypair_from_seed`, `derive_mlkem768x25519_keypair_from_seed`.
- Seed identity — `derive_keys_from_seed`, `recipients_from_seed`,
  `signer_from_seed`, `recipient_secret_keys_from_seed`,
  `decrypt_sealed_from_seed`.
- Stable identifiers — `encode_prefixed_id` / `decode_prefixed_id`,
  Crockford base32 codecs, and the ID prefix/pattern constants.

See `src/cardanowall/__init__.py` for the exhaustive `__all__`.

### Seal and open directly

The client seals for you; these are the primitives underneath, for a caller
that stores the ciphertext itself.

```python
import hashlib
from cardanowall import (
    derive_keys_from_seed,
    ecies_sealed_poe_unwrap,
    ecies_sealed_poe_wrap,
)

keys = derive_keys_from_seed(b"\x11" * 32)["mlkem768x25519"]
plaintext = b"secret report"
hashes = {"sha2-256": hashlib.sha256(plaintext).digest()}

# The KEM is named on every seal. Prefer "mlkem768x25519" (hybrid post-quantum,
# 1216-byte keys); "x25519" seals to classical 32-byte keys.
sealed = ecies_sealed_poe_wrap(
    plaintext=plaintext,
    recipient_public_keys=[keys["public_key"]],
    hashes=hashes,
    kem="mlkem768x25519",
)

opened = ecies_sealed_poe_unwrap(
    envelope=sealed.envelope,
    ciphertext=sealed.ciphertext,
    hashes=hashes,
    recipient_secret_key=keys["secret_seed"],
)
if opened.matched:
    ...  # opened.plaintext is the content the record names: it matched every digest in hashes
else:
    ...  # opened.reason: WRONG_RECIPIENT_KEY, TAMPERED_HEADER, TAMPERED_CIPHERTEXT
    #      or CONTENT_HASH_MISMATCH; no plaintext is returned
```

Sealing and opening check the content against `hashes` themselves. Sealing
refuses a plaintext that does not match the digests (`EciesSealedPoeError` with
code `CONTENT_HASH_MISMATCH`) before anything is encrypted, and opening never
hands back a plaintext other than the one the record names. A name in `hashes`
that the registry does not know, or a digest of the wrong length, is refused on
both sides before any key work. A recipient key that cannot be sealed to (wrong
length, a small-order point, an ML-KEM key that fails the modulus check) raises
`INVALID_RECIPIENT_KEY` with the `index` of the key.

Sealing takes as many recipients as a reader accepts (1024 slots and 65536
bytes of envelope, which is 695 classical or 55 hybrid recipients) and refuses
more before anything is encrypted. A Cardano transaction carries less than
that.

A passphrase seal draws a 16-byte salt and uses Argon2id parameters between the
registry floors and the reference ceiling `PASSPHRASE_ARGON2_CEILING` (2 GiB of
memory, 16 passes, 8 lanes). Opening refuses a record that asks for more before
Argon2id runs; `limits=PassphraseOpenLimits(...)` raises or lowers what one
call is willing to spend.

Content keys, nonces, salts and ephemeral secrets are always drawn fresh. The
variants that take fixed ones, for reproducing published vectors, live in
`cardanowall.testing` and are not for production code: the `..._deterministic`
twins of the sealing functions, and `seal_prepare_with_rng` /
`passphrase_seal_prepare_with_rng`, which run the client's prepare step on a
byte source you supply. A seal made with them is predictable and never belongs
in a published record. Fixing the randomness of an ML-KEM encapsulation there
needs the `kyber-py` package, which is not installed with the SDK.

#### Large content as a stream

`ecies_sealed_poe_seal_stream` / `ecies_sealed_poe_unwrap_stream` (and
`passphrase_sealed_poe_seal_stream` / `passphrase_sealed_poe_open_stream`)
process content chunk by chunk without holding it in memory. The source is any
iterable of `bytes`, in reads of any size.

```python
import os
from cardanowall import SealedStreamError, ecies_sealed_poe_unwrap_stream

plaintext = ecies_sealed_poe_unwrap_stream(
    envelope=envelope,
    ciphertext=ciphertext_chunks,   # any iterable of bytes
    hashes=hashes,
    recipient_secret_key=secret_key,
)
try:
    with open(temporary_path, "wb") as out:
        for chunk in plaintext:
            out.write(chunk)
except SealedStreamError as error:
    os.remove(temporary_path)
    raise  # error.reason: the same four reasons as the buffered opener
except BaseException:
    os.remove(temporary_path)
    raise
os.replace(temporary_path, final_path)
```

Plaintext handed out by a stream opener is tentative until the iteration has
ended. The iteration ends normally only when every chunk authenticated, the
last one was marked last, and the whole plaintext matched `hashes`; in every
other case it raises: a `SealedStreamError` naming the reason, or the source's
own error when reading the ciphertext failed. There is no separate outcome to
read. So write the chunks to a private temporary file and rename it into place
only after the iteration finished without an error, and delete it otherwise. A
mistake in the call or in the envelope raises its typed `EciesSealedPoeError`
from the call itself, before anything is read.

On the sealing side the call returns `(envelope, ciphertext)` and the last
sealed chunk is held back until the whole input has been hashed: a ciphertext
stream that ended without an error is complete and matches `hashes`, and one
that raised has no end and no reader accepts it.

A stream (`SealedPoeStream`) is stopped by not asking for its next chunk, and
given up with `close()`, which closes the source it was reading, whether or not
a chunk was ever asked for. Every ending above closes the source too. A stream
that is only dropped is not closed, so call `close()` when you stop early.

### Raw-seed identity, end to end

A developer holding a 32-byte seed can sign, address recipients, and decrypt
without any account envelope. The hybrid post-quantum KEM (X-Wing,
ML-KEM-768 + X25519) is exposed alongside the classical X25519 path.

```python
from cardanowall import (
    derive_keys_from_seed,
    recipients_from_seed,
    signer_from_seed,
)

seed = b"\xff" * 32
keys = derive_keys_from_seed(seed)            # ed25519 / x25519 / mlkem768x25519 keypairs
recipients = recipients_from_seed(seed)       # {"age": "age1...", "age1pqc": "age1pqc..."}
signer = signer_from_seed(seed)               # a path-1 Signer for client.poe.publish_*
```

### Off-host signing

If you build the record yourself and sign on a separate host (KMS, HSM, an
air-gapped machine), `prepare_sig_structure` gives the exact bytes for the
Ed25519 signer, and `assemble_cose_sign1` turns its signature into an entry of
`sigs`. The SDK never needs the private key.

```python
from cardanowall.client import assemble_cose_sign1, prepare_sig_structure
from cardanowall.poe_standard import PoeRecord

record: PoeRecord = {"v": 1, "items": [{"hashes": {"sha2-256": digest}}]}
sig_structure, _ = prepare_sig_structure(record=record, signer_pubkey=public_key)
signature = my_hsm.sign(sig_structure)   # Ed25519 over these bytes as they are
_, sig_entry = assemble_cose_sign1(
    record=record, signer_pubkey=public_key, signature=signature
)
record["sigs"] = [sig_entry]
```

The pair `prepare_sig_structure_hashed` / `assemble_cose_sign1_hashed` does the
same in the CIP-8 hashed mode, for a hardware signer that cannot take the whole
record. `build_to_sign(record)` is the payload inside the structure and not what
the signer signs. All of them refuse a record the structural validator rejects
(`InvalidRecordError`); a record that lists a critical extension in `crit` is
signed only when `supported_critical_extensions` names it.

## Cross-implementation parity

`cardanowall-sdk` is a **byte-identical parity twin** of `@cardanowall/sdk-ts`
and the `cardanowall` Rust crate. The canonical-CBOR encoder, the structural
validator and its error codes, the COSE_Sign1 signing input, the sealed-PoE
envelope, the Merkle leaves-list codec, and the seed-derived recipient strings
are all pinned to the **same shared known-answer vectors** mirrored byte-for-byte
across all three languages. This guarantees that:

- a record encoded in Python produces the exact bytes that go on chain in TS/Rust;
- a record that validates here validates identically everywhere (same verdict,
  same error codes);
- an `age1...` / `age1pqc...` recipient string derived from a seed is identical
  across SDKs, so cross-SDK senders and recipients interoperate.

## Standard and service independence

A Label 309 proof verifies from three inputs only: the **transaction metadata**,
optionally the **content bytes**, and a **public blockchain explorer**. No
issuer server sits in the trust path. `verify_tx` contacts only the explorers
and gateways of the run, sends every request through one egress (every call is
a row of `VerifyReport.audit_trail`), and refuses the hosts of `deny_hosts`. So
the standalone verifier can be pointed at any infrastructure and its verdict
does not rest on the service that published the record.

## Relation to the other packages

- **`@cardanowall/crypto-core`** — closed-catalogue cryptographic primitives
  (hash, KDF, signature, KEM, AEAD, CBOR, COSE, sealed-PoE, discovery, Merkle,
  recipient encoding, seed derivation). The portable building blocks.
- **`@cardanowall/poe-standard`** — the Label 309 wire-format library: record
  schema, canonical-CBOR encoder, pure structural validator, and error-code
  catalogue.
- **`@cardanowall/sdk-ts`** — the browser + Node TypeScript SDK; the reference
  this package mirrors.
- **`cardanowall-sdk` (this package)** — the Python SDK; the byte-parity twin.
- **`cardanowall` (Rust crate)** — the Rust SDK; the byte-parity twin in Rust.
  (The `cardanowall` CLI binary is a separate crate built on it.)

## License

Apache-2.0 — see [LICENSE](./LICENSE).

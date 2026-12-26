"""Decrypting a sealed item (recipient verifier).

The ciphertext is obtained like any other bytes of a claim, and every
credential of the keyring that fits the item's key path is tried on every
copy. What a failure means:

* no slot accepts the key (WRONG_RECIPIENT_KEY): the caller is not a
  recipient. The slots are on chain, so no other copy of the ciphertext
  changes it, and it says nothing against the record;
* the authenticated header does not hold (TAMPERED_HEADER): also decided by
  on-chain data, and it does condemn the record;
* the stream is broken under a key that is proven right
  (TAMPERED_CIPHERTEXT): the copy is bad. That condemns the record when the
  copy is attributable, and the gateway otherwise;
* on the passphrase path, the key does not reproduce the commitment at the
  head of the blob: a mistyped passphrase and an altered blob look the same.
  Unless another copy proves the passphrase right, the run cannot tell, and
  the record is not condemned;
* it decrypts, and the plaintext does not have the item's digests
  (URI_INTEGRITY_MISMATCH): the sender sealed something else than the record
  claims.

The outcome does not depend on the order of the credentials: on each copy
they are tried until one is proven right, and the strongest finding wins.

A passphrase is turned into a key by Argon2id, which is made to be slow and
to take memory, and a record decides how many items ask for it. So a key is
derived only once a ciphertext that could be one is in hand, once per item
and passphrase, and never after the time of the run is up: the item then
ends like every claim a limit of the run cuts.
"""

from __future__ import annotations

import inspect
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Final as Constant
from typing import cast

from cardanowall.fetch.egress import pass_pending_cancel
from cardanowall.poe_standard import ErrorCode, Item, error_code_registry_index

from .content import (
    Accept,
    Accepted,
    Claim,
    ClaimContext,
    Condemned,
    Final,
    Judgement,
    NotAttempted,
    Reject,
    Undecided,
    walk_claim,
)
from .digests import in_memory
from .issues import IssuePath
from .off_loop import off_loop
from .sealed_open import (
    InputFailure,
    Opened,
    OpenOutcome,
    Unopened,
    derive_key,
    is_shorter_than_any_blob,
    is_slots_path,
    open_with_key,
    open_with_recipient_keys,
    passphrase_refusal,
)
from .types import ContentCheck, DecryptionOutcome, OnPlaintext


@dataclass(frozen=True)
class ItemDecryptionResult:
    content_check: ContentCheck
    decryption: DecryptionOutcome


#: A finding that settles the item, whoever served the copy. Three of them are
#: about the envelope and the credential, which no other copy changes. The
#: fourth, another plaintext, is about a copy that opened under the
#: authenticated envelope: that attributes it to the record by itself.
_Finding = Unopened | InputFailure

_STREAM_BROKEN: Constant = (
    "the bytes are not an intact ciphertext of this item: they do not decrypt"
)
_TYPO_OR_TAMPERING: Constant = (
    "no passphrase of the keyring opens the ciphertext: either the passphrase is wrong, "
    "or the ciphertext was altered. The bytes cannot tell the two apart"
)


# Every credential on one copy; the strongest finding wins.
def _judge_copy(outcomes: Sequence[OpenOutcome]) -> Judgement[bytes, _Finding]:
    for outcome in outcomes:
        if isinstance(outcome, Opened):
            return Accept(outcome.plaintext)
    for kind in ("other_plaintext", "header_altered", "not_a_recipient"):
        for outcome in outcomes:
            if isinstance(outcome, Unopened) and outcome.kind == kind:
                return Final(outcome)
    for outcome in outcomes:
        if isinstance(outcome, InputFailure):
            return Final(outcome)
    if any(
        isinstance(outcome, Unopened) and outcome.kind == "stream_broken" for outcome in outcomes
    ):
        return Reject("TAMPERED_CIPHERTEXT", _STREAM_BROKEN)
    return Reject("TAMPERED_CIPHERTEXT", _TYPO_OR_TAMPERING, unsure=True)


def _unopened(code: ErrorCode | None) -> ItemDecryptionResult:
    return ItemDecryptionResult("not_checked", DecryptionOutcome(decrypted=False, code=code))


async def decrypt_item(
    *,
    item: Item,
    item_index: int,
    recipient_secret_keys: Sequence[bytes],
    passphrases: Sequence[str],
    supplied: bytes | None,
    on_plaintext: OnPlaintext | None,
    ctx: ClaimContext,
) -> ItemDecryptionResult:
    """``supplied`` is ciphertext the caller supplied for this item."""
    item_path: IssuePath = ("items", item_index)
    enc_path: IssuePath = (*item_path, "enc")
    enc = item["enc"]
    hashes = cast("Mapping[str, bytes]", item["hashes"])
    slots = is_slots_path(enc)

    # The two key paths exclude each other on a valid record, and each takes
    # one shape of credential.
    if len(recipient_secret_keys if slots else passphrases) == 0:
        ctx.issues.add(
            "WRONG_DECRYPTION_INPUT_SHAPE",
            enc_path,
            "the item is sealed to recipient keys and the keyring holds none"
            if slots
            else "the item is sealed to a passphrase and the keyring holds none",
        )
        return _unopened("WRONG_DECRYPTION_INPUT_SHAPE")
    if supplied is None and not ctx.fetch_content:
        return _unopened(None)

    # A passphrase that cannot be used at all is known before anything is
    # fetched.
    refused: list[InputFailure] = []
    usable: list[str] = []
    if not slots:
        for passphrase in passphrases:
            failure = passphrase_refusal(passphrase)
            if failure is None:
                usable.append(passphrase)
            else:
                refused.append(failure)

    # Reported only when nothing opened the item: one credential that works
    # makes the others' failures irrelevant.
    def report_refused() -> ErrorCode | None:
        codes = sorted({failure.code for failure in refused}, key=error_code_registry_index)
        for code in codes:
            ctx.issues.add(
                code, enc_path, next(failure.message for failure in refused if failure.code == code)
            )
        return codes[0] if codes else None

    if not slots and len(usable) == 0:
        return _unopened(report_refused())

    # The keys of this item, each derived when a copy first asks for it.
    keys: dict[str, bytes | None] = {}

    async def key_of(passphrase: str) -> bytes | None:
        if passphrase in keys:
            return keys[passphrase]
        # Raises the limit of the run when its time is up, and ends a run
        # the caller gave up.
        await ctx.egress.check_run()
        derived = await off_loop(partial(derive_key, enc=enc, passphrase=passphrase))
        if isinstance(derived, InputFailure):
            refused.append(derived)
            keys[passphrase] = None
        else:
            keys[passphrase] = derived.cek
        return keys[passphrase]

    async def open_with_passphrases(blob: bytes) -> list[OpenOutcome]:
        # No key opens bytes that are too short to be a blob: none is derived.
        if is_shorter_than_any_blob(blob):
            return [Unopened("stream_broken")]
        outcomes: list[OpenOutcome] = []
        for passphrase in usable:
            cek = await key_of(passphrase)
            if cek is None:
                continue
            outcome = await off_loop(
                partial(open_with_key, enc=enc, hashes=hashes, blob=blob, cek=cek)
            )
            outcomes.append(outcome)
            # A passphrase whose key the blob commits to is the right one: no
            # other can be, so no other key is worth deriving for this copy.
            if not (isinstance(outcome, Unopened) and outcome.kind == "key_commitment_mismatch"):
                break
        # Every passphrase was refused at derivation: the copy was not judged.
        return outcomes if outcomes else [refused[0]]

    async def judge(blob: bytes) -> Judgement[bytes, _Finding]:
        if not slots:
            return _judge_copy(await open_with_passphrases(blob))
        return _judge_copy(
            [
                await off_loop(
                    partial(
                        open_with_recipient_keys,
                        enc=enc,
                        hashes=hashes,
                        ciphertext=blob,
                        secret_keys=recipient_secret_keys,
                    )
                )
            ]
        )

    outcome = await walk_claim(
        ctx=ctx,
        claim=Claim("items", item_index),
        uris=item.get("uris") or [],
        supplied=supplied,
        what="ciphertext",
        taking=in_memory,
        judge=judge,
    )

    if isinstance(outcome, Accepted):
        # The one moment plaintext leaves the verifier: decrypted, and proven
        # to be what the record commits to. A caller who gave up while the
        # key was derived gets none.
        await pass_pending_cancel()
        if on_plaintext is not None:
            handed = on_plaintext(item_index, outcome.value)
            if inspect.isawaitable(handed):
                await handed
        return ItemDecryptionResult(
            "checked", DecryptionOutcome(decrypted=True, plaintext_hash_ok=True)
        )

    if isinstance(outcome, Condemned):
        # Attributable ciphertext that a proven key cannot open.
        ctx.issues.add(outcome.code, enc_path, outcome.message, issue_class="record")
        return ItemDecryptionResult(
            "mismatched", DecryptionOutcome(decrypted=False, code=outcome.code)
        )

    if isinstance(outcome, Final):
        finding = outcome.value
        if isinstance(finding, InputFailure):
            if not any(known is finding for known in refused):
                refused.append(finding)
            return _unopened(report_refused())
        if finding.kind == "other_plaintext":
            ctx.issues.add(
                "URI_INTEGRITY_MISMATCH",
                item_path,
                "the ciphertext decrypts, and the plaintext does not have the digests the item "
                "commits to: what was sealed is not what the record claims",
            )
            return ItemDecryptionResult(
                "mismatched",
                DecryptionOutcome(
                    decrypted=True, plaintext_hash_ok=False, code="URI_INTEGRITY_MISMATCH"
                ),
            )
        if finding.kind == "not_a_recipient":
            ctx.issues.add(
                "WRONG_RECIPIENT_KEY",
                enc_path,
                "no slot of the item accepts a recipient key of the keyring: the key is not a "
                "recipient of this item",
            )
            return _unopened("WRONG_RECIPIENT_KEY")
        ctx.issues.add(
            "TAMPERED_HEADER",
            enc_path,
            "a slot opened, and the authenticated header of the envelope does not hold",
        )
        return _unopened("TAMPERED_HEADER")

    if isinstance(outcome, Undecided):
        report_refused()
        ctx.issues.add(outcome.code, enc_path, outcome.message, issue_class="run")
        return _unopened(outcome.code)

    if isinstance(outcome, NotAttempted):
        return _unopened(None)

    report_refused()
    if outcome.limit is not None:
        ctx.issues.add(
            "CONTENT_FETCH_LIMIT_EXCEEDED",
            item_path,
            f"the ciphertext was not opened: {outcome.limit}",
        )
        return _unopened("CONTENT_FETCH_LIMIT_EXCEEDED")
    ctx.issues.add(
        "CIPHERTEXT_UNAVAILABLE",
        item_path,
        "no ciphertext was supplied and no URI of the item yielded one that opens; "
        "decryption could not proceed",
    )
    return _unopened("CIPHERTEXT_UNAVAILABLE")


__all__ = ["ItemDecryptionResult", "decrypt_item"]

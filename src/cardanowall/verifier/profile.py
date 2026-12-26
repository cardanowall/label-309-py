"""Conformance profiles.

The profiles form a chain, ``core``, ``signed``, ``sealed``,
``recipient-sealed``: each reads everything the one before it reads, plus its
own surface. A verifier of a lower profile that meets a field of a higher one
reports ``OUT_OF_PROFILE_SKIPPED`` (info) for it and goes on. It is not
``SCHEMA_UNKNOWN_FIELD``, which is for fields outside the record format, so a
viewer that implements ``core`` alone can still show every conformant record.
"""

from __future__ import annotations

from typing import Literal

from cardanowall.poe_standard import PoeRecord, ValidationIssue

from .issues import issue_of
from .types import PROFILE_RANK, Profile


def profile_at_least(actual: Profile, required: Profile) -> bool:
    """True iff `actual` reads at least the surface of `required`.

    Used by the verifier to gate per-feature checks: the `sigs[]` loop runs
    when `profile_at_least(input.profile, "signed")`, the `enc` decrypt loop
    when `profile_at_least(input.profile, "recipient-sealed")`, etc.
    """
    return PROFILE_RANK[actual] >= PROFILE_RANK[required]


def out_of_profile_issues(record: PoeRecord, profile: Profile) -> tuple[ValidationIssue, ...]:
    """Emit one `OUT_OF_PROFILE_SKIPPED` info-severity entry per record field
    the configured profile does not read.

    Profiles form a strict superset ladder; each tier reads everything the
    tier below reads plus its own surface:
      - `core`: reads items.hashes + uris + merkle structurally; skips
        `sigs`, every item's `enc` envelope.
      - `signed`: reads everything `core` reads + `sigs[]`; still skips
        every item's `enc` envelope.
      - `sealed`: reads everything `signed` reads + `enc` structurally;
        skips byte-level decryption.
      - `recipient-sealed`: reads the full surface; no skips.

    `merkle[]` is structurally read in every profile (the `core + merkle`
    add-on is a profile-level capability, not a separate top-level profile),
    so it never produces an OUT_OF_PROFILE_SKIPPED entry here: this verifier
    implements Merkle-fold, so the per-commitment check always runs.
    """
    out: list[ValidationIssue] = []
    if not profile_at_least(profile, "signed") and "sigs" in record:
        out.append(
            issue_of(
                "OUT_OF_PROFILE_SKIPPED",
                ("sigs",),
                f"sigs[] requires profile >= 'signed'; active profile is '{profile}'",
            )
        )
    if not profile_at_least(profile, "sealed"):
        for i, item in enumerate(record.get("items") or ()):
            if "enc" in item:
                out.append(
                    issue_of(
                        "OUT_OF_PROFILE_SKIPPED",
                        ("items", i, "enc"),
                        f"items[{i}].enc requires profile >= 'sealed'; "
                        f"active profile is '{profile}'",
                    )
                )
    return tuple(out)


def detect_conformance_profile(record: PoeRecord) -> Literal["core", "signed", "sealed"]:
    """The minimum conformance profile a verifier MUST implement to read
    this record end-to-end. Classification is content-only:

    - ``'core'``: no signatures, no sealed items.
    - ``'signed'``: ``record['sigs']`` non-empty, no sealed items.
    - ``'sealed'``: any ``record['items'][i]['enc']`` is present (with or
      without sigs; sealed is a strict superset of signed).

    The function does NOT return ``'recipient-sealed'``: that tier is about
    VERIFIER CAPABILITY (whether the verifier decrypts with a recipient X25519
    key), not record content. A recipient-key-aware variant lives outside
    this helper.
    """
    items = record.get("items") or ()
    if any("enc" in it for it in items):
        return "sealed"
    sigs = record.get("sigs") or ()
    if len(sigs) > 0:
        return "signed"
    return "core"


__all__ = ["detect_conformance_profile", "out_of_profile_issues", "profile_at_least"]

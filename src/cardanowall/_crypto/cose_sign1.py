from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Literal, TypedDict, cast

from .cbor import (
    CanonicalCborError,
    CanonicalCborValue,
    decode_canonical_cbor,
    decode_cbor_any_encoding,
    encode_canonical_cbor,
)
from .compare_ct import compare_ct
from .sig import sign_ed25519, verify_ed25519

# Label 309 v1 domain separator embedded as a prefix on Sig_structure[3]
# (`to_sign`). Length pinned at 25 UTF-8 bytes by spec.
CARDANO_POE_SIG_DOMAIN_PREFIX: bytes = b"cardano-poe-record-sig-v1"
if len(CARDANO_POE_SIG_DOMAIN_PREFIX) != 25:
    raise AssertionError(
        f"cardano-poe-record-sig-v1 prefix must encode to exactly 25 UTF-8 bytes, "
        f"got {len(CARDANO_POE_SIG_DOMAIN_PREFIX)}"
    )

CoseHeader = dict[int | str, object]


class CoseSign1Decoded(TypedDict):
    protected_header: CoseHeader
    protected_bytes: bytes
    unprotected_header: CoseHeader
    payload: bytes | None
    signature: bytes


class CoseVerifyFailureError(TypedDict):
    code: str
    message: str


class CoseVerifySuccess(TypedDict):
    ok: Literal[True]
    signer_key: bytes
    alg: int


class CoseVerifyFailure(TypedDict):
    ok: Literal[False]
    error: CoseVerifyFailureError


CoseVerifyResult = CoseVerifySuccess | CoseVerifyFailure


class CoseVerifyError(Exception):
    MALFORMED_SIG_COSE = "MALFORMED_SIG_COSE"
    UNSUPPORTED_SIG_ALG = "UNSUPPORTED_SIG_ALG"
    KID_UNRESOLVED = "KID_UNRESOLVED"
    SIGNATURE_INVALID = "SIGNATURE_INVALID"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


def build_sig_structure(
    *,
    context: Literal["Signature1"],
    body_protected_bytes: bytes,
    external_aad: bytes,
    payload: bytes,
) -> bytes:
    value: list[CanonicalCborValue] = [context, body_protected_bytes, external_aad, payload]
    return encode_canonical_cbor(cast(CanonicalCborValue, value))


def _encode_protected_header(header: CoseHeader) -> bytes:
    # An empty protected header is the zero-length byte string (RFC 9052 §3).
    _as_cose_header(header, "protected")
    return encode_canonical_cbor(cast(CanonicalCborValue, header)) if header else b""


def encode_cose_sign1(
    *,
    protected_header: CoseHeader,
    unprotected_header: CoseHeader,
    payload: bytes | None,
    signature: bytes,
) -> bytes:
    _as_cose_header(unprotected_header, "unprotected")
    arr: list[CanonicalCborValue] = [
        _encode_protected_header(protected_header),
        cast(CanonicalCborValue, unprotected_header),
        payload,
        signature,
    ]
    return encode_canonical_cbor(cast(CanonicalCborValue, arr))


def _as_cose_header(decoded: object, which: str) -> CoseHeader:
    # RFC 9052 §3: a header is a map, and a label is an integer or a text string.
    if not isinstance(decoded, dict):
        raise CoseVerifyError(CoseVerifyError.MALFORMED_SIG_COSE, f"{which} header must be a map")
    if not all(isinstance(label, (int, str)) and not isinstance(label, bool) for label in decoded):
        raise CoseVerifyError(
            CoseVerifyError.MALFORMED_SIG_COSE,
            f"a {which} header label must be an integer or a text string",
        )
    return cast(CoseHeader, decoded)


def detach_cose_sign1(message: bytes) -> bytes:
    """The same signature with its payload field set to null.

    A CIP-30 ``signData`` result carries the signed bytes in the payload field; a
    record signature must not. Every other field is kept as the wallet encoded it:
    the signature covers the protected header byte for byte, so a header written
    again from its decoded map would no longer verify.
    """
    decoded = decode_cose_sign1(message)
    arr: list[CanonicalCborValue] = [
        decoded["protected_bytes"],
        cast(CanonicalCborValue, decoded["unprotected_header"]),
        None,
        decoded["signature"],
    ]
    return encode_canonical_cbor(cast(CanonicalCborValue, arr))


def _decode_protected_header(protected_bytes: bytes) -> CoseHeader:
    # The signature covers the protected header bytes exactly as published, so any
    # encoding of the map is read here; the caller keeps the bytes themselves.
    if len(protected_bytes) == 0:
        return {}
    try:
        decoded = decode_cbor_any_encoding(protected_bytes)
    except CanonicalCborError as cause:
        raise CoseVerifyError(
            CoseVerifyError.MALFORMED_SIG_COSE, "protected header decode failed"
        ) from cause
    header = _as_cose_header(decoded, "protected")
    # An empty protected header is the zero-length byte string (0x40), not a byte
    # string holding an empty map (0x41 0xA0).
    if len(header) == 0:
        raise CoseVerifyError(
            CoseVerifyError.MALFORMED_SIG_COSE,
            "empty protected header must encode as 0x40 (zero-length bstr), not as an empty map",
        )
    return header


def decode_cose_sign1(data: bytes) -> CoseSign1Decoded:
    try:
        arr = decode_canonical_cbor(data)
    except CanonicalCborError as cause:
        raise CoseVerifyError(CoseVerifyError.MALFORMED_SIG_COSE, "cose decode failed") from cause
    if not isinstance(arr, list) or len(arr) != 4:
        raise CoseVerifyError(CoseVerifyError.MALFORMED_SIG_COSE, "expected 4-element array")
    protected_bytes_raw, unprotected_raw, payload_raw, signature_raw = arr
    if not isinstance(protected_bytes_raw, bytes):
        raise CoseVerifyError(CoseVerifyError.MALFORMED_SIG_COSE, "protected_bytes must be bytes")
    unprotected_header = _as_cose_header(unprotected_raw, "unprotected")
    if payload_raw is not None and not isinstance(payload_raw, bytes):
        raise CoseVerifyError(CoseVerifyError.MALFORMED_SIG_COSE, "payload must be bytes or null")
    if not isinstance(signature_raw, bytes) or len(signature_raw) != 64:
        raise CoseVerifyError(CoseVerifyError.MALFORMED_SIG_COSE, "signature must be 64 bytes")
    return CoseSign1Decoded(
        protected_header=_decode_protected_header(protected_bytes_raw),
        protected_bytes=protected_bytes_raw,
        unprotected_header=unprotected_header,
        payload=payload_raw,
        signature=signature_raw,
    )


def cose_sign1_build(
    *,
    protected_header: CoseHeader,
    unprotected_header: CoseHeader,
    payload: bytes,
    external_aad: bytes,
    signer_secret_key: bytes,
    detached: bool = True,
) -> bytes:
    sig_structure_bytes = build_sig_structure(
        context="Signature1",
        body_protected_bytes=_encode_protected_header(protected_header),
        external_aad=external_aad,
        payload=payload,
    )
    signature = sign_ed25519(signer_secret_key, sig_structure_bytes)
    return encode_cose_sign1(
        protected_header=protected_header,
        unprotected_header=unprotected_header,
        payload=None if detached else payload,
        signature=signature,
    )


def cose_sign1_verify(
    *,
    message: bytes,
    external_aad: bytes,
    expected_signer_key: bytes | None = None,
    detached_payload: bytes | None = None,
) -> CoseVerifyResult:
    try:
        decoded = decode_cose_sign1(message)
    except CoseVerifyError as e:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(code=e.code, message="errors.cose.malformed"),
        )
    alg_raw = decoded["protected_header"].get(1)
    if not isinstance(alg_raw, int) or isinstance(alg_raw, bool) or alg_raw != -8:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.UNSUPPORTED_SIG_ALG,
                message="errors.cose.unsupported_alg",
            ),
        )
    kid_raw = decoded["protected_header"].get(4)
    signer_key: bytes | None = None
    if isinstance(kid_raw, bytes) and len(kid_raw) == 32:
        signer_key = kid_raw
    elif expected_signer_key is not None and len(expected_signer_key) == 32:
        signer_key = expected_signer_key
    if signer_key is None:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.KID_UNRESOLVED,
                message="errors.cose.kid_unresolved",
            ),
        )
    if decoded["payload"] is not None:
        payload_bytes = decoded["payload"]
    elif detached_payload is not None:
        payload_bytes = detached_payload
    else:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.MALFORMED_SIG_COSE,
                message="errors.cose.detached_payload_required",
            ),
        )
    sig_structure_bytes = build_sig_structure(
        context="Signature1",
        body_protected_bytes=decoded["protected_bytes"],
        external_aad=external_aad,
        payload=payload_bytes,
    )
    valid = verify_ed25519(signer_key, sig_structure_bytes, decoded["signature"])
    if not valid:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.SIGNATURE_INVALID,
                message="errors.cose.signature_invalid",
            ),
        )
    return CoseVerifySuccess(ok=True, signer_key=signer_key, alg=alg_raw)


# Label 309 v1 specialisation of Sig_structure:
#   to_sign       = utf8("cardano-poe-record-sig-v1") || canonical_cbor(record_body_minus_sigs)
#   Sig_structure = [ "Signature1", body_protected, h'' (empty), payload ]
#   payload       = to_sign, or Blake2b-224(to_sign) in the hashed form
# The hashed form is the CIP-8 one, announced by `"hashed": true` in the
# unprotected header; the digest covers the whole of to_sign, domain prefix
# included. Signing and verifying both build the structure here, so a signature
# made for one form of the header is checked under the same form.
def build_label309_sig_structure(
    *,
    body_protected_bytes: bytes,
    record_body_cbor: bytes,
    hashed: bool = False,
) -> bytes:
    to_sign = CARDANO_POE_SIG_DOMAIN_PREFIX + record_body_cbor
    return build_sig_structure(
        context="Signature1",
        body_protected_bytes=body_protected_bytes,
        external_aad=b"",
        payload=hashlib.blake2b(to_sign, digest_size=28).digest() if hashed else to_sign,
    )


# Whether a COSE_Sign1 announces the hashed form: the text key "hashed" with
# the boolean true in its unprotected header. Anything else is the plain form.
def _announces_hashed_form(unprotected_header: CoseHeader) -> bool:
    return unprotected_header.get("hashed") is True


class CoseSign1BuildError(Exception):
    SIGNER_NOT_PROVIDED = "SIGNER_NOT_PROVIDED"
    SIGNER_AND_SEED_BOTH_PROVIDED = "SIGNER_AND_SEED_BOTH_PROVIDED"

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code: str = code


# Label 309 v1 record-signature builder. Caller MUST pass exactly one of
# `signer_secret_key` (seed-based test/SDK path) or `signer`
# (injected closure for session-memory zero-leak composer use). The 25-byte
# UTF-8 domain prefix is prepended internally — callers MUST NOT pre-concatenate.
# The structure that is signed has the form the unprotected header announces
# (plain, or hashed under `"hashed": True`), which is the form the verifier
# checks, so what this builds always verifies.
def cose_sign1_label309_build(
    *,
    protected_header: CoseHeader,
    unprotected_header: CoseHeader,
    record_body_cbor: bytes,
    signer_secret_key: bytes | None = None,
    signer: Callable[[bytes], bytes] | None = None,
) -> bytes:
    if signer_secret_key is None and signer is None:
        raise CoseSign1BuildError(
            CoseSign1BuildError.SIGNER_NOT_PROVIDED,
            "cose_sign1_label309_build requires either signer_secret_key or signer",
        )
    if signer_secret_key is not None and signer is not None:
        raise CoseSign1BuildError(
            CoseSign1BuildError.SIGNER_AND_SEED_BOTH_PROVIDED,
            "cose_sign1_label309_build accepts signer_secret_key XOR signer (not both)",
        )
    # Checked before the signer runs, which may ask a person to approve.
    _as_cose_header(unprotected_header, "unprotected")
    sig_structure_bytes = build_label309_sig_structure(
        body_protected_bytes=_encode_protected_header(protected_header),
        record_body_cbor=record_body_cbor,
        hashed=_announces_hashed_form(unprotected_header),
    )
    if signer is not None:
        signature = signer(sig_structure_bytes)
        if not isinstance(signature, bytes) or len(signature) != 64:
            got = len(signature) if isinstance(signature, bytes) else type(signature).__name__
            raise CoseSign1BuildError(
                CoseSign1BuildError.SIGNER_NOT_PROVIDED,
                f"injected signer must return 64 bytes; got {got}",
            )
    else:
        assert signer_secret_key is not None  # noqa: S101
        signature = sign_ed25519(signer_secret_key, sig_structure_bytes)
    return encode_cose_sign1(
        protected_header=protected_header,
        unprotected_header=unprotected_header,
        payload=None,
        signature=signature,
    )


# Label 309 v1 record-signature verifier.
def cose_sign1_label309_verify(
    *,
    message: bytes,
    detached_record_body_cbor: bytes,
    expected_signer_key: bytes | None = None,
) -> CoseVerifyResult:
    try:
        decoded = decode_cose_sign1(message)
    except CoseVerifyError as e:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(code=e.code, message="errors.cose.malformed"),
        )
    # COSE_Sign1[2] (payload) MUST be CBOR null. Any non-null payload
    # (including h'') is MALFORMED_SIG_COSE_SIGN1.
    if decoded["payload"] is not None:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code="MALFORMED_SIG_COSE_SIGN1",
                message="errors.cose.attached_payload_forbidden",
            ),
        )
    alg_raw = decoded["protected_header"].get(1)
    if not isinstance(alg_raw, int) or isinstance(alg_raw, bool) or alg_raw != -8:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.UNSUPPORTED_SIG_ALG,
                message="errors.cose.unsupported_alg",
            ),
        )
    kid_raw = decoded["protected_header"].get(4)
    signer_key: bytes | None = None
    if isinstance(kid_raw, bytes) and len(kid_raw) == 32:
        signer_key = kid_raw
    elif expected_signer_key is not None and len(expected_signer_key) == 32:
        signer_key = expected_signer_key
    if signer_key is None:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.KID_UNRESOLVED,
                message="errors.cose.kid_unresolved",
            ),
        )
    # When both a protected-header kid AND an expected_signer_key are provided,
    # require they agree (constant-time). Disagreement is a misuse, not a
    # transient mismatch.
    if (
        isinstance(kid_raw, bytes)
        and len(kid_raw) == 32
        and expected_signer_key is not None
        and len(expected_signer_key) == 32
        and not compare_ct(kid_raw, expected_signer_key)
    ):
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.KID_UNRESOLVED,
                message="errors.cose.kid_mismatch",
            ),
        )
    # CIP-8 `hashed = true` mode (the wallet-signed path-2 variant): the
    # signature is over the structure whose payload is the 28-byte digest of the
    # full `to_sign`, domain prefix included.
    sig_structure_bytes = build_label309_sig_structure(
        body_protected_bytes=decoded["protected_bytes"],
        record_body_cbor=detached_record_body_cbor,
        hashed=_announces_hashed_form(decoded["unprotected_header"]),
    )
    valid = verify_ed25519(signer_key, sig_structure_bytes, decoded["signature"])
    if not valid:
        return CoseVerifyFailure(
            ok=False,
            error=CoseVerifyFailureError(
                code=CoseVerifyError.SIGNATURE_INVALID,
                message="errors.cose.signature_invalid",
            ),
        )
    return CoseVerifySuccess(ok=True, signer_key=signer_key, alg=alg_raw)

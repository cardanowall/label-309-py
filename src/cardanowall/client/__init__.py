"""Label 309 SDK client surface: Label309Client + HTTP errors + off-host signing helper."""

from __future__ import annotations

from cardanowall._crypto.cose_sign1 import detach_cose_sign1

from .account import AccountNamespace
from .account_in_arrears_error import AccountInArrearsError
from .batch_empty_error import BatchEmptyError
from .batch_too_large_error import BatchTooLargeError
from .forbidden_error import ForbiddenError
from .http_error import (
    Label309HttpError,
    ProblemDetails,
    ProblemErrorEntry,
    extract_problem_extensions,
)
from .idempotency_conflict_error import IdempotencyConflictError
from .insufficient_funds_error import InsufficientFundsError
from .insufficient_scope_error import InsufficientScopeError
from .internal_server_error import InternalServerError
from .invalid_body_error import InvalidBodyError
from .invalid_client_config_error import InvalidClientConfigError
from .invalid_upload_receipt_error import InvalidUploadReceiptError
from .label309_client import Label309Client
from .malformed_cbor_error import MalformedCborError
from .malformed_response_error import MalformedResponseError
from .max_usd_exceeded_error import MaxUsdExceededError
from .not_found_error import NotFoundError
from .off_host_sign import (
    OffHostSignError,
    assemble_cose_sign1,
    assemble_cose_sign1_hashed,
    build_to_sign,
    prepare_sig_structure,
    prepare_sig_structure_hashed,
)
from .parse_http_error import parse_http_error
from .partial_upload_error import PartialUploadError
from .poe import PoeNamespace
from .poe_failed_error import PoeFailedError
from .poe_wait_timeout_error import PoeWaitTimeoutError
from .publish import (
    FileToStore,
    PublishContentInput,
    PublishError,
    PublishMerkleInput,
    PublishMerkleResponse,
    PublishPrehashedInput,
    PublishResponse,
    Signer,
    SupportedHashAlg,
    SupportedKem,
    price_after_storing,
    price_while_storing,
)
from .quote_already_consumed_error import QuoteAlreadyConsumedError
from .quote_expired_error import QuoteExpiredError
from .quote_not_found_error import QuoteNotFoundError
from .rate_limited_error import RateLimitedError
from .record_not_found_error import RecordNotFoundError
from .records import RecordsNamespace
from .request_timeout_error import RequestTimeoutError
from .resumable_source import ResumableSource, ResumableSourceInput, to_resumable_source
from .resumable_upload import (
    RESUMABLE_CHUNK_BYTES,
    RESUMABLE_THRESHOLD_BYTES,
    ResumableUploadError,
    UploadCancelledError,
    session_left_by,
)
from .sealed import (
    PREPARED_PASSPHRASE_SEAL_JSON_VERSION,
    PREPARED_SEAL_JSON_VERSION,
    OnUploaded,
    OnUploadSession,
    PassphraseKdfParams,
    PreparedPassphraseItem,
    PreparedPassphraseSeal,
    PreparedSeal,
    PreparedSealItem,
    PreparedSealJsonError,
    PublishPassphraseSealedInput,
    PublishSealedInput,
    SealedSubmission,
    SealedUploadSession,
    SealPrepareError,
    SubmitSealedError,
    UploadReceipt,
    encode_passphrase_sealed_record,
    encode_sealed_record,
    passphrase_seal_prepare,
    passphrase_sealed_record,
    seal_prepare,
    sealed_record,
)
from .service_unavailable_error import ServiceUnavailableError
from .transport import ClientTimeouts
from .types import (
    PoeStatusSnapshot,
    QuoteBreakdown,
    QuoteResponse,
    RecordsCountInput,
    RecordsCountResponse,
    RecordsFilter,
    RecordsListInput,
    UploadAcceptedEntry,
    UploadProgress,
    UploadResumableResult,
)
from .unauthorized_error import UnauthenticatedError, UnauthorizedError
from .validation_failed_error import ValidationFailedError

__all__ = [
    "PREPARED_PASSPHRASE_SEAL_JSON_VERSION",
    "PREPARED_SEAL_JSON_VERSION",
    "RESUMABLE_CHUNK_BYTES",
    "RESUMABLE_THRESHOLD_BYTES",
    "AccountInArrearsError",
    "AccountNamespace",
    "BatchEmptyError",
    "BatchTooLargeError",
    "ClientTimeouts",
    "FileToStore",
    "ForbiddenError",
    "IdempotencyConflictError",
    "InsufficientFundsError",
    "InsufficientScopeError",
    "InternalServerError",
    "InvalidBodyError",
    "InvalidClientConfigError",
    "InvalidUploadReceiptError",
    "Label309Client",
    "Label309HttpError",
    "MalformedCborError",
    "MalformedResponseError",
    "MaxUsdExceededError",
    "NotFoundError",
    "OffHostSignError",
    "OnUploadSession",
    "OnUploaded",
    "PartialUploadError",
    "PassphraseKdfParams",
    "PoeFailedError",
    "PoeNamespace",
    "PoeStatusSnapshot",
    "PoeWaitTimeoutError",
    "PreparedPassphraseItem",
    "PreparedPassphraseSeal",
    "PreparedSeal",
    "PreparedSealItem",
    "PreparedSealJsonError",
    "ProblemDetails",
    "ProblemErrorEntry",
    "PublishContentInput",
    "PublishError",
    "PublishMerkleInput",
    "PublishMerkleResponse",
    "PublishPassphraseSealedInput",
    "PublishPrehashedInput",
    "PublishResponse",
    "PublishSealedInput",
    "QuoteAlreadyConsumedError",
    "QuoteBreakdown",
    "QuoteExpiredError",
    "QuoteNotFoundError",
    "QuoteResponse",
    "RateLimitedError",
    "RecordNotFoundError",
    "RecordsCountInput",
    "RecordsCountResponse",
    "RecordsFilter",
    "RecordsListInput",
    "RecordsNamespace",
    "RequestTimeoutError",
    "ResumableSource",
    "ResumableSourceInput",
    "ResumableUploadError",
    "SealPrepareError",
    "SealedSubmission",
    "SealedUploadSession",
    "ServiceUnavailableError",
    "Signer",
    "SubmitSealedError",
    "SupportedHashAlg",
    "SupportedKem",
    "UnauthenticatedError",
    "UnauthorizedError",
    "UploadAcceptedEntry",
    "UploadCancelledError",
    "UploadProgress",
    "UploadReceipt",
    "UploadResumableResult",
    "ValidationFailedError",
    "assemble_cose_sign1",
    "assemble_cose_sign1_hashed",
    "build_to_sign",
    "detach_cose_sign1",
    "encode_passphrase_sealed_record",
    "encode_sealed_record",
    "extract_problem_extensions",
    "parse_http_error",
    "passphrase_seal_prepare",
    "passphrase_sealed_record",
    "prepare_sig_structure",
    "prepare_sig_structure_hashed",
    "price_after_storing",
    "price_while_storing",
    "seal_prepare",
    "sealed_record",
    "session_left_by",
    "to_resumable_source",
]

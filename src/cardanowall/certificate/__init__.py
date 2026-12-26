"""Public ``cardanowall.certificate`` namespace.

The inclusion certificate is a self-contained, standalone-verifiable proof that
one or more content hashes were committed as leaves of an RFC 9162 SHA-256
Merkle tree whose root was published on Cardano under metadata label 309.
Building, reading and recomputing a certificate are pure: callers fetch any
external bytes (e.g. the off-chain leaves-list) themselves and pass the decoded
leaves in. Confirming one is the only step that reaches the network.

Surface:

- :func:`build_inclusion_certificate`: compute and self-verify per-target
  proofs and emit the JSON certificate object.
- :func:`read_inclusion_certificate`: turn any JSON value into a typed
  certificate, or name the first thing that keeps it from being one.
- :func:`verify_inclusion_certificate`: read a certificate and recompute its
  inclusion math; per-item verdicts, and the anchor as the file claims it.
- :func:`confirm_inclusion_certificate`: the same, and then the anchor is read
  from the chain and held against the file.
- :func:`encode_cose_inclusion_proof` / :func:`encode_ietf_inclusion_proof`:
  the per-item COSE / RFC 9162 aligned CBOR proof, and the bare IETF
  inclusion-proof byte string on its own.
- format / claim / verification string constants emitted verbatim.
"""

from __future__ import annotations

from .build import build_inclusion_certificate
from .confirm import confirm_inclusion_certificate
from .constants import (
    CERTIFICATE_CLAIM,
    CERTIFICATE_INDEPENDENT_TOOLS,
    CERTIFICATE_TIME_ASSERTED_BY,
    CERTIFICATE_TREE_ALG,
    CERTIFICATE_VERIFICATION_METHOD,
    INCLUSION_CERTIFICATE_FORMAT_V1,
    METADATA_LABEL_309,
    VDS_RFC9162_SHA256,
)
from .cose import encode_cose_inclusion_proof, encode_ietf_inclusion_proof
from .read import read_inclusion_certificate
from .types import (
    CertificateAnchor,
    CertificateMerkle,
    CertificateTarget,
    InclusionCertificateAnchor,
    InclusionCertificateChain,
    InclusionCertificateConfirmReason,
    InclusionCertificateConfirmResult,
    InclusionCertificateConfirmState,
    InclusionCertificateItem,
    InclusionCertificateItemReason,
    InclusionCertificateItemVerdict,
    InclusionCertificateMerkle,
    InclusionCertificateRejection,
    InclusionCertificateRejectionReason,
    InclusionCertificateV1,
    InclusionCertificateVerification,
    InclusionCertificateVerifyResult,
)
from .verify import verify_inclusion_certificate

__all__ = [
    "CERTIFICATE_CLAIM",
    "CERTIFICATE_INDEPENDENT_TOOLS",
    "CERTIFICATE_TIME_ASSERTED_BY",
    "CERTIFICATE_TREE_ALG",
    "CERTIFICATE_VERIFICATION_METHOD",
    "INCLUSION_CERTIFICATE_FORMAT_V1",
    "METADATA_LABEL_309",
    "VDS_RFC9162_SHA256",
    "CertificateAnchor",
    "CertificateMerkle",
    "CertificateTarget",
    "InclusionCertificateAnchor",
    "InclusionCertificateChain",
    "InclusionCertificateConfirmReason",
    "InclusionCertificateConfirmResult",
    "InclusionCertificateConfirmState",
    "InclusionCertificateItem",
    "InclusionCertificateItemReason",
    "InclusionCertificateItemVerdict",
    "InclusionCertificateMerkle",
    "InclusionCertificateRejection",
    "InclusionCertificateRejectionReason",
    "InclusionCertificateV1",
    "InclusionCertificateVerification",
    "InclusionCertificateVerifyResult",
    "build_inclusion_certificate",
    "confirm_inclusion_certificate",
    "encode_cose_inclusion_proof",
    "encode_ietf_inclusion_proof",
    "read_inclusion_certificate",
    "verify_inclusion_certificate",
]

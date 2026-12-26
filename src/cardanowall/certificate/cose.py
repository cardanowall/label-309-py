"""The per-item COSE / RFC 9162 aligned CBOR inclusion proof.

The inner ``inclusion-proof`` structure is byte-identical to the IETF COSE
Merkle-tree-proofs encoding, so third-party COSE / SCITT verifiers read the
proof math directly::

    inclusion-proof = bstr .cbor [ tree_size: uint, leaf_index: uint, [ + bstr ] ]

Note the ``bstr .cbor`` wrapper: the standalone IETF value is a CBOR *byte
string* whose contents are the canonical-CBOR encoding of the
``[tree_size, leaf_index, inclusion-path]`` array. The path of a single-leaf
tree is the empty array.

That bstr is wrapped in a map that carries the blockchain anchor in place of
the COSE_Sign1 signature an IETF Receipt would hold. The proof is deliberately
unsigned and blockchain-anchored: the timestamp authority is the Cardano
transaction, not a key anyone holds::

    inclusion-certificate-proof = {
      "vds":             1,                 ; RFC9162_SHA256 (IANA value 1)
      "inclusion_proof": inclusion-proof,   ; the IETF bstr.cbor array
      "root":            bytes .size 32,
      "anchor": { "chain", "network", "tx_hash": bytes, "metadata_label": 309 },
      "leaf":            bytes .size 32,
      ? "leaf_alg":      tstr
    }

The artifact exists only for a *proven* inclusion, and "proven" is decided
here, by folding the item to the root. The ``verified`` member an item carries
is its producer's word and is not consulted: an encoder that believed it would
turn an unchecked claim into the interoperable form.

All encoding goes through the shared canonical-CBOR codec (RFC 8949 §4.2.1).
"""

from __future__ import annotations

from cardanowall._crypto.cbor import CanonicalCborValue, encode_canonical_cbor

from .constants import CERTIFICATE_TREE_ALG, METADATA_LABEL_309, VDS_RFC9162_SHA256
from .field_rules import is_transaction_hash
from .types import CertificateAnchor, CertificateMerkle, InclusionCertificateItem
from .verify import ProvenItem, recompute_item

_DIGEST_LENGTH = 32


def _prove_item(item: InclusionCertificateItem, merkle: CertificateMerkle) -> tuple[bytes, bytes]:
    """Fold the item to ``merkle.root`` and hand back its leaf and the
    canonical CBOR of ``[tree_size, leaf_index, inclusion_path]``. Raises
    :class:`TypeError` for anything but a proven inclusion in an RFC 9162
    SHA-256 tree.
    """
    if merkle.tree_alg != CERTIFICATE_TREE_ALG:
        raise TypeError(
            f"inclusion proof: the tree algorithm must be {CERTIFICATE_TREE_ALG!r}, "
            f'the one "vds": {VDS_RFC9162_SHA256} names'
        )
    if not isinstance(merkle.root, (bytes, bytearray)) or len(merkle.root) != _DIGEST_LENGTH:
        raise TypeError(f"inclusion proof: merkle.root must be {_DIGEST_LENGTH} bytes")
    recomputed = recompute_item(item, merkle.tree_size, bytes(merkle.root))
    if not isinstance(recomputed, ProvenItem):
        raise TypeError(
            f"inclusion proof: the item does not prove inclusion ({recomputed}), "
            "so there is nothing to encode"
        )
    array: CanonicalCborValue = [merkle.tree_size, item["index"], list(recomputed.proof)]
    return recomputed.leaf, encode_canonical_cbor(array)


def encode_ietf_inclusion_proof(
    item: InclusionCertificateItem,
    merkle: CertificateMerkle,
) -> bytes:
    """Encode the bare IETF ``inclusion-proof`` value for one item: a CBOR byte
    string whose contents are the canonical CBOR of ``[tree_size, leaf_index,
    [ ...siblings ]]`` (the ``bstr .cbor [...]`` form). This is exactly the
    value a pure COSE / RFC 9162 verifier consumes: decode it as a byte string,
    then decode those bytes as the array.

    The item is recomputed first; one that does not fold to ``merkle.root`` is
    refused with a :class:`TypeError`, whatever its ``verified`` member says.
    """
    _leaf, inclusion_path = _prove_item(item, merkle)
    # Bytes encode as a bstr: this is the ``bstr .cbor`` envelope.
    return encode_canonical_cbor(inclusion_path)


def encode_cose_inclusion_proof(
    item: InclusionCertificateItem,
    merkle: CertificateMerkle,
    anchor: CertificateAnchor,
) -> bytes:
    """Encode the full inclusion-certificate-proof CBOR map for one item: the
    IETF inclusion-proof bstr plus the root, the blockchain anchor, the
    committed leaf, and the optional leaf algorithm. Canonical CBOR, so the
    same inputs give the same bytes in every implementation.

    Refused with a :class:`TypeError`: an item that does not fold to
    ``merkle.root`` (whatever its ``verified`` member says), and an
    ``anchor.tx_hash`` that is not 64 lowercase hex characters.
    """
    leaf, inclusion_path = _prove_item(item, merkle)
    if not is_transaction_hash(anchor.tx_hash):
        raise TypeError("inclusion proof: anchor.tx_hash must be 64 lowercase hex characters")

    anchor_map: dict[str | int, CanonicalCborValue] = {
        "chain": anchor.chain,
        "network": anchor.network,
        "tx_hash": bytes.fromhex(anchor.tx_hash),
        "metadata_label": METADATA_LABEL_309,
    }
    cbor_map: dict[str | int, CanonicalCborValue] = {
        "vds": VDS_RFC9162_SHA256,
        # The array bytes encode as a bstr, so this member is byte-identical
        # to what encode_ietf_inclusion_proof returns.
        "inclusion_proof": inclusion_path,
        "root": bytes(merkle.root),
        "anchor": anchor_map,
        "leaf": leaf,
    }
    leaf_alg = item.get("leaf_alg")
    if leaf_alg is not None:
        cbor_map["leaf_alg"] = leaf_alg

    return encode_canonical_cbor(cbor_map)


__all__ = ["encode_cose_inclusion_proof", "encode_ietf_inclusion_proof"]

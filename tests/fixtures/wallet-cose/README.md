# wallet-cose shape vectors

Per-wallet `COSE_Sign1` verification vectors, read by
`tests/wallet_cose/test_verify_fixtures.py`. Six wallet families × four variants
(`positive`, `tampered-address`, `missing-address`, `wrong-network-header`) = 24
JSON files.

The files are copies of the `wallet-cose/` area of the Label 309 conformance
corpus, which owns them. Do not edit them here. The TypeScript SDK carries the
same copies, together with the recipe that rebuilds the bytes from their pinned
inputs.

They are **synthetic shape vectors**: each one models the CIP-30 `signData`
wire form of the inline-`cose_key` signing path, and every key in it is derived
from a pinned label. No wallet build produced any of these bytes. A positive
vector MUST verify; a negative vector MUST be rejected with
`WALLET_ADDRESS_MISMATCH`.

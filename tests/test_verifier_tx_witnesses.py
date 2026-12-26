"""What the report reads from a transaction, against a confirmed Conway-era
transaction that carries a Label 309 record: the exact bytes of its body and
witness set, the signature of its key witness, and the summary in values a
JSON document holds."""

from __future__ import annotations

from cardanowall._crypto.hash import blake2b_256
from cardanowall.verifier import (
    VerifyTxOutput,
    VerifyTxSummary,
    VerifyTxWitness,
    auxiliary_data_hash_from_tx_body,
    decode_tx_summary,
    decode_tx_witnesses,
    slice_tx_components,
    unwrap_auxiliary_data,
)

# The transaction as the chain holds it.
TX = bytes.fromhex(
    "84a400d9010281825820c57958d87303c88b02c96ec2a2e0821903b4757180408c3023a7895025a4aad7000181"
    "82581d607a7e59bef59f44623959b24113e636c97121f764f25007e66409fad41b000000024e3a124f021a0003"
    "aecd075820a86bfe8d918a5e64d397621bd204d955d20d158995cac4963f0c2e55c3bae300a100d90102818258"
    "20352be5986df143119e0be1d5a1d9595076b5f712ac009e1ad564400212835ac158409b939bf6b289451f5712"
    "efb46ea00fd87a3c07e395789ae56454778208476d591f450d0796f342924182a8ecf3a65e659870f163e3a494"
    "4f47f45196e79adb06f5a1190135981a5840a3617601647369677381a16a636f73655f7369676e318258408458"
    "26a201270458205e9eb27f12e032145e0e79dda0c9c0a8b01027cc407b67daff9c0bcd7144584010eda0f65840"
    "6f3d245a9bf751308c276aae9b87f129a29c47582dd3d3cfb0f01c7873be2ff8ac0b74022a305cc77eaaf8703c"
    "bb376ca27639507557e1981e315840eea055733eb13002656974656d7381a363656e63a6636b656d6e6d6c6b65"
    "6d3736387832353531396461656164727863686163686132302d706f6c79313330355840656e6f6e636558188c"
    "793d1c6f8be407a59d16563d0ab50bf91b5b77aa5d051d65736c6f747381a2647772617058305f947396bfd5df"
    "d4f0b13c71c6907dfafb5840ac66426b96397503235b01548c7b145974eaf90ab03079d4572995a0a0932d666b"
    "656d5f63749258406cd3224d019e1ba27402c2b5074ce0d9f4935502acca7c584020263f2110f2ec868e6ab573"
    "f373e1ed4f0da3d5e5786fe5a9c594ef440058a83498b585d2a54cef905840f0cd3323d9ddcb5584111ac87bde"
    "55c09f8cad529458401cbb12fd7b29d76828b9ad58ea3a71a155a42d10755eed7bc813a67eb082e54ed2aa808b"
    "b81e972a27ce4d58400012bbf28d21942fb2aeb2bb7954a33c0da85e584043f4b997781c4bdcec1e0cf12ddfd1"
    "ce24226388cb227374b6fad561131738c832247d977655622a12e0b3bc125840424e7f4616820b5cf9ac66faf8"
    "daf56ef05840c6cdcf7faded3618fb1dc98d4a37376b7a797eaa1676bc920fd90facc5a114e572ca80d340b089"
    "c9e1e667164fdebe58400216107d550d6a9cdf46bbb50b634e58403f4085f4897cbc0cca121d4a671d87cabfcf"
    "90f9f49d64f29fa8bf2941e213b4852d99d2e1c5d6684c3e72221f11606796584072145d1393275bb6e8b58ddb"
    "f15840813f68cf0607c92ea8f166c556b81bdd93c7d61b4d1757891e748306417e097f17da4a3d8c936f624827"
    "86ef9ea5d4ed52c784584047deabfcae711f7f1fb56e5840406b08e2f85ce02281f32c2f4d7c24f43662e189e9"
    "3837e761079ff24124994c4e92091e5ba0d5ef987bf47f0fee2e50d3b34ed7a25840938a89e6db94194b035840"
    "476392ecb8d45b70ad1c17864f1d988af6bb95efabe340f839714a9fc0e8924df4a9b4d271321526019b5b32db"
    "d8af98926b96ec63216f584000c0cbbee9e3795840a0f1837ce0cc70b7521e24466cb3871075829662687fa68f"
    "d4b888f8a4e41ca8c454cdeef86ccd7b53926b44a395fd102d8f9568fbae5b603258401d1359491e5840897305"
    "9f3d079af9a59a6dd0fc152e63347970ffe93100c40e3d4797391a55d5785f94fd061bd12268a92ad0354f9f75"
    "871a450350fc8f9677d4dd58403ebd1f5840fe4a6dad870ca001a1e1faf95b3bb78448afd31832541e324c1b8e"
    "931b05e254d763fb5f3ba3a1f790bd58aeb86421d17c0c97eeeab20114e05d3ceba05840cb5840850f9382b17b"
    "54c1a6b64f83afe03954c289a598e6e6a2b0aa270e14670de548a8f66543e2d7a5efe958f318df764b49ef10a7"
    "5cb64db68439f5fab2c5a15458584040d45465d9388ead749e84c36d0ab2dbc131596d75003c3f51f0793bb9c9"
    "e5d33e20d8df968f259d0346c56452f04556f16c7cd26bbddcc7fa349cbec2e70955584046584026b4a37eb096"
    "cd45308b7c74a8c1e2032ad7da40ceb3d32625d6d9dd44fa43c473094426fef7d0bbdd36c8a850384d2883e76e"
    "7e2bf2f054135e3269e5584036197d5840d7d4cb68932a34db521dac3cc257993dfc076336f27300f2cd9de0ac"
    "73b73e674f1c9b0ad4f85cd47b256f543ef52b5733d692f7f70ec04fa1b36d58408d6d472c6158403d10bdb252"
    "ebe73a9ca7d49e9f40ae555384f5105babe3e8c193f7edf3ac07f49566c6f6fe73276032650f15fd97db880d9d"
    "6faa7c1f6ae82b5840d1c8ce3237fc085840221ccfa7f796c185813623d91959aef00e5d9d2c32e86c6d891c97"
    "35366a3318a9aef3a090c92290ca72e414531130aa7f4145cdd67fcb5840a10234018f828786bf5820e19ce0ee"
    "92872b85b3ae9e39e7b3a8dcbece8812d021ea1eaa2462419602b82266736368656d650169736c6f74735f6d61"
    "635820f25840cc3436797e6441560749d9a291c100c168f86efb5fc2eff7b32f5580e3f32a6475726973818178"
    "3061723a2f2f7041355345454243513762494e533478666e475840316f777278376b786242504d3134486f4c43"
    "31655132505566686173686573a268736861322d32353658203fffeff73a32793ca731c40c30431b6498e3a7b8"
    "055839bb0fce4fab833da51b2b956b626c616b6532622d3235365820487f9f8e1c7293c5ba5d956461ecf66f08"
    "9115c28473e6c5f2c47f14067eb02e"
)
TX_HASH = "e71daa29817f667f310b3484a2c39914bc1fed02d68eba28a4d7ca61578baf1c"
VKEY = "352be5986df143119e0be1d5a1d9595076b5f712ac009e1ad564400212835ac1"
KEY_HASH = "7a7e59bef59f44623959b24113e636c97121f764f25007e66409fad4"

COMPONENTS = slice_tx_components(TX)


def test_the_body_is_cut_out_byte_for_byte_so_that_its_hash_is_the_transaction_hash() -> None:
    assert blake2b_256(COMPONENTS.tx_body).hex() == TX_HASH


def test_the_auxiliary_data_are_the_bytes_the_body_commits_to_and_carry_label_309() -> None:
    assert COMPONENTS.auxiliary_data is not None
    assert auxiliary_data_hash_from_tx_body(COMPONENTS.tx_body) == blake2b_256(
        COMPONENTS.auxiliary_data
    )
    unwrapped = unwrap_auxiliary_data(COMPONENTS.auxiliary_data)
    assert unwrapped.metadata_labels == (309,)
    assert unwrapped.label_309 is not None


def test_the_key_witness_is_reported_with_a_signature_that_holds_over_the_body() -> None:
    assert decode_tx_witnesses(COMPONENTS.witness_set, COMPONENTS.tx_body) == (
        VerifyTxWitness(type="vkey", vkey=VKEY, key_hash=KEY_HASH, signature_valid=True),
    )


def test_a_witness_over_a_body_that_was_altered_is_reported_as_not_holding() -> None:
    altered = bytearray(COMPONENTS.tx_body)
    altered[5] ^= 0x01
    # The witness is still named: it says who authorised the transaction.
    assert decode_tx_witnesses(COMPONENTS.witness_set, bytes(altered)) == (
        VerifyTxWitness(type="vkey", vkey=VKEY, key_hash=KEY_HASH, signature_valid=False),
    )


def test_the_summary_states_fee_counts_and_outputs_in_values_json_holds() -> None:
    summary = decode_tx_summary(COMPONENTS.tx_body, COMPONENTS.witness_set, "preprod")
    assert summary.outputs[0].address.startswith("addr_test1")
    assert summary == VerifyTxSummary(
        fee_lovelace="241357",
        input_count=1,
        output_count=1,
        outputs=(VerifyTxOutput(address=summary.outputs[0].address, lovelace="9902363215"),),
        total_output_lovelace="9902363215",
        # Neither native scripts nor Plutus witnesses on this transaction.
        script_witness_count=0,
    )

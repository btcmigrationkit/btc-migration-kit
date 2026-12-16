//! External audit of 2026-12-16 (BMK-PSBT): what `finalize` trusts, in the five classes.
//!
//!   PASSING   a valid signature of type `ALL` carried by the kit's own PSBT (the signed answer given
//!             in its place) still finalizes, counted once; a Taproot key-path signature of type
//!             `ALL` (65 bytes) is accepted like `DEFAULT`;
//!   BREAKING  a signature carried by the kit's own PSBT is held to every check of an answer's: one
//!             of type `NONE` is refused, as a partial signature, a Taproot key-path signature or a
//!             final witness (BMK-PSBT-01); a plan whose inputs do not match its transaction, a PSBT
//!             whose input maps do not, and a descriptor that does not give the output it spends are
//!             refused, never a panic (BMK-PSBT-02); every sighash type but `ALL` (`DEFAULT` for
//!             Taproot) is refused, and a high-S ECDSA signature too;
//!   NEUTRAL   what an answer says besides its signatures (scripts, derivations, the spent output)
//!             changes nothing (Trail of Bits TK3-38: the scripts used are the kit's own);
//!   INVERSE   a script-path signature for a leaf the descriptor does not have is set aside, not
//!             counted as kept (BMK-PSBT-03); a Taproot key-path signature names the fingerprint of
//!             the internal key's origin, as an ECDSA one names its key's (BMK-PSBT-04);
//!   DERIVED   a fee check over outputs that exceed the inputs says by how much (BMK-PSBT-05).

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};

use bitcoin::hashes::Hash as _;
use bitcoin::key::{Keypair, TapTweak as _};
use bitcoin::secp256k1::{Message, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::{Amount, EcdsaSighashType, ScriptBuf, TapSighashType, TxOut, Witness, XOnlyPublicKey};
use bmk_finalize::{finalize, Expected, FinalizeError};
use common::{
    child_secret_key, definite, failed_check_names, failed_checks, master_key, multisig, plan, secp, signed_by, tr,
    tr_with_leaf, wpkh, INPUT_AMOUNT_SATS,
};

/// The name of the check of an ECDSA signature's sighash type.
const SIGHASH_ALL_CHECK: &str = "sighash type ALL";

/// The name of the check of a Taproot key-path signature.
const KEY_PATH_CHECK: &str = "Schnorr key-path signature valid for the plan's sighash";

/// The order of the secp256k1 group, big-endian (SEC 2, section 2.4.1).
const CURVE_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// The ECDSA signature by `secret_key` of input 0 of the plan, a P2WPKH input, for `sighash_type`.
fn ecdsa_signature(
    expected: &Expected,
    secret_key: &SecretKey,
    sighash_type: EcdsaSighashType,
) -> bitcoin::ecdsa::Signature {
    let script_code = expected.inputs[0].descriptor.script_code().expect("a script code");
    let mut cache = SighashCache::new(&expected.unsigned_tx);
    let sighash = cache
        .p2wsh_signature_hash(0, &script_code, Amount::from_sat(INPUT_AMOUNT_SATS), sighash_type)
        .expect("a sighash");
    let message = Message::from_digest(sighash.to_byte_array());
    bitcoin::ecdsa::Signature { signature: secp().sign_ecdsa(&message, secret_key), sighash_type }
}

/// The prevouts of the plan, as BIP 341 signs them.
fn plan_prevouts(expected: &Expected) -> Vec<TxOut> {
    expected.inputs.iter().map(|input| input.prevout.clone()).collect()
}

/// The Taproot key-path signature of input 0 by `internal_secret_key`, tweaked with no script
/// tree, for `sighash_type`.
fn key_path_signature(
    expected: &Expected,
    internal_secret_key: &SecretKey,
    sighash_type: TapSighashType,
) -> bitcoin::taproot::Signature {
    let prevouts = plan_prevouts(expected);
    let mut cache = SighashCache::new(&expected.unsigned_tx);
    let sighash =
        cache.taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), sighash_type).expect("a sighash");
    let tweaked = Keypair::from_secret_key(&secp(), internal_secret_key).tap_tweak(&secp(), None).to_keypair();
    let signature = secp().sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &tweaked);
    bitcoin::taproot::Signature { signature, sighash_type }
}

/// The script-path signature of input 0 by `secret_key` for the leaf `leaf_hash`.
fn script_path_signature(
    expected: &Expected,
    secret_key: &SecretKey,
    leaf_hash: TapLeafHash,
) -> bitcoin::taproot::Signature {
    let prevouts = plan_prevouts(expected);
    let mut cache = SighashCache::new(&expected.unsigned_tx);
    let sighash = cache
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&prevouts), leaf_hash, TapSighashType::Default)
        .expect("a sighash");
    let keypair = Keypair::from_secret_key(&secp(), secret_key);
    let signature = secp().sign_schnorr_no_aux_rand(&Message::from_digest(sighash.to_byte_array()), &keypair);
    bitcoin::taproot::Signature { signature, sighash_type: TapSighashType::Default }
}

/// `order - s`, big-endian: the high-S twin of a low-S value.
fn negated_modulo_order(low_s: &[u8; 32]) -> [u8; 32] {
    let mut high_s = [0u8; 32];
    let mut borrow = 0i16;
    for position in (0..32).rev() {
        let mut difference = i16::from(CURVE_ORDER[position]) - i16::from(low_s[position]) - borrow;
        borrow = 0;
        if difference < 0 {
            difference += 256;
            borrow = 1;
        }
        high_s[position] = u8::try_from(difference).expect("a byte");
    }
    high_s
}

/// The public key of signer `seed` at index 0.
fn public_key(seed: u8) -> bitcoin::PublicKey {
    bitcoin::PublicKey::new(child_secret_key(seed, 0).public_key(&secp()))
}

/// Whether `run` panicked.
fn panics<T>(run: impl FnOnce() -> T) -> bool {
    catch_unwind(AssertUnwindSafe(run)).is_err()
}

// ---- BMK-PSBT-01: the kit's own PSBT is read like an answer -------------------------------------

#[test]
fn breaking_a_sighash_none_partial_signature_carried_by_the_kit_s_own_psbt_is_refused() {
    let (unsigned, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut carrying = unsigned.clone();
    let signature = ecdsa_signature(&expected, &child_secret_key(1, 0), EcdsaSighashType::None);
    carrying.inputs[0].partial_sigs.insert(public_key(1), signature);
    let failed = failed_check_names(finalize(&carrying, &[unsigned], &expected));
    assert!(failed.contains(&SIGHASH_ALL_CHECK), "{failed:?}");
}

#[test]
fn breaking_a_sighash_none_key_path_signature_carried_by_the_kit_s_own_psbt_is_refused() {
    let (unsigned, expected) = plan(&[definite(&tr(5), 0)]);
    let mut carrying = unsigned.clone();
    carrying.inputs[0].tap_key_sig = Some(key_path_signature(&expected, &child_secret_key(5, 0), TapSighashType::None));
    let failed = failed_check_names(finalize(&carrying, &[unsigned], &expected));
    assert!(failed.contains(&KEY_PATH_CHECK), "{failed:?}");
}

#[test]
fn breaking_a_final_witness_carried_by_the_kit_s_own_psbt_is_checked_like_an_answer_s() {
    let (unsigned, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut carrying = unsigned.clone();
    let signature = ecdsa_signature(&expected, &child_secret_key(1, 0), EcdsaSighashType::None);
    carrying.inputs[0].final_script_witness =
        Some(Witness::from_slice(&[signature.to_vec(), public_key(1).to_bytes()]));
    let failed = failed_check_names(finalize(&carrying, &[unsigned], &expected));
    assert!(failed.contains(&SIGHASH_ALL_CHECK), "{failed:?}");
}

#[test]
fn passing_a_valid_signature_carried_by_the_kit_s_own_psbt_still_finalizes_counted_once() {
    let (unsigned, expected) = plan(&[definite(&wpkh(1), 0)]);
    let signed = signed_by(&unsigned, 1);
    let alone = finalize(&signed, &[unsigned], &expected).expect("the signed PSBT given as the kit's");
    assert_eq!(alone.signed.len(), 1);
    let twice = finalize(&signed, std::slice::from_ref(&signed), &expected).expect("given as both");
    assert_eq!(twice.signed.len(), 1, "the same signature, from the kit's PSBT and the answer");
    assert_eq!(alone.tx, twice.tx);
}

// ---- BMK-PSBT-02: the shapes `finalize` is given are checked, never a panic ----------------------

#[test]
fn breaking_a_plan_listing_more_inputs_than_its_transaction_is_refused_not_a_panic() {
    let (unsigned, mut expected) = plan(&[definite(&wpkh(1), 0)]);
    expected.inputs.push(expected.inputs[0].clone());
    let answer = signed_by(&unsigned, 1);
    let mut result = None;
    assert!(!panics(|| result = Some(finalize(&unsigned, &[answer], &expected))), "a panic");
    assert!(matches!(result, Some(Err(_))), "{result:?}");
}

#[test]
fn breaking_a_plan_listing_fewer_inputs_than_its_transaction_is_refused() {
    let (unsigned, mut expected) = plan(&[definite(&wpkh(1), 0), definite(&wpkh(2), 0)]);
    expected.inputs.pop();
    let answers = [signed_by(&unsigned, 1), signed_by(&unsigned, 2)];
    let mut result = None;
    assert!(!panics(|| result = Some(finalize(&unsigned, &answers, &expected))), "a panic");
    assert!(matches!(result, Some(Err(_))), "{result:?}");
}

#[test]
fn breaking_a_psbt_whose_input_maps_do_not_match_its_transaction_is_another_transaction() {
    let (unsigned, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut short_answer = signed_by(&unsigned, 1);
    short_answer.inputs.clear();
    let mut result = None;
    assert!(!panics(|| result = Some(finalize(&unsigned, &[short_answer], &expected))), "a panic");
    assert_eq!(result.map(Result::unwrap_err), Some(FinalizeError::OtherTransaction { answer: Some(0) }));
    let mut short_base = unsigned.clone();
    short_base.inputs.clear();
    let answer = signed_by(&unsigned, 1);
    let mut result = None;
    assert!(!panics(|| result = Some(finalize(&short_base, &[answer], &expected))), "a panic");
    assert_eq!(result.map(Result::unwrap_err), Some(FinalizeError::OtherTransaction { answer: None }));
}

#[test]
fn breaking_a_descriptor_that_does_not_give_the_spent_output_is_refused_not_a_panic() {
    let (unsigned, mut expected) = plan(&[definite(&tr(5), 0)]);
    let answer = signed_by(&unsigned, 5);
    expected.inputs[0].prevout.script_pubkey = definite(&wpkh(1), 0).script_pubkey();
    let mut result = None;
    assert!(!panics(|| result = Some(finalize(&unsigned, &[answer], &expected))), "a panic");
    let failed = failed_check_names(result.expect("a result"));
    assert!(failed.contains(&"the descriptor gives the script of the output spent"), "{failed:?}");
}

// ---- Sighash types and signature encodings (non-findings, proven) --------------------------------

#[test]
fn breaking_every_ecdsa_sighash_type_but_all_is_refused() {
    let refused_types = [
        EcdsaSighashType::None,
        EcdsaSighashType::Single,
        EcdsaSighashType::AllPlusAnyoneCanPay,
        EcdsaSighashType::NonePlusAnyoneCanPay,
        EcdsaSighashType::SinglePlusAnyoneCanPay,
    ];
    for sighash_type in refused_types {
        let (unsigned, expected) = plan(&[definite(&wpkh(1), 0)]);
        let mut answer = unsigned.clone();
        let signature = ecdsa_signature(&expected, &child_secret_key(1, 0), sighash_type);
        answer.inputs[0].partial_sigs.insert(public_key(1), signature);
        let failed = failed_check_names(finalize(&unsigned, &[answer], &expected));
        assert!(failed.contains(&SIGHASH_ALL_CHECK), "{sighash_type}: {failed:?}");
    }
}

#[test]
fn breaking_every_taproot_sighash_type_but_default_and_all_is_refused() {
    let refused_types = [
        TapSighashType::None,
        TapSighashType::Single,
        TapSighashType::AllPlusAnyoneCanPay,
        TapSighashType::NonePlusAnyoneCanPay,
        TapSighashType::SinglePlusAnyoneCanPay,
    ];
    for sighash_type in refused_types {
        let (unsigned, expected) = plan(&[definite(&tr(5), 0)]);
        let mut answer = unsigned.clone();
        answer.inputs[0].tap_key_sig = Some(key_path_signature(&expected, &child_secret_key(5, 0), sighash_type));
        let failed = failed_check_names(finalize(&unsigned, &[answer], &expected));
        assert!(failed.contains(&KEY_PATH_CHECK), "{sighash_type}: {failed:?}");
    }
}

#[test]
fn passing_a_taproot_key_path_signature_of_type_all_is_accepted_like_default() {
    for sighash_type in [TapSighashType::Default, TapSighashType::All] {
        let (unsigned, expected) = plan(&[definite(&tr(5), 0)]);
        let mut answer = unsigned.clone();
        answer.inputs[0].tap_key_sig = Some(key_path_signature(&expected, &child_secret_key(5, 0), sighash_type));
        let done = finalize(&unsigned, &[answer], &expected).unwrap_or_else(|error| panic!("{sighash_type}: {error}"));
        assert_eq!(done.signed.len(), 1, "{sighash_type}");
    }
}

#[test]
fn breaking_a_high_s_ecdsa_signature_is_refused() {
    let (unsigned, expected) = plan(&[definite(&wpkh(1), 0)]);
    let low_s = ecdsa_signature(&expected, &child_secret_key(1, 0), EcdsaSighashType::All);
    let compact = low_s.signature.serialize_compact();
    let mut low_s_value = [0u8; 32];
    low_s_value.copy_from_slice(&compact[32..]);
    let mut high_s_compact = compact;
    high_s_compact[32..].copy_from_slice(&negated_modulo_order(&low_s_value));
    let high_s = bitcoin::ecdsa::Signature {
        signature: bitcoin::secp256k1::ecdsa::Signature::from_compact(&high_s_compact).expect("a high-S signature"),
        sighash_type: EcdsaSighashType::All,
    };
    let mut normalized = high_s.signature;
    normalized.normalize_s();
    assert_eq!(normalized, low_s.signature, "the high-S twin of the valid signature");
    let mut answer = unsigned.clone();
    answer.inputs[0].partial_sigs.insert(public_key(1), high_s);
    let failed = failed_check_names(finalize(&unsigned, &[answer], &expected));
    assert!(failed.contains(&"ECDSA signature valid for the plan's sighash"), "{failed:?}");
}

// ---- Trail of Bits TK3-38: the scripts used are the kit's, never the answer's --------------------

#[test]
fn neutral_an_answer_s_scripts_derivations_and_spent_output_change_nothing() {
    let (unsigned, expected) = plan(&[definite(&multisig(), 3)]);
    let clean =
        finalize(&unsigned, &[signed_by(&unsigned, 11), signed_by(&unsigned, 13)], &expected).expect("two cosigners");
    let mut rewritten = signed_by(&unsigned, 11);
    let one_of_one = definite(&format!("wsh(pk({}))", common::key_with_origin(11)), 3);
    rewritten.inputs[0].witness_script = Some(one_of_one.explicit_script().expect("a script"));
    rewritten.inputs[0].redeem_script = Some(ScriptBuf::from_bytes(vec![0x51]));
    rewritten.inputs[0].bip32_derivation.clear();
    rewritten.inputs[0].witness_utxo =
        Some(TxOut { value: Amount::from_sat(1), script_pubkey: one_of_one.script_pubkey() });
    rewritten.inputs[0].non_witness_utxo = None;
    let done = finalize(&unsigned, &[rewritten, signed_by(&unsigned, 13)], &expected).expect("the same signatures");
    assert_eq!(done.tx, clean.tx);
    assert_eq!(done.signed, clean.signed);
}

// ---- BMK-PSBT-03 and 04: what `signed` reports ---------------------------------------------------

#[test]
fn inverse_a_script_path_signature_for_a_leaf_the_descriptor_lacks_is_set_aside_not_kept() {
    let (unsigned, expected) = plan(&[definite(&tr_with_leaf(5, 6), 0)]);
    let mut answer = signed_by(&unsigned, 5);
    let foreign_leaf = TapLeafHash::from_script(&ScriptBuf::from_bytes(vec![0x51]), LeafVersion::TapScript);
    let leaf_key = XOnlyPublicKey::from(child_secret_key(6, 0).public_key(&secp()));
    let foreign_signature = script_path_signature(&expected, &child_secret_key(6, 0), foreign_leaf);
    answer.inputs[0].tap_script_sigs.insert((leaf_key, foreign_leaf), foreign_signature);
    let done = finalize(&unsigned, &[answer], &expected).expect("the key path is signed");
    assert_eq!(done.signed.len(), 1, "the key-path signature only: {:?}", done.signed);
    assert!(done.ignored.iter().any(|note| note.contains("a leaf the descriptor does not have")), "{:?}", done.ignored);
}

#[test]
fn inverse_a_taproot_key_path_signature_names_the_fingerprint_of_the_internal_key_s_origin() {
    let (unsigned, expected) = plan(&[definite(&tr(5), 0)]);
    let done = finalize(&unsigned, &[signed_by(&unsigned, 5)], &expected).expect("finalizes");
    let fingerprint = master_key(5).fingerprint(&secp()).to_string();
    assert_eq!(done.signed[0].fingerprint, Some(fingerprint));
}

// ---- BMK-PSBT-05: the fee check says what it found -----------------------------------------------

#[test]
fn derived_outputs_that_exceed_the_inputs_are_named_so_in_the_fee_check() {
    let (unsigned, mut expected) = plan(&[definite(&wpkh(1), 0)]);
    let paid_too_much = INPUT_AMOUNT_SATS + 500;
    expected.unsigned_tx.output[0].value = Amount::from_sat(paid_too_much);
    let mut base = unsigned.clone();
    base.unsigned_tx = expected.unsigned_tx.clone();
    let answer = signed_by(&base, 1);
    let fee_check = failed_checks(finalize(&base, &[answer], &expected))
        .into_iter()
        .find(|check| check.name.starts_with("fee"))
        .expect("the fee check failed");
    assert_eq!(fee_check.detail, "outputs exceed the inputs by 500 sats");
}

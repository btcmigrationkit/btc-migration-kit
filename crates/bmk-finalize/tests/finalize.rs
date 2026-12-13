//! M2d: signatures in, transaction out, single key and multisig, in the five classes.
//!
//! Test keys only, from fixed seeds: anyone can recompute them.

use std::str::FromStr as _;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_finalize::{finalize, Expected, ExpectedInput, FinalizeError};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::psbt::PsbtInputExt as _;
use miniscript::{Descriptor, DescriptorPublicKey};

fn secp() -> Secp256k1<All> {
    Secp256k1::new()
}

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap()
}

fn xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&secp(), &xpriv(seed))
}

fn definite(text: &str, index: u32) -> Descriptor<DefiniteDescriptorKey> {
    Descriptor::<DescriptorPublicKey>::from_str(text).unwrap().at_derivation_index(index).unwrap()
}

fn wpkh(seed: u8) -> String {
    format!("wpkh([{}]{}/0/*)", xpriv(seed).fingerprint(&secp()), xpub(seed))
}

fn multisig() -> String {
    let k = |s: u8| format!("[{}]{}/0/*", xpriv(s).fingerprint(&secp()), xpub(s));
    format!("wsh(sortedmulti(2,{},{},{}))", k(11), k(12), k(13))
}

/// A plan of one transaction spending `descriptors` (one 100,000-sat output each) to one output.
fn plan(descriptors: &[Descriptor<DefiniteDescriptorKey>]) -> (Psbt, Expected) {
    let fee = Amount::from_sat(1_000);
    let inputs: Vec<ExpectedInput> = descriptors
        .iter()
        .map(|d| ExpectedInput {
            prevout: TxOut { value: Amount::from_sat(100_000), script_pubkey: d.script_pubkey() },
            descriptor: d.clone(),
        })
        .collect();
    let total: Amount = inputs.iter().map(|i| i.prevout.value).sum();
    // A legacy input carries its full previous transaction, as `bmk psbt` writes it (its signature
    // commits to no amount; audit of 2026-12-13, second); a segwit input keeps the outpoint it had.
    let previous: Vec<Option<Transaction>> = inputs
        .iter()
        .enumerate()
        .map(|(n, i)| {
            i.descriptor.desc_type().segwit_version().is_none().then(|| Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint { txid: Txid::from_byte_array([n as u8 + 1; 32]), vout: 0 },
                    ..TxIn::default()
                }],
                output: vec![i.prevout.clone()],
            })
        })
        .collect();
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: previous
            .iter()
            .enumerate()
            .map(|(n, p)| TxIn {
                previous_output: OutPoint {
                    txid: p.as_ref().map_or(Txid::from_byte_array([n as u8 + 1; 32]), Transaction::compute_txid),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut { value: total - fee, script_pubkey: definite(&wpkh(99), 4).script_pubkey() }],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx.clone()).unwrap();
    for (n, i) in inputs.iter().enumerate() {
        psbt.inputs[n].witness_utxo = Some(i.prevout.clone());
        psbt.inputs[n].non_witness_utxo = previous[n].clone();
        psbt.inputs[n].update_with_descriptor_unchecked(&i.descriptor).unwrap();
    }
    (psbt, Expected { unsigned_tx, inputs, fee, max_fee: Amount::from_sat(5_000) })
}

/// The answer of the signer holding `seed`: the PSBT signed by its key, nothing else.
fn signed_by(psbt: &Psbt, seed: u8) -> Psbt {
    let mut answer = psbt.clone();
    // A signer that holds no key of an input leaves it unsigned.
    let _ = answer.sign(&xpriv(seed), &secp());
    answer
}

#[test]
fn passing_a_single_key_input_finalizes_and_holds_to_the_plan() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let done = finalize(&base, &[signed_by(&base, 1)], &expected).unwrap();
    assert_eq!(done.tx.compute_txid(), expected.unsigned_tx.compute_txid());
    assert!(done.checks.iter().all(|c| c.ok));
    assert_eq!(done.signed.len(), 1);
    assert_eq!(done.signed[0].fingerprint, Some(xpriv(1).fingerprint(&secp()).to_string()));
}

#[test]
fn passing_a_two_of_three_multisig_finalizes_from_two_separate_answers() {
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let answers = [signed_by(&base, 11), signed_by(&base, 13)];
    let done = finalize(&base, &answers, &expected).unwrap();
    assert_eq!(done.signed.len(), 2);
    let fingerprints: Vec<String> = done.signed.iter().filter_map(|s| s.fingerprint.clone()).collect();
    assert!(fingerprints.contains(&xpriv(11).fingerprint(&secp()).to_string()));
    assert!(fingerprints.contains(&xpriv(13).fingerprint(&secp()).to_string()));
    assert_eq!(done.tx.input[0].witness.len(), 4, "empty element, two signatures, the witness script");
}

#[test]
fn breaking_a_signer_that_returns_another_transaction_is_refused() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut other = signed_by(&base, 1);
    other.unsigned_tx.output[0].value -= Amount::from_sat(1_000);
    assert_eq!(finalize(&base, &[other], &expected).unwrap_err(), FinalizeError::OtherTransaction { answer: Some(0) });
}

#[test]
fn breaking_a_tampered_signature_or_a_missing_cosigner_is_refused() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut tampered = signed_by(&base, 1);
    let (pk, mut sig) = tampered.inputs[0].partial_sigs.iter().next().map(|(k, s)| (*k, *s)).unwrap();
    let mut der = sig.signature.serialize_compact();
    der[10] ^= 1;
    sig.signature = bitcoin::secp256k1::ecdsa::Signature::from_compact(&der).unwrap();
    tampered.inputs[0].partial_sigs.insert(pk, sig);
    match finalize(&base, &[tampered], &expected) {
        Err(FinalizeError::Refused { checks }) => assert!(checks.iter().any(|c| !c.ok && c.name.starts_with("ECDSA"))),
        other => panic!("{other:?}"),
    }
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    match finalize(&base, &[signed_by(&base, 12)], &expected) {
        Err(FinalizeError::Refused { checks }) => {
            assert!(checks.iter().any(|c| !c.ok && c.name.starts_with("finalized by miniscript")))
        }
        other => panic!("one signature of two: {other:?}"),
    }
}

#[test]
fn breaking_a_fee_above_the_cap_blocks() {
    let (base, mut expected) = plan(&[definite(&wpkh(1), 0)]);
    expected.max_fee = Amount::from_sat(999);
    match finalize(&base, &[signed_by(&base, 1)], &expected) {
        Err(FinalizeError::Refused { checks }) => assert!(checks.iter().any(|c| !c.ok && c.name.starts_with("fee"))),
        other => panic!("{other:?}"),
    }
}

#[test]
fn neutral_signatures_by_foreign_keys_and_final_fields_are_ignored_not_trusted() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut answer = signed_by(&base, 1);
    // A signature by key 2, which the input's script does not use.
    let (other_base, _) = plan(&[definite(&wpkh(2), 0)]);
    let foreign = signed_by(&other_base, 2);
    let (fk, fs) = foreign.inputs[0].partial_sigs.iter().next().map(|(k, s)| (*k, *s)).unwrap();
    answer.inputs[0].partial_sigs.insert(fk, fs);
    answer.inputs[0].final_script_witness = Some(Witness::from_slice(&[[0u8; 3]]));
    let done = finalize(&base, &[answer], &expected).unwrap();
    assert_eq!(done.signed.len(), 1);
    assert_eq!(done.ignored.len(), 2, "{:?}", done.ignored);
    assert_ne!(done.tx.input[0].witness, Witness::from_slice(&[[0u8; 3]]));
}

#[test]
fn inverse_the_same_signature_given_twice_counts_once() {
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let one = signed_by(&base, 11);
    match finalize(&base, &[one.clone(), one], &expected) {
        Err(FinalizeError::Refused { .. }) => {}
        other => panic!("the same cosigner twice is not two cosigners: {other:?}"),
    }
}

#[test]
fn derived_every_check_names_its_input_and_the_txid_is_fixed_by_the_plan() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0), definite(&multisig(), 1)]);
    let answers = [signed_by(&base, 1), signed_by(&base, 11), signed_by(&base, 12)];
    let done = finalize(&base, &answers, &expected).unwrap();
    assert_eq!(done.tx.compute_txid(), expected.unsigned_tx.compute_txid());
    assert!(done.checks.iter().any(|c| c.detail == "input 1"));
    assert!(done.checks.iter().any(|c| c.name == "txid equals the one the plan fixed before signing"));
    assert!(done
        .checks
        .iter()
        .any(|c| c.name == "the transaction is the plan's once its scriptSigs and witnesses are set aside"));
    let message = FinalizeError::OtherTransaction { answer: Some(2) }.to_string();
    assert_eq!(message, "answer 2 is not the plan's transaction: the signer returned another transaction");
}

// ---- An answer its signer finalized (Bitcoin Core finalizes unless told not to) -----------------

fn sh_wpkh(seed: u8) -> String {
    format!("sh(wpkh([{}]{}/0/*))", xpriv(seed).fingerprint(&secp()), xpub(seed))
}

fn pkh(seed: u8) -> String {
    format!("pkh([{}]{}/0/*)", xpriv(seed).fingerprint(&secp()), xpub(seed))
}

fn tr(seed: u8) -> String {
    format!("tr([{}]{}/0/*)", xpriv(seed).fingerprint(&secp()), xpub(seed))
}

/// The answer of the signer holding `seeds`, finalized by its BIP 174 finalizer, as Bitcoin Core's
/// `walletprocesspsbt` writes it by default: no partial signature left, only the final scriptSig
/// and witness.
fn finalized_by(psbt: &Psbt, seeds: &[u8]) -> Psbt {
    let mut answer = psbt.clone();
    for seed in seeds {
        let _ = answer.sign(&xpriv(*seed), &secp());
    }
    use miniscript::psbt::PsbtExt as _;
    answer.finalize_mut(&secp()).expect("the signer finalizes");
    assert!(answer.inputs.iter().all(|i| i.partial_sigs.is_empty() && i.tap_key_sig.is_none()));
    answer
}

#[test]
fn passing_an_answer_its_signer_finalized_is_accepted_from_its_checked_signatures() {
    for (descriptor, seed) in [(wpkh(1), 1), (sh_wpkh(3), 3), (pkh(4), 4), (tr(5), 5)] {
        let (base, expected) = plan(&[definite(&descriptor, 0)]);
        let done =
            finalize(&base, &[finalized_by(&base, &[seed])], &expected).unwrap_or_else(|e| panic!("{descriptor}: {e}"));
        let unfinalized = finalize(&base, &[signed_by(&base, seed)], &expected).unwrap();
        assert_eq!(serialize(&done.tx), serialize(&unfinalized.tx), "{descriptor}: the same transaction");
        assert_eq!(done.signed.len(), 1, "{descriptor}");
        assert!(done.checks.iter().all(|c| c.ok), "{descriptor}");
    }
    // A multisig whose signer holds two of the three keys, and so finalizes the input alone.
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let done = finalize(&base, &[finalized_by(&base, &[11, 13])], &expected).unwrap();
    assert_eq!(done.signed.len(), 2);
    let fingerprints: Vec<String> = done.signed.iter().filter_map(|s| s.fingerprint.clone()).collect();
    assert!(fingerprints.contains(&xpriv(11).fingerprint(&secp()).to_string()), "{fingerprints:?}");
    assert!(fingerprints.contains(&xpriv(13).fingerprint(&secp()).to_string()), "{fingerprints:?}");
}

#[test]
fn breaking_a_finalized_answer_with_a_tampered_signature_another_wallet_s_or_another_sighash_type_is_refused() {
    let refused_by =
        |answer: Psbt, expected: &Expected, base: &Psbt, name: &str| match finalize(base, &[answer], expected) {
            Err(FinalizeError::Refused { checks }) => {
                assert!(checks.iter().any(|c| !c.ok && c.name == name), "{checks:?}")
            }
            other => panic!("{name}: {other:?}"),
        };
    // A signature of the final witness changed: it verifies under no key of the script.
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let mut tampered = finalized_by(&base, &[1]);
    let mut elements: Vec<Vec<u8>> = tampered.inputs[0].final_script_witness.as_ref().unwrap().to_vec();
    let len = elements[0].len();
    elements[0][len - 3] ^= 1;
    tampered.inputs[0].final_script_witness = Some(Witness::from_slice(&elements));
    refused_by(
        tampered,
        &expected,
        &base,
        "a signature of the signer's finalization verifies under a key of the script",
    );
    // Another wallet's finalization of the same transaction: its signature is by a key this input's
    // script does not use.
    let (other_base, _) = plan(&[definite(&wpkh(2), 0)]);
    let mut foreign = finalized_by(&other_base, &[2]);
    foreign.inputs[0].witness_utxo = base.inputs[0].witness_utxo.clone();
    refused_by(
        foreign,
        &expected,
        &base,
        "a signature of the signer's finalization verifies under a key of the script",
    );
    // A signature of type NONE, valid for its own sighash: the outputs are not signed, refused.
    let key = xpriv(1).derive_priv(&secp(), &"m/0/0".parse::<bitcoin::bip32::DerivationPath>().unwrap()).unwrap();
    let pk = bitcoin::PublicKey::new(key.private_key.public_key(&secp()));
    let script_code = definite(&wpkh(1), 0).script_code().unwrap();
    let mut cache = bitcoin::sighash::SighashCache::new(&expected.unsigned_tx);
    let digest = cache
        .p2wsh_signature_hash(0, &script_code, Amount::from_sat(100_000), bitcoin::EcdsaSighashType::None)
        .unwrap();
    let sig = bitcoin::ecdsa::Signature {
        signature: secp()
            .sign_ecdsa(&bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()), &key.private_key),
        sighash_type: bitcoin::EcdsaSighashType::None,
    };
    let mut none = base.clone();
    none.inputs[0] = bitcoin::psbt::Input {
        witness_utxo: base.inputs[0].witness_utxo.clone(),
        final_script_witness: Some(Witness::from_slice(&[sig.to_vec(), pk.to_bytes()])),
        ..Default::default()
    };
    refused_by(none, &expected, &base, "sighash type ALL");
}

#[test]
fn neutral_the_signer_s_final_witness_is_never_copied_what_it_adds_changes_nothing() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let clean = finalize(&base, &[signed_by(&base, 1)], &expected).unwrap();
    let mut padded = finalized_by(&base, &[1]);
    let mut elements: Vec<Vec<u8>> = padded.inputs[0].final_script_witness.as_ref().unwrap().to_vec();
    elements.insert(0, vec![0x51; 40]);
    padded.inputs[0].final_script_witness = Some(Witness::from_slice(&elements));
    let done = finalize(&base, &[padded], &expected).unwrap();
    assert_eq!(serialize(&done.tx), serialize(&clean.tx), "the witness is the kit's, rebuilt");
    assert!(!done.tx.input[0].witness.iter().any(|e| e == [0x51; 40]));
}

#[test]
fn inverse_a_signature_given_both_unfinalized_and_finalized_counts_once() {
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let mut both = finalized_by(&base, &[11, 12]);
    both.inputs[0].partial_sigs = signed_by(&signed_by(&base, 11), 12).inputs[0].partial_sigs.clone();
    let done = finalize(&base, &[both.clone(), both], &expected).unwrap();
    assert_eq!(done.signed.len(), 2, "two cosigners, whatever the forms their signatures came in");
    // And the other way: one cosigner, finalized or not, is still one of the two needed.
    let (base, expected) = plan(&[definite(&wpkh(1), 0), definite(&multisig(), 3)]);
    match finalize(&base, &[signed_by(&base, 1), signed_by(&base, 11)], &expected) {
        Err(FinalizeError::Refused { checks }) => {
            assert!(checks.iter().any(|c| !c.ok && c.detail.starts_with("input 1:")))
        }
        other => panic!("one cosigner of two: {other:?}"),
    }
}

#[test]
fn derived_the_finalization_is_named_and_a_missing_cosigner_says_which_input_and_what_to_do() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let done = finalize(&base, &[finalized_by(&base, &[1])], &expected).unwrap();
    assert_eq!(done.ignored.len(), 1, "{:?}", done.ignored);
    assert!(done.ignored[0].starts_with("answer 0, input 0: finalized by the signer"), "{:?}", done.ignored);
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let message = finalize(&base, &[signed_by(&base, 12)], &expected).unwrap_err().to_string();
    assert!(message.contains("input 0: the answers do not carry the valid signatures its script needs"), "{message}");
    assert!(message.contains("give the answer of each signer and cosigner (miniscript: "), "{message}");
}

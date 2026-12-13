//! M2d: signatures in, transaction out, single key and multisig, in the five classes; and the
//! answer of a signer that gives back the transaction it finalized (Coldcard, Passport on microSD,
//! Sparrow), in the five classes too (the last part of this file).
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
use bmk_finalize::{answer_from_transaction, finalize, Expected, ExpectedInput, FinalizeError};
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

// ---- A transaction its signer finalized (Coldcard, Passport on microSD, Sparrow) -----------------
//
//   PASSING   the transaction a signer gives back once its signatures are complete is accepted, for
//             every script type and a multisig, from its verified signatures;
//   BREAKING  a transaction that changes an output, the fee, an input, the version or the lock time
//             is another transaction; a changed signature, one of type NONE, none at all, or a fee
//             over the cap is refused, each check named;
//   NEUTRAL   its own scriptSigs and witnesses are never copied: what it adds changes nothing;
//   INVERSE   the kit's own finalized transaction, given back, finalizes to itself; the last
//             cosigner's transaction beside the first cosigner's PSBT counts each signature once;
//   DERIVED   the answer is a version 0 PSBT of the plan's unsigned transaction, its final fields the
//             transaction's, read back unchanged; its finalization is named for each input.

/// The transaction the signer holding `seeds` gives back once its signatures are complete, as a
/// Coldcard does: the transaction of its finalized PSBT.
fn transaction_by(psbt: &Psbt, seeds: &[u8]) -> Transaction {
    finalized_by(psbt, seeds).extract_tx_unchecked_fee_rate()
}

fn refused_with(answer: Psbt, base: &Psbt, expected: &Expected, name: &str) {
    match finalize(base, &[answer], expected) {
        Err(FinalizeError::Refused { checks }) => {
            assert!(checks.iter().any(|c| !c.ok && c.name == name), "{name}: {checks:?}")
        }
        other => panic!("{name}: {other:?}"),
    }
}

/// Every script type the plan spends, with the seeds of the signer that completes it.
fn every_type() -> Vec<(Descriptor<DefiniteDescriptorKey>, Vec<u8>)> {
    vec![
        (definite(&wpkh(1), 0), vec![1]),
        (definite(&sh_wpkh(3), 0), vec![3]),
        (definite(&pkh(4), 0), vec![4]),
        (definite(&tr(5), 0), vec![5]),
        (definite(&multisig(), 3), vec![11, 13]),
    ]
}

#[test]
fn passing_a_transaction_its_signer_finalized_is_accepted_for_every_script_type() {
    for (descriptor, seeds) in every_type() {
        let (base, expected) = plan(std::slice::from_ref(&descriptor));
        let tx = transaction_by(&base, &seeds);
        let done =
            finalize(&base, &[answer_from_transaction(&tx)], &expected).unwrap_or_else(|e| panic!("{descriptor}: {e}"));
        assert!(done.checks.iter().all(|c| c.ok), "{descriptor}");
        assert_eq!(done.signed.len(), seeds.len(), "{descriptor}");
        let answers: Vec<Psbt> = seeds.iter().map(|s| signed_by(&base, *s)).collect();
        let unfinalized = finalize(&base, &answers, &expected).unwrap();
        assert_eq!(serialize(&done.tx), serialize(&unfinalized.tx), "{descriptor}: the same transaction");
    }
}

#[test]
fn breaking_a_transaction_that_changes_an_output_the_fee_an_input_or_a_signature_is_refused() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let honest = transaction_by(&base, &[1]);
    let elsewhere = definite(&wpkh(2), 0).script_pubkey();
    type Change = Box<dyn Fn(&mut Transaction)>;
    let changes: Vec<(&str, Change)> = vec![
        ("an output's script", Box::new(move |tx| tx.output[0].script_pubkey = elsewhere.clone())),
        ("an output's amount, the fee raised", Box::new(|tx| tx.output[0].value -= Amount::from_sat(1_000))),
        (
            "an output added",
            Box::new(|tx| {
                tx.output[0].value -= Amount::from_sat(1_000);
                tx.output.push(TxOut {
                    value: Amount::from_sat(1_000),
                    script_pubkey: definite(&wpkh(2), 1).script_pubkey(),
                })
            }),
        ),
        ("an input's sequence", Box::new(|tx| tx.input[0].sequence = Sequence::MAX)),
        ("an input's outpoint", Box::new(|tx| tx.input[0].previous_output.vout = 1)),
        ("an input added", Box::new(|tx| tx.input.push(tx.input[0].clone()))),
        ("the lock time", Box::new(|tx| tx.lock_time = LockTime::from_height(800_000).unwrap())),
        ("the version", Box::new(|tx| tx.version = Version::ONE)),
    ];
    for (what, change) in changes {
        let mut tx = honest.clone();
        change(&mut tx);
        assert_eq!(
            finalize(&base, &[answer_from_transaction(&tx)], &expected).unwrap_err(),
            FinalizeError::OtherTransaction { answer: Some(0) },
            "{what}"
        );
    }
    // A signature changed: it verifies under no key of the script.
    let mut tampered = honest.clone();
    let mut elements: Vec<Vec<u8>> = tampered.input[0].witness.to_vec();
    let len = elements[0].len();
    elements[0][len - 3] ^= 1;
    tampered.input[0].witness = Witness::from_slice(&elements);
    refused_with(
        answer_from_transaction(&tampered),
        &base,
        &expected,
        "a signature of the signer's finalization verifies under a key of the script",
    );
    // A signature of type NONE, valid for its own sighash: the outputs are not signed.
    let key = xpriv(1).derive_priv(&secp(), &"m/0/0".parse::<bitcoin::bip32::DerivationPath>().unwrap()).unwrap();
    let pk = bitcoin::PublicKey::new(key.private_key.public_key(&secp()));
    let script_code = definite(&wpkh(1), 0).script_code().unwrap();
    let digest = bitcoin::sighash::SighashCache::new(&expected.unsigned_tx)
        .p2wsh_signature_hash(0, &script_code, Amount::from_sat(100_000), bitcoin::EcdsaSighashType::None)
        .unwrap();
    let sig = bitcoin::ecdsa::Signature {
        signature: secp()
            .sign_ecdsa(&bitcoin::secp256k1::Message::from_digest(digest.to_byte_array()), &key.private_key),
        sighash_type: bitcoin::EcdsaSighashType::None,
    };
    let mut none = honest.clone();
    none.input[0].witness = Witness::from_slice(&[sig.to_vec(), pk.to_bytes()]);
    refused_with(answer_from_transaction(&none), &base, &expected, "sighash type ALL");
    // No signature at all: the plan's own unsigned transaction given back.
    refused_with(
        answer_from_transaction(&expected.unsigned_tx),
        &base,
        &expected,
        "finalized by miniscript, every input checked by its interpreter",
    );
    // The plan's fee over its cap blocks a transaction as it blocks a PSBT.
    let mut capped = expected.clone();
    capped.max_fee = Amount::from_sat(999);
    refused_with(answer_from_transaction(&honest), &base, &capped, "fee equals the plan's and is under its cap");
}

#[test]
fn neutral_a_transaction_s_own_scriptsigs_and_witnesses_are_never_copied() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0)]);
    let clean = finalize(&base, &[signed_by(&base, 1)], &expected).unwrap();
    let mut padded = transaction_by(&base, &[1]);
    let mut elements: Vec<Vec<u8>> = padded.input[0].witness.to_vec();
    elements.insert(0, vec![0x51; 40]);
    padded.input[0].witness = Witness::from_slice(&elements);
    // A push in the scriptSig of a native segwit input, which has none.
    padded.input[0].script_sig = ScriptBuf::from_bytes(vec![0x03, 0x01, 0x02, 0x03]);
    let done = finalize(&base, &[answer_from_transaction(&padded)], &expected).unwrap();
    assert_eq!(serialize(&done.tx), serialize(&clean.tx), "the scriptSig and the witness are the kit's, rebuilt");
    assert!(done.tx.input[0].script_sig.is_empty());
}

#[test]
fn inverse_the_kit_s_own_transaction_given_back_finalizes_to_itself_and_cosigners_mix_forms() {
    for (descriptor, seeds) in every_type() {
        let (base, expected) = plan(std::slice::from_ref(&descriptor));
        let answers: Vec<Psbt> = seeds.iter().map(|s| signed_by(&base, *s)).collect();
        let done = finalize(&base, &answers, &expected).unwrap();
        let again = finalize(&base, &[answer_from_transaction(&done.tx)], &expected).unwrap();
        assert_eq!(serialize(&again.tx), serialize(&done.tx), "{descriptor}");
    }
    // A 2-of-3 multisig: the first cosigner answers with its PSBT, the last one completes the
    // signatures and gives back the transaction, as a Coldcard does. Each signature counts once.
    let (base, expected) = plan(&[definite(&multisig(), 3)]);
    let first = signed_by(&base, 11);
    let mut last = first.clone();
    let _ = last.sign(&xpriv(13), &secp());
    use miniscript::psbt::PsbtExt as _;
    last.finalize_mut(&secp()).expect("the last cosigner finalizes");
    let tx = last.extract_tx_unchecked_fee_rate();
    let done = finalize(&base, &[first, answer_from_transaction(&tx)], &expected).unwrap();
    assert_eq!(done.signed.len(), 2);
    assert_eq!(serialize(&done.tx), serialize(&tx));
}

#[test]
fn derived_a_transaction_answer_is_a_version_0_psbt_of_the_plan_s_transaction_its_finalization_named() {
    let (base, expected) = plan(&[definite(&wpkh(1), 0), definite(&pkh(4), 0)]);
    let tx = transaction_by(&base, &[1, 4]);
    let answer = answer_from_transaction(&tx);
    assert_eq!(answer.version, 0);
    assert_eq!(serialize(&answer.unsigned_tx), serialize(&expected.unsigned_tx));
    assert_eq!(answer.inputs[0].final_script_witness.as_ref(), Some(&tx.input[0].witness));
    assert_eq!(answer.inputs[0].final_script_sig, None);
    assert_eq!(answer.inputs[1].final_script_sig.as_ref(), Some(&tx.input[1].script_sig));
    assert_eq!(answer.inputs[1].final_script_witness, None);
    assert_eq!(answer.outputs.len(), tx.output.len());
    assert_eq!(Psbt::deserialize(&answer.serialize()).unwrap(), answer, "a BIP 174 PSBT, read back unchanged");
    let done = finalize(&base, &[answer], &expected).unwrap();
    assert_eq!(serialize(&done.tx), serialize(&tx));
    assert_eq!(done.ignored.len(), 2, "{:?}", done.ignored);
    for (i, line) in done.ignored.iter().enumerate() {
        assert!(line.starts_with(&format!("answer 0, input {i}: finalized by the signer")), "{line}");
    }
}

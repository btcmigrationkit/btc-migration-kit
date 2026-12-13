//! Security audit of 2026-12-13 (second): the amounts a finalization takes from the plan. Five test
//! classes.
//!
//! The fee check of `finalize` adds the amounts the plan states for its inputs. A segwit or Taproot
//! signature commits to them (BIP 143, BIP 341): a wrong amount makes a signature that does not
//! verify, here or on the network. A legacy signature commits to no amount. On 0.1.1, when the
//! kit's PSBT carried the plan's output alone (no full previous transaction), nothing proved a
//! legacy input's amount: a plan rewritten to understate it (its digest is a SHA-256 anyone
//! recomputes, the custodian's case of an operator who also approves) passed every check, fee cap
//! and policy limits included, and the transaction gave the difference to the miners. Was RED on
//! 0.1.1 (bmk-finalize), fixed: a legacy input must come with its full previous transaction, which
//! is checked against its txid and the plan's amount.

use std::str::FromStr as _;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::SighashCache;
use bitcoin::transaction::Version;
use bitcoin::{Amount, EcdsaSighashType, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_finalize::{finalize, Expected, ExpectedInput, FinalizeError};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::psbt::PsbtInputExt as _;
use miniscript::Descriptor;

const REAL: u64 = 1_000_000;

fn key(seed: u8) -> (SecretKey, bitcoin::PublicKey) {
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    (sk, bitcoin::PublicKey::new(sk.public_key(&Secp256k1::new())))
}

fn descriptor(kind: &str, seed: u8) -> Descriptor<DefiniteDescriptorKey> {
    Descriptor::from_str(&format!("{kind}({})", key(seed).1)).unwrap()
}

/// The coin: an output of `REAL` sats to `d`, in a previous transaction of its own.
fn previous(d: &Descriptor<DefiniteDescriptorKey>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 },
            ..TxIn::default()
        }],
        output: vec![TxOut { value: Amount::from_sat(REAL), script_pubkey: d.script_pubkey() }],
    }
}

/// A plan spending the coin to one output of `paid` sats, which states the coin's amount as
/// `stated` and its fee as `stated - paid`; the kit's PSBT, with or without the full previous
/// transaction; and the signer's answer, made over the PSBT the signer was given.
fn case(kind: &str, stated: u64, paid: u64, carry_previous: bool) -> (Psbt, Psbt, Expected, Transaction) {
    let d = descriptor(kind, 1);
    let prev = previous(&d);
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: prev.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(paid), script_pubkey: descriptor("wpkh", 2).script_pubkey() }],
    };
    let stated_out = TxOut { value: Amount::from_sat(stated), script_pubkey: d.script_pubkey() };
    let mut base = Psbt::from_unsigned_tx(unsigned_tx.clone()).unwrap();
    base.inputs[0].witness_utxo = Some(stated_out.clone());
    if carry_previous {
        base.inputs[0].non_witness_utxo = Some(prev.clone());
    }
    base.inputs[0].update_with_descriptor_unchecked(&d).unwrap();
    // The signer signs what its own PSBT says: the real amount for segwit (it reads it from the
    // full previous transaction), no amount at all for a legacy input.
    let (sk, pk) = key(1);
    let mut cache = SighashCache::new(&unsigned_tx);
    let script_code = d.script_code().unwrap();
    let digest = if kind == "pkh" {
        cache.legacy_signature_hash(0, &script_code, EcdsaSighashType::All.to_u32()).unwrap().to_byte_array()
    } else {
        cache
            .p2wsh_signature_hash(0, &script_code, Amount::from_sat(REAL), EcdsaSighashType::All)
            .unwrap()
            .to_byte_array()
    };
    let signature = Secp256k1::new().sign_ecdsa(&Message::from_digest(digest), &sk);
    let mut answer = base.clone();
    answer.inputs[0]
        .partial_sigs
        .insert(pk, bitcoin::ecdsa::Signature { signature, sighash_type: EcdsaSighashType::All });
    let expected = Expected {
        unsigned_tx,
        inputs: vec![ExpectedInput { prevout: stated_out, descriptor: d }],
        fee: Amount::from_sat(stated - paid),
        max_fee: Amount::from_sat(5_000),
    };
    (base, answer, expected, prev)
}

fn refused_by(r: Result<bmk_finalize::Finalized, FinalizeError>, name: &str) -> String {
    match r {
        Err(FinalizeError::Refused { checks }) => {
            let failed: Vec<&bmk_finalize::Check> = checks.iter().filter(|c| !c.ok).collect();
            assert!(failed.iter().any(|c| c.name == name), "{failed:?}");
            failed.iter().map(|c| c.detail.clone()).collect::<Vec<_>>().join("; ")
        }
        Ok(done) => panic!("finalized, the transaction paying {} sats of fee", REAL - done.tx.output[0].value.to_sat()),
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn breaking_a_legacy_input_whose_amount_the_plan_understates_is_refused_without_its_previous_transaction() {
    // The coin holds 1,000,000 sats; the plan says 10,000, pays 9,000 and states a fee of 1,000,
    // under the cap of 5,000. The transaction would pay 991,000 sats of fee.
    let (base, answer, expected, _) = case("pkh", 10_000, 9_000, false);
    let detail = refused_by(finalize(&base, &[answer], &expected), "the kit's PSBT carries the plan's previous output");
    assert!(detail.contains("legacy input"), "{detail}");
}

#[test]
fn passing_a_legacy_input_with_its_previous_transaction_finalizes_and_pays_the_plan_s_fee() {
    let (base, answer, expected, _) = case("pkh", REAL, REAL - 1_000, true);
    let done = finalize(&base, &[answer], &expected).unwrap();
    assert_eq!(done.tx.output[0].value.to_sat(), REAL - 1_000);
    assert!(done.checks.iter().all(|c| c.ok));
    assert!(done
        .checks
        .iter()
        .any(|c| c.name == "the full previous transaction hashes to the outpoint's txid and holds the amount"));
}

#[test]
fn breaking_with_its_previous_transaction_the_understated_amount_is_caught_as_before() {
    let (base, answer, expected, _) = case("pkh", 10_000, 9_000, true);
    refused_by(
        finalize(&base, &[answer], &expected),
        "the full previous transaction hashes to the outpoint's txid and holds the amount",
    );
}

#[test]
fn neutral_a_segwit_input_still_finalizes_from_its_output_alone() {
    // Its signature commits to the amount: the output the plan states is enough, as before.
    let (base, answer, expected, _) = case("wpkh", REAL, REAL - 1_000, false);
    assert!(base.inputs[0].non_witness_utxo.is_none());
    let done = finalize(&base, &[answer], &expected).unwrap();
    assert!(done.checks.iter().all(|c| c.ok));
}

#[test]
fn inverse_a_segwit_input_whose_amount_the_plan_understates_fails_on_its_own_signature() {
    // The signer signed the real amount: under the plan's understated one, the signature does not
    // verify. A segwit input needs no previous transaction for this.
    let (base, answer, expected, _) = case("wpkh", 10_000, 9_000, false);
    refused_by(finalize(&base, &[answer], &expected), "ECDSA signature valid for the plan's sighash");
}

/// What `bmk psbt` writes is unchanged by the fix: every legacy input of the migration vectors'
/// PSBTs already carries its full previous transaction.
#[test]
fn derived_every_legacy_input_the_kit_writes_carries_its_previous_transaction() {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let mut legacy = 0;
    for c in v["cases"].as_array().unwrap() {
        for w in c["psbts"].as_array().into_iter().flatten() {
            let Some(b64) = w["base64"].as_str() else { continue };
            let psbt = Psbt::from_str(b64).unwrap();
            for (i, input) in psbt.inputs.iter().enumerate() {
                let script = input
                    .witness_utxo
                    .as_ref()
                    .map(|o| o.script_pubkey.clone())
                    .or_else(|| {
                        let prev = input.non_witness_utxo.as_ref()?;
                        prev.output
                            .get(psbt.unsigned_tx.input[i].previous_output.vout as usize)
                            .map(|o| o.script_pubkey.clone())
                    })
                    .unwrap();
                if !(script.is_p2wpkh()
                    || script.is_p2wsh()
                    || script.is_p2tr()
                    || input.redeem_script.as_ref().is_some_and(|r| r.is_witness_program()))
                {
                    legacy += 1;
                    assert!(
                        input.non_witness_utxo.is_some(),
                        "{}: a legacy input without its previous transaction",
                        c["id"]
                    );
                }
            }
        }
    }
    assert!(legacy > 0, "the vectors hold no legacy input");
}

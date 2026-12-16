//! Correction of audit 3 (decoders), n° 14 and 13: the fee `bmk_finalize` holds to the plan is the
//! checked sum of the amounts it reads, never a sum that panics (as it does in a build that checks
//! overflows, which the release build now is) or wraps. The plan's amounts are held to the 21
//! million bitcoin there are by `read_plan` (`crates/bmk-ops/tests/fix3_plan_read.rs`); this
//! library is reached by other callers too.
//!
//!   PASSING   a plan of ordinary amounts finalizes, its fee in the words of before
//!   BREAKING  inputs whose amounts add up past 64 bits, each signed under its own: refused by the fee
//!             check, which names the overflow, never a panic
//!   NEUTRAL   inputs of exactly the bitcoin there are finalize, their fee checked as any
//!   INVERSE   outputs that pay more than the inputs bring: the fee check fails and says by how much
//!             (audit of 2026-12-16, BMK-PSBT-05: it said "0 sats")
//!   DERIVED   the signatures under amounts past 64 bits are valid: only the fee check fails

use std::str::FromStr as _;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_finalize::{finalize, Check, Expected, ExpectedInput, FinalizeError};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::psbt::PsbtInputExt as _;
use miniscript::{Descriptor, DescriptorPublicKey};

const FEE: &str = "fee equals the plan's and is under its cap";

fn secp() -> Secp256k1<All> {
    Secp256k1::new()
}

fn xpriv() -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[1; 32]).expect("master")
}

/// The wallet's input at `index`: a single-key segwit v0 output, whose signature commits to its amount.
fn input(index: u32) -> Descriptor<DefiniteDescriptorKey> {
    let xpub = Xpub::from_priv(&secp(), &xpriv());
    let text = format!("wpkh([{}]{xpub}/0/*)", xpriv().fingerprint(&secp()));
    Descriptor::<DescriptorPublicKey>::from_str(&text).expect("descriptor").at_derivation_index(index).expect("index")
}

/// A plan of one transaction spending one output of each amount in `values` to one output of
/// `paid` sats, its fee stated as `fee`; the kit's PSBT and the signer's answer, signed under the
/// amounts it spends.
fn signed(values: &[u64], paid: u64, fee: u64) -> (Psbt, Psbt, Expected) {
    let inputs: Vec<ExpectedInput> = values
        .iter()
        .enumerate()
        .map(|(n, v)| {
            let d = input(n as u32);
            ExpectedInput {
                prevout: TxOut { value: Amount::from_sat(*v), script_pubkey: d.script_pubkey() },
                descriptor: d,
            }
        })
        .collect();
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: (0..values.len())
            .map(|n| TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([n as u8 + 1; 32]), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut { value: Amount::from_sat(paid), script_pubkey: input(99).script_pubkey() }],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx.clone()).expect("psbt");
    for (n, i) in inputs.iter().enumerate() {
        psbt.inputs[n].witness_utxo = Some(i.prevout.clone());
        psbt.inputs[n].update_with_descriptor_unchecked(&i.descriptor).expect("descriptor");
    }
    let mut answer = psbt.clone();
    let _ = answer.sign(&xpriv(), &secp());
    assert!(answer.inputs.iter().all(|i| i.partial_sigs.len() == 1), "each input signed");
    let expected = Expected { unsigned_tx, inputs, fee: Amount::from_sat(fee), max_fee: Amount::from_sat(u64::MAX) };
    (psbt, answer, expected)
}

fn refused(values: &[u64], paid: u64, fee: u64) -> Vec<Check> {
    let (psbt, answer, expected) = signed(values, paid, fee);
    match std::panic::catch_unwind(|| finalize(&psbt, &[answer], &expected)) {
        Ok(Err(FinalizeError::Refused { checks })) => checks,
        Ok(other) => panic!("{values:?} paying {paid}: {other:?}"),
        Err(_) => panic!("{values:?} paying {paid}: finalize panics"),
    }
}

fn fee_check(checks: &[Check]) -> Check {
    checks.iter().find(|c| c.name == FEE).expect("the fee's check").clone()
}

#[test]
fn passing_a_plan_of_ordinary_amounts_finalizes_its_fee_in_the_words_of_before() {
    let (psbt, answer, expected) = signed(&[100_000, 50_000], 149_000, 1_000);
    let done = finalize(&psbt, &[answer], &expected).expect("finalized");
    let c = fee_check(&done.checks);
    assert!(c.ok && c.detail == "1000 sats", "{c:?}");
}

#[test]
fn breaking_inputs_that_add_up_past_64_bits_are_refused_by_the_fee_check_never_a_panic() {
    let checks = refused(&[1 << 63, 1 << 63], 1_000, 1_000);
    let c = fee_check(&checks);
    assert!(!c.ok && c.detail == "amounts that add up past what 64 bits hold", "{c:?}");
}

#[test]
fn neutral_inputs_of_exactly_the_bitcoin_there_are_finalize_their_fee_checked_as_any() {
    let max = Amount::MAX_MONEY.to_sat();
    let (psbt, answer, expected) = signed(&[max - 10_000, 10_000], max - 5_000, 5_000);
    let done = finalize(&psbt, &[answer], &expected).expect("finalized");
    assert_eq!(fee_check(&done.checks).detail, "5000 sats");
}

#[test]
fn inverse_outputs_that_pay_more_than_the_inputs_bring_fail_the_fee_check_saying_by_how_much() {
    let c = fee_check(&refused(&[1_000, 1_000], 3_000, 1_000));
    assert!(!c.ok && c.detail == "outputs exceed the inputs by 1000 sats", "{c:?}");
}

#[test]
fn derived_the_signatures_under_amounts_past_64_bits_are_valid_only_the_fee_check_fails() {
    let checks = refused(&[1 << 63, 1 << 63, 5], 1_000, 1_000);
    let failed: Vec<&str> = checks.iter().filter(|c| !c.ok).map(|c| c.name).collect();
    assert_eq!(failed, [FEE], "{checks:?}");
    assert!(checks.iter().any(|c| c.name.starts_with("ECDSA signature valid") && c.ok), "{checks:?}");
}

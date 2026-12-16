//! What the audit tests of 2026-12-16 share: test keys from fixed seeds (anyone can recompute
//! them), descriptors, a plan of one transaction, and the answers of its signers.

#![allow(dead_code)] // Each test file uses a part of these helpers.

use std::str::FromStr as _;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{All, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{Amount, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_finalize::{Check, Expected, ExpectedInput, FinalizeError, Finalized};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::psbt::PsbtInputExt as _;
use miniscript::{Descriptor, DescriptorPublicKey};

/// What each input of a test plan spends.
pub const INPUT_AMOUNT_SATS: u64 = 100_000;

/// The fee of a test plan.
pub const PLAN_FEE_SATS: u64 = 1_000;

/// The fee cap of a test plan.
pub const PLAN_MAX_FEE_SATS: u64 = 5_000;

/// The seed of the destination's key.
const DESTINATION_SEED: u8 = 99;

pub fn secp() -> Secp256k1<All> {
    Secp256k1::new()
}

/// The master key of the test signer `seed`.
pub fn master_key(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("a 32-byte seed")
}

fn master_public_key(seed: u8) -> Xpub {
    Xpub::from_priv(&secp(), &master_key(seed))
}

/// The private key of signer `seed` at `m/0/index`, the path the test descriptors use.
pub fn child_secret_key(seed: u8, index: u32) -> SecretKey {
    let path = DerivationPath::from_str(&format!("m/0/{index}")).expect("a path");
    master_key(seed).derive_priv(&secp(), &path).expect("derives").private_key
}

/// The key of signer `seed`, with its origin, on its receive chain.
pub fn key_with_origin(seed: u8) -> String {
    format!("[{}]{}/0/*", master_key(seed).fingerprint(&secp()), master_public_key(seed))
}

pub fn wpkh(seed: u8) -> String {
    format!("wpkh({})", key_with_origin(seed))
}

pub fn pkh(seed: u8) -> String {
    format!("pkh({})", key_with_origin(seed))
}

pub fn tr(seed: u8) -> String {
    format!("tr({})", key_with_origin(seed))
}

/// A Taproot output of internal key `internal_seed` with one leaf, `pk` of `leaf_seed`.
pub fn tr_with_leaf(internal_seed: u8, leaf_seed: u8) -> String {
    format!("tr({},pk({}))", key_with_origin(internal_seed), key_with_origin(leaf_seed))
}

/// A 2-of-3 multisig of signers 11, 12 and 13.
pub fn multisig() -> String {
    format!("wsh(sortedmulti(2,{},{},{}))", key_with_origin(11), key_with_origin(12), key_with_origin(13))
}

/// The descriptor `text` at derivation index `index`.
pub fn definite(text: &str, index: u32) -> Descriptor<DefiniteDescriptorKey> {
    Descriptor::<DescriptorPublicKey>::from_str(text)
        .expect("a descriptor")
        .at_derivation_index(index)
        .expect("an index")
}

/// The previous transaction of input `position` of a test plan: one output, `prevout`.
fn previous_transaction(position: usize, prevout: &TxOut) -> Transaction {
    let marker = u8::try_from(position + 1).expect("a small plan");
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([marker; 32]), vout: 0 },
            ..TxIn::default()
        }],
        output: vec![prevout.clone()],
    }
}

/// A plan of one transaction spending `descriptors` (one output of [`INPUT_AMOUNT_SATS`] each) to
/// one output, and the kit's PSBT of it, every input with its full previous transaction, as
/// `bmk psbt` writes it.
pub fn plan(descriptors: &[Descriptor<DefiniteDescriptorKey>]) -> (Psbt, Expected) {
    let inputs: Vec<ExpectedInput> = descriptors
        .iter()
        .map(|descriptor| ExpectedInput {
            prevout: TxOut { value: Amount::from_sat(INPUT_AMOUNT_SATS), script_pubkey: descriptor.script_pubkey() },
            descriptor: descriptor.clone(),
        })
        .collect();
    let previous_transactions: Vec<Transaction> =
        inputs.iter().enumerate().map(|(position, input)| previous_transaction(position, &input.prevout)).collect();
    let total_in: Amount = inputs.iter().map(|input| input.prevout.value).sum();
    let fee = Amount::from_sat(PLAN_FEE_SATS);
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: previous_transactions
            .iter()
            .map(|previous| TxIn {
                previous_output: OutPoint { txid: previous.compute_txid(), vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: total_in - fee,
            script_pubkey: definite(&wpkh(DESTINATION_SEED), 0).script_pubkey(),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx.clone()).expect("an unsigned transaction");
    for (position, input) in inputs.iter().enumerate() {
        let psbt_input = &mut psbt.inputs[position];
        if input.descriptor.desc_type().segwit_version().is_some() {
            psbt_input.witness_utxo = Some(input.prevout.clone());
        }
        psbt_input.non_witness_utxo = Some(previous_transactions[position].clone());
        psbt_input.update_with_descriptor_unchecked(&input.descriptor).expect("updates");
    }
    let expected = Expected { unsigned_tx, inputs, fee, max_fee: Amount::from_sat(PLAN_MAX_FEE_SATS) };
    (psbt, expected)
}

/// The answer of the signer holding `seed`: the PSBT signed by its key, nothing else.
pub fn signed_by(psbt: &Psbt, seed: u8) -> Psbt {
    let mut answer = psbt.clone();
    // A signer that holds no key of an input leaves it unsigned: its errors are not this test's.
    let _signing_errors = answer.sign(&master_key(seed), &secp());
    answer
}

/// The failed checks of a refusal; a panic if it was not refused by its checks.
pub fn failed_checks(result: Result<Finalized, FinalizeError>) -> Vec<Check> {
    match result {
        Err(FinalizeError::Refused { checks }) => checks.into_iter().filter(|check| !check.ok).collect(),
        other => panic!("refused by its checks expected: {other:?}"),
    }
}

/// The names of the failed checks of a refusal.
pub fn failed_check_names(result: Result<Finalized, FinalizeError>) -> Vec<&'static str> {
    failed_checks(result).iter().map(|check| check.name).collect()
}

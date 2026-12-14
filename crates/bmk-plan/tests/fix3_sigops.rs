//! Correction of the third audit (funds, n° 5): a planned transaction stays at or under the legacy
//! signature operations Bitcoin Core 32.1 relays in one transaction (`MAX_TX_LEGACY_SIGOPS{2'500}`,
//! src/policy/policy.h:46 at the tag v32.1), counted as BIP 54 counts them (`CheckSigopsBIP54`,
//! src/policy/policy.cpp:170): the scriptSig's and the spent script's, its redeem script for P2SH,
//! `OP_CHECKMULTISIG` counting the keys its last push names. The plan cuts before it as it cuts
//! before 400,000 weight units. Bitcoin Core itself holds the boundary in
//! crates/bmk-ops/tests/audit3_core_oracle.rs (833 outputs taken, 834 cut and taken).

use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_plan::{
    plan, Candidate, Destination, Grouping, Options, Plan, PlanError, Warning, MAX_STANDARD_LEGACY_SIGOPS,
    MAX_STANDARD_WEIGHT,
};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::json;

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

/// A bare 1-of-3 multisig (three signature operations a spend), and the same keys in a witness script.
fn bare() -> String {
    format!("multi(1,{}/8/*,{}/8/*,{}/8/*)", tpub(11), tpub(12), tpub(13))
}

fn witness() -> String {
    format!("wsh(multi(1,{}/8/*,{}/8/*,{}/8/*))", tpub(11), tpub(12), tpub(13))
}

/// `count` outputs of 200,000 sats on each `(index, count)` script of `template`, each its own outpoint:
/// more than the fee of a transaction near 400,000 weight units at 0.25 sat per unit (about 96,000
/// sats), so the fee is taken from the last input alone and the plan names no first sat going to the
/// fee (`Warning::FirstSatToFee`, which outputs of 12,000 sats would give): the warnings left are the
/// cut's own.
fn coins(template: &str, scripts: &[(u32, usize)]) -> Vec<Candidate> {
    let d = Descriptor::<DescriptorPublicKey>::from_str(template).expect("descriptor");
    let mut out = Vec::new();
    for &(index, count) in scripts {
        let definite = d.at_derivation_index(index).expect("index");
        for _ in 0..count {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(out.len() as u64 + 1).to_le_bytes());
            id[8..12].copy_from_slice(&index.to_le_bytes());
            out.push(Candidate {
                outpoint: OutPoint { txid: Txid::from_byte_array(id), vout: 0 },
                value: Amount::from_sat(200_000),
                script_pubkey: definite.script_pubkey(),
                level: Level::ExposedAtRest,
                descriptor: Some(definite.clone()),
                cluster: None,
            });
        }
    }
    out
}

fn planned(candidates: &[Candidate]) -> Result<Plan, PlanError> {
    let to = Descriptor::from_str(&format!("wpkh({}/0/*)", tpub(21))).expect("destination");
    let options = Options {
        fee_rate: FeeRate::from_sat_per_kwu(250),
        max_fee: Amount::from_sat(10_000_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    };
    plan(candidates, &Destination { descriptor: to, first_fresh_index: 0 }, &options)
}

/// The legacy signature operations a transaction of the plan spends, each input's spent script counted
/// by rust-bitcoin's accurate count (`Script::count_sigops`), the scripts here being bare.
fn sigops(p: &Plan, n: usize) -> usize {
    p.transactions[n].inputs.iter().map(|i| i.candidate.script_pubkey.count_sigops()).sum()
}

fn cut_by_sigops(p: &Plan) -> bool {
    p.warnings.iter().any(|w| matches!(w, Warning::CutBySignatureOperations { .. }))
}

fn cut_by_weight(p: &Plan) -> bool {
    p.warnings.iter().any(|w| matches!(w, Warning::CutByWeight { .. }))
}

/// PASSING. 834 outputs of two bare 1-of-3 multisig scripts (2,502 signature operations) weigh under
/// 400,000 units but would be refused in one transaction: the plan makes two, each script whole, and
/// says why.
#[test]
fn passing_834_bare_multisig_outputs_are_cut_into_two_transactions_under_2_500_signature_operations() {
    let p = planned(&coins(&bare(), &[(20, 417), (21, 417)])).expect("a plan");
    assert_eq!(p.transactions.iter().map(|t| t.inputs.len()).collect::<Vec<_>>(), vec![417, 417]);
    for n in 0..2 {
        assert_eq!(sigops(&p, n), 1_251, "transaction {n}");
        assert!(p.transactions[n].weight <= MAX_STANDARD_WEIGHT);
    }
    assert!(cut_by_sigops(&p) && !cut_by_weight(&p), "{:?}", p.warnings);
    assert_eq!(p.warnings, vec![Warning::CutBySignatureOperations { transactions: vec![0, 1] }]);
}

/// BREAKING. The 834 outputs on one script: every output of a script moves in one transaction, which
/// no node would relay; the plan is refused, with the script, the count and the limit.
#[test]
fn breaking_one_script_whose_outputs_hold_more_than_2_500_signature_operations_is_refused_by_name() {
    let candidates = coins(&bare(), &[(20, 834)]);
    let e = planned(&candidates).expect_err("refused");
    assert_eq!(
        e,
        PlanError::TooManySignatureOperations {
            script: candidates[0].script_pubkey.clone(),
            outputs: 834,
            sigops: 2_502,
        }
    );
    let said = e.to_string();
    assert!(said.contains("834 outputs") && said.contains("2,502") && said.contains("2,500"), "{said}");
}

/// NEUTRAL. One output fewer (2,499 signature operations): one transaction, no word of a cut, as
/// before.
#[test]
fn neutral_833_bare_multisig_outputs_stay_one_transaction_with_no_word_of_a_cut() {
    let p = planned(&coins(&bare(), &[(20, 416), (21, 417)])).expect("a plan");
    assert_eq!(p.transactions.len(), 1);
    assert_eq!(sigops(&p, 0), 2_499);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
}

/// INVERSE. The same keys behind a witness script: a witness program holds no legacy signature
/// operation, so the 834 outputs move in one transaction, under the weight a node relays.
#[test]
fn inverse_the_same_834_outputs_behind_a_witness_script_move_in_one_transaction() {
    let p = planned(&coins(&witness(), &[(20, 417), (21, 417)])).expect("a plan");
    assert_eq!(p.transactions.len(), 1);
    assert_eq!(sigops(&p, 0), 0);
    assert!(p.transactions[0].weight <= MAX_STANDARD_WEIGHT);
    assert!(!cut_by_sigops(&p), "{:?}", p.warnings);
}

/// DERIVED. The cut falls between scripts at the limit, whatever their order in the input: three scripts
/// of 400, 400 and 34 outputs (2,502 operations) give 2,400 and 102; the plan's file names the cut
/// and the limit, and its text says it.
#[test]
fn derived_the_cut_falls_between_scripts_at_the_limit_and_the_plan_s_file_and_text_name_it() {
    let mut candidates = coins(&bare(), &[(20, 400), (21, 400), (22, 34)]);
    let p = planned(&candidates).expect("a plan");
    assert_eq!((sigops(&p, 0), sigops(&p, 1)), (2_400, 102));
    assert!(sigops(&p, 0) <= MAX_STANDARD_LEGACY_SIGOPS && MAX_STANDARD_LEGACY_SIGOPS == 2_500);
    candidates.reverse();
    let q = planned(&candidates).expect("a plan");
    assert_eq!(q.to_value()["transactions"], p.to_value()["transactions"], "the order given changes nothing");
    assert_eq!(
        p.to_value()["warnings"],
        json!([{ "cut_by_signature_operations": { "transactions": [0, 1], "max_sigops": 2_500 } }])
    );
    assert_eq!(
        p.warnings[0].to_string(),
        "transactions 0 to 1: one transaction for these outputs would spend scripts holding more than the 2,500 \
         signature operations a node relays in one transaction, so the plan makes 2 transactions, each signed and \
         broadcast on its own"
    );
}

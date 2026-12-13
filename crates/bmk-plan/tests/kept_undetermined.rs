//! The kept reason `undetermined` (lot fix-window, audit of comprehension B1), in the five classes.
//! Read from a server's partial history, every output that commits to its key by a hash and whose
//! spend no server showed is `UNDETERMINED`, the coins a migration just moved included; the app keeps
//! them unless the person asks (`bmk_ops::migrate::plan_keeping`, which lists them in the plan's
//! `kept` with this reason). The planner itself never keeps an output for it: what BIP 362 says to
//! migrate, it moves.
//!
//!   PASSING   a kept undetermined output is written with the reason `undetermined`, and the digest holds;
//!   BREAKING  the planner never keeps an UNDETERMINED output by itself: it moves, as before;
//!   NEUTRAL   the other reasons are written as before;
//!   INVERSE   the check after holds for a kept undetermined output that stayed at its level, and
//!             fails for one that moved;
//!   DERIVED   the five reasons are written each in its own word, and "nothing to move" still names
//!             both levels a plan moves.

use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_plan::after::verify_value;
use bmk_plan::{digest_holds, plan, Candidate, Destination, Grouping, Kept, KeptReason, Options, PlanError};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap())
}

fn destination() -> Destination {
    Destination { descriptor: Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(2))).unwrap(), first_fresh_index: 4 }
}

fn candidate(index: u32, vout: u32, sats: u64, level: Level) -> Candidate {
    let wallet: Descriptor<DescriptorPublicKey> = Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(1))).unwrap();
    let definite = wallet.at_derivation_index(index).unwrap();
    Candidate {
        outpoint: OutPoint { txid: Txid::from_byte_array([vout as u8 + 1; 32]), vout },
        value: Amount::from_sat(sats),
        script_pubkey: definite.script_pubkey(),
        level,
        descriptor: Some(definite),
        cluster: None,
    }
}

fn options() -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(2).unwrap(),
        max_fee: Amount::from_sat(100_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    }
}

/// A report holding `outputs` as (outpoint, level), at `tip`.
fn report(tip: u64, outputs: &[(&str, &str)]) -> Value {
    json!({
        "facts": { "tip": { "height": tip } },
        "outputs": outputs.iter().map(|(o, l)| json!({ "outpoint": o, "level": l, "script_pubkey": "00", "value_sats": 1 })).collect::<Vec<_>>(),
        "summary": { "by_level": {} },
    })
}

#[test]
fn passing_a_kept_undetermined_output_is_written_with_its_reason_and_the_digest_holds() {
    // What plan_keeping does: the visible output planned, the undetermined one kept.
    let mut p = plan(&[candidate(0, 0, 80_000, Level::ExposedAtRest)], &destination(), &options()).unwrap();
    let kept = candidate(1, 1, 30_000, Level::Undetermined);
    p.kept.push(Kept { outpoint: kept.outpoint, reason: KeptReason::Undetermined });
    let v = p.to_value_with(json!({ "network": "regtest" }));
    assert_eq!(v["kept"], json!([{ "outpoint": kept.outpoint.to_string(), "reason": "undetermined" }]));
    assert!(digest_holds(&v));
}

#[test]
fn breaking_the_planner_never_keeps_an_undetermined_output_by_itself() {
    let c = [candidate(0, 0, 80_000, Level::ExposedAtRest), candidate(1, 1, 30_000, Level::Undetermined)];
    let p = plan(&c, &destination(), &options()).unwrap();
    assert!(p.kept.is_empty());
    let moved: Vec<u32> = p.transactions[0].inputs.iter().map(|i| i.candidate.outpoint.vout).collect();
    assert!(moved.contains(&1), "BIP 362 says MIGRATE: the planner moves it");
    // Alone, it moves too: never "nothing to move".
    assert!(plan(&c[1..], &destination(), &options()).is_ok());
}

#[test]
fn neutral_the_other_reasons_are_written_as_before() {
    let mut c = vec![candidate(0, 0, 80_000, Level::ExposedAtRest), candidate(3, 4, 500_000, Level::ExposedOnSpend)];
    c.push(candidate(5, 5, 9_000, Level::ExposedAtRest));
    let mut foreign = candidate(6, 6, 70_000, Level::ExposedAtRest);
    foreign.descriptor = None;
    c.push(foreign);
    let v = plan(&c, &destination(), &options()).unwrap().to_value();
    let reasons: Vec<&str> = v["kept"].as_array().unwrap().iter().map(|k| k["reason"].as_str().unwrap()).collect();
    assert_eq!(reasons, ["exposed_on_spend", "small", "no_descriptor"]);
}

#[test]
fn inverse_the_check_after_holds_for_a_kept_undetermined_output_that_stayed_and_fails_for_one_that_moved() {
    let mut p = plan(&[candidate(0, 0, 80_000, Level::ExposedAtRest)], &destination(), &options()).unwrap();
    let kept = candidate(1, 1, 30_000, Level::Undetermined).outpoint.to_string();
    p.kept.push(Kept { outpoint: OutPoint::from_str(&kept).unwrap(), reason: KeptReason::Undetermined });
    let v = p.to_value();
    let before = report(10, &[(&kept, "UNDETERMINED")]);
    let check = |after: &Value| {
        verify_value(&v, &before, after, 1)
            .checks
            .into_iter()
            .find(|c| c.name == "a kept output did not move and kept its level")
            .unwrap()
    };
    assert!(check(&report(11, &[(&kept, "UNDETERMINED")])).ok);
    let gone = check(&report(11, &[]));
    assert!(!gone.ok);
    assert!(gone.detail.ends_with("UNDETERMINED before, gone after"), "{}", gone.detail);
}

#[test]
fn derived_each_reason_has_its_own_word_and_nothing_to_move_names_both_levels_a_plan_moves() {
    let op = |n: u8| OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 0 };
    let mut p = plan(&[candidate(0, 0, 80_000, Level::ExposedAtRest)], &destination(), &options()).unwrap();
    p.kept = [
        KeptReason::ExposedOnSpend,
        KeptReason::NotExposed,
        KeptReason::Small,
        KeptReason::NoDescriptor,
        KeptReason::Undetermined,
    ]
    .into_iter()
    .enumerate()
    .map(|(i, reason)| Kept { outpoint: op(i as u8 + 9), reason })
    .collect();
    let words: Vec<String> =
        p.to_value()["kept"].as_array().unwrap().iter().map(|k| k["reason"].as_str().unwrap().to_string()).collect();
    assert_eq!(words, ["exposed_on_spend", "not_exposed", "small", "no_descriptor", "undetermined"]);
    assert_eq!(PlanError::NothingToMove.to_string(), "nothing to move: no output is exposed at rest or undetermined");
}

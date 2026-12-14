//! Found by the matrix on the main network (2026-12-14), 0.1.3: a wallet whose only coins exposed at
//! rest or undetermined are of 10,000 sats or less got "nothing to move: no output is exposed at rest
//! or undetermined", which is false: they are kept for being small. The planner now says so, and how
//! to move them.

use std::str::FromStr;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_plan::{plan, Candidate, Destination, Grouping, KeptReason, Options, PlanError, SMALL_OUTPUT_SATS};
use miniscript::{Descriptor, DescriptorPublicKey};

fn xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap())
}

fn destination() -> Destination {
    Destination { descriptor: Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(2))).unwrap(), first_fresh_index: 0 }
}

fn candidate(index: u32, sats: u64, level: Level) -> Candidate {
    let wallet: Descriptor<DescriptorPublicKey> = Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(1))).unwrap();
    let definite = wallet.at_derivation_index(index).unwrap();
    Candidate {
        outpoint: OutPoint { txid: Txid::from_byte_array([index as u8 + 1; 32]), vout: 0 },
        value: Amount::from_sat(sats),
        script_pubkey: definite.script_pubkey(),
        level,
        descriptor: Some(definite),
        cluster: None,
    }
}

fn options(include_small: bool) -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(1).unwrap(),
        max_fee: Amount::from_sat(1_000),
        grouping: Grouping::OneTransaction,
        include_small,
        tip_height: None,
    }
}

#[test]
fn passing_only_small_exposed_outputs_are_named_as_kept_for_being_small() {
    // M4's case: the Vault's 2,900 sats, undetermined after the move, under 10,000.
    let e = plan(&[candidate(0, 2_900, Level::Undetermined)], &destination(), &options(false)).unwrap_err();
    assert_eq!(e, PlanError::OnlySmallOutputs(1));
    let text = e.to_string();
    assert!(text.contains("are of 10,000 sats or less") && text.contains("--include-small"), "{text}");
    assert_eq!(SMALL_OUTPUT_SATS, 10_000, "the text names the planner's own bound");
}

#[test]
fn breaking_the_false_reason_is_never_given_while_small_exposed_outputs_are_kept() {
    let c = [candidate(0, 2_900, Level::ExposedAtRest), candidate(1, 600, Level::Undetermined)];
    let text = plan(&c, &destination(), &options(false)).unwrap_err().to_string();
    assert!(!text.contains("no output is exposed at rest or undetermined"), "{text}");
    assert!(text.contains("the 2 output(s)"), "{text}");
}

#[test]
fn neutral_a_wallet_with_nothing_exposed_or_undetermined_still_reads_nothing_to_move() {
    let c = [candidate(0, 50_000, Level::ExposedOnSpend), candidate(1, 3_000, Level::NotExposed)];
    let e = plan(&c, &destination(), &options(false)).unwrap_err();
    assert_eq!(e, PlanError::NothingToMove);
    assert_eq!(e.to_string(), "nothing to move: no output is exposed at rest or undetermined");
}

#[test]
fn inverse_with_the_small_outputs_included_they_move() {
    let p = plan(&[candidate(0, 2_900, Level::Undetermined)], &destination(), &options(true)).unwrap();
    assert_eq!(p.transactions.len(), 1);
    assert!(p.kept.is_empty());
}

#[test]
fn derived_a_large_exposed_output_moves_and_a_small_one_beside_it_is_kept_without_an_error() {
    let c = [candidate(0, 50_000, Level::ExposedAtRest), candidate(1, 2_900, Level::ExposedAtRest)];
    let p = plan(&c, &destination(), &options(false)).unwrap();
    assert_eq!(p.transactions[0].inputs.len(), 1);
    assert_eq!(p.kept.len(), 1);
    assert_eq!(p.kept[0].reason, KeptReason::Small);
}

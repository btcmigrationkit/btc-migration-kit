//! The mainnet run M6 of 0.1.3 (mempool.space, the window), the reading's side: the spacing a refusal
//! for load brings ends after 30 answers in a row without one, and the next refusal brings it back (a
//! single 429 no longer slows a whole long reading); the one-line summary of a source agrees in number
//! ("1 unspent output", "2 unspent outputs"), the facts unchanged.

mod fix3_common;

use std::time::Duration;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, NetworkKind};
use bmk_inputs::descriptors::parse_descriptor;
use bmk_sources::counted;
use bmk_sources::esplora::{facts_from, CALM_ANSWERS};
use fix3_common::*;

/// The spacing a refusal brings. Half of it must stay well above the kit's own work between two
/// requests of a reading without a refusal (the derivation of a batch of scripts, some 55 ms in a debug
/// build on a loaded machine), or a request that was never spaced looks spaced (BMK-SRC-10).
const PACE: Duration = Duration::from_millis(250);

/// Regtest's genesis block alone, and a wallet of one ranged chain read to a gap of 40: about fifty
/// requests, enough for the spacing to start, end and start again.
fn read_with(refused: &'static [usize]) -> Timed {
    let chain = Chain::regtest(vec![vec![]]);
    let server = timed(move |path, n| {
        if refused.contains(&n) {
            return (429, Vec::new(), b"busy".to_vec());
        }
        let (status, body) = chain.route(path);
        (status, Vec::new(), body)
    });
    let xpub = Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[61; 32]).expect("master"));
    let wallet = vec![parse_descriptor(&format!("wpkh({xpub}/0/*)"), Network::Regtest, "d").expect("descriptor")];
    let mut es = client(&server.url);
    es.retry_delay = PACE;
    facts_from(&mut es, &wallet, Network::Regtest, 40, true).expect("the reading completes");
    server
}

/// Whether request `n` (from 1) started a pace after the one before it, as the server saw them.
fn spaced(gaps: &[Duration], n: usize) -> bool {
    gaps[n - 2] >= PACE - Duration::from_millis(10)
}

#[test]
fn passing_the_spacing_ends_after_30_answers_in_a_row_without_a_refusal() {
    assert_eq!(CALM_ANSWERS, 30);
    let gaps = read_with(&[3]).gaps();
    assert!(gaps.len() + 1 > 40, "{} requests", gaps.len() + 1);
    // Request 3 refused; 4 is its retry, and 4 to 33 are the 30 answers that come spaced.
    for n in 4..=33 {
        assert!(spaced(&gaps, n), "request {n} came {:?} after the one before", gaps[n - 2]);
    }
    for n in 34..=gaps.len() + 1 {
        assert!(gaps[n - 2] < PACE / 2, "request {n}, after 30 answers without a refusal, waited {:?}", gaps[n - 2]);
    }
}

#[test]
fn breaking_a_new_refusal_brings_the_spacing_back() {
    let gaps = read_with(&[3, 40]).gaps();
    assert!(gaps[34 - 2] < PACE / 2, "no spacing between the two refusals: {:?}", gaps[34 - 2]);
    for n in 41..=gaps.len() + 1 {
        assert!(spaced(&gaps, n), "request {n}, after the second refusal, came {:?} after the one before", gaps[n - 2]);
    }
}

#[test]
fn neutral_a_reading_never_refused_is_never_spaced() {
    let gaps = read_with(&[]).gaps();
    assert!(gaps.len() + 1 > 40);
    let max = gaps.iter().max().expect("gaps");
    assert!(*max < PACE / 2, "a request waited {max:?} with no refusal");
}

#[test]
fn inverse_29_answers_without_a_refusal_are_not_enough() {
    // Requests 4 to 32 are 29 answers without a refusal: request 33 still comes spaced, and is refused
    // again, so the spacing goes on to the end.
    let gaps = read_with(&[3, 33]).gaps();
    for n in 4..=gaps.len() + 1 {
        assert!(spaced(&gaps, n), "request {n} came {:?} after the one before", gaps[n - 2]);
    }
}

#[test]
fn derived_the_summary_agrees_in_number_and_the_facts_keep_their_form() {
    assert_eq!(
        (counted(0u32, "unspent output", "unspent outputs"), counted(1u64, "unspent output", "unspent outputs")),
        ("0 unspent outputs".to_string(), "1 unspent output".to_string())
    );
    let paid = |outputs: u32| {
        let mut block = vec![coinbase(90, vec![(p2wpkh(9), 1)])];
        block.extend((0..outputs).map(|i| coinbase(i, vec![(p2wpkh(1), 10_000 + u64::from(i))])));
        let chain = Chain::regtest(vec![vec![], block]);
        let server = http(move |path, _| chain.route(path));
        let mut es = client(&server.url);
        facts_from(&mut es, &wallet(1, Network::Regtest), Network::Regtest, 20, true).expect("facts")
    };
    let (one, summary) = paid(1);
    assert!(summary.contains("; 1 wallet script, "), "{summary}");
    assert!(summary.contains(", 1 transaction listed and checked by Merkle proof, 1 unspent output; "), "{summary}");
    let (two, summary) = paid(2);
    assert!(summary.contains(", 2 transactions listed and checked by Merkle proof, 2 unspent outputs; "), "{summary}");
    assert!(summary.ends_with(" requests"), "{summary}");
    // The facts are written as before: the same members, whatever the counts.
    let keys = |f: &serde_json::Value| f.as_object().expect("facts").keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&one), keys(&two));
    assert_eq!(one["utxos"].as_array().map(Vec::len), Some(1));
    assert_eq!(two["utxos"].as_array().map(Vec::len), Some(2));
}

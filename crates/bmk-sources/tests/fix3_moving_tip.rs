//! The third audit's correction (0.1.3), "serveur" finding 4, the Esplora source: a block that arrives
//! while the wallet is read does not fail the reading (every entry above the first tip is left out,
//! pages follow the last txid seen); a chain that changed at or below the first tip still does.

mod fix3_common;

use std::sync::{Arc, Mutex};

use bitcoin::Network;
use bmk_sources::esplora::facts_from;
use fix3_common::*;
use serde_json::Value;

/// Block 1 pays key 1 and a stranger.
fn quiet() -> Chain {
    Chain::regtest(vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 50_000)]), coinbase(2, vec![(p2wpkh(9), 1_000)])]])
}

/// `chain` with one more block on top, paying `to`.
fn on_top(chain: &Chain, tag: u32, to: u8) -> Chain {
    let mut c = chain.clone();
    c.blocks.push(vec![coinbase(tag, vec![(p2wpkh(to), 2_000)])]);
    c
}

/// A server over `start` that serves `then` from the moment `when(path)` first holds.
fn changing(start: Chain, then: Chain, when: impl Fn(&str) -> bool + Send + 'static) -> Http {
    let changed = Arc::new(Mutex::new(false));
    http(move |path, _| {
        let mut c = changed.lock().expect("state");
        *c |= when(path);
        if *c {
            then.route(path)
        } else {
            start.route(path)
        }
    })
}

/// When the tip is asked a second time: the end of the reading.
fn at_the_end() -> impl Fn(&str) -> bool + Send + 'static {
    let tips = Mutex::new(0);
    move |path: &str| {
        let mut n = tips.lock().expect("tips");
        *n += usize::from(path == "/blocks/tip/hash");
        *n > 1
    }
}

fn read(server: &Http) -> Result<Value, String> {
    facts_from(&mut client(&server.url), &wallet(1, Network::Regtest), Network::Regtest, 20, true).map(|(f, _)| f)
}

/// What the facts say of the chain, without the counts of the reading (requests, bytes).
fn substance(f: &Value) -> Value {
    serde_json::json!({ "network": f["network"], "tip": f["tip"], "history": f["history"], "utxos": f["utxos"],
                        "transactions": f["transactions"], "scripts": f["provenance"]["scripts_asked"],
                        "proofs": f["provenance"]["merkle_proofs_checked"] })
}

#[test]
fn passing_a_block_on_top_at_the_end_of_the_reading_leaves_the_facts_as_a_quiet_reading_gives_them() {
    let before = read(&http(move |path, _| quiet().route(path))).expect("a quiet reading");
    let server = changing(quiet(), on_top(&quiet(), 3, 9), at_the_end());
    let after = read(&server).expect("a block on top does not fail the reading");
    assert_eq!(substance(&after), substance(&before));
}

#[test]
fn inverse_a_block_on_top_that_pays_the_wallet_during_the_reading_is_left_out_as_unconfirmed() {
    // The block arrives before the wallet's history is asked: the history lists it, above the first tip.
    let server = changing(quiet(), on_top(&quiet(), 3, 1), |path| path.starts_with("/scripthash/"));
    let facts = read(&server).expect("the reading completes");
    assert_eq!(facts["tip"]["height"], 1, "the facts stay at the first tip");
    let utxos = facts["utxos"].as_array().expect("utxos");
    assert_eq!(utxos.len(), 1, "{utxos:?}");
    assert_eq!(utxos[0]["value_sats"], 50_000);
    assert!(facts["provenance"]["unconfirmed_ignored"].as_u64() >= Some(1), "{}", facts["provenance"]);
}

#[test]
fn breaking_a_chain_that_changed_at_or_below_the_first_tip_fails_the_reading() {
    // Block 1 replaced by another, and a block on top: a reorganisation seen at the end.
    let mut other = Chain::regtest(vec![vec![], vec![coinbase(7, vec![(p2wpkh(1), 50_000)])]]);
    other = on_top(&other, 8, 9);
    let e = read(&changing(quiet(), other, at_the_end())).expect_err("a reorganisation below the first tip");
    assert!(e.contains("changed at or below block 1"), "{e}");
}

#[test]
fn neutral_the_facts_stay_at_the_first_tip_whatever_arrives_on_top_and_when() {
    let before = read(&http(move |path, _| quiet().route(path))).expect("a quiet reading");
    let two = on_top(&on_top(&quiet(), 3, 9), 4, 1);
    for when in [3usize, 6, 9] {
        let start = quiet();
        let then = two.clone();
        let server = http(move |path, n| if n >= when { then.route(path) } else { start.route(path) });
        let after = read(&server).unwrap_or_else(|e| panic!("two blocks on top from request {when}: {e}"));
        assert_eq!(after["tip"], before["tip"], "{when}");
        assert_eq!(after["utxos"], before["utxos"], "{when}");
        assert_eq!(after["transactions"], before["transactions"], "{when}");
    }
}

#[test]
fn derived_a_block_on_top_costs_one_request_more_and_a_quiet_reading_none() {
    let quiet_server = http(move |path, _| quiet().route(path));
    read(&quiet_server).expect("a quiet reading");
    let moved = changing(quiet(), on_top(&quiet(), 3, 9), at_the_end());
    read(&moved).expect("a block on top");
    // The hash at the first tip's height, asked last, and only when the tip moved.
    assert_eq!(moved.requests(), quiet_server.requests() + 1);
    assert_eq!(moved.log.lock().expect("log").last().map(String::as_str), Some("/block-height/1"));
    let quiet_last = quiet_server.log.lock().expect("log").last().cloned().unwrap_or_default();
    assert!(quiet_last.starts_with("/block/"), "a quiet reading ends with the tip read again: {quiet_last}");
}

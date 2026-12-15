//! The third audit's correction (0.1.3), "serveur" finding 1, and the Electrum side of findings 3 to 5:
//! `server.version` sent once per connection, its answer kept (Fulcrum and ElectrumX refuse a second
//! one: "server.version already sent"); the tip's height read from its first transaction on the main
//! network; a block on top during the reading changes nothing, a changed first tip fails it. The
//! answers are those Fulcrum 2.1.3 and ElectrumX 1.20.0 gave (`audit3_serveur_data/`).

mod fix3_common;

use std::sync::{Arc, Mutex};

use bitcoin::Network;
use bmk_sources::esplora::facts_from;
use bmk_sources::light::{facts, LightOptions};
use bmk_sources::Reach;
use fix3_common::*;
use serde_json::{json, Value};

const SERVERS: [(&str, &str); 2] =
    [("electrum-fulcrum.json", "Fulcrum 2.1.3"), ("electrum-electrumx.json", "ElectrumX 1.20.0")];

fn answers(record: &str) -> Value {
    data(record)["answers"].clone()
}

fn light(electrum: String) -> Result<Value, String> {
    let o = LightOptions {
        electrum,
        reach: Reach::LocalOnly,
        network: Network::Bitcoin,
        gap_limit: 20,
        neighbours: true,
        wait_tip: None,
        request_interval: None,
        batch_size: None,
        max_prevout_fetches: None,
    };
    facts(&proof_wallet(), &o).map(|(f, _)| f)
}

fn log() -> Arc<Mutex<Vec<Vec<String>>>> {
    Arc::new(Mutex::new(Vec::new()))
}

fn substance(f: &Value) -> Value {
    json!({ "network": f["network"], "history": f["history"], "utxos": f["utxos"], "transactions": f["transactions"],
            "scripts": f["provenance"]["scripts_asked"], "proofs": f["provenance"]["merkle_proofs_checked"] })
}

/// The record's answers, the tip's subscription answered as `tip` from the `from`-th on (the end of
/// a reading is the third: one on the waiting connection, two on the reading's), and `blockchain.block.header
/// [980052]` as `at_first_tip` once that happened, when given.
fn moving(record: &str, from: usize, tip: Value, at_first_tip: Option<String>) -> String {
    let a = answers(record);
    let subscribed = Mutex::new(0usize);
    electrum_server(
        move |_, key| {
            let mut n = subscribed.lock().expect("count");
            if key == "blockchain.headers.subscribe []" {
                *n += 1;
                if *n >= from {
                    return Some(json!({ "result": tip }));
                }
            }
            if key == "blockchain.block.header [980052]" && *n >= from {
                if let Some(hex) = &at_first_tip {
                    return Some(json!({ "result": hex }));
                }
            }
            a.get(key).cloned()
        },
        log(),
    )
}

#[test]
fn passing_each_connection_sends_server_version_once_and_first_and_the_facts_name_the_software_it_gave() {
    let published = published_facts();
    for (record, software) in SERVERS {
        let calls = log();
        let f = light(electrum_replay(answers(record), calls.clone())).unwrap_or_else(|e| panic!("{record}: {e}"));
        assert_eq!(f["provenance"]["software"], software, "{record}");
        assert_eq!(f["utxos"], published["utxos"], "{record}");
        assert_eq!(f["transactions"], published["transactions"], "{record}");
        let calls = calls.lock().expect("log");
        assert_eq!(calls.len(), 2, "{record}: the waiting connection and the reading's");
        for c in calls.iter() {
            assert_eq!(c.first().map(String::as_str), Some("server.version"), "{record}");
            assert_eq!(c.iter().filter(|m| *m == "server.version").count(), 1, "{record}: {c:?}");
        }
    }
}

#[test]
fn breaking_a_server_that_refuses_the_version_the_kit_asks_is_not_read() {
    let mut a = answers(SERVERS[0].0);
    a["server.version [\"btc-migration-kit\",\"1.4\"]"] =
        json!({ "error": { "code": 1, "message": "unsupported protocol version: 1.4" } });
    let e = light(electrum_replay(a, log())).expect_err("no version agreed");
    assert!(e.contains("server.version") && e.contains("unsupported protocol version"), "{e}");
}

#[test]
fn inverse_the_software_named_is_the_answer_of_the_reading_s_own_connection() {
    let a = answers(SERVERS[0].0);
    let versions = Mutex::new(0usize);
    let server = electrum_server(
        move |_, key| {
            if key.starts_with("server.version ") {
                let mut n = versions.lock().expect("count");
                *n += 1;
                // The waiting connection is first; the reading's connection is the second.
                let name = if *n == 1 { "Waiting 0.0" } else { "Reading 1.0" };
                return Some(json!({ "result": [name, "1.4"] }));
            }
            a.get(key).cloned()
        },
        log(),
    );
    let f = light(server).expect("facts");
    assert_eq!(f["provenance"]["software"], "Reading 1.0");
}

#[test]
fn neutral_both_electrum_servers_give_the_facts_the_esplora_servers_give() {
    let esplora = replay(answers("proof-blockstream-info.json"));
    let (from_esplora, _) =
        facts_from(&mut client(&esplora.url), &proof_wallet(), Network::Bitcoin, 20, true).expect("esplora facts");
    for (record, _) in SERVERS {
        let f = light(electrum_replay(answers(record), log())).unwrap_or_else(|e| panic!("{record}: {e}"));
        assert_eq!(substance(&f), substance(&from_esplora), "{record}");
        assert_eq!(f["provenance"]["server_kind"], "electrum");
    }
}

#[test]
fn breaking_an_electrum_tip_given_another_height_is_refused_by_its_first_transaction() {
    for (record, _) in SERVERS {
        let a = answers(record);
        let tip = a["blockchain.headers.subscribe []"]["result"].clone();
        let mut liar = a.clone();
        liar["blockchain.headers.subscribe []"] = json!({ "result": { "height": 980_060, "hex": tip["hex"] } });
        liar["blockchain.block.header [980060]"] = json!({ "result": tip["hex"] });
        liar["blockchain.transaction.id_from_pos [980060,0,true]"] =
            a["blockchain.transaction.id_from_pos [980052,0,true]"].clone();
        let e = light(electrum_replay(liar, log())).expect_err("a height the server made up");
        assert!(e.contains("BIP 34") && e.contains("says block 980052"), "{record}: {e}");
    }
}

#[test]
fn derived_a_block_on_top_during_an_electrum_reading_changes_nothing_and_a_changed_first_tip_fails_it() {
    let (record, _) = SERVERS[0];
    let a = answers(record);
    let quiet = light(electrum_replay(a.clone(), log())).expect("a quiet reading");
    // At the end of the reading the server names a new tip, above the first one.
    let above = json!({ "height": 980_053, "hex": a["blockchain.block.header [980043]"]["result"] });
    let after = light(moving(record, 3, above.clone(), None)).expect("a block on top changes nothing");
    assert_eq!(substance(&after), substance(&quiet));
    assert_eq!(after["tip"], quiet["tip"], "the facts stay at the first tip");
    // The same, and the block at the first tip's height is now another one: a reorganisation.
    let other = a["blockchain.block.header [980043]"]["result"].as_str().expect("header").to_string();
    let e = light(moving(record, 3, above, Some(other))).expect_err("a reorganisation");
    assert!(e.contains("changed at or below block 980052"), "{e}");
}

//! Correction of the third audit (funds, n° 2 and n° 6), the sources' side: what a server says waits
//! in its mempool for the wallet, read by the scan every script-indexed source shares
//! (`script_scan::scan`) from a server in memory:
//!
//! * `mempool_pays`: the unused scripts of each chain a waiting transaction pays, which a plan never
//!   takes as new (an Esplora server is asked for the first unused script of each chain and the next
//!   while each has one; an Electrum server lists them in the history);
//! * `mempool_spends`: with the waiting transaction's fee and virtual size when every output it
//!   spends is the wallet's, what a plan made again must pay more than.

use std::collections::BTreeMap;
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::block::Header;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, Network, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use bmk_core::facts_json::parse_facts;
use bmk_inputs::descriptors::parse_descriptor;
use bmk_sources::script_scan::{scan, History, Scanned, ScriptIndex};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

fn receive() -> String {
    format!("wpkh({}/0/*)", tpub(41))
}

fn at(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

fn elsewhere() -> ScriptBuf {
    at(&format!("wpkh({}/0/*)", tpub(42)), 0)
}

/// A transaction spending `inputs` to `outputs`.
fn tx(inputs: &[OutPoint], outputs: &[(ScriptBuf, u64)]) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: inputs.iter().map(|o| TxIn { previous_output: *o, ..Default::default() }).collect(),
        output: outputs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
    }
}

fn outside(tag: u8) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([tag; 32]), vout: 0 }
}

/// A server in memory. `chain`: confirmed transactions at their height. `mempool`: waiting ones. An
/// Esplora server's history is confirmed only and its mempool is asked by script; an Electrum
/// server's history lists the waiting entries too. `fails`: the mempool question is not answered.
#[derive(Default)]
struct Server {
    chain: Vec<(Transaction, u32)>,
    mempool: Vec<Transaction>,
    electrum: bool,
    fails: bool,
    asked_mempool: Vec<ScriptBuf>,
}

fn touches(t: &Transaction, s: &ScriptBuf, all: &[&Transaction]) -> bool {
    t.output.iter().any(|o| &o.script_pubkey == s)
        || t.input.iter().any(|i| {
            all.iter().any(|p| {
                p.compute_txid() == i.previous_output.txid
                    && p.output.get(i.previous_output.vout as usize).is_some_and(|o| &o.script_pubkey == s)
            })
        })
}

impl Server {
    fn waiting_for(&self, s: &ScriptBuf) -> Vec<Txid> {
        let all: Vec<&Transaction> = self.chain.iter().map(|(t, _)| t).chain(&self.mempool).collect();
        self.mempool.iter().filter(|t| touches(t, s, &all)).map(Transaction::compute_txid).collect()
    }
}

impl ScriptIndex for Server {
    fn histories(&mut self, scripts: &[&ScriptBuf], _tip_height: u32) -> Result<Vec<History>, String> {
        let all: Vec<&Transaction> = self.chain.iter().map(|(t, _)| t).chain(&self.mempool).collect();
        Ok(scripts
            .iter()
            .map(|s| {
                let mut h = History::default();
                for (t, height) in &self.chain {
                    if touches(t, s, &all) {
                        h.confirmed.push((t.compute_txid(), *height));
                    }
                }
                if self.electrum {
                    h.waiting = self.waiting_for(s);
                    h.unconfirmed = h.waiting.len();
                }
                h
            })
            .collect())
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        txids
            .iter()
            .map(|id| {
                self.chain
                    .iter()
                    .map(|(t, _)| t)
                    .chain(&self.mempool)
                    .find(|t| t.compute_txid() == **id)
                    .map(bitcoin::consensus::serialize)
                    .ok_or_else(|| format!("no {id}"))
            })
            .collect()
    }

    fn header(&mut self, _height: u32) -> Result<Header, String> {
        Ok(bitcoin::constants::genesis_block(Network::Regtest).header)
    }

    fn proves_inclusion(&mut self, _txid: &Txid, _height: u32, _header: &Header) -> Result<bool, String> {
        Ok(true)
    }

    fn prevout_scripts(&mut self, tx: &Transaction, _height: u32) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
        // Every transaction here is paid from outside the wallet or spends it: the scripts are given,
        // as a node gives them from its undo data, so no parent is fetched.
        let all: Vec<Transaction> = self.chain.iter().map(|(t, _)| t.clone()).collect();
        Ok(Some(
            tx.input
                .iter()
                .map(|i| {
                    Some(
                        all.iter()
                            .find(|p| p.compute_txid() == i.previous_output.txid)
                            .and_then(|p| p.output.get(i.previous_output.vout as usize))
                            .map_or_else(elsewhere, |o| o.script_pubkey.clone()),
                    )
                })
                .collect(),
        ))
    }

    fn mempool_txids(&mut self, script: &ScriptBuf) -> Result<Vec<Txid>, String> {
        if self.electrum {
            return Ok(Vec::new());
        }
        self.asked_mempool.push(script.clone());
        if self.fails {
            return Err("HTTP 599".to_string());
        }
        Ok(self.waiting_for(script))
    }
}

/// The receive chain of seed 41 holding 60,000 sats at its index 0 and 50,000 at its index 1.
fn wallet() -> (Server, Transaction) {
    let funding = tx(&[outside(1)], &[(at(&receive(), 0), 60_000), (at(&receive(), 1), 50_000)]);
    (Server { chain: vec![(funding.clone(), 101)], ..Default::default() }, funding)
}

fn read(server: &mut Server) -> Scanned {
    let parsed = vec![parse_descriptor(&receive(), Network::Regtest, "d").expect("descriptor")];
    scan(server, &parsed, 20, false, 105, Network::Regtest).expect("scan")
}

/// The pairs of `mempool_pays`, script and txid, in order.
fn pays(found: &Scanned) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = found
        .mempool_pays
        .iter()
        .map(|e| (e["script_pubkey"].as_str().expect("s").to_string(), e["txid"].as_str().expect("t").to_string()))
        .collect();
    v.sort();
    v
}

fn named(pairs: &[(ScriptBuf, &Txid)]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = pairs.iter().map(|(s, t)| (s.to_hex_string(), t.to_string())).collect();
    v.sort();
    v
}

/// The scripts whose mempool was asked, the two holding coins first (in any order), then the others.
fn asked(server: &Server) -> (Vec<ScriptBuf>, Vec<ScriptBuf>) {
    let mut held = server.asked_mempool[..2].to_vec();
    held.sort();
    (held, server.asked_mempool[2..].to_vec())
}

fn held() -> Vec<ScriptBuf> {
    let mut v = vec![at(&receive(), 0), at(&receive(), 1)];
    v.sort();
    v
}

/// The facts a source writes from what it found.
fn facts_of(found: &Scanned) -> Value {
    let mut facts = json!({
        "format": "chain-facts/1", "network": "regtest", "tip": { "height": 105, "hash": "00".repeat(32) },
        "history": "partial", "bip360_active": false, "utxos": found.utxos, "transactions": found.transactions,
    });
    found.write_mempool(&mut facts);
    facts
}

/// PASSING. An earlier migration waits, paying the chain's first two unused addresses (2 and 3): an
/// Esplora server is asked for 2, 3 and 4, and the facts name 2 and 3 with that transaction.
#[test]
fn passing_an_esplora_server_names_the_unused_addresses_a_waiting_transaction_pays() {
    let (mut server, funding) = wallet();
    let earlier = tx(&[outside(2)], &[(at(&receive(), 2), 30_000), (at(&receive(), 3), 20_000)]);
    server.mempool.push(earlier.clone());
    let found = read(&mut server);
    let t = earlier.compute_txid();
    assert_eq!(pays(&found), named(&[(at(&receive(), 2), &t), (at(&receive(), 3), &t)]));
    assert_eq!(asked(&server), (held(), vec![at(&receive(), 2), at(&receive(), 3), at(&receive(), 4)]));
    assert!(found.mempool_spends.is_empty(), "it spends nothing of the wallet");
    assert!(found
        .utxos
        .iter()
        .all(|u| u["outpoint"].as_str().is_some_and(|o| o.starts_with(&funding.compute_txid().to_string()))));
}

/// BREAKING. A server that does not answer the mempool question for the unused addresses: the reading
/// completes, names nothing, and asks no further on that chain (the mempool is never evidence).
#[test]
fn breaking_a_server_that_does_not_answer_the_mempool_question_names_nothing_and_the_reading_completes() {
    let (mut server, _) = wallet();
    server.mempool.push(tx(&[outside(3)], &[(at(&receive(), 2), 30_000)]));
    server.fails = true;
    // The two addresses holding coins are asked first (their answer is an error the reading reports).
    let parsed = vec![parse_descriptor(&receive(), Network::Regtest, "d").expect("descriptor")];
    let refused = scan(&mut server, &parsed, 20, false, 105, Network::Regtest).expect_err("as before for coins held");
    assert!(refused.contains("599"), "{refused}");
    // Only the unused addresses' question unanswered: nothing named, the reading complete.
    let (mut quiet, _) = wallet();
    quiet.mempool.push(tx(&[outside(3)], &[(at(&receive(), 2), 30_000)]));
    struct Partly(Server);
    impl ScriptIndex for Partly {
        fn histories(&mut self, s: &[&ScriptBuf], h: u32) -> Result<Vec<History>, String> {
            self.0.histories(s, h)
        }
        fn raw_transactions(&mut self, t: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
            self.0.raw_transactions(t)
        }
        fn header(&mut self, h: u32) -> Result<Header, String> {
            self.0.header(h)
        }
        fn proves_inclusion(&mut self, t: &Txid, h: u32, x: &Header) -> Result<bool, String> {
            self.0.proves_inclusion(t, h, x)
        }
        fn prevout_scripts(&mut self, t: &Transaction, h: u32) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
            self.0.prevout_scripts(t, h)
        }
        fn mempool_txids(&mut self, s: &ScriptBuf) -> Result<Vec<Txid>, String> {
            let used = [at(&receive(), 0), at(&receive(), 1)];
            if used.contains(s) {
                self.0.mempool_txids(s)
            } else {
                self.0.asked_mempool.push(s.clone());
                Err("HTTP 599".to_string())
            }
        }
    }
    let mut partly = Partly(quiet);
    let found = scan(&mut partly, &parsed, 20, false, 105, Network::Regtest).expect("the reading completes");
    assert!(found.mempool_pays.is_empty());
    assert_eq!(partly.0.asked_mempool.len(), 3, "the two held addresses, then the first unused one only");
}

/// NEUTRAL. Nothing waits: nothing is named, and the facts are written without the members, as
/// before; one question more than before, for the chain's first unused address.
#[test]
fn neutral_when_nothing_waits_the_facts_are_written_as_before() {
    let (mut server, _) = wallet();
    let found = read(&mut server);
    assert!(found.mempool_pays.is_empty() && found.mempool_spends.is_empty());
    let facts = facts_of(&found);
    assert!(facts.get("mempool_pays").is_none() && facts.get("mempool_spends").is_none());
    assert_eq!(asked(&server), (held(), vec![at(&receive(), 2)]));
}

/// INVERSE. An Electrum server lists the waiting entries in each script's history: the same names,
/// without a single mempool question; and the migration's own transaction that waits, spending the
/// wallet's outputs, is named in `mempool_spends` from the history too.
#[test]
fn inverse_an_electrum_server_s_history_gives_the_same_names_without_a_mempool_question() {
    let (mut server, funding) = wallet();
    let f = funding.compute_txid();
    let own = tx(
        &[OutPoint { txid: f, vout: 0 }, OutPoint { txid: f, vout: 1 }],
        &[(at(&receive(), 2), 59_000), (at(&receive(), 3), 49_000)],
    );
    server.mempool.push(own.clone());
    server.electrum = true;
    let found = read(&mut server);
    let t = own.compute_txid();
    assert!(server.asked_mempool.is_empty());
    assert_eq!(pays(&found), named(&[(at(&receive(), 2), &t), (at(&receive(), 3), &t)]));
    assert_eq!(found.mempool_spends.len(), 2);
    assert!(found.mempool_spends.iter().all(|e| e["txid"] == json!(t.to_string()) && e["fee_sats"] == 2_000));
}

/// DERIVED. The waiting transaction's fee is what the wallet's outputs it spends hold less what it
/// pays, and its virtual size its weight divided by 4, rounded up; one that spends an output of
/// someone else gets neither. The facts written parse, and their counts name each entry.
#[test]
fn derived_the_waiting_fee_and_size_are_counted_from_the_transaction_and_the_facts_parse() {
    let (mut server, funding) = wallet();
    let f = funding.compute_txid();
    let own = tx(&[OutPoint { txid: f, vout: 0 }], &[(at(&receive(), 2), 59_400)]);
    let mixed = tx(&[OutPoint { txid: f, vout: 1 }, outside(9)], &[(elsewhere(), 80_000)]);
    server.mempool.extend([own.clone(), mixed.clone()]);
    let found = read(&mut server);
    let by: BTreeMap<String, &Value> =
        found.mempool_spends.iter().map(|e| (e["txid"].as_str().expect("t").to_string(), e)).collect();
    let mine = by[&own.compute_txid().to_string()];
    assert_eq!(mine["fee_sats"], 600);
    assert_eq!(mine["vsize"], own.weight().to_vbytes_ceil());
    let theirs = by[&mixed.compute_txid().to_string()];
    assert!(theirs.get("fee_sats").is_none() && theirs.get("vsize").is_none(), "{theirs}");
    let parsed = parse_facts(&facts_of(&found).to_string()).expect("the facts parse");
    assert_eq!((parsed.meta.counts.mempool_spends, parsed.meta.counts.mempool_pays), (2, 1));
}

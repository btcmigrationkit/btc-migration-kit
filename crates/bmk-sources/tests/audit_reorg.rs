//! Audit of 2026-12-13: a reorganisation under the full mode's index, against a fake Bitcoin Core
//! REST interface (`/rest/chaininfo.json`, `/rest/blockhashbyheight`, `/rest/block`,
//! `/rest/spenttxouts`). Five test classes.
//!
//! docs/developers/scanning.md: "blocks reorganised away are dropped at each run". The regtest bench plays one
//! reorganisation in containers, outside the CI; this test holds the same rule in the CI: a key
//! published only in a block that the node no longer has on its best chain is no evidence.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use bmk_core::facts::Lookup;
use bmk_core::hashes::hash160;
use bmk_core::ChainFacts;
use bmk_sources::index::Store;
use bmk_sources::rest::Rest;
use bmk_sources::Reach;
use common::{block, coinbase, key, new_dir, p2wpkh, p2wsh, tx, undo_bytes};

type Chain = Vec<(Block, Vec<Vec<TxOut>>)>;

/// A fake node: `best` is its best chain; `every` holds every block it ever had, so that a stale
/// block can still be read by its hash, as Bitcoin Core does.
fn node(best: Arc<Mutex<Chain>>, every: Arc<Mutex<Chain>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            let chain = best.lock().expect("best").clone();
            let all = every.lock().expect("every").clone();
            let find = |h: &str| all.iter().find(|(b, _)| b.block_hash().to_string() == h).cloned();
            let (status, body): (u16, Vec<u8>) = if path == "/rest/chaininfo.json" {
                let tip = chain.last().expect("tip").0.block_hash();
                (
                    200,
                    format!(r#"{{"chain":"regtest","blocks":{},"bestblockhash":"{tip}"}}"#, chain.len() - 1)
                        .into_bytes(),
                )
            } else if let Some(h) = path.strip_prefix("/rest/blockhashbyheight/").and_then(|p| p.strip_suffix(".hex")) {
                match h.parse::<usize>().ok().and_then(|h| chain.get(h)) {
                    Some((b, _)) => (200, format!("{}\n", b.block_hash()).into_bytes()),
                    None => (404, b"no".to_vec()),
                }
            } else if let Some(h) = path.strip_prefix("/rest/block/").and_then(|p| p.strip_suffix(".bin")) {
                find(h).map_or((404, b"no".to_vec()), |(b, _)| (200, serialize(&b)))
            } else if let Some(h) = path.strip_prefix("/rest/spenttxouts/").and_then(|p| p.strip_suffix(".bin")) {
                find(h).map_or((404, b"no".to_vec()), |(_, u)| (200, undo_bytes(&u)))
            } else {
                (404, b"no".to_vec())
            };
            let mut out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
    });
    format!("http://{addr}")
}

/// Block 0 pays key 1 and key 2 as P2WPKH. Chain A: block 1 spends key 1's output, which publishes
/// key 1. Chain B: blocks 1 and 2 without that spend.
fn chains() -> (Chain, Chain) {
    let k1 = hash160(&key(1));
    let cb0 = coinbase(0, vec![p2wpkh(&k1), p2wpkh(&hash160(&key(2)))]);
    let b0 = block(BlockHash::all_zeros(), vec![cb0.clone()]);
    let spend = tx(
        vec![TxIn {
            previous_output: OutPoint { txid: cb0.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0x30; 71], key(1).to_vec()]),
        }],
        vec![p2wsh(&[9; 32])],
    );
    let b1a = block(b0.block_hash(), vec![coinbase(1, vec![p2wsh(&[8; 32])]), spend]);
    let b1b = block(b0.block_hash(), vec![coinbase(0x21, vec![p2wsh(&[7; 32])])]);
    let b2b = block(b1b.block_hash(), vec![coinbase(0x22, vec![p2wsh(&[6; 32])])]);
    let genesis = (b0, vec![vec![]]);
    let a = vec![genesis.clone(), (b1a, vec![vec![], vec![cb0.output[0].clone()]])];
    let b = vec![genesis, (b1b, vec![vec![]]), (b2b, vec![vec![]])];
    (a, b)
}

fn key1_published(store: &Store) -> bool {
    let r = store.replay(Network::Regtest).expect("replay");
    r.evidence.lookup(&Lookup::KeyHash(hash160(&key(1)))).is_some()
}

#[test]
fn passing_a_key_published_on_the_best_chain_is_evidence() {
    let (a, _) = chains();
    let url = node(Arc::new(Mutex::new(a.clone())), Arc::new(Mutex::new(a)));
    let dir = new_dir("audit-reorg-passing");
    let mut store = Store::open(&dir).expect("store");
    let report = store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    assert_eq!((report.added, report.dropped.len(), report.tip.height), (2, 0, 1));
    assert!(key1_published(&store));
}

#[test]
fn breaking_a_key_published_only_in_a_block_reorganised_away_is_no_evidence() {
    let (a, b) = chains();
    let best = Arc::new(Mutex::new(a.clone()));
    let every = Arc::new(Mutex::new(a.iter().chain(b.iter()).cloned().collect::<Chain>()));
    let url = node(best.clone(), every);
    let dir = new_dir("audit-reorg-breaking");
    let mut store = Store::open(&dir).expect("store");
    store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    assert!(key1_published(&store));
    let stale = a[1].0.block_hash();

    *best.lock().expect("best") = b.clone();
    let report = store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    assert_eq!(report.dropped, vec![(1, stale)], "the stale block is dropped");
    assert_eq!((report.added, report.tip.height, report.tip.hash), (2, 2, b[2].0.block_hash()));
    assert!(!key1_published(&store), "a key of a stale block is no evidence");
    let r = store.replay(Network::Regtest).expect("replay");
    let s1 = ScriptBuf::from_bytes(p2wpkh(&hash160(&key(1))));
    assert!(r.utxos.contains_key(&s1), "the output the stale block spent is unspent again");
    assert!(!r.spends.contains_key(&s1), "and its spend counts no more");
}

#[test]
fn neutral_a_sync_with_nothing_new_changes_nothing() {
    let (a, _) = chains();
    let url = node(Arc::new(Mutex::new(a.clone())), Arc::new(Mutex::new(a)));
    let dir = new_dir("audit-reorg-neutral");
    let mut store = Store::open(&dir).expect("store");
    store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    let chain_txt = std::fs::read_to_string(dir.join("chain.txt")).expect("chain");
    let report = store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    assert!(report.dropped.is_empty());
    assert_eq!(std::fs::read_to_string(dir.join("chain.txt")).expect("chain"), chain_txt);
    assert!(key1_published(&Store::open(&dir).expect("reopened")));
}

#[test]
fn inverse_a_reorganisation_back_to_the_first_chain_makes_the_key_evidence_again() {
    let (a, b) = chains();
    let best = Arc::new(Mutex::new(b.clone()));
    let every = Arc::new(Mutex::new(a.iter().chain(b.iter()).cloned().collect::<Chain>()));
    let url = node(best.clone(), every.clone());
    let dir = new_dir("audit-reorg-inverse");
    let mut store = Store::open(&dir).expect("store");
    store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    assert!(!key1_published(&store));
    // The node goes back to chain A, made longer.
    let b2a = (block(a[1].0.block_hash(), vec![coinbase(0x31, vec![p2wsh(&[5; 32])])]), vec![vec![]]);
    every.lock().expect("every").push(b2a.clone());
    let mut longer = a.clone();
    longer.push(b2a);
    *best.lock().expect("best") = longer;
    let report = store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    assert_eq!(report.dropped.len(), 2, "both blocks of chain B are dropped");
    assert!(key1_published(&store));
}

#[test]
fn derived_the_stored_chain_is_the_node_s_best_chain_hash_by_hash() {
    let (a, b) = chains();
    let best = Arc::new(Mutex::new(a.clone()));
    let every = Arc::new(Mutex::new(a.iter().chain(b.iter()).cloned().collect::<Chain>()));
    let url = node(best.clone(), every);
    let dir = new_dir("audit-reorg-derived");
    let mut store = Store::open(&dir).expect("store");
    store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    *best.lock().expect("best") = b.clone();
    store.sync(&mut Rest::new(&url, Reach::LocalOnly).expect("rest")).expect("sync");
    let expected: String = b.iter().enumerate().map(|(h, (blk, _))| format!("{h} {}\n", blk.block_hash())).collect();
    assert_eq!(std::fs::read_to_string(dir.join("chain.txt")).expect("chain"), expected);
    let r = store.replay(Network::Regtest).expect("replay");
    assert_eq!(r.hashes, b.iter().map(|(blk, _)| blk.block_hash()).collect::<Vec<_>>());
}

/// The help of `bmk-facts` exits 0 and names each subcommand its usage line lists (the audit's check
/// of every command's help).
#[test]
fn passing_bmk_facts_help_exits_0_and_names_every_subcommand() {
    for flag in ["--help", "-h"] {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_bmk-facts")).arg(flag).output().expect("run");
        assert_eq!(o.status.code(), Some(0), "{flag}");
        let help = String::from_utf8_lossy(&o.stdout).to_string();
        let source = include_str!("../src/bin/bmk-facts.rs");
        let usage = source.split("usage: bmk-facts ").nth(1).expect("usage").split(' ').next().expect("list");
        let subs: Vec<&str> = usage.split('|').collect();
        assert!(subs.len() >= 12, "{subs:?}");
        for s in subs {
            assert!(help.contains(&format!("  bmk-facts {s} ")), "{flag}: {s} is not described");
        }
    }
}

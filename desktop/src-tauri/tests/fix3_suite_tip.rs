//! Correction of audit 3, lot "suite-b": the server's tip read again at the moment of sending, against the
//! transaction's lock time (serveur.md n° 5, correction-serveur.md section 6 of the third audit), in five
//! families. The kit writes the tip of the chain data a plan was made from as the lock time of its
//! transactions, and the plan now shows it. Before a transaction leaves, the window reads the tip of the
//! server it sends through: a lock time above that tip means the server's next block cannot hold the
//! transaction, so nothing is sent and the window names both blocks; a server that does not answer, or
//! answers that it is busy, is said so; any other answer leaves the decision to the server, as before.
//!
//! A fake Esplora server on this machine, whose regtest chain holds no transaction (its headers mined
//! nowhere: on a test network the kit checks the work of no header), its tip settable, every request
//! logged. The wallet is the migration vectors' case `wpkh-at-rest`, test keys.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::Hash as _;
use bitcoin::{
    Amount, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut,
    Txid, Witness,
};
use bmk_core::facts::ChainTip;
use bmk_desktop::broadcast::{locked_past, ready};
use bmk_desktop::personal::{broadcast, facts};
use bmk_desktop::Personal;
use serde_json::{json, Value};

/// The wallet of the migration vectors' case `wpkh-at-rest`.
const DESCRIPTOR: &str = "wpkh(tpubD6NzVbkrYhZ4Wgf68pWWfTRzdXMoepBvepfiAKtNoE7RvbAbWVfWzQxH1jbkfNk3iJ9zR65Yw6u3B2QZzpkMSTN4y8Lfm1t44HbpZX7efhZ/0/*)";

/// The headers of a regtest chain of `tip + 1` blocks: the genesis block, then headers linked to it.
fn headers(tip: u32) -> Vec<(BlockHash, Header)> {
    let genesis = bitcoin::constants::genesis_block(Network::Regtest);
    let mut out = vec![(genesis.block_hash(), genesis.header)];
    for h in 1..=tip {
        let header = Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: out[h as usize - 1].0,
            merkle_root: TxMerkleNode::from_byte_array([(h % 251) as u8; 32]),
            time: 1_700_000_000 + h,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: h,
        };
        out.push((header.block_hash(), header));
    }
    out
}

struct Fake {
    url: String,
    /// The height of the tip the server names; its chain holds every block up to it.
    tip: Arc<Mutex<u32>>,
    /// Every request, `METHOD PATH`.
    log: Arc<Mutex<Vec<String>>>,
}

fn answer(tip: u32, method: &str, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let text = |t: String| (200, t.into_bytes());
    if method == "POST" {
        if path != "/api/tx" {
            return (404, b"no".to_vec());
        }
        return match bitcoin::consensus::encode::deserialize_hex::<Transaction>(String::from_utf8_lossy(body).trim()) {
            Ok(tx) => text(tx.compute_txid().to_string()),
            Err(_) => (400, b"sendrawtransaction RPC error: TX decode failed".to_vec()),
        };
    }
    let chain = headers(tip);
    let at = |hash: &str| chain.iter().position(|(x, _)| x.to_string() == hash);
    let parts: Vec<&str> = path.trim_start_matches("/api/").split('/').collect();
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => text(chain[tip as usize].0.to_string()),
        ["block-height", h] => match h.parse::<usize>().ok().and_then(|h| chain.get(h)) {
            Some((hash, _)) => text(hash.to_string()),
            None => (404, b"Block not found".to_vec()),
        },
        ["block", hash] => match at(hash) {
            Some(h) => text(json!({ "id": hash, "height": h }).to_string()),
            None => (404, b"Block not found".to_vec()),
        },
        ["block", hash, "header"] => match at(hash) {
            Some(h) => text(bitcoin::consensus::encode::serialize_hex(&chain[h].1)),
            None => (404, b"Block not found".to_vec()),
        },
        ["scripthash", _, "txs", ..] => text("[]".to_string()),
        ["fee-estimates"] => text("{}".to_string()),
        _ => (404, b"no".to_vec()),
    }
}

fn fake(tip: u32) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let (tip, log) = (Arc::new(Mutex::new(tip)), Arc::new(Mutex::new(Vec::new())));
    let (t, l) = (tip.clone(), log.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            let mut words = first.split_whitespace();
            let (method, path) = (words.next().unwrap_or("").to_string(), words.next().unwrap_or("").to_string());
            l.lock().expect("log").push(format!("{method} {path}"));
            let (status, text) = answer(*t.lock().expect("tip"), &method, &path, &body);
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", text.len())
                .into_bytes();
            out.extend_from_slice(&text);
            let _ = stream.write_all(&out);
        }
    });
    Fake { url, tip, log }
}

/// The window, its chain data read from `f`: the server a transaction is sent through.
fn read_from(f: &Fake) -> Personal {
    let personal = Personal::default();
    facts(
        &personal,
        &json!({ "network": "regtest", "descriptors": [DESCRIPTOR], "source": { "kind": "esplora", "address": f.url }, "allow_remote": false, "gap_limit": 1 }),
    )
    .unwrap_or_else(|e| panic!("the chain data are read: {e}"));
    personal
}

/// A transaction locked at `lock` (a block height), its one input's sequence `sequence`.
fn transaction(lock: u32, sequence: Sequence) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: LockTime::from_height(lock).expect("a height"),
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(49_718),
            script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[9; 20][..]].concat()),
        }],
    }
}

/// What the page sends: the transaction, confirmed by the person.
fn send(personal: &Personal, tx: &Transaction) -> Result<Value, Value> {
    broadcast(personal, &json!({ "hex": bitcoin::consensus::encode::serialize_hex(tx), "confirmed": true }))
}

fn posts(f: &Fake) -> usize {
    f.log.lock().expect("log").iter().filter(|l| l.starts_with("POST")).count()
}

fn tip_at(height: u32) -> ChainTip {
    ChainTip { height, hash: headers(height)[height as usize].0 }
}

// Fixed in 0.1.3: the window reads the server's tip again before it sends (desktop/src-tauri/src/personal.rs,
// broadcast; broadcast.rs, ready and locked_past).
#[test]
fn passing_a_transaction_locked_at_the_server_s_tip_is_sent_once_the_tip_is_read_again() {
    let f = fake(120);
    let personal = read_from(&f);
    let tx = transaction(120, Sequence::ENABLE_RBF_NO_LOCKTIME);
    let before = f.log.lock().expect("log").len();
    let sent = send(&personal, &tx).unwrap_or_else(|e| panic!("sent: {e}"));
    assert_eq!(sent["txid"], tx.compute_txid().to_string());
    let asked: Vec<String> = f.log.lock().expect("log")[before..].to_vec();
    let tip = headers(120)[120].0;
    assert_eq!(
        asked,
        ["GET /api/blocks/tip/hash".to_string(), format!("GET /api/block/{tip}"), "POST /api/tx".to_string()],
        "the tip, read with two requests, then the transaction"
    );
}

#[test]
fn breaking_a_transaction_locked_above_the_server_s_tip_is_not_sent_and_the_window_names_both_blocks() {
    let f = fake(120);
    let personal = read_from(&f);
    // The server behind the chain data's tip (a block undone, or a server that lags): two blocks short.
    *f.tip.lock().expect("tip") = 118;
    let e = send(&personal, &transaction(120, Sequence::ENABLE_RBF_NO_LOCKTIME)).expect_err("not sent");
    assert_eq!(e["kind"], "source", "{e}");
    let message = e["message"].as_str().expect("message");
    assert!(message.starts_with("127.0.0.1's chain is at block 118, and this transaction can be mined from block 121 on: its lock time is block 120"), "{message}");
    assert!(message.contains("Nothing was sent."), "{message}");
    assert_eq!(posts(&f), 0, "nothing reached the server");
    // A lock time the server's chain has not reached by far: the same.
    *f.tip.lock().expect("tip") = 120;
    let e = send(&personal, &transaction(500, Sequence::ENABLE_RBF_NO_LOCKTIME)).expect_err("not sent");
    assert!(e["message"].as_str().expect("message").contains("can be mined from block 501 on"), "{e}");
    assert_eq!(posts(&f), 0);
    // A server that does not answer its tip: said so, nothing sent.
    let silent = ready(
        &transaction(120, Sequence::ENABLE_RBF_NO_LOCKTIME),
        Err("connect 127.0.0.1:1: 127.0.0.1:1: Connection refused (os error 61)".to_string()),
        "127.0.0.1",
    )
    .expect_err("said so");
    assert_eq!(silent["kind"], "unreachable", "{silent}");
    assert!(silent["message"].as_str().expect("message").starts_with("127.0.0.1 did not answer."), "{silent}");
}

#[test]
fn neutral_a_transaction_without_a_lock_or_whose_lock_is_off_is_sent_as_before() {
    let f = fake(120);
    let personal = read_from(&f);
    *f.tip.lock().expect("tip") = 110;
    for tx in [transaction(0, Sequence::ENABLE_RBF_NO_LOCKTIME), transaction(200, Sequence::MAX)] {
        let sent = send(&personal, &tx).unwrap_or_else(|e| panic!("sent: {e}"));
        assert_eq!(sent["txid"], tx.compute_txid().to_string());
    }
    assert_eq!(posts(&f), 2);
    // A tip the server answers with an error that is neither a silence nor a busy server: the server
    // decides, as before the tip was read again.
    for odd in [
        "GET /blocks/tip/hash: HTTP 500: the index is rebuilding",
        "tip: the block the server describes is not the tip it named",
    ] {
        assert_eq!(
            ready(&transaction(120, Sequence::ENABLE_RBF_NO_LOCKTIME), Err(odd.to_string()), "127.0.0.1"),
            Ok(())
        );
    }
}

#[test]
fn inverse_a_server_ahead_of_the_lock_time_is_sent_the_transaction_and_the_line_is_the_next_block() {
    let f = fake(120);
    let personal = read_from(&f);
    *f.tip.lock().expect("tip") = 130;
    let tx = transaction(120, Sequence::ENABLE_RBF_NO_LOCKTIME);
    assert!(send(&personal, &tx).is_ok());
    assert_eq!(posts(&f), 1);
    // The line: a lock at the tip goes (the next block may hold it), one block above does not.
    let rbf = Sequence::ENABLE_RBF_NO_LOCKTIME;
    assert_eq!(locked_past(&transaction(130, rbf), 130), None);
    assert_eq!(locked_past(&transaction(131, rbf), 130), Some(131));
    assert_eq!(locked_past(&transaction(129, rbf), 130), None);
    assert_eq!(ready(&transaction(130, rbf), Ok(tip_at(130)), "s"), Ok(()));
    assert!(ready(&transaction(131, rbf), Ok(tip_at(130)), "s").is_err());
}

#[test]
fn derived_the_line_is_bitcoin_core_s_rule_for_the_next_block_and_a_busy_server_is_said_busy() {
    // IsFinalTx for the block after the tip: final when the lock is below that block's height, or when
    // every input disables it (a sequence of 0xffffffff); a lock in time is left to the server.
    for tip in [0u32, 1, 119, 120, 121, 499_999_998] {
        for lock in [0u32, 1, 119, 120, 121, 122, 499_999_999] {
            for sequence in [Sequence::ENABLE_RBF_NO_LOCKTIME, Sequence::ZERO, Sequence::MAX] {
                let next_block = u64::from(tip) + 1;
                let final_in_it = u64::from(lock) < next_block || sequence == Sequence::MAX;
                let tx = transaction(lock, sequence);
                assert_eq!(locked_past(&tx, tip).is_none(), final_in_it, "lock {lock}, tip {tip}, {sequence:?}");
            }
        }
    }
    let mut in_time = transaction(0, Sequence::ENABLE_RBF_NO_LOCKTIME);
    in_time.lock_time = LockTime::from_time(1_700_000_000).expect("a time");
    assert_eq!(locked_past(&in_time, 0), None, "a lock in time is the server's to judge");
    // A busy server: its kind, the status in the sentence, its words apart.
    let busy = ready(
        &transaction(120, Sequence::ENABLE_RBF_NO_LOCKTIME),
        Err("GET /blocks/tip/hash: HTTP 429: Too Many Requests".to_string()),
        "mempool.space",
    )
    .expect_err("said busy");
    assert_eq!(busy["kind"], "busy", "{busy}");
    assert!(busy["message"].as_str().expect("message").contains("(HTTP 429)"), "{busy}");
    assert_eq!(busy["said"], "Too Many Requests");
    // The refusal of an early transaction is the window's own sentence: numbers, no word of the server's.
    let early = ready(&transaction(200, Sequence::ENABLE_RBF_NO_LOCKTIME), Ok(tip_at(150)), "mempool.space")
        .expect_err("early");
    assert_eq!(early.get("said"), None);
    assert!(early["detail"].as_str().expect("detail").contains(&tip_at(150).hash.to_string()), "{early}");
}

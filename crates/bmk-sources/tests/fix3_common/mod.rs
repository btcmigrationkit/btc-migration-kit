//! Helpers of the tests of the third audit's correction (0.1.3): an Esplora server on this machine over
//! a chain the test makes up, a replay of the answers recorded from the real servers
//! (`audit3_serveur_data/`), and an Electrum replay of the same kind.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, OutPoint, PublicKey, ScriptBuf, Transaction, TxIn,
    TxMerkleNode, TxOut,
};
use bmk_inputs::descriptors::{parse_descriptor, ParsedDescriptor};
use bmk_sources::electrum::scripthash as electrum_scripthash;
use bmk_sources::esplora::Esplora;
use bmk_sources::Reach;
use serde_json::{json, Value};

/// Status and body.
pub type Answer = (u16, Vec<u8>);

/// A server on this machine and the paths it was asked, in order.
pub struct Http {
    pub url: String,
    pub log: Arc<Mutex<Vec<String>>>,
}

impl Http {
    pub fn requests(&self) -> usize {
        self.log.lock().expect("log").len()
    }

    pub fn asked(&self) -> BTreeSet<String> {
        self.log.lock().expect("log").iter().cloned().collect()
    }
}

/// An HTTP server answering `handler(path, n)`, `n` the number of the request, from 1.
pub fn http(handler: impl Fn(&str, usize) -> Answer + Send + 'static) -> Http {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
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
            let n = {
                let mut l = seen.lock().expect("log");
                l.push(path.clone());
                l.len()
            };
            let (status, body) = handler(&path, n);
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len())
                .into_bytes();
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
    });
    Http { url, log }
}

/// A server on this machine whose answers may carry header lines, and when each request came.
pub struct Timed {
    pub url: String,
    pub log: Arc<Mutex<Vec<(String, std::time::Instant)>>>,
}

impl Timed {
    pub fn paths(&self) -> Vec<String> {
        self.log.lock().expect("log").iter().map(|(p, _)| p.clone()).collect()
    }

    /// The time between each request and the one before it.
    pub fn gaps(&self) -> Vec<Duration> {
        let log = self.log.lock().expect("log");
        log.windows(2).map(|w| w[1].1.duration_since(w[0].1)).collect()
    }
}

/// An HTTP server answering `handler(path, n)` with a status, header lines (`Name: value`) and a body;
/// `n` the number of the request, from 1.
pub fn timed(handler: impl Fn(&str, usize) -> (u16, Vec<String>, Vec<u8>) + Send + 'static) -> Timed {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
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
            let n = {
                let mut l = seen.lock().expect("log");
                l.push((path.clone(), std::time::Instant::now()));
                l.len()
            };
            let (status, headers, body) = handler(&path, n);
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n").into_bytes();
            for h in headers {
                out.extend_from_slice(format!("{h}\r\n").as_bytes());
            }
            out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
    });
    Timed { url, log }
}

pub fn client(url: &str) -> Esplora {
    let mut es = Esplora::new(url, Reach::LocalOnly, None).expect("client");
    es.retry_delay = Duration::from_millis(5);
    es
}

// ---- The answers recorded from the real servers ------------------------------------------------------

pub fn data(name: &str) -> Value {
    let path = format!("{}/tests/audit3_serveur_data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).expect("JSON")
}

/// A server that answers what `answers` holds (path to `{ status, text | hex }`), and 599 for a path
/// never recorded.
pub fn replay(answers: Value) -> Http {
    http(move |path, _| match answers.get(path) {
        Some(a) => {
            let body = match a["text"].as_str() {
                Some(t) => t.as_bytes().to_vec(),
                None => Vec::<u8>::from_hex(a["hex"].as_str().expect("hex")).expect("hex"),
            };
            (a["status"].as_u64().expect("status") as u16, body)
        }
        None => (599, format!("not recorded: {path}").into_bytes()),
    })
}

pub fn proof_wallet() -> Vec<ParsedDescriptor> {
    let path = format!("{}/../../examples/mainnet-proof-2026-12/descriptors.txt", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path)
        .expect("descriptors")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_descriptor(l.trim(), Network::Bitcoin, "d").expect("descriptor"))
        .collect()
}

/// The facts published with the mainnet proof (read from mempool.space by the app on 2026-12-13).
pub fn published_facts() -> Value {
    let path = format!("{}/../../examples/mainnet-proof-2026-12/after/facts-after.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("the proof's facts")).expect("JSON")
}

/// The header the record holds for `hash`.
pub fn recorded_header(answers: &Value, hash: &str) -> Header {
    let hex = answers[format!("/block/{hash}/header")]["text"].as_str().expect("recorded header");
    bitcoin::consensus::encode::deserialize_hex(hex).expect("header")
}

/// The hash the record holds at `height`.
pub fn recorded_hash(answers: &Value, height: u32) -> String {
    answers[format!("/block-height/{height}")]["text"].as_str().expect("recorded hash").to_string()
}

/// The tip a record's reading starts from: its hash and height.
pub fn recorded_tip(answers: &Value) -> (String, u32) {
    let hash = answers["/blocks/tip/hash"]["text"].as_str().expect("tip").to_string();
    let block: Value =
        serde_json::from_str(answers[format!("/block/{hash}")]["text"].as_str().expect("tip block")).expect("JSON");
    (hash, block["height"].as_u64().expect("height") as u32)
}

/// An Electrum server (plain TCP, one JSON line a call or a batch) answering what `answers` holds
/// ("method params" to `{ result | error }`), refusing a second `server.version` on one connection as
/// Fulcrum and ElectrumX do. `log` gets, per connection, the methods asked in order. Returns its
/// `host:port`.
pub fn electrum_replay(answers: Value, log: Arc<Mutex<Vec<Vec<String>>>>) -> String {
    electrum_server(move |_, key| answers.get(key).cloned(), log)
}

/// An Electrum server answering `answer(n, "method params")` (`n` the number of the call on all
/// connections, from 1), `None` for "not recorded"; a second `server.version` on one connection is
/// refused ("server.version already sent").
pub fn electrum_server(
    answer: impl Fn(usize, &str) -> Option<Value> + Send + Sync + 'static,
    log: Arc<Mutex<Vec<Vec<String>>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let answer = Arc::new(answer);
    let calls = Arc::new(Mutex::new(0usize));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let (answer, calls, log) = (answer.clone(), calls.clone(), log.clone());
            let connection = {
                let mut l = log.lock().expect("log");
                l.push(Vec::new());
                l.len() - 1
            };
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().expect("clone");
                let mut versions = 0;
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    let Ok(v) = serde_json::from_str::<Value>(&line) else { break };
                    let mut one = |call: &Value| {
                        let method = call["method"].as_str().unwrap_or_default().to_string();
                        let key = format!("{method} {}", call["params"]);
                        log.lock().expect("log")[connection].push(method.clone());
                        let n = {
                            let mut c = calls.lock().expect("calls");
                            *c += 1;
                            *c
                        };
                        let mut reply = json!({ "jsonrpc": "2.0", "id": call["id"] });
                        if method == "server.version" {
                            versions += 1;
                        }
                        if method == "server.version" && versions > 1 {
                            reply["error"] = json!({ "code": 1, "message": "server.version already sent" });
                        } else if let Some(a) = answer(n, &key) {
                            for k in ["result", "error"] {
                                if let Some(x) = a.get(k) {
                                    reply[k] = x.clone();
                                }
                            }
                        } else {
                            reply["error"] = json!({ "code": -1, "message": format!("not recorded: {key}") });
                        }
                        reply
                    };
                    let reply = match &v {
                        Value::Array(calls) => Value::Array(calls.iter().map(&mut one).collect()),
                        call => one(call),
                    };
                    if writer.write_all(format!("{reply}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

// ---- A chain the test makes up ---------------------------------------------------------------------

pub fn pubkey(i: u8) -> PublicKey {
    PublicKey::new(SecretKey::from_slice(&[i; 32]).expect("secret").public_key(&Secp256k1::new()))
}

pub fn p2wpkh(i: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&pubkey(i).wpubkey_hash().expect("compressed"))
}

/// The wallet of one key, `wpkh(<key i>)`.
pub fn wallet(i: u8, network: Network) -> Vec<ParsedDescriptor> {
    vec![parse_descriptor(&format!("wpkh({})", pubkey(i)), network, "d").expect("descriptor")]
}

/// A transaction paying `outputs` from a coinbase-like input (no parent to fetch).
pub fn coinbase(tag: u32, outputs: Vec<(ScriptBuf, u64)>) -> Transaction {
    let mut sig = vec![0x04];
    sig.extend_from_slice(&tag.to_le_bytes());
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(sig),
            ..Default::default()
        }],
        output: outputs.into_iter().map(|(s, v)| TxOut { value: Amount::from_sat(v), script_pubkey: s }).collect(),
    }
}

fn scripthash(s: &ScriptBuf) -> String {
    sha256::Hash::hash(s.as_bytes()).to_byte_array().to_lower_hex_string()
}

/// Blocks by height (height 0 is the network's genesis block, never served in full), each header
/// carrying `bits`, the nonce searched until it meets them when `mine` (regtest: a try or two).
/// `claimed_tip` is the height the server gives for its tip when it lies about it.
#[derive(Clone)]
pub struct Chain {
    pub network: Network,
    pub bits: u32,
    pub mine: bool,
    pub blocks: Vec<Vec<Transaction>>,
    pub claimed_tip: Option<usize>,
}

impl Chain {
    /// A regtest chain whose headers are mined.
    pub fn regtest(blocks: Vec<Vec<Transaction>>) -> Chain {
        Chain { network: Network::Regtest, bits: 0x207f_ffff, mine: true, blocks, claimed_tip: None }
    }

    pub fn headers(&self) -> Vec<(BlockHash, Header)> {
        let genesis = bitcoin::constants::genesis_block(self.network);
        let mut out = vec![(genesis.block_hash(), genesis.header)];
        for (h, txs) in self.blocks.iter().enumerate().skip(1) {
            let root = merkle_tree::calculate_root(
                txs.iter().map(|t| TxMerkleNode::from_byte_array(t.compute_txid().to_byte_array())),
            )
            .expect("non-empty");
            let mut header = Header {
                version: BlockVersion::from_consensus(0x2000_0000),
                prev_blockhash: out[h - 1].0,
                merkle_root: root,
                time: 1_700_000_000 + h as u32,
                bits: CompactTarget::from_consensus(self.bits),
                nonce: h as u32,
            };
            while self.mine && header.validate_pow(header.target()).is_err() {
                header.nonce += 1;
            }
            out.push((header.block_hash(), header));
        }
        out
    }

    /// Esplora's routes over this chain (no prefix).
    pub fn route(&self, path: &str) -> Answer {
        let ok = |v: Value| (200, v.to_string().into_bytes());
        let text = |t: String| (200, t.into_bytes());
        let no = || (404, b"not found".to_vec());
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let headers = self.headers();
        let tip = headers.len() - 1;
        let txs: Vec<(usize, usize, &Transaction)> = self
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t)))
            .collect();
        let by_txid: BTreeMap<String, (usize, usize, &Transaction)> =
            txs.iter().map(|x| (x.2.compute_txid().to_string(), *x)).collect();
        match parts.as_slice() {
            ["blocks", "tip", "hash"] => text(headers[tip].0.to_string()),
            ["block-height", h] => match headers.get(h.parse::<usize>().unwrap_or(usize::MAX)) {
                Some((hash, _)) => text(hash.to_string()),
                None => no(),
            },
            ["block", hash] => match headers.iter().position(|(x, _)| x.to_string() == *hash) {
                Some(h) if h == tip => ok(json!({ "id": hash, "height": self.claimed_tip.unwrap_or(h) })),
                Some(h) => ok(json!({ "id": hash, "height": h })),
                None => no(),
            },
            ["block", hash, "header"] => match headers.iter().find(|(x, _)| x.to_string() == *hash) {
                Some((_, header)) => text(bitcoin::consensus::encode::serialize_hex(header)),
                None => no(),
            },
            ["scripthash", _, "txs", "mempool"] => ok(json!([])),
            ["scripthash", sh, "txs", "chain", rest @ ..] => {
                let touches = |t: &Transaction| {
                    t.output.iter().any(|o| scripthash(&o.script_pubkey) == *sh)
                        || t.input.iter().any(|i| {
                            by_txid.get(&i.previous_output.txid.to_string()).is_some_and(|(_, _, p)| {
                                p.output
                                    .get(i.previous_output.vout as usize)
                                    .is_some_and(|o| scripthash(&o.script_pubkey) == *sh)
                            })
                        })
                };
                let mut list: Vec<(usize, usize, &Transaction)> =
                    txs.iter().copied().filter(|(_, _, t)| touches(t)).collect();
                list.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
                let start = match rest {
                    [] => 0,
                    [last] => list
                        .iter()
                        .position(|(_, _, t)| t.compute_txid().to_string() == *last)
                        .map_or(list.len(), |i| i + 1),
                    _ => return no(),
                };
                ok(Value::Array(
                    list.iter()
                        .skip(start)
                        .take(25)
                        .map(|(h, _, t)| {
                            json!({ "txid": t.compute_txid().to_string(), "status": { "confirmed": true, "block_height": h } })
                        })
                        .collect(),
                ))
            }
            ["tx", txid, "raw"] => match by_txid.get(*txid) {
                Some((_, _, t)) => (200, bitcoin::consensus::serialize(*t)),
                None => no(),
            },
            ["tx", txid, "merkle-proof"] => match by_txid.get(*txid) {
                Some((h, i, _)) => {
                    let mut level: Vec<[u8; 32]> =
                        self.blocks[*h].iter().map(|t| t.compute_txid().to_byte_array()).collect();
                    let (mut pos, mut merkle) = (*i, Vec::new());
                    while level.len() > 1 {
                        if level.len() % 2 == 1 {
                            level.push(*level.last().expect("leaf"));
                        }
                        let mut sibling = level[pos ^ 1];
                        sibling.reverse();
                        merkle.push(sibling.to_lower_hex_string());
                        level = level
                            .chunks(2)
                            .map(|p| bitcoin::hashes::sha256d::Hash::hash(&[p[0], p[1]].concat()).to_byte_array())
                            .collect();
                        pos /= 2;
                    }
                    ok(json!({ "block_height": h, "merkle": merkle, "pos": i }))
                }
                None => no(),
            },
            _ => no(),
        }
    }
}

// ---- An Electrum server over a chain the test makes up ----------------------------------------------

/// The answer of an Electrum server to one call over the chain `c`, `None` for one the chain cannot answer.
pub fn electrum_answer(
    c: &Chain,
    headers: &[(bitcoin::BlockHash, bitcoin::block::Header)],
    method: &str,
    p: &Value,
) -> Option<Value> {
    let tip = headers.len() - 1;
    let txs: Vec<(usize, &Transaction)> =
        c.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().map(move |t| (h, t))).collect();
    let find = |txid: &str| txs.iter().find(|(_, t)| t.compute_txid().to_string() == txid).copied();
    Some(match method {
        "server.version" => json!(["Fulcrum 2.1.3", "1.4"]),
        "blockchain.headers.subscribe" => json!({ "height": tip, "hex": serialize_hex(&headers[tip].1) }),
        "blockchain.block.header" => json!(serialize_hex(&headers.get(p[0].as_u64()? as usize)?.1)),
        "blockchain.scripthash.get_history" => {
            let sh = p[0].as_str()?;
            let pays = |t: &Transaction| t.output.iter().any(|o| electrum_scripthash(&o.script_pubkey) == sh);
            let spends = |t: &Transaction| {
                t.input.iter().any(|i| {
                    find(&i.previous_output.txid.to_string()).is_some_and(|(_, parent)| {
                        parent
                            .output
                            .get(i.previous_output.vout as usize)
                            .is_some_and(|o| electrum_scripthash(&o.script_pubkey) == sh)
                    })
                })
            };
            let list: Vec<Value> = txs
                .iter()
                .filter(|(_, t)| pays(t) || spends(t))
                .map(|(h, t)| json!({ "tx_hash": t.compute_txid().to_string(), "height": h }))
                .collect();
            json!(list)
        }
        "blockchain.transaction.get" => json!(serialize_hex(find(p[0].as_str()?)?.1)),
        "blockchain.transaction.get_merkle" => {
            let (status, body) = c.route(&format!("/tx/{}/merkle-proof", p[0].as_str()?));
            if status != 200 {
                return None;
            }
            serde_json::from_slice(&body).ok()?
        }
        _ => return None,
    })
}

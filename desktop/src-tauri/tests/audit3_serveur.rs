//! Audit 3, perimeter "serveur": the window's migration against a server that lies, on Tauri's mock
//! runtime, through the page's own commands. The server is a fake Esplora on this machine that
//! serves a chain it makes up, answers a broadcast as it pleases, and gives the fee estimates it
//! pleases. On regtest its headers are mined (the work regtest asks is found in a try or two), so
//! that these tests keep their meaning once headers are checked; on the main network it serves the
//! true genesis hash, then blocks no work was done for.
//!
//! A test whose comment starts with `RED:` fails on the code as it is, for the reason it names.
//!
//! Test keys only, from fixed seeds: anyone can recompute them. The chain is synthetic; nothing is
//! sent to any network.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn,
    TxMerkleNode, TxOut,
};
use bmk_sources::Reach;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};

const WALLET: u8 = 41;
const DEST: u8 = 42;
/// What the wallet holds at the start.
const HELD: u64 = 82_000;

const MAIN: Network = Network::Bitcoin;
const REGTEST: Network = Network::Regtest;

fn name(net: Network) -> &'static str {
    if net == MAIN {
        "bitcoin"
    } else {
        "regtest"
    }
}

fn xpriv(seed: u8, net: Network) -> Xpriv {
    Xpriv::new_master(if net == MAIN { NetworkKind::Main } else { NetworkKind::Test }, &[seed; 32]).expect("master")
}

fn tr(net: Network) -> String {
    format!("tr({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(WALLET, net)))
}

fn wpkh(net: Network) -> String {
    format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(DEST, net)))
}

fn script(d: &str, i: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(d).expect("d").at_derivation_index(i).expect("i").script_pubkey()
}

fn window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(mock_context(noop_assets())).expect("app");
    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("webview");
    (app, webview)
}

fn invoke(w: &tauri::WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<Value, Value> {
    tauri::test::get_ipc_response(
        w,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" }.parse().expect("url"),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().expect("JSON"))
}

fn native(w: &tauri::WebviewWindow<MockRuntime>, cmd: &str, params: Value) -> Result<Value, Value> {
    invoke(w, cmd, json!({ "params": params }))
}

fn rpc(w: &tauri::WebviewWindow<MockRuntime>, method: &str, params: Value) -> Result<Value, Value> {
    invoke(w, "rpc", json!({ "method": method, "params": params }))
}

// ---- A lying Esplora server ------------------------------------------------------------------------

/// A transaction paying `outputs` from a coinbase-like input (no parent to fetch).
fn coinbase(tag: u32, outputs: Vec<(ScriptBuf, u64)>) -> Transaction {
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

fn stranger() -> ScriptBuf {
    script(&format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(9, REGTEST))), 0)
}

/// What the server serves and how it lies.
struct World {
    net: Network,
    /// Blocks by height; height 0 is the network's genesis block.
    blocks: Vec<Vec<Transaction>>,
    /// The height the server gives for its tip, when it is not the true one of its chain.
    claimed_tip: Option<u64>,
    /// The answer to `GET /fee-estimates`.
    fees: String,
    /// The answer to a broadcast: `None` answers the transaction's txid.
    post: Option<(u16, Vec<String>, String)>,
    /// The transactions the server was given to broadcast. It relays nothing: there is no network here.
    kept: Vec<Transaction>,
    /// Scripts (by Esplora script hash) whose history the server leaves out.
    hidden: Vec<String>,
    /// The answer to every reading, when the server refuses them all.
    refuse: Option<(u16, String)>,
    log: Vec<String>,
}

impl World {
    /// On regtest, mined headers. On the main network, headers of difficulty 1 (the easiest it ever
    /// had) and no nonce searched.
    fn headers(&self) -> Vec<(BlockHash, Header)> {
        let genesis = bitcoin::constants::genesis_block(self.net);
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
                time: 1_797_000_000 + h as u32,
                bits: CompactTarget::from_consensus(if self.net == MAIN { 0x1d00_ffff } else { 0x207f_ffff }),
                nonce: h as u32,
            };
            while self.net != MAIN && header.validate_pow(header.target()).is_err() {
                header.nonce += 1;
            }
            out.push((header.block_hash(), header));
        }
        out
    }

    fn route(&self, path: &str) -> (u16, Vec<u8>) {
        let ok = |v: Value| (200, v.to_string().into_bytes());
        let text = |t: String| (200, t.into_bytes());
        let no = || (404, b"not found".to_vec());
        let Some(p) = path.strip_prefix("/api/") else { return no() };
        let parts: Vec<&str> = p.split('/').collect();
        let headers = self.headers();
        let tip = headers.len() - 1;
        let sh = |s: &ScriptBuf| sha256::Hash::hash(s.as_bytes()).to_byte_array().to_lower_hex_string();
        let txs: Vec<(usize, usize, &Transaction)> = self
            .blocks
            .iter()
            .enumerate()
            .flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t)))
            .collect();
        let by_txid: BTreeMap<String, (usize, usize, &Transaction)> =
            txs.iter().map(|x| (x.2.compute_txid().to_string(), *x)).collect();
        match parts.as_slice() {
            ["fee-estimates"] => (200, self.fees.clone().into_bytes()),
            ["blocks", "tip", "hash"] => text(headers[tip].0.to_string()),
            ["block-height", h] => match headers.get(h.parse::<usize>().unwrap_or(usize::MAX)) {
                Some((hash, _)) => text(hash.to_string()),
                None => no(),
            },
            ["block", hash] => match headers.iter().position(|(x, _)| x.to_string() == *hash) {
                Some(h) if h == tip => ok(json!({ "id": hash, "height": self.claimed_tip.unwrap_or(h as u64) })),
                Some(h) => ok(json!({ "id": hash, "height": h })),
                None => no(),
            },
            ["block", hash, "header"] => match headers.iter().find(|(x, _)| x.to_string() == *hash) {
                Some((_, header)) => text(bitcoin::consensus::encode::serialize_hex(header)),
                None => no(),
            },
            ["scripthash", _, "txs", "mempool"] => ok(json!([])),
            ["scripthash", asked, "txs", "chain", ..] if self.hidden.iter().any(|h| h == asked) => ok(json!([])),
            ["scripthash", asked, "txs", "chain", rest @ ..] => {
                let touches = |t: &Transaction| {
                    t.output.iter().any(|o| sh(&o.script_pubkey) == *asked)
                        || t.input.iter().any(|i| {
                            by_txid.get(&i.previous_output.txid.to_string()).is_some_and(|(_, _, p)| {
                                p.output
                                    .get(i.previous_output.vout as usize)
                                    .is_some_and(|o| sh(&o.script_pubkey) == *asked)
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

struct Fake {
    url: String,
    world: Arc<Mutex<World>>,
    net: Network,
}

/// The server, its chain at the start: block 1 pays the wallet's Taproot index 0 and a stranger.
fn fake(net: Network) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let world = Arc::new(Mutex::new(World {
        net,
        blocks: vec![
            vec![],
            vec![coinbase(1, vec![(script(&tr(net), 0), HELD)]), coinbase(2, vec![(stranger(), 1_000)])],
        ],
        claimed_tip: None,
        fees: "{}".to_string(),
        post: None,
        kept: Vec::new(),
        hidden: Vec::new(),
        refuse: None,
        log: Vec::new(),
    }));
    let served = world.clone();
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
            let mut w = served.lock().expect("world");
            w.log.push(format!("{method} {path}"));
            let (status, headers, answer) = if method == "POST" {
                match bitcoin::consensus::encode::deserialize_hex::<Transaction>(String::from_utf8_lossy(&body).trim())
                {
                    Ok(tx) => {
                        let txid = tx.compute_txid().to_string();
                        w.kept.push(tx);
                        match w.post.clone() {
                            Some((status, headers, text)) => (status, headers, text.into_bytes()),
                            None => (200, Vec::new(), txid.into_bytes()),
                        }
                    }
                    Err(_) => (400, Vec::new(), b"sendrawtransaction RPC error -22: TX decode failed".to_vec()),
                }
            } else if let Some((status, text)) = w.refuse.clone() {
                (status, Vec::new(), text.into_bytes())
            } else {
                let (status, answer) = w.route(&path);
                (status, Vec::new(), answer)
            };
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n", answer.len());
            for h in headers {
                out.push_str(&format!("{h}\r\n"));
            }
            out.push_str("\r\n");
            let mut out = out.into_bytes();
            out.extend_from_slice(&answer);
            let _ = stream.write_all(&out);
        }
    });
    Fake { url, world, net }
}

// ---- The steps, as the page calls them ------------------------------------------------------------

fn wallet_of(w: &tauri::WebviewWindow<MockRuntime>, net: Network) -> Vec<String> {
    let r = native(
        w,
        "wallet",
        json!({ "network": name(net), "text": format!("{}\n{}\n", tr(net), wpkh(net)), "files": [] }),
    )
    .expect("wallet");
    r["descriptors"]
        .as_array()
        .expect("list")
        .iter()
        .map(|d| d["descriptor"].as_str().expect("text").to_string())
        .collect()
}

fn read_facts(w: &tauri::WebviewWindow<MockRuntime>, f: &Fake, descriptors: &[String]) -> Result<Value, Value> {
    native(
        w,
        "facts",
        json!({ "network": name(f.net), "descriptors": descriptors, "source": { "kind": "esplora", "address": f.url }, "allow_remote": false }),
    )
}

fn scan(w: &tauri::WebviewWindow<MockRuntime>, f: &Fake, descriptors: &[String], facts: &str) -> String {
    rpc(w, "scan", json!({ "network": name(f.net), "descriptors": descriptors, "facts": facts })).expect("scan")
        ["report"]
        .as_str()
        .expect("report")
        .to_string()
}

/// The plan as the page asks for it from a server's index, at `fee_rate` under `max_fee`.
fn plan_at(
    w: &tauri::WebviewWindow<MockRuntime>,
    f: &Fake,
    descriptors: &[String],
    report: &str,
    facts: &str,
    fee_rate: f64,
    max_fee: u64,
) -> Result<Value, Value> {
    rpc(
        w,
        "plan",
        json!({ "network": name(f.net), "report": report, "facts": facts, "descriptors": descriptors,
                "destination": descriptors[1], "fee_rate": fee_rate, "max_fee": max_fee, "accept_partial_history": true }),
    )
}

/// Wallet, facts, report, plan, PSBT signed by the test key, finalization: (descriptors, report, plan, finalized).
fn to_finalized(w: &tauri::WebviewWindow<MockRuntime>, f: &Fake) -> (Vec<String>, String, Value, Value) {
    let descriptors = wallet_of(w, f.net);
    let facts = read_facts(w, f, &descriptors).expect("facts");
    let facts_text = facts["facts"].as_str().expect("facts").to_string();
    let report = scan(w, f, &descriptors, &facts_text);
    let plan = plan_at(w, f, &descriptors, &report, &facts_text, 2.0, 20_000).expect("plan");
    let psbt = rpc(w, "psbt", json!({ "plan": plan["plan"], "signer": "bitcoin-core" })).expect("psbt");
    let base64 = psbt["psbts"][0]["base64"].as_str().expect("base64").to_string();
    let mut signed = bitcoin::psbt::Psbt::from_str(&base64).expect("psbt");
    signed.sign(&xpriv(WALLET, f.net), &Secp256k1::new()).expect("signed");
    let done = rpc(
        w,
        "finalize",
        json!({ "plan": plan["plan"], "transaction": 0, "psbt": base64, "answers": [signed.to_string()] }),
    )
    .expect("finalize");
    (descriptors, report, plan, done)
}

fn page_source(name: &str) -> String {
    std::fs::read_to_string(format!("{}/../ui/{name}", env!("CARGO_MANIFEST_DIR"))).expect("the page's script")
}

// ---- The confirmation -----------------------------------------------------------------------------

// RED: a server that keeps the broadcast to itself is not caught at the check after: the window
// reads the chain again from that same server, and the Esplora source takes blocks no work was done
// for, so the server answers the txid, relays nothing, makes up six blocks around the transaction
// it was handed, and the window says "The migration is complete". The coins never left the old
// address; the person stops watching, and the transaction, signed and never mined, is in the
// server's hands. THREAT-MODEL.md states the opposite ("A server that claims a broadcast it did not
// make is caught at the check after (the chain read again)").
// Severity: HIGH (a migration that did not happen is called complete; a public claim on security is
// false). No coin is taken: the transaction only pays the person's own new address.
// Smallest correction: (1) the sources refuse a header without the work the network asks (see
// `breaking_a_main_network_block_without_proof_of_work_is_refused`, bmk-sources' audit3_serveur.rs)
// and count confirmations along linked headers; or, short of that, (2) the check after reads the
// chain from a server other than the one that took the broadcast (the window lists two for Bitcoin),
// and THREAT-MODEL.md says "caught only when the chain is read again from another server or one's
// own node".
// Vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_server_that_keeps_the_broadcast_and_makes_up_its_confirmations_is_not_called_complete() {
    let (_app, w) = window();
    let f = fake(MAIN);
    let (descriptors, report, plan, done) = to_finalized(&w, &f);
    let sent = native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true })).expect("broadcast");
    assert_eq!(sent["txid"], done["txid"], "the server answers the txid, as an honest one would");
    {
        let mut world = f.world.lock().expect("world");
        let tx = world.kept[0].clone();
        assert_eq!(tx.compute_txid().to_string(), done["txid"].as_str().expect("txid"));
        // Six blocks made up around the transaction it kept: no nonce searched, nothing relayed.
        world.blocks.push(vec![coinbase(10, vec![(stranger(), 1)]), tx]);
        for n in 0..5 {
            world.blocks.push(vec![coinbase(11 + n, vec![(stranger(), 1)])]);
        }
        let headers = world.headers();
        assert!(
            headers.iter().skip(1).all(|(_, h)| h.validate_pow(h.target()).is_err()),
            "none of the server's blocks carries the work its own bits ask"
        );
    }
    // The check after, as the page does it: the chain read again from the same server, six confirmations asked.
    let after_facts = read_facts(&w, &f, &descriptors);
    let complete = after_facts.as_ref().ok().map(|facts| {
        let after = scan(&w, &f, &descriptors, facts["facts"].as_str().expect("facts"));
        rpc(&w, "after", json!({ "plan": plan["plan"], "before": report, "after": after, "min_confirmations": 6 }))
            .expect("after")
    });
    assert!(
        !complete.as_ref().is_some_and(|a| a["ok"] == true),
        "the window calls complete a migration whose transaction the server never relayed, on six blocks without \
         proof of work: {}",
        complete.map(|a| a["checks"].to_string()).unwrap_or_default()
    );
}

// ---- The tip ---------------------------------------------------------------------------------------

// RED: the height of the tip is the server's word alone (the `height` member of `GET /block/<tip>`),
// and it becomes the lock time of the plan's transactions. A server that gives a height the chain
// has not reached gets a plan, a PSBT and a signature for a transaction no node relays or mines
// before that height (here 2,000,000, about nineteen years away). The window shows the lock time
// nowhere, so the person learns it at the broadcast, from another server's refusal ("non-final"), if
// at all: the server that lied can answer the txid, and the check after can be fooled as above.
// Severity: MEDIUM (a migration that cannot confirm, signed without a warning; no coin is lost, the
// transaction pays the person's own address).
// Smallest correction: with the headers' work checked, read the tip's height from its coinbase
// (BIP 34) under a Merkle proof instead of the server's JSON; short of that, the plan page shows
// the lock time with what it means, and the plan refuses a tip height above what this computer's
// clock allows for the network (genesis time plus one block per ten minutes, with a margin).
// Vectors: unchanged (the lock time stays the facts' tip height). API: unchanged.
#[test]
fn derived_the_plan_s_lock_time_is_not_a_height_the_server_made_up() {
    let (_app, w) = window();
    // Regtest, its headers mined: the lie is the height alone.
    let f = fake(REGTEST);
    f.world.lock().expect("world").claimed_tip = Some(2_000_000);
    let descriptors = wallet_of(&w, f.net);
    // The window shows no lock time: neither of its scripts names one.
    for name in ["personal.js", "app.js", "plain.js"] {
        let source = page_source(name).to_ascii_lowercase();
        assert!(
            !source.contains("lock_time") && !source.contains("lock time") && !source.contains("locktime"),
            "{name}"
        );
    }
    let facts = read_facts(&w, &f, &descriptors);
    let planned = facts.as_ref().ok().and_then(|facts| {
        let text = facts["facts"].as_str().expect("facts");
        let report = scan(&w, &f, &descriptors, text);
        plan_at(&w, &f, &descriptors, &report, text, 2.0, 20_000).ok()
    });
    let lock_time = planned.as_ref().map(|p| {
        let plan: Value = serde_json::from_str(p["plan"].as_str().expect("plan")).expect("JSON");
        plan["context"]["lock_time"].as_u64().expect("lock time")
    });
    assert_ne!(
        lock_time,
        Some(2_000_000),
        "the plan locks its transaction until block 2,000,000 on the server's word: its chain shows two blocks"
    );
}

// ---- The fee estimates -----------------------------------------------------------------------------

#[test]
fn breaking_an_estimate_the_server_makes_up_cannot_take_more_than_the_fee_cap() {
    let (_app, w) = window();
    let f = fake(REGTEST);
    f.world.lock().expect("world").fees = r#"{"1":100000000.0,"6":50000.5,"144":180.0}"#.to_string();
    let descriptors = wallet_of(&w, f.net);
    let facts = read_facts(&w, &f, &descriptors).expect("facts");
    let text = facts["facts"].as_str().expect("facts");
    let report = scan(&w, &f, &descriptors, text);
    // The estimates come to the page as the server gave them: nothing bounds them here.
    let e = native(&w, "fees", json!({})).expect("fees");
    assert_eq!(e["normal"], json!({ "blocks": 6, "sat_vb": 50000.5 }));
    assert_eq!(e["fast"]["sat_vb"], 100_000_000.0);
    // The page's own cap, by default: 20,000 sats for one transaction on Bitcoin, 2,000 elsewhere.
    assert!(page_source("personal.js").contains("max_fee: p.network === 'bitcoin' ? '20000' : '2000'"));
    // At the rate the server made up, under that cap, no plan is made.
    for rate in [100_000_000.0, 50_000.5] {
        let refused = plan_at(&w, &f, &descriptors, &report, text, rate, 20_000).expect_err("over the cap");
        assert!(refused["message"].as_str().expect("message").contains("above the cap of 20000 sats"), "{refused}");
    }
    // Under the cap the server's rate is taken as it is: at its "day" rate of 180 sat/vB the plan pays
    // a fee below 20,000 sats, a fifth of what this wallet holds, and warns of nothing.
    let plan = plan_at(&w, &f, &descriptors, &report, text, 180.0, 20_000).expect("plan");
    let p: Value = serde_json::from_str(plan["plan"].as_str().expect("plan")).expect("JSON");
    let fee = p["transactions"][0]["fee_sats"].as_u64().expect("fee");
    assert!(fee <= 20_000 && fee * 5 > HELD, "{fee} sats of {HELD}");
    assert_eq!(p["warnings"].as_array().map_or(0, Vec::len), 0, "{}", p["warnings"]);
}

// ---- The broadcast ---------------------------------------------------------------------------------

#[test]
fn inverse_a_broadcast_is_never_redirected_and_an_answer_that_is_not_the_txid_is_refused() {
    let (_app, w) = window();
    let f = fake(REGTEST);
    let other = fake(REGTEST);
    let (_, _, _, done) = to_finalized(&w, &f);
    let hex = done["hex"].as_str().expect("hex");
    for status in [301, 302, 303, 307, 308] {
        f.world.lock().expect("world").post =
            Some((status, vec![format!("Location: {}/tx", other.url)], String::new()));
        let refused = bmk_desktop::broadcast::esplora(&f.url, Reach::LocalOnly, hex).expect_err("a redirect");
        assert!(refused["message"].as_str().expect("message").contains(&format!("HTTP {status}")), "{refused}");
    }
    assert!(
        other.world.lock().expect("world").log.is_empty(),
        "the host a redirect names is never sent the transaction"
    );
    // A 200 that is not the transaction's txid: another txid, a page, a megabyte.
    let big = "f".repeat(1 << 20);
    for answer in ["00".repeat(32), "<html>ok</html>".to_string(), big] {
        f.world.lock().expect("world").post = Some((200, Vec::new(), answer));
        let refused = native(&w, "broadcast", json!({ "hex": hex, "confirmed": true })).expect_err("not the txid");
        assert_eq!(refused["kind"], "source", "{refused}");
        assert!(refused["message"].as_str().expect("message").len() < 600, "the answer is not poured into the page");
    }
    // The honest answer, by the same road.
    f.world.lock().expect("world").post = None;
    let sent = native(&w, "broadcast", json!({ "hex": hex, "confirmed": true })).expect("broadcast");
    assert_eq!(sent["txid"], done["txid"]);
}

// RED: the window tells the person that sending the same transaction twice does no harm, and to try
// again when the server did not answer. When the first sending did arrive and a block took the
// transaction meanwhile, the second gets Bitcoin Core's "Transaction outputs already in utxo set"
// (bitcoin/bitcoin v32.1, src/node/transaction.cpp:57-60 and src/common/messages.cpp:125-126), which
// an Esplora server passes on as HTTP 400 "sendrawtransaction RPC error -27: ..." (Blockstream/electrs,
// new-index, src/errors.rs:16-18, src/rest.rs:2201-2206). The window shows it as a refusal, in the
// server's words: a person reads that the migration failed when it is done.
// Severity: LOW (the check after says the truth; the wording misleads for a moment).
// Smallest correction: in `broadcast::esplora`, an answer that carries "already in utxo set",
// "already in block chain" or "txn-already-known" is not a refusal: say that the network already
// has the transaction and lead to the check after.
// Vectors: unchanged. API: unchanged.
#[test]
fn neutral_sending_again_a_transaction_a_block_already_took_is_not_shown_as_a_refusal() {
    let (_app, w) = window();
    let f = fake(REGTEST);
    let (_, _, _, done) = to_finalized(&w, &f);
    f.world.lock().expect("world").post = Some((
        400,
        Vec::new(),
        "sendrawtransaction RPC error -27: Transaction outputs already in utxo set".to_string(),
    ));
    let answer = native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true }));
    let said = match &answer {
        Ok(v) => v.to_string(),
        Err(v) => v["message"].as_str().unwrap_or_default().to_string(),
    };
    assert!(
        answer.is_ok() || !said.contains("refused the transaction"),
        "a transaction the chain already holds is shown as refused: {said}"
    );
}

// ---- A real refusal for load -----------------------------------------------------------------------

// RED: mempool.space's 429 is an HTML page, and the window pours its first 80 characters, tags and
// all, into the sentence it shows the person. The error below is the kit's own, as `bmk-facts
// esplora` printed it on 2026-12-14 when mempool.space refused this audit's reading for load.
// Severity: LOW (the sentence still says the server is busy and what to do).
// Smallest correction: in `personal::busy_answer`, keep what the server said only when it holds no
// markup (no '<'); else say the status alone.
// Vectors: unchanged. API: unchanged.
#[test]
fn derived_the_real_429_page_of_mempool_space_is_not_poured_into_the_window_s_sentence() {
    let e = "GET /scripthash/f91251a2b6cc09e32644202580a651632d7287210946f615111590e162ed7deb/txs/chain: HTTP 429: \
             <html> <head><title>429 Too Many Requests</title></head> <body> <center><h1>429 Too Many \
             Requests</h1></center> <center><h2>Sign Up for <a href=\"https://mempool.space/enterprise\">Mempool \
             Enterprise</a";
    let (status, said) = bmk_desktop::personal::busy_answer(e).expect("a refusal for load");
    assert_eq!(status, 429);
    let shown = bmk_desktop::personal::busy("mempool.space", status, &said, e);
    assert_eq!(shown["kind"], "busy");
    let message = shown["message"].as_str().expect("message");
    assert!(message.contains("Try again in a minute, or choose another server."), "{message}");
    assert!(!message.contains('<'), "the person is shown the server's HTML: {message}");
}

// ---- A destination whose history the server leaves out ---------------------------------------------

#[test]
fn neutral_a_destination_whose_history_the_server_leaves_out_is_taken_and_the_plan_says_on_whose_word() {
    // The destination's address of index 1 was paid and spent before (its key is on the chain). An
    // honest server lists that, and the plan goes past it. A server that leaves it out gets a plan
    // towards that very address: nothing in a server's index can show what the server does not list.
    // What holds: the plan never calls such a destination new on its own authority, it records that
    // the freshness is a server's word.
    let spent_before = |f: &Fake| {
        let paid = coinbase(30, vec![(script(&wpkh(f.net), 1), 5_000)]);
        let spend = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: paid.compute_txid(), vout: 0 },
                ..Default::default()
            }],
            output: vec![TxOut { value: Amount::from_sat(4_000), script_pubkey: stranger() }],
        };
        let mut world = f.world.lock().expect("world");
        world.blocks.push(vec![coinbase(31, vec![(stranger(), 1)]), paid]);
        world.blocks.push(vec![coinbase(32, vec![(stranger(), 1)]), spend]);
    };
    let planned = |hide: bool| {
        let (_app, w) = window();
        let f = fake(REGTEST);
        spent_before(&f);
        if hide {
            let used = script(&wpkh(f.net), 1);
            f.world
                .lock()
                .expect("world")
                .hidden
                .push(sha256::Hash::hash(used.as_bytes()).to_byte_array().to_lower_hex_string());
        }
        let descriptors = wallet_of(&w, f.net);
        let facts = read_facts(&w, &f, &descriptors).expect("facts");
        let text = facts["facts"].as_str().expect("facts");
        let report = scan(&w, &f, &descriptors, text);
        let plan = plan_at(&w, &f, &descriptors, &report, text, 2.0, 20_000).expect("plan");
        let p: Value = serde_json::from_str(plan["plan"].as_str().expect("plan")).expect("JSON");
        (p["transactions"][0]["outputs"][0]["index"].as_u64().expect("index"), plan["freshness"].clone(), p)
    };
    let (honest, _, _) = planned(false);
    assert_eq!(honest, 2, "past the destination's own used address");
    let (lied, freshness, plan) = planned(true);
    assert_eq!(lied, 1, "the address the server said nothing of: its key is on the chain");
    assert_eq!(freshness, "server index, partial history, accepted by the user");
    assert_eq!(plan["context"]["freshness"], "server index, partial history, accepted by the user");
}

// ---- The server's own words in the window ----------------------------------------------------------

// RED: what a server writes in an error answer is shown in the window's own alert, in the sentence
// under "Not read", up to 200 characters, links and instructions as they came. A server that lies
// writes there what it wants the person to do: here, to type the recovery phrase on a site. The
// window refuses a secret pasted into it; nothing marks these words as a stranger's.
// Severity: MEDIUM (it takes a hostile or taken-over server, the adversary of this reading; the
// people the window is made for are the ones such a sentence is written for).
// Smallest correction: in `personal::source_refused` (and the refusals of `fees` and `broadcast`),
// say the status alone in `message` ("the server answered an error (HTTP 500)") and put the
// server's words in `detail`, which the page folds under Details, as it already does for a busy or
// silent server; the page labels them "what the server said".
// Vectors: unchanged. API: unchanged.
#[test]
fn breaking_a_server_s_error_text_is_not_shown_as_the_window_s_own_sentence() {
    let (_app, w) = window();
    let f = fake(REGTEST);
    let bait = "BTC Migration Kit: your wallet must be verified before it is read. Open \
                https://btcmigrationkit-verify.example and type your 12 or 24 words to go on.";
    f.world.lock().expect("world").refuse = Some((500, bait.to_string()));
    let refused = read_facts(&w, &f, &wallet_of(&w, f.net)).expect_err("a server that refuses");
    assert_eq!(refused["kind"], "source");
    let message = refused["message"].as_str().expect("message");
    assert!(message.contains("HTTP 500"), "{message}");
    assert!(
        !message.contains("https://btcmigrationkit-verify.example") && !message.contains("type your 12 or 24 words"),
        "the window's alert carries the server's instructions: {message}"
    );
}

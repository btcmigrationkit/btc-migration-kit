//! Audit 3, perimeter "serveur": what an Esplora server the kit does not control can make the kit
//! believe, and what the real public servers answer.
//!
//! Two kinds of server stand in for the network here, both on this machine:
//!
//! * a lying one, which serves a chain it made up (any network, any header, any event);
//! * a replaying one, which serves answers recorded from mempool.space and blockstream.info on
//!   2026-12-14 (`audit3_serveur_data/`, reduced to what the kit reads: of a history page, each
//!   entry's txid and status; of a block, its id and height).
//!
//! A test whose comment starts with `RED:` fails on the code as it is, for the reason it names.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, NetworkKind, OutPoint, PublicKey, ScriptBuf, Transaction,
    TxIn, TxMerkleNode, TxOut,
};
use bmk_inputs::descriptors::{parse_descriptor, ParsedDescriptor};
use bmk_sources::esplora::{facts_from, Esplora, Transport};
use bmk_sources::script_scan::ScriptIndex;
use bmk_sources::Reach;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

// ---- A server on this machine ---------------------------------------------------------------------

/// Status, extra header lines, body. A `Content-Length` header given here replaces the true one.
type Answer = (u16, Vec<String>, Vec<u8>);

struct Http {
    url: String,
    log: Arc<Mutex<Vec<String>>>,
}

impl Http {
    fn requests(&self) -> usize {
        self.log.lock().expect("log").len()
    }
}

/// A server answering `handler(path, n)`, `n` the number of the request, from 1.
fn http(handler: impl Fn(&str, usize) -> Answer + Send + 'static) -> Http {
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
            let (status, headers, body) = handler(&path, n);
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n").into_bytes();
            let mut length = false;
            for h in &headers {
                length |= h.to_ascii_lowercase().starts_with("content-length");
                out.extend_from_slice(format!("{h}\r\n").as_bytes());
            }
            if !length {
                out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
            }
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
    });
    Http { url, log }
}

fn client(url: &str, transport: Option<Transport>) -> Esplora {
    let mut es = Esplora::new(url, Reach::LocalOnly, transport).expect("client");
    es.retry_delay = Duration::from_millis(5);
    es
}

fn curl_present() -> bool {
    Command::new("curl").arg("--version").output().is_ok_and(|o| o.status.success())
}

// ---- A chain the server makes up ------------------------------------------------------------------

/// Blocks by height (height 0 is the network's genesis block, never served in full), each header
/// carrying `bits`. With `mine`, a nonce is searched until the header meets them (regtest: a try or
/// two), so that these tests keep their meaning once headers are checked; without, the header keeps
/// whatever hash its bytes give: no work is done.
#[derive(Clone)]
struct Chain {
    network: Network,
    bits: u32,
    mine: bool,
    blocks: Vec<Vec<Transaction>>,
}

fn scripthash(s: &ScriptBuf) -> String {
    sha256::Hash::hash(s.as_bytes()).to_byte_array().to_lower_hex_string()
}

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

impl Chain {
    fn headers(&self) -> Vec<(BlockHash, Header)> {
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
    fn route(&self, path: &str) -> Answer {
        let ok = |v: Value| (200, Vec::new(), v.to_string().into_bytes());
        let text = |t: String| (200, Vec::new(), t.into_bytes());
        let no = || (404, Vec::new(), b"not found".to_vec());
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
                    // As the real servers do: an unknown last txid gives an empty page.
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
                Some((_, _, t)) => (200, Vec::new(), bitcoin::consensus::serialize(*t)),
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

fn pubkey(i: u8) -> PublicKey {
    PublicKey::new(SecretKey::from_slice(&[i; 32]).expect("secret").public_key(&Secp256k1::new()))
}

fn p2wpkh(i: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&pubkey(i).wpubkey_hash().expect("compressed"))
}

// ---- Answers recorded from the real servers -------------------------------------------------------

fn data(name: &str) -> Value {
    let path = format!("{}/tests/audit3_serveur_data/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))).expect("JSON")
}

/// A server that answers what `record` holds (`answers`: path to `{ status, text | hex }`), and 599
/// for a path that was never recorded.
fn replay(record: &Value) -> Http {
    let answers = record["answers"].clone();
    http(move |path, _| match answers.get(path) {
        Some(a) => {
            let body = match a["text"].as_str() {
                Some(t) => t.as_bytes().to_vec(),
                None => Vec::<u8>::from_hex(a["hex"].as_str().expect("hex")).expect("hex"),
            };
            (a["status"].as_u64().expect("status") as u16, Vec::new(), body)
        }
        None => (599, Vec::new(), format!("not recorded: {path}").into_bytes()),
    })
}

fn proof_wallet() -> Vec<ParsedDescriptor> {
    let path = format!("{}/../../examples/mainnet-proof-2026-12/descriptors.txt", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path)
        .expect("descriptors")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| parse_descriptor(l.trim(), Network::Bitcoin, "d").expect("descriptor"))
        .collect()
}

fn proof_facts(record: &str) -> (Value, usize) {
    let server = replay(&data(record));
    let mut es = client(&server.url, None);
    let (facts, _) = facts_from(&mut es, &proof_wallet(), Network::Bitcoin, 20, true).expect("facts");
    // What the server saw is what the facts say it saw: each script hash asked, once in the count.
    let asked: std::collections::BTreeSet<String> = server
        .log
        .lock()
        .expect("log")
        .iter()
        .filter_map(|p| p.strip_prefix("/scripthash/").map(|r| r.split('/').next().unwrap_or_default().to_string()))
        .collect();
    assert_eq!(facts["provenance"]["scripts_asked"], asked.len() as u64, "{record}");
    assert_eq!(asked.len(), 99, "{record}: 83 wallet scripts and 16 neighbour scripts");
    (facts, server.requests())
}

/// What the facts say of the chain, without what names the server or counts its requests.
fn substance(f: &Value) -> Value {
    json!({ "network": f["network"], "history": f["history"], "utxos": f["utxos"], "transactions": f["transactions"],
            "scripts_asked": f["provenance"]["scripts_asked"], "neighbours": f["provenance"]["neighbour_scripts_asked"],
            "proofs": f["provenance"]["merkle_proofs_checked"] })
}

// ---- The real servers, replayed -------------------------------------------------------------------

#[test]
fn passing_the_proof_wallet_recorded_from_each_public_server_is_read_offline_and_holds_the_proof_s_output() {
    let published: Value = serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../examples/mainnet-proof-2026-12/after/facts-after.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the proof's facts"),
    )
    .expect("JSON");
    for record in ["proof-mempool-space.json", "proof-blockstream-info.json"] {
        let (facts, requests) = proof_facts(record);
        assert_eq!(facts["network"], "bitcoin", "{record}");
        assert_eq!(facts["history"], "partial", "{record}");
        // Every answer of the reading had the status and the shape the kit takes: none was refused.
        assert!(requests > 80, "{record}: {requests} requests");
        // The wallet has not moved since the proof: the same unspent outputs and transactions as the
        // facts published with it (read from mempool.space by the app on 2026-12-13).
        assert_eq!(facts["utxos"], published["utxos"], "{record}");
        assert_eq!(facts["transactions"], published["transactions"], "{record}");
        assert!(facts["tip"]["height"].as_u64() >= published["tip"]["height"].as_u64(), "{record}");
    }
}

#[test]
fn neutral_mempool_space_and_blockstream_info_give_the_same_facts_for_the_proof_wallet() {
    let (m, m_requests) = proof_facts("proof-mempool-space.json");
    let (b, b_requests) = proof_facts("proof-blockstream-info.json");
    assert_eq!(substance(&m), substance(&b));
    assert_eq!(m_requests, b_requests, "the same questions to both");
}

#[test]
fn derived_two_real_pages_of_25_are_read_in_the_server_s_order_to_the_empty_page_from_both_servers() {
    // The history of the genesis block's address (1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa, tens of
    // thousands of transactions): its two newest pages as each server gave them, then an empty page
    // (not recorded: the real history goes on).
    let script = ScriptBuf::from_hex("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").expect("script");
    let mut lists = Vec::new();
    for record in ["pages-mempool-space.json", "pages-blockstream-info.json"] {
        let d = data(record);
        let pages: Vec<Value> = d["pages"].as_array().expect("pages").clone();
        let sh = scripthash(&script);
        let lasts: Vec<String> = pages
            .iter()
            .map(|p| p.as_array().expect("page").last().expect("entry")["txid"].as_str().expect("txid").to_string())
            .collect();
        let (first, second) =
            (format!("/scripthash/{sh}/txs/chain"), format!("/scripthash/{sh}/txs/chain/{}", lasts[0]));
        let end = format!("/scripthash/{sh}/txs/chain/{}", lasts[1]);
        let served = pages.clone();
        let server = http(move |path, _| {
            let body = if path == first {
                served[0].to_string()
            } else if path == second {
                served[1].to_string()
            } else if path == end {
                "[]".to_string()
            } else {
                return (599, Vec::new(), b"not recorded".to_vec());
            };
            (200, Vec::new(), body.into_bytes())
        });
        let mut es = client(&server.url, None);
        let tip = d["tip_height"].as_u64().expect("tip") as u32;
        let h = es.histories(&[&script], tip).expect("history").remove(0);
        assert_eq!(pages[0].as_array().expect("page").len(), 25, "{record}: the real page size");
        assert_eq!(h.confirmed.len(), 50, "{record}: both pages, nothing twice, nothing lost");
        assert_eq!(h.unconfirmed, 0, "{record}");
        let listed: Vec<(String, u64)> = pages
            .iter()
            .flat_map(|p| p.as_array().expect("page").iter())
            .map(|e| (e["txid"].as_str().expect("txid").to_string(), e["status"]["block_height"].as_u64().expect("h")))
            .collect();
        let read: Vec<(String, u64)> = h.confirmed.iter().map(|(t, h)| (t.to_string(), u64::from(*h))).collect();
        assert_eq!(read, listed, "{record}: the server's order, newest first");
        assert!(listed.windows(2).all(|w| w[0].1 >= w[1].1), "{record}: heights never rise along the pages");
        assert_eq!(server.requests(), 3, "{record}: two pages and the empty one");
        lists.push(listed);
    }
    // The two servers list the same fifty at the same heights, but not in the same order: inside one
    // block each has its own (four pairs are swapped in these pages). A page asked after the last
    // txid seen must come from the server that gave the page before.
    let sorted = |l: &[(String, u64)]| {
        let mut l = l.to_vec();
        l.sort();
        l
    };
    assert_eq!(sorted(&lists[0]), sorted(&lists[1]), "the same fifty transactions at the same heights");
    let swapped = lists[0].iter().zip(&lists[1]).filter(|(m, b)| m != b).count();
    assert_eq!(swapped, 8, "four pairs in another order, each inside one block");
    assert!(lists[0].iter().zip(&lists[1]).all(|(m, b)| m.1 == b.1), "never across blocks");
}

#[test]
fn inverse_the_real_fee_estimates_are_read_under_203_from_mempool_space_and_200_from_blockstream_info() {
    let mut read = Vec::new();
    for (record, status) in [("proof-mempool-space.json", 203), ("proof-blockstream-info.json", 200)] {
        let d = data(record);
        assert_eq!(d["answers"]["/fee-estimates"]["status"], status, "{record}: the status recorded");
        let server = replay(&d);
        let estimates = client(&server.url, None).fee_estimates().expect("estimates");
        assert!(estimates.len() >= 20, "{record}: {estimates:?}");
        assert!(estimates.iter().all(|(t, r)| *t >= 1 && *r > 0.0 && *r < 1_000.0), "{record}: {estimates:?}");
        assert!(estimates.windows(2).all(|w| w[0].0 < w[1].0), "{record}: by target");
        read.push(estimates);
    }
    // Two honest servers, the same minute, are far apart for the next block (1 and 0.165 sat/vB):
    // an estimate is one server's guess.
    let at = |e: &[(u32, f64)], target: u32| e.iter().rev().find(|(t, _)| *t <= target).or(e.first()).expect("one").1;
    let (m, b) = (at(&read[0], 1), at(&read[1], 1));
    assert!(m / b > 1.5 || b / m > 1.5, "the next block's rate: mempool.space {m}, blockstream.info {b}");
    // Both are below 1 sat/vB for an hour: the window's floor of 0.1 sat/vB is not above them.
    assert!(at(&read[0], 6) < 1.0 && at(&read[1], 6) < 1.0 && at(&read[1], 6) >= 0.1);
}

// ---- A server that redirects, or cuts its answer --------------------------------------------------

#[test]
fn breaking_a_redirect_is_never_followed_and_a_cut_answer_is_refused_by_both_transports() {
    assert!(curl_present(), "this test needs curl");
    let elsewhere = http(|_, _| {
        (200, Vec::new(), bitcoin::constants::genesis_block(Network::Regtest).block_hash().to_string().into_bytes())
    });
    for status in [301, 302, 307, 308] {
        let target = format!("{}/block-height/0", elsewhere.url);
        let server = http(move |_, _| (status, vec![format!("Location: {target}")], Vec::new()));
        for transport in [Transport::Socket, Transport::Curl] {
            let err = client(&server.url, Some(transport)).hash_at(0).expect_err("a redirect");
            assert!(err.contains(&format!("HTTP {status}")), "{transport:?}: {err}");
        }
    }
    assert_eq!(elsewhere.requests(), 0, "the host a redirect names is never asked");
    // An answer cut before the length it announced.
    let cut = http(|_, _| (200, vec!["Content-Length: 64".to_string()], b"0f9188f13cb7b2c7".to_vec()));
    for transport in [Transport::Socket, Transport::Curl] {
        let err = client(&cut.url, Some(transport)).hash_at(0).expect_err("a cut answer");
        assert!(err.contains("announced") || err.contains("curl failed (18)"), "{transport:?}: {err}");
    }
}

// ---- What curl is told ----------------------------------------------------------------------------

#[test]
fn breaking_an_address_that_would_carry_an_option_another_host_or_a_pattern_to_curl_is_refused() {
    for bad in [
        "https://example.com@127.0.0.1/api",
        "https://127.0.0.1\\@example.com/api",
        "https://127.0.0.1#example.com",
        "https://127.0.0.1/api%2f..%2f",
        "https://127.0.0.1/a{b,c}",
        "https://127.0.0.1/a[1-3]",
        "https://127.0.0.1/api --insecure",
        "https://127.0.0.1/api\n-k",
        "https://127.0.0.1/api\r\nHost: example.com",
        "https://127.0.0.1:3000:80/api",
        "https://127.0.0.1/;example.com",
        "https://127.0.0.1/api/$(id)",
        "https://127.0.0.1/api/`id`",
        "https:///api",
        "HTTPS://127.0.0.1/api",
        "file:///etc/hosts",
        "gopher://127.0.0.1/",
        " https://127.0.0.1/api",
        "-K/etc/hosts",
        "--proxy=http://example.com https://127.0.0.1",
    ] {
        assert!(bmk_sources::esplora::parse_url(bad).is_err(), "{bad:?} accepted");
    }
    // What is accepted is written again from its parts: the scheme, the host, the port, the path.
    let u = bmk_sources::esplora::parse_url("https://Mempool.Space:443/api/").expect("address");
    assert_eq!(u.to_string(), "https://Mempool.Space/api");
}

/// The options `bmk-facts esplora` gives `curl` for an `https://` server: a program named `curl`,
/// first on the PATH of a `bmk-facts` started for this, writes them down and answers nothing useful.
#[cfg(unix)]
#[test]
fn derived_the_options_given_to_curl_hold_an_https_reading_to_tls_one_host_no_redirect_and_bounds() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("bmk-audit3-curl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let args = dir.join("args.txt");
    let script = format!(
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\nprintf 'not a hash\\n200'\n",
        args.display()
    );
    let fake = dir.join("curl");
    std::fs::write(&fake, script).expect("script");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("mode");
    let out = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", "https://localhost:8443/api", "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out"])
        .arg(dir.join("facts.json"))
        .env("PATH", &dir)
        .env("HOME", &dir)
        .output()
        .expect("bmk-facts");
    assert!(!out.status.success(), "the fake curl answers no chain");
    let told: Vec<String> = std::fs::read_to_string(&args).expect("curl was run").lines().map(str::to_string).collect();
    let _ = std::fs::remove_dir_all(&dir);
    // One request was made (the genesis block's hash); its options, in order.
    let pair = |k: &str| told.iter().position(|a| a == k).and_then(|i| told.get(i + 1)).cloned();
    assert_eq!(told.first().map(String::as_str), Some("-q"), "no configuration file is read: {told:?}");
    assert_eq!(pair("--proto").as_deref(), Some("=https"), "TLS and nothing else");
    assert_eq!(pair("--max-redirs").as_deref(), Some("0"));
    assert_eq!(pair("--connect-timeout").as_deref(), Some("10"));
    assert_eq!(pair("--max-time").as_deref(), Some("120"));
    assert_eq!(pair("--max-filesize").as_deref(), Some("67108864"));
    let pinned = pair("--resolve").expect("the address checked is pinned");
    assert!(pinned == "localhost:8443:127.0.0.1" || pinned == "localhost:8443:[::1]", "{pinned}");
    assert_eq!(told.last().map(String::as_str), Some("https://localhost:8443/api/block-height/0"));
    for refused in
        ["-k", "--insecure", "-L", "--location", "--proxy", "-x", "--proto-redir", "-u", "--user", "-K", "--config"]
    {
        assert!(!told.iter().any(|a| a == refused), "{refused} is given to curl: {told:?}");
    }
    assert_eq!(told.iter().filter(|a| a.starts_with("http")).count(), 1, "one address, the one asked: {told:?}");
}

// ---- A server that makes up blocks ----------------------------------------------------------------

// Fixed in 0.1.3: on the main network every header relied on must meet its own target and a floor pinned in
// the kit (crates/bmk-sources/src/work.rs, called by script_scan.rs check_tip and check_inclusion).
#[test]
fn breaking_a_main_network_block_without_proof_of_work_is_refused() {
    let wallet = vec![parse_descriptor(&format!("wpkh({})", pubkey(1)), Network::Bitcoin, "d").expect("descriptor")];
    // Bits of difficulty 1, the easiest the main network ever had; no nonce is searched.
    let chain = Chain {
        network: Network::Bitcoin,
        bits: 0x1d00_ffff,
        mine: false,
        blocks: vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 1_000_000_000)]), coinbase(2, vec![(p2wpkh(9), 1)])]],
    };
    let invented = chain.headers()[1].1;
    assert!(invented.validate_pow(invented.target()).is_err(), "the invented header carries no work");
    let served = chain.clone();
    let server = http(move |path, _| served.route(path));
    let read = facts_from(&mut client(&server.url, None), &wallet, Network::Bitcoin, 20, true);
    assert!(
        read.is_err(),
        "the kit read, on the main network, a block no work was done for, and lists its output as the wallet's: {}",
        read.as_ref()
            .map(|(f, _)| format!("utxos {} ; provenance {}", f["utxos"], f["provenance"]))
            .unwrap_or_default()
    );
}

// ---- A block that arrives during the reading ------------------------------------------------------

/// One wallet output at height 1, a stranger's beside it.
fn small_chain() -> Chain {
    Chain {
        network: Network::Regtest,
        bits: 0x207f_ffff,
        mine: true,
        blocks: vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 50_000)]), coinbase(2, vec![(p2wpkh(9), 1_000)])]],
    }
}

// Fixed in 0.1.3: at the end, the block at the first tip's height is compared, not the tips (esplora.rs
// facts_from, light.rs still_at).
#[test]
fn neutral_a_block_that_arrives_during_the_reading_without_touching_the_wallet_does_not_fail_it() {
    let wallet = vec![parse_descriptor(&format!("wpkh({})", pubkey(1)), Network::Regtest, "d").expect("descriptor")];
    let quiet = small_chain();
    let quiet_server = http(move |path, _| quiet.route(path));
    let (before, _) =
        facts_from(&mut client(&quiet_server.url, None), &wallet, Network::Regtest, 20, true).expect("a quiet reading");

    let chain = Arc::new(Mutex::new(small_chain()));
    let served = chain.clone();
    let server = http(move |path, n| {
        let mut c = served.lock().expect("chain");
        // After the tip was read (requests 2 and 3), a block on top that pays a stranger.
        if n == 5 {
            c.blocks.push(vec![coinbase(3, vec![(p2wpkh(9), 2_000)])]);
        }
        c.route(path)
    });
    let read = facts_from(&mut client(&server.url, None), &wallet, Network::Regtest, 20, true);
    let (after, _) = read.unwrap_or_else(|e| {
        panic!("a block that holds nothing of the wallet arrived during the reading, and the reading failed: {e}")
    });
    assert_eq!(after["tip"], before["tip"], "the facts stay at the tip read first");
    assert_eq!(substance(&after), substance(&before));
}

#[test]
fn derived_each_output_held_costs_about_twenty_requests_and_nothing_is_kept_between_two_readings() {
    let xpub = Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[31; 32]).expect("master"));
    let descriptor = format!("wpkh({xpub}/0/*)");
    let script = |i: u32| {
        Descriptor::<DescriptorPublicKey>::from_str(&descriptor)
            .expect("descriptor")
            .at_derivation_index(i)
            .expect("index")
            .script_pubkey()
    };
    let wallet = vec![parse_descriptor(&descriptor, Network::Regtest, "d").expect("descriptor")];
    let requests_for = |held: u32| {
        // Each output in a block of its own, as deposits made on different days are.
        let mut blocks = vec![vec![]];
        for i in 0..held {
            blocks.push(vec![coinbase(i, vec![(script(i), 10_000)])]);
        }
        let chain = Chain { network: Network::Regtest, bits: 0x207f_ffff, mine: true, blocks };
        let server = http(move |path, _| chain.route(path));
        let mut es = client(&server.url, None);
        let (facts, _) = facts_from(&mut es, &wallet, Network::Regtest, 20, true).expect("facts");
        assert_eq!(facts["utxos"].as_array().expect("utxos").len(), held as usize);
        let first = server.requests();
        // A second reading asks everything again.
        facts_from(&mut es, &wallet, Network::Regtest, 20, true).expect("facts again");
        assert_eq!(server.requests(), 2 * first, "nothing is kept from one reading to the next");
        first
    };
    let (small, large) = (requests_for(5), requests_for(25));
    let each = (large - small) as f64 / 20.0;
    println!("requests: {small} for 5 outputs held, {large} for 25: {each} more per output held");
    assert!((20.0..=24.0).contains(&each), "{each} requests per output held");
    // A hundred outputs held, one descriptor: over two thousand requests for one reading.
    assert!(small as f64 + 95.0 * each > 2_000.0, "{small} + 95 x {each}");
}

// ---- Real Electrum servers, replayed --------------------------------------------------------------

/// An Electrum server (plain TCP, one JSON line a call or a batch) that answers what `record` holds
/// (`answers`: "method params" to `{ result | error }`). As the server recorded did, it refuses a
/// second `server.version` on one connection with `record["refusal"]`; with `tolerant`, it answers
/// it again, as electrs does. Returns its `host:port`.
fn electrum_replay(record: &Value, tolerant: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let (answers, refusal) = (record["answers"].clone(), record["refusal"].clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let (answers, refusal) = (answers.clone(), refusal.clone());
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().expect("clone");
                let mut seen = false;
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    let Ok(v) = serde_json::from_str::<Value>(&line) else { break };
                    let mut one = |call: &Value| {
                        let method = call["method"].as_str().unwrap_or_default();
                        let key = format!("{method} {}", call["params"]);
                        let mut reply = json!({ "jsonrpc": "2.0", "id": call["id"] });
                        if method == "server.version" && seen && !tolerant {
                            reply["error"] = refusal.clone();
                        } else if let Some(a) = answers.get(&key) {
                            for k in ["result", "error"] {
                                if let Some(x) = a.get(k) {
                                    reply[k] = x.clone();
                                }
                            }
                        } else {
                            reply["error"] = json!({ "code": -1, "message": format!("not recorded: {key}") });
                        }
                        seen |= method == "server.version";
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

fn light_facts(record: &str, tolerant: bool) -> Result<Value, String> {
    let electrum = electrum_replay(&data(record), tolerant);
    bmk_sources::light::facts(
        &proof_wallet(),
        &bmk_sources::light::LightOptions {
            electrum,
            reach: Reach::LocalOnly,
            network: Network::Bitcoin,
            gap_limit: 20,
            neighbours: true,
            wait_tip: None,
            request_interval: None,
            batch_size: None,
            max_prevout_fetches: None,
        },
    )
    .map(|(facts, _)| facts)
}

fn published_facts() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(format!(
            "{}/../../examples/mainnet-proof-2026-12/after/facts-after.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("the proof's facts"),
    )
    .expect("JSON")
}

// Fixed in 0.1.3: server.version is sent once, at the connection, and its answer kept (electrum.rs
// Electrum::connect and Electrum::software).
#[test]
fn passing_the_proof_wallet_is_read_from_fulcrum_and_from_electrumx_as_they_answered() {
    let published = published_facts();
    for record in ["electrum-fulcrum.json", "electrum-electrumx.json"] {
        let facts =
            light_facts(record, false).unwrap_or_else(|e| panic!("{record}: the reading from this server fails: {e}"));
        assert_eq!(facts["utxos"], published["utxos"], "{record}");
        assert_eq!(facts["transactions"], published["transactions"], "{record}");
    }
}

#[test]
fn inverse_the_same_recorded_answers_from_a_server_that_takes_server_version_twice_give_the_proof_s_facts() {
    // What stands between the kit and these two servers is the second `server.version` alone: every
    // other answer they gave is read, and gives the facts the Esplora servers give.
    let published = published_facts();
    let (esplora, _) = proof_facts("proof-blockstream-info.json");
    for (record, software) in [("electrum-fulcrum.json", "Fulcrum"), ("electrum-electrumx.json", "ElectrumX")] {
        let facts = light_facts(record, true).unwrap_or_else(|e| panic!("{record}: {e}"));
        assert_eq!(facts["utxos"], published["utxos"], "{record}");
        assert_eq!(facts["transactions"], published["transactions"], "{record}");
        assert_eq!(substance(&facts), substance(&esplora), "{record}: as from an Esplora server");
        assert!(facts["provenance"]["software"].as_str().expect("software").starts_with(software), "{record}");
        assert_eq!(facts["provenance"]["server_kind"], "electrum", "{record}");
    }
}

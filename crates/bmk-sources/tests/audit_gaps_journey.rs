//! Audit of completeness, 2026-12-13: a person without a node migrates a wallet through a public
//! Esplora server, as the window does it (`bmk-facts esplora` with the neighbours, `bmk scan`, `bmk
//! plan --accept-partial-history`, the previous transactions taken from the facts, `bmk psbt`, a
//! signer holding the seed, `bmk finalize`), with the window's gap limit (20). The server is a fake
//! Esplora server on this machine, serving a regtest chain and a mempool; nothing reaches the network.
//! Five test classes. A test marked RED fails on purpose on main (64b0213): it holds a gap the audit
//! found, with the correction it proposes; the owner decides the corrections.
//!
//!   PASSING   with the key origin, the seed's signer signs and the kit finalizes; a 2-of-3 multisig
//!             read through the server is migrated by two cosigners answering apart; a plan made again
//!             at a higher fee rate while the first transaction waits in the mempool spends the same
//!             outputs to the same new addresses and replaces it (BIP 125): re-planning is the fee
//!             bump, from the window as from the command line;
//!   BREAKING  a wallet with more scripts to move than the gap limit, or whose change chain is used
//!             further than its receive chain, gets its plan from a server's facts (fixed: the facts
//!             and the scan read every chain as far as a plan needs); an account key without its
//!             origin is refused by `bmk psbt` before anything is written (fixed); a destination of
//!             another script type than its account's path is refused, its path named (fixed); RED:
//!             `bmk plan` says nothing of the link one transaction makes between every address it
//!             spends; RED: an output a payment waiting in the mempool spends is planned again
//!             without a word; RED (improvements): `bmk psbt` cannot take the previous transactions
//!             from the facts, and a fee rate below 1 sat/vB is refused;
//!   NEUTRAL   a destination of its account's own script type is planned as before, with no warning;
//!   INVERSE   the wallet refused at the gap limit of 20 gets its plan with a gap limit of 60;
//!   DERIVED   coins past twenty unused addresses are in the facts only with a larger gap limit.
//!
//! Then the fixes of B1 to B3 (lot fix-journey), five classes each, at the end of the file.
//!
//! The `bmk` binary is the workspace's, next to `bmk-facts` (`cargo build -p bmk-cli` first).

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::encode::{deserialize_hex, serialize, serialize_hex};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Witness,
};
use bmk_sources::esplora::esplora_scripthash;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

// ---- keys and descriptors ------------------------------------------------------------------------

fn master(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

/// The account key at `m/purpose'/1'/0'` of the seed, and the seed's master fingerprint.
fn account(seed: u8, purpose: u32) -> (Fingerprint, Xpub) {
    let secp = Secp256k1::new();
    let m = master(seed);
    let path = DerivationPath::from_str(&format!("m/{purpose}h/1h/0h")).expect("path");
    (m.fingerprint(&secp), Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).expect("derive")))
}

/// `kind(origin account/chain/*)`, with or without the key origin `[fingerprint/purpose'/1'/0']`.
fn desc(kind: &str, seed: u8, purpose: u32, origin: bool, chain: u32) -> String {
    let (fp, x) = account(seed, purpose);
    let o = if origin { format!("[{fp}/{purpose}h/1h/0h]") } else { String::new() };
    format!("{kind}({o}{x}/{chain}/*)")
}

fn spk(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

fn outside() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash())
}

// ---- the chain and the fake server ---------------------------------------------------------------

fn coinbase(height: usize) -> Transaction {
    let h = (height as u32).to_le_bytes();
    Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x04, h[0], h[1], h[2], h[3], 0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(5_000_000_000), script_pubkey: outside() }],
    }
}

/// A transaction spending `from:vout` (a made-up witness) to `outs`.
fn pay(from: &Transaction, vout: u32, outs: &[(ScriptBuf, u64)]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: from.compute_txid(), vout },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0x01]]),
        }],
        output: outs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
    }
}

/// A regtest chain (block 0 is the genesis block, its transaction not served) and a mempool.
struct Chain {
    blocks: Vec<Vec<Transaction>>,
    headers: Vec<Header>,
    hashes: Vec<BlockHash>,
    mempool: Vec<Transaction>,
}

impl Chain {
    /// Block 1: a coinbase and `f`, which pays `outs` from it.
    fn funded(outs: &[(ScriptBuf, u64)]) -> (Chain, Transaction) {
        let cb = coinbase(1);
        let f = pay(&cb, 0, outs);
        let mut c =
            Chain { blocks: vec![vec![], vec![cb, f.clone()]], headers: vec![], hashes: vec![], mempool: vec![] };
        c.rebuild();
        (c, f)
    }

    fn rebuild(&mut self) {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        self.hashes = vec![genesis.block_hash()];
        self.headers = vec![genesis.header];
        for h in 1..self.blocks.len() {
            let root = merkle_tree::calculate_root(
                self.blocks[h].iter().map(|t| TxMerkleNode::from_byte_array(t.compute_txid().to_byte_array())),
            )
            .expect("transactions");
            let header = Header {
                version: BlockVersion::from_consensus(0x2000_0000),
                prev_blockhash: self.hashes[h - 1],
                merkle_root: root,
                time: 1_700_000_000 + h as u32,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: h as u32,
            };
            self.hashes.push(header.block_hash());
            self.headers.push(header);
        }
    }

    /// Mines a block of a coinbase and `txs`, which leave the mempool.
    fn mine(&mut self, txs: Vec<Transaction>) {
        let ids: BTreeSet<_> = txs.iter().map(Transaction::compute_txid).collect();
        self.mempool.retain(|t| !ids.contains(&t.compute_txid()));
        let mut block = vec![coinbase(self.blocks.len())];
        block.extend(txs);
        self.blocks.push(block);
        self.rebuild();
    }

    fn confirmed(&self) -> Vec<(usize, usize, &Transaction)> {
        self.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t))).collect()
    }
}

type Shared = Arc<Mutex<Chain>>;

/// Serves `chain` on this machine, as an Esplora server (`/api` routes): the address and the chain.
fn serve(chain: Chain) -> (String, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let shared: Shared = Arc::new(Mutex::new(chain));
    let state = shared.clone();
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
            let (status, body) = route(&state.lock().expect("chain"), &path);
            let mut out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
                .into_bytes();
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
    });
    (url, shared)
}

/// The Merkle branch of the leaf at `pos` (the last hash of an odd level paired with itself).
fn branch(leaves: &[[u8; 32]], mut pos: usize) -> Vec<[u8; 32]> {
    let mut level = leaves.to_vec();
    let mut out = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty"));
        }
        out.push(level[pos ^ 1]);
        level = level.chunks(2).map(|p| sha256d::Hash::hash(&[p[0], p[1]].concat()).to_byte_array()).collect();
        pos /= 2;
    }
    out
}

fn route(chain: &Chain, path: &str) -> (u16, Vec<u8>) {
    let ok = |v: Value| (200, v.to_string().into_bytes());
    let text = |t: String| (200, t.into_bytes());
    let none = (404, b"no".to_vec());
    let Some(p) = path.strip_prefix("/api/") else { return none };
    let parts: Vec<&str> = p.split('/').collect();
    let tip = chain.hashes.len() - 1;
    let txs = chain.confirmed();
    let any = |txid: &str| -> Option<&Transaction> {
        txs.iter().map(|(_, _, t)| *t).chain(chain.mempool.iter()).find(|t| t.compute_txid().to_string() == txid)
    };
    let touches = |t: &Transaction, sh: &str| {
        t.output.iter().any(|o| esplora_scripthash(&o.script_pubkey) == sh)
            || t.input.iter().any(|i| {
                any(&i.previous_output.txid.to_string()).is_some_and(|p| {
                    p.output
                        .get(i.previous_output.vout as usize)
                        .is_some_and(|o| esplora_scripthash(&o.script_pubkey) == sh)
                })
            })
    };
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => text(chain.hashes[tip].to_string()),
        ["block-height", h] => match h.parse::<usize>().ok().and_then(|h| chain.hashes.get(h)) {
            Some(hash) => text(hash.to_string()),
            None => none,
        },
        ["block", hash] => match chain.hashes.iter().position(|x| x.to_string() == *hash) {
            Some(h) => ok(json!({ "id": hash, "height": h })),
            None => none,
        },
        ["block", hash, "header"] => match chain.hashes.iter().position(|x| x.to_string() == *hash) {
            Some(h) => text(serialize_hex(&chain.headers[h])),
            None => none,
        },
        // Esplora's confirmed history, newest first, 25 a page.
        ["scripthash", sh, "txs", "chain", rest @ ..] => {
            let mut list: Vec<&(usize, usize, &Transaction)> = txs.iter().filter(|(_, _, t)| touches(t, sh)).collect();
            list.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
            let start = match rest {
                [] => 0,
                [last] => match list.iter().position(|(_, _, t)| t.compute_txid().to_string() == *last) {
                    Some(i) => i + 1,
                    None => return (400, b"unknown last txid".to_vec()),
                },
                _ => return none,
            };
            ok(Value::Array(
                list.iter()
                    .skip(start)
                    .take(25)
                    .map(|(h, _, t)| json!({ "txid": t.compute_txid().to_string(), "status": { "confirmed": true, "block_height": h, "block_hash": chain.hashes[*h].to_string() } }))
                    .collect(),
            ))
        }
        // Esplora's mempool history of a script.
        ["scripthash", sh, "txs", "mempool"] => ok(Value::Array(
            chain
                .mempool
                .iter()
                .filter(|t| touches(t, sh))
                .map(|t| json!({ "txid": t.compute_txid().to_string(), "status": { "confirmed": false } }))
                .collect(),
        )),
        ["tx", txid, "raw"] => any(txid).map_or(none.clone(), |t| (200, serialize(t))),
        ["tx", txid, "hex"] => any(txid).map_or(none.clone(), |t| text(serialize_hex(t))),
        ["tx", txid, "merkle-proof"] => match txs.iter().find(|(_, _, t)| t.compute_txid().to_string() == *txid) {
            Some((h, i, _)) => {
                let leaves: Vec<[u8; 32]> = chain.blocks[*h].iter().map(|t| t.compute_txid().to_byte_array()).collect();
                let merkle: Vec<String> = branch(&leaves, *i)
                    .iter()
                    .map(|b| {
                        let mut d = *b;
                        d.reverse();
                        d.to_lower_hex_string()
                    })
                    .collect();
                ok(json!({ "block_height": h, "merkle": merkle, "pos": i }))
            }
            None => none,
        },
        // What Esplora answers for fees: sat/vB by confirmation target, in blocks.
        ["fee-estimates"] => ok(json!({ "1": 31.2, "3": 24.0, "6": 12.5, "144": 3.1, "1008": 1.0 })),
        _ => none,
    }
}

// ---- the commands, as the window runs them --------------------------------------------------------

fn facts_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bmk-facts")
}

fn bmk_bin() -> PathBuf {
    let p = Path::new(facts_bin()).with_file_name(format!("bmk{}", std::env::consts::EXE_SUFFIX));
    assert!(p.exists(), "{} is missing: cargo build -p bmk-cli first", p.display());
    p
}

fn run(program: &Path, args: &[String]) -> Output {
    Command::new(program).args(args).output().expect("run")
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn s(p: &Path) -> String {
    p.to_str().expect("path").to_string()
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).expect("read")).expect("json")
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|a| a.to_string()).collect()
}

/// A person's migration in a directory of its own.
struct Person {
    dir: PathBuf,
    url: String,
    /// The wallet's descriptors, one per derivation path, as the window splits them.
    wallet: Vec<String>,
    /// The gap limit of the facts and the scan (the window's: 20).
    gap: u32,
}

impl Person {
    fn new(name: &str, url: &str, wallet: Vec<String>) -> Person {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("audit-gaps-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        Person { dir, url: url.to_string(), wallet, gap: 20 }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn with_descriptors(&self, mut a: Vec<String>) -> Vec<String> {
        for d in &self.wallet {
            a.push("--descriptor".to_string());
            a.push(d.clone());
        }
        a
    }

    /// `bmk-facts esplora` then `bmk scan`: (facts, report), named by `tag`.
    fn read_chain(&self, tag: &str) -> (PathBuf, PathBuf) {
        let (f, r) = (self.path(&format!("facts-{tag}.json")), self.path(&format!("report-{tag}.json")));
        let gap = self.gap.to_string();
        let o = run(
            Path::new(facts_bin()),
            &self.with_descriptors(args(&[
                "esplora",
                "--esplora",
                &self.url,
                "--network",
                "regtest",
                "--gap-limit",
                &gap,
                "--out",
                &s(&f),
            ])),
        );
        assert_eq!(code(&o), 0, "bmk-facts esplora: {}", stderr(&o));
        let o = run(
            &bmk_bin(),
            &self.with_descriptors(args(&[
                "scan",
                "--network",
                "regtest",
                "--facts",
                &s(&f),
                "--gap-limit",
                &gap,
                "--out",
                &s(&r),
            ])),
        );
        assert_eq!(code(&o), 0, "bmk scan: {}", stderr(&o));
        (f, r)
    }

    /// `bmk plan --accept-partial-history` to `destination` at `rate` sat/vB: the command's output.
    fn plan(&self, facts: &Path, report: &Path, destination: &str, rate: &str, tag: &str) -> (Output, PathBuf) {
        let p = self.path(&format!("plan-{tag}.json"));
        let o = run(
            &bmk_bin(),
            &self.with_descriptors(args(&[
                "plan",
                "--report",
                &s(report),
                "--facts",
                &s(facts),
                "--network",
                "regtest",
                "--destination",
                destination,
                "--fee-rate",
                rate,
                "--max-fee",
                "200000",
                "--accept-partial-history",
                "--out",
                &s(&p),
            ])),
        );
        (o, p)
    }

    /// The previous transactions as the window takes them: every transaction the facts list.
    fn prev_from_facts(&self, facts: &Path, tag: &str) -> PathBuf {
        let lines: Vec<String> = read(facts)["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .map(|t| t["hex"].as_str().expect("hex").to_string())
            .collect();
        let p = self.path(&format!("prev-{tag}.txt"));
        std::fs::write(&p, format!("{}\n", lines.join("\n"))).expect("write");
        p
    }

    /// `bmk psbt` for a file signer, with the previous transactions of the facts: the output and
    /// the PSBT of transaction 0.
    fn psbt(&self, plan: &Path, facts: &Path, tag: &str) -> (Output, PathBuf) {
        let prev = self.prev_from_facts(facts, tag);
        let out = self.path(&format!("psbt-{tag}"));
        let o = run(
            &bmk_bin(),
            &args(&[
                "psbt",
                "--plan",
                &s(plan),
                "--prev-txs",
                &s(&prev),
                "--signer",
                "bitcoin-core",
                "--out-dir",
                &s(&out),
            ]),
        );
        (o, out.join("tx-0.psbt"))
    }

    /// The seed's signer signs the PSBT (as a hardware signer does: by its master fingerprint and the
    /// paths the PSBT names), then `bmk finalize`: the output and the transaction.
    fn sign_and_finalize(&self, seed: u8, plan: &Path, psbt: &Path, tag: &str) -> (Output, usize, Option<Transaction>) {
        let (a, signatures) = self.sign(seed, psbt, tag);
        let (o, tx) = self.finalize(plan, psbt, &[a], tag);
        (o, signatures, tx)
    }

    /// The answer of the signer of `seed`, and how many signatures it made.
    fn sign(&self, seed: u8, psbt: &Path, tag: &str) -> (PathBuf, usize) {
        let mut answer = Psbt::deserialize(&std::fs::read(psbt).expect("psbt")).expect("psbt");
        let _ = answer.sign(&master(seed), &Secp256k1::new());
        let signatures = answer.inputs.iter().map(|i| i.partial_sigs.len()).sum();
        let a = self.path(&format!("answer-{tag}-{seed}.psbt"));
        std::fs::write(&a, answer.serialize()).expect("write");
        (a, signatures)
    }

    /// `bmk finalize` with every answer.
    fn finalize(&self, plan: &Path, psbt: &Path, answers: &[PathBuf], tag: &str) -> (Output, Option<Transaction>) {
        let hex = self.path(&format!("tx-{tag}.hex"));
        let mut a = args(&["finalize", "--plan", &s(plan), "--psbt", &s(psbt), "--out", &s(&hex)]);
        for answer in answers {
            a.push("--answer".to_string());
            a.push(s(answer));
        }
        let o = run(&bmk_bin(), &a);
        let tx = (code(&o) == 0)
            .then(|| deserialize_hex::<Transaction>(std::fs::read_to_string(&hex).expect("tx").trim()).expect("tx"));
        (o, tx)
    }
}

/// A 2-of-3 P2WSH of the seeds 11, 12 and 13 (BIP 48, script type 2'), with their origins.
fn multisig(chain: u32) -> String {
    let secp = Secp256k1::new();
    let keys: Vec<String> = [11u8, 12, 13]
        .iter()
        .map(|seed| {
            let m = master(*seed);
            let path = DerivationPath::from_str("m/48h/1h/0h/2h").expect("path");
            let x = Xpub::from_priv(&secp, &m.derive_priv(&secp, &path).expect("derive"));
            format!("[{}/48h/1h/0h/2h]{x}/{chain}/*", m.fingerprint(&secp))
        })
        .collect();
    format!("wsh(sortedmulti(2,{}))", keys.join(","))
}

fn outputs_of(plan: &Path) -> usize {
    read(plan)["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|t| t["outputs"].as_array().expect("o").len())
        .sum()
}

// ---- the cases ------------------------------------------------------------------------------------

const SEED: u8 = 7;

/// The wallet of `SEED`, BIP 84, its two chains with their origin.
fn bip84(origin: bool) -> (String, String) {
    (desc("wpkh", SEED, 84, origin, 0), desc("wpkh", SEED, 84, origin, 1))
}

#[test]
fn passing_with_its_origin_the_account_key_gives_a_psbt_the_seed_s_signer_signs_and_the_kit_finalizes() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("origin", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 0, "the previous transactions of the facts are all bmk psbt needs: {}", stderr(&o));
    let (o, signatures, tx) = person.sign_and_finalize(SEED, &plan, &psbt, "a");
    assert_eq!(signatures, 2, "the seed's signer signs both inputs");
    assert_eq!(code(&o), 0, "bmk finalize: {}", stderr(&o));
    assert_eq!(tx.expect("tx").input.len(), 2);
}

/// A multisig wallet without a node: the server's facts, the plan to the same multisig's next
/// address, one PSBT, two cosigners answering apart, the kit assembling their signatures.
#[test]
fn passing_a_two_of_three_multisig_read_through_a_server_is_migrated_by_two_cosigners_answering_apart() {
    let (receive, change) = (multisig(0), multisig(1));
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 80_000), (spk(&receive, 1), 70_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("multisig", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 0, "bmk psbt: {}", stderr(&o));
    let (a, n) = person.sign(11, &psbt, "a");
    let (b, m) = person.sign(13, &psbt, "a");
    assert_eq!((n, m), (2, 2), "each cosigner signs both inputs");
    let (o, tx) = person.finalize(&plan, &psbt, std::slice::from_ref(&a), "one");
    assert_ne!(code(&o), 0, "one cosigner is not enough: {}", stderr(&o));
    assert!(tx.is_none());
    let (o, tx) = person.finalize(&plan, &psbt, &[a, b], "two");
    assert_eq!(code(&o), 0, "bmk finalize: {}", stderr(&o));
    // The script that pays the fee comes last in the transaction (lot/fix-plan, I4); the
    // destination indexes stay in the plan's order.
    let tx = tx.expect("tx");
    assert!(tx.output.iter().any(|o| o.script_pubkey == spk(&receive, 2)), "to the multisig's next address");
}

/// Fixed (B2): `bmk psbt` (bmk-ops `psbts`) refuses, before writing anything, an input or output key
/// that has no origin and is not a master key (depth > 0), and says to give the wallet's descriptor
/// with its key origin; the window refuses it when the wallet is read. Vectors: unchanged (their
/// keys are master keys, depth 0, whose own fingerprint is the master's).
#[test]
fn breaking_an_account_key_without_its_origin_gives_a_psbt_the_seed_s_signer_signs_or_is_refused_first() {
    let (receive, change) = bip84(false);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("no-origin", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    let said = stderr(&o).to_lowercase();
    if code(&o) != 0 || said.contains("origin") || said.contains("fingerprint") {
        return; // refused or warned before the signer: what the correction does
    }
    let (o, signatures, _) = person.sign_and_finalize(SEED, &plan, &psbt, "a");
    assert_eq!(
        code(&o),
        0,
        "bmk psbt wrote, without a word, a PSBT whose keys name the account key's own fingerprint; the seed's \
         signer found {signatures} key of its own in it and signed nothing; bmk finalize: {}",
        stderr(&o).trim()
    );
}

/// Fixed (B3): `bmk plan` (bmk-ops) refuses a destination whose key origin names a BIP 44, 49, 84 or
/// 86 purpose unless its script type is that purpose's (pkh, sh(wpkh), wpkh, tr), with what to give
/// instead; the window offers no such destination and proposes the script type the wallet's coins
/// are on. Vectors: unchanged (no origin, no purpose).
#[test]
fn breaking_a_destination_of_another_script_type_than_its_account_s_path_is_refused_or_named() {
    let legacy = desc("pkh", SEED, 44, true, 0);
    let same_key_segwit = desc("wpkh", SEED, 44, true, 0);
    let (chain, _) = Chain::funded(&[(spk(&legacy, 0), 60_000), (spk(&legacy, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("purpose", &url, vec![legacy, same_key_segwit.clone()]);
    let (f, r) = person.read_chain("before");
    let (o, _) = person.plan(&f, &r, &same_key_segwit, "2", "a");
    let said = stderr(&o);
    let named = said.contains("44h") || said.contains("44'") || said.to_lowercase().contains("path");
    assert!(
        named,
        "the coins of a BIP 44 account go to P2WPKH addresses on its path (m/44'/...), which no wallet watches \
         and no standard restore of the seed scans (P2WPKH is looked for under m/84'); exit {}: {}",
        code(&o),
        said.trim()
    );
}

#[test]
fn neutral_a_destination_of_its_account_s_own_script_type_is_planned_with_no_warning() {
    let legacy = desc("pkh", SEED, 44, true, 0);
    let segwit = desc("wpkh", SEED, 84, true, 0);
    let (chain, _) = Chain::funded(&[(spk(&legacy, 0), 60_000), (spk(&legacy, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("purpose-own", &url, vec![legacy, segwit.clone()]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &segwit, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    assert!(!stderr(&o).contains("path"), "{}", stderr(&o));
    assert_eq!(outputs_of(&plan), 2);
}

/// The window reads with a gap limit of 20 and cannot change it; each script that moves takes a new
/// address of the destination, past every index the wallet used, and the partial history accepts
/// only an address the server was asked about (the destination's last used index + 1 + 20).
///
/// Fixed (B1): the facts (bmk-sources `derive_wallet`) and the scan read every ranged chain at least
/// up to the wallet's highest used index, plus one, plus one per script holding coins
/// (bmk-scan `derivation_reach`, one rule for both), and the window lets the person raise the gap
/// limit. Vectors: unchanged (their wallets need no more than their gap).
#[test]
fn breaking_a_wallet_with_more_scripts_to_move_than_the_gap_limit_gets_a_plan_from_a_server_s_facts() {
    let (receive, change) = bip84(true);
    let outs: Vec<(ScriptBuf, u64)> = (0..22).map(|i| (spk(&receive, i), 20_000)).collect();
    let (chain, _) = Chain::funded(&outs);
    let (url, _chain) = serve(chain);
    let person = Person::new("many", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, _) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(
        code(&o),
        0,
        "22 addresses holding coins (every one UNDETERMINED from a server, so every one moves), and no plan \
         at the window's gap limit: {}",
        stderr(&o).trim()
    );
}

/// Fixed (B1), the same way.
#[test]
fn breaking_a_wallet_whose_change_is_used_further_than_its_receive_chain_gets_a_plan_to_its_receive_chain() {
    let (receive, change) = bip84(true);
    let outs = vec![
        (spk(&receive, 0), 30_000),
        (spk(&change, 5), 20_000),
        (spk(&change, 15), 20_000),
        (spk(&change, 25), 20_000),
    ];
    let (chain, _) = Chain::funded(&outs);
    let (url, _chain) = serve(chain);
    let person = Person::new("change-further", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, _) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(
        code(&o),
        0,
        "change used up to index 25, receive up to 0: the window's default destination (receive) gets no \
         plan, for four addresses: {}",
        stderr(&o).trim()
    );
}

#[test]
fn inverse_the_same_wallet_read_with_a_gap_limit_of_60_gets_its_plan() {
    let (receive, change) = bip84(true);
    let outs: Vec<(ScriptBuf, u64)> = (0..22).map(|i| (spk(&receive, i), 20_000)).collect();
    let (chain, _) = Chain::funded(&outs);
    let (url, _chain) = serve(chain);
    let mut person = Person::new("many-60", &url, vec![receive.clone(), change]);
    person.gap = 60;
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    assert_eq!(outputs_of(&plan), 22, "one new address per script");
}

#[test]
fn derived_coins_past_twenty_unused_addresses_are_in_the_facts_only_with_a_larger_gap_limit() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 25), 70_000)]);
    let (url, _chain) = serve(chain);
    let mut person = Person::new("past-gap", &url, vec![receive, change]);
    let (f, _) = person.read_chain("20");
    assert_eq!(read(&f)["utxos"].as_array().expect("utxos").len(), 0, "the window's reading does not see them");
    person.gap = 30;
    let (f, _) = person.read_chain("30");
    assert_eq!(read(&f)["utxos"].as_array().expect("utxos").len(), 1);
}

/// The fee bump the kit has: plan again at a higher rate, sign again, send again. The facts read
/// while the first transaction waits ignore the mempool, so the second plan spends the same outputs
/// to the same new addresses; Bitcoin Core relays the replacement (BIP 125, and full RBF since 28).
#[test]
fn passing_a_plan_made_again_at_a_higher_rate_while_the_first_waits_replaces_it() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, shared) = serve(chain);
    let person = Person::new("bump", &url, vec![receive.clone(), change]);
    let (f1, r1) = person.read_chain("before");
    let (o, plan1) = person.plan(&f1, &r1, &receive, "2", "low");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (_, psbt1) = person.psbt(&plan1, &f1, "low");
    let (o, _, tx1) = person.sign_and_finalize(SEED, &plan1, &psbt1, "low");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let tx1 = tx1.expect("tx1");
    {
        // Sent, waiting in the mempool; a block is mined without it.
        let mut c = shared.lock().expect("chain");
        c.mempool.push(tx1.clone());
        c.mine(vec![]);
    }
    let (f2, r2) = person.read_chain("waiting");
    assert_eq!(read(&f1)["utxos"], read(&f2)["utxos"], "the outputs it spends still read as unspent");
    let (o, plan2) = person.plan(&f2, &r2, &receive, "5", "high");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (_, psbt2) = person.psbt(&plan2, &f2, "high");
    let (o, _, tx2) = person.sign_and_finalize(SEED, &plan2, &psbt2, "high");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let tx2 = tx2.expect("tx2");
    let spent = |t: &Transaction| t.input.iter().map(|i| i.previous_output).collect::<BTreeSet<_>>();
    assert_eq!(spent(&tx1), spent(&tx2), "the same outputs");
    let scripts = |t: &Transaction| t.output.iter().map(|o| o.script_pubkey.clone()).collect::<Vec<_>>();
    assert_eq!(scripts(&tx1), scripts(&tx2), "the same new addresses");
    assert!(tx1.input.iter().all(|i| i.sequence.is_rbf()), "the first signals replacement");
    let fee = |p: &Path| read(p)["transactions"][0]["fee_sats"].as_u64().expect("fee");
    assert!(fee(&plan2) >= fee(&plan1) + tx2.vsize() as u64, "{} then {} sats", fee(&plan1), fee(&plan2));
}

/// RED. Correction proposed (bmk-plan's warnings, `bmk plan`, the window's Plan step): when one
/// transaction spends several addresses, say it, as the site's page does: "moving several addresses
/// in one transaction tells the chain they belong together; to keep them apart, one transaction per
/// label". Vectors: the stderr of `bmk plan` is not in them (a `warnings` member in the plan would
/// change the plans of the cases with several scripts).
#[test]
fn breaking_bmk_plan_says_that_one_transaction_links_every_address_it_spends() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("links", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&plan)["transactions"][0]["inputs"].as_array().expect("inputs").len(), 2);
    assert!(
        stderr(&o).to_lowercase().contains("link") || stderr(&o).to_lowercase().contains("together"),
        "RED: two addresses spent in one transaction, which tells the chain they belong together, and nothing \
         said: {}",
        stderr(&o).trim()
    );
}

/// RED (an improvement). Correction proposed: the facts of a server (bmk-sources, `/txs/mempool` of
/// Esplora, `blockchain.scripthash.get_mempool` of Electrum) name the wallet's outputs that a
/// transaction waiting in the mempool spends, and the plan leaves them out, or says that it replaces
/// that transaction, unless the spend is a plan's own (the fee bump above). Vectors: unchanged.
#[test]
fn breaking_an_output_a_payment_waiting_in_the_mempool_spends_is_named_before_the_plan_spends_it_again() {
    let (receive, change) = bip84(true);
    let (chain, f) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, shared) = serve(chain);
    // The person's wallet paid someone from f:0; the payment waits in the mempool.
    shared.lock().expect("chain").mempool.push(pay(&f, 0, &[(outside(), 59_000)]));
    let person = Person::new("mempool", &url, vec![receive.clone(), change]);
    let (facts, r) = person.read_chain("before");
    let (o, _) = person.plan(&facts, &r, &receive, "2", "a");
    let pending = OutPoint { txid: f.compute_txid(), vout: 0 }.to_string();
    let listed = read(&facts)["utxos"].as_array().expect("utxos").iter().any(|u| {
        u["outpoint"].as_str() == Some(pending.as_str())
            || (u["txid"].as_str() == Some(f.compute_txid().to_string().as_str()) && u["vout"] == 0)
    });
    assert!(
        !listed || stderr(&o).to_lowercase().contains("mempool"),
        "RED: {pending}, spent by a payment waiting in the mempool, is planned again without a word: at a higher \
         fee the migration would replace that payment"
    );
}

/// RED (an improvement). Correction proposed: `bmk psbt --facts PATH` takes the previous
/// transactions from the facts the plan was made from, as the window does. Vectors: unchanged.
#[test]
fn breaking_bmk_psbt_takes_the_previous_transactions_from_the_facts() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("psbt-facts", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let out = person.path("psbt");
    let o = run(
        &bmk_bin(),
        &args(&["psbt", "--plan", &s(&plan), "--facts", &s(&f), "--signer", "bitcoin-core", "--out-dir", &s(&out)]),
    );
    assert_eq!(
        code(&o),
        0,
        "RED: the facts hold every previous transaction, yet the command line asks a file of them: {}",
        stderr(&o).trim()
    );
}

/// RED (an improvement). Bitcoin Core relays from 0.1 sat/vB since its version 29.1 (its
/// `minrelaytxfee` default); the kit's rate is a whole number of sat/vB, at least 1. Correction
/// proposed: a decimal rate (bmk-ops `precheck_plan` and the API take sat/kvB or a decimal), at
/// least 0.1. Vectors: unchanged.
#[test]
fn breaking_a_fee_rate_below_1_sat_per_vbyte_is_accepted() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("low-rate", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, _) = person.plan(&f, &r, &receive, "0.5", "a");
    assert_eq!(code(&o), 0, "RED: {}", stderr(&o).trim());
}

// ---- B1 to B3, the fixes (lot fix-journey) --------------------------------------------------------
//
//   PASSING   22 scripts move to new addresses 22 to 43 and the seed signs them all; a BIP 44 wallet
//             moves to its own account's type; with its origin, an account key is written and signed;
//   BREAKING  facts and a scan read with different gap limits are still refused; `bmk psbt` refuses an
//             account key without its origin before writing anything, and says what to give; a
//             destination off its account's path is refused, its path and the type to give named;
//   NEUTRAL   a wallet whose plan fits in its gap is read as far as before; a master key without
//             origin is written and signed as before; a destination with no purpose in its path is
//             planned whatever its type;
//   INVERSE   the scan derives every script the server was asked about, and the change chain too
//             gets its plan; a destination without its origin is refused like an input; a BIP 84
//             account given as pkh is refused, naming wpkh;
//   DERIVED   every chain is read up to the wallet's highest used index plus one per script holding
//             coins, the same twice; with the origin written, the same facts give a plan the seed
//             signs (the origin changes no address).

/// The facts' provenance: wallet scripts asked (neighbours apart).
fn wallet_scripts_asked(facts: &Path) -> u64 {
    let p = &read(facts)["provenance"];
    p["scripts_asked"].as_u64().expect("asked") - p["neighbour_scripts_asked"].as_u64().expect("neighbours")
}

/// The report's scripts, input by input.
fn derived(report: &Path) -> Vec<u64> {
    read(report)["inputs"].as_array().expect("inputs").iter().map(|i| i["scripts"].as_u64().expect("n")).collect()
}

fn output_indexes(plan: &Path) -> Vec<u64> {
    read(plan)["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .flat_map(|t| t["outputs"].as_array().expect("o").iter().map(|o| o["index"].as_u64().expect("index")))
        .collect()
}

/// The plan's destination indexes, smallest first. The script that pays the fee comes last in the
/// transaction (lot/fix-plan, I4), and its destination index stays the one the plan's order gives it:
/// which new addresses are paid does not depend on the order of the outputs.
fn destination_indexes(plan: &Path) -> Vec<u64> {
    let mut indexes = output_indexes(plan);
    indexes.sort_unstable();
    indexes
}

/// 22 addresses of the receive chain holding 20,000 sats each.
fn many() -> (String, String, Chain) {
    let (receive, change) = bip84(true);
    let outs: Vec<(ScriptBuf, u64)> = (0..22).map(|i| (spk(&receive, i), 20_000)).collect();
    let (chain, _) = Chain::funded(&outs);
    (receive, change, chain)
}

/// Receive used at 0, change at 5, 15 and 25.
fn change_further() -> (String, String, Chain) {
    let (receive, change) = bip84(true);
    let outs = vec![
        (spk(&receive, 0), 30_000),
        (spk(&change, 5), 20_000),
        (spk(&change, 15), 20_000),
        (spk(&change, 25), 20_000),
    ];
    let (chain, _) = Chain::funded(&outs);
    (receive, change, chain)
}

impl Person {
    /// `bmk scan` alone, on facts read before: the report.
    fn scan_only(&self, facts: &Path, tag: &str) -> PathBuf {
        let r = self.path(&format!("report-{tag}.json"));
        let gap = self.gap.to_string();
        let o = run(
            &bmk_bin(),
            &self.with_descriptors(args(&[
                "scan",
                "--network",
                "regtest",
                "--facts",
                &s(facts),
                "--gap-limit",
                &gap,
                "--out",
                &s(&r),
            ])),
        );
        assert_eq!(code(&o), 0, "bmk scan: {}", stderr(&o));
        r
    }
}

fn master_xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &master(seed))
}

#[test]
fn passing_twenty_two_scripts_move_to_new_addresses_past_every_used_one_and_the_seed_signs_them_all() {
    let (receive, change, chain) = many();
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-many", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    assert_eq!(destination_indexes(&plan), (22..44).collect::<Vec<u64>>(), "one new address per script, past index 21");
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 0, "bmk psbt: {}", stderr(&o));
    let (o, signatures, tx) = person.sign_and_finalize(SEED, &plan, &psbt, "a");
    assert_eq!(signatures, 22);
    assert_eq!(code(&o), 0, "bmk finalize: {}", stderr(&o));
    let tx = tx.expect("tx");
    assert_eq!((tx.input.len(), tx.output.len()), (22, 22));
    // Each output pays the new address the plan gives it, in the plan's order.
    let planned: Vec<ScriptBuf> =
        output_indexes(&plan).iter().map(|&i| spk(&receive, u32::try_from(i).expect("index"))).collect();
    assert_eq!(tx.output.iter().map(|o| o.script_pubkey.clone()).collect::<Vec<_>>(), planned);
}

#[test]
fn breaking_facts_and_a_scan_read_with_different_gap_limits_are_still_refused() {
    // Two coins: each chain ends at its own gap, which the room for the plan does not reach.
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let mut person = Person::new("fix-gaps-apart", &url, vec![receive.clone(), change]);
    let (f, _) = person.read_chain("20");
    person.gap = 21;
    let r = person.scan_only(&f, "21");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 4, "the facts refused: {}", stderr(&o));
    assert!(stderr(&o).contains("the same gap limit"), "{}", stderr(&o));
    assert!(!plan.exists(), "no plan written");
}

#[test]
fn neutral_a_wallet_whose_plan_fits_in_its_gap_is_read_as_far_as_before() {
    let (receive, change) = bip84(true);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-small", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    // The gap rule alone: receive used up to 1, so 0 to 21; change unused, so 0 to 19.
    assert_eq!(derived(&r), vec![22, 20]);
    assert_eq!(wallet_scripts_asked(&f), 42);
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(destination_indexes(&plan), vec![2, 3]);
}

#[test]
fn inverse_the_scan_derives_every_script_the_server_was_asked_about_and_the_change_chain_too_gets_its_plan() {
    let (receive, change, chain) = change_further();
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-change-dest", &url, vec![receive, change.clone()]);
    let (f, r) = person.read_chain("before");
    assert_eq!(derived(&r).iter().sum::<u64>(), wallet_scripts_asked(&f), "the facts' scripts are the scan's");
    let (o, plan) = person.plan(&f, &r, &change, "2", "a");
    assert_eq!(code(&o), 0, "bmk plan: {}", stderr(&o));
    assert_eq!(destination_indexes(&plan), vec![26, 27, 28, 29]);
}

#[test]
fn derived_every_chain_is_read_up_to_the_highest_used_index_plus_one_per_script_holding_coins() {
    // 22 used, all holding: 21 + 1 + 22 = 44 on each chain (receive's own gap ends at 42).
    let (receive, change, chain) = many();
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-floor-many", &url, vec![receive, change]);
    let (f, r) = person.read_chain("one");
    assert_eq!(derived(&r), vec![44, 44]);
    assert_eq!(wallet_scripts_asked(&f), 88);
    let (g, _) = person.read_chain("two");
    assert_eq!(std::fs::read(&f).expect("f"), std::fs::read(&g).expect("g"), "the same chain read twice");
    // Change used up to 25, four scripts holding coins: 25 + 1 + 4 = 30 for receive; change keeps its
    // own gap, 25 + 1 + 20 = 46.
    let (receive, change, chain) = change_further();
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-floor-change", &url, vec![receive, change]);
    let (_, r) = person.read_chain("one");
    assert_eq!(derived(&r), vec![30, 46]);
}

#[test]
fn breaking_bmk_psbt_refuses_an_account_key_without_its_origin_before_writing_and_says_what_to_give() {
    let (receive, change) = bip84(false);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-no-origin", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 3, "an input refused: {}", stderr(&o));
    let said = stderr(&o);
    for words in
        ["transaction 0, input 0", "without its key origin", "descriptor", "listdescriptors", "scan and plan again"]
    {
        assert!(said.contains(words), "{words}: {said}");
    }
    let (_, x) = account(SEED, 84);
    assert!(!said.contains(&x.to_string()[..20]), "the key is never repeated: {said}");
    assert!(!psbt.exists() && !person.path("psbt-a").exists(), "nothing written");
}

#[test]
fn neutral_a_master_key_without_origin_is_written_and_signed_as_before() {
    let x = master_xpub(SEED);
    let (receive, change) = (format!("wpkh({x}/0/*)"), format!("wpkh({x}/1/*)"));
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000), (spk(&receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-master", &url, vec![receive.clone(), change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 0, "a master key's own fingerprint is the master's: {}", stderr(&o));
    let (o, signatures, _) = person.sign_and_finalize(SEED, &plan, &psbt, "a");
    assert_eq!((signatures, code(&o)), (2, 0), "{}", stderr(&o));
}

#[test]
fn inverse_a_destination_without_its_origin_is_refused_like_an_input() {
    let (receive, change) = bip84(true);
    let destination = desc("wpkh", 8, 84, false, 0);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-dest-no-origin", &url, vec![receive, change, destination.clone()]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &destination, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, _) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("the destination: its extended public key is given without its key origin"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn derived_with_the_origin_written_the_same_facts_give_a_plan_the_seed_signs() {
    let (bare_receive, bare_change) = bip84(false);
    let (chain, _) = Chain::funded(&[(spk(&bare_receive, 0), 60_000), (spk(&bare_receive, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let bare = Person::new("fix-origin-later-a", &url, vec![bare_receive, bare_change]);
    let (f, _) = bare.read_chain("before");
    // The same keys with their origin: the same addresses, so the same facts serve.
    let (receive, change) = bip84(true);
    let person = Person::new("fix-origin-later-b", &url, vec![receive.clone(), change]);
    let r = person.scan_only(&f, "again");
    let (o, plan) = person.plan(&f, &r, &receive, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, signatures, _) = person.sign_and_finalize(SEED, &plan, &psbt, "a");
    assert_eq!((signatures, code(&o)), (2, 0), "{}", stderr(&o));
}

#[test]
fn passing_a_bip44_wallet_moves_to_its_own_account_s_type_and_the_seed_signs() {
    let (legacy, legacy_change) = (desc("pkh", SEED, 44, true, 0), desc("pkh", SEED, 44, true, 1));
    let (chain, _) = Chain::funded(&[(spk(&legacy, 0), 60_000), (spk(&legacy, 1), 50_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-bip44", &url, vec![legacy.clone(), legacy_change]);
    let (f, r) = person.read_chain("before");
    let (o, plan) = person.plan(&f, &r, &legacy, "2", "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, psbt) = person.psbt(&plan, &f, "a");
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let (o, signatures, tx) = person.sign_and_finalize(SEED, &plan, &psbt, "a");
    assert_eq!((signatures, code(&o)), (2, 0), "{}", stderr(&o));
    // The script that pays the fee comes last in the transaction (lot/fix-plan, I4).
    let tx = tx.expect("tx");
    assert!(tx.output.iter().any(|o| o.script_pubkey == spk(&legacy, 2)), "a P2PKH address of the same account");
}

#[test]
fn breaking_a_destination_off_its_path_is_refused_naming_the_path_and_the_type_to_give() {
    let legacy = desc("pkh", SEED, 44, true, 0);
    let wrong = desc("wpkh", SEED, 44, true, 0);
    let nested_wrong = format!("{})", desc("sh(wpkh", SEED, 84, true, 0));
    let (chain, _) = Chain::funded(&[(spk(&legacy, 0), 60_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-off-path", &url, vec![legacy, wrong.clone(), nested_wrong.clone()]);
    let (f, r) = person.read_chain("before");
    for (destination, path, kind, tag) in
        [(&wrong, "m/44h/1h/0h", "pkh(...)", "w"), (&nested_wrong, "m/84h/1h/0h", "wpkh(...)", "n")]
    {
        let (o, plan) = person.plan(&f, &r, destination, "2", tag);
        assert_eq!(code(&o), 3, "{}", stderr(&o));
        assert!(stderr(&o).contains(path) && stderr(&o).contains(kind), "{}", stderr(&o));
        assert!(!plan.exists(), "no plan written");
    }
}

#[test]
fn neutral_a_destination_with_no_purpose_in_its_path_is_planned_whatever_its_type() {
    let x = master_xpub(SEED);
    let (legacy, segwit) = (format!("pkh({x}/0/*)"), format!("wpkh({x}/0/*)"));
    let (chain, _) = Chain::funded(&[(spk(&legacy, 0), 60_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-no-purpose", &url, vec![legacy, segwit.clone()]);
    let (f, r) = person.read_chain("before");
    let (o, _) = person.plan(&f, &r, &segwit, "2", "a");
    assert_eq!(code(&o), 0, "a master key's path m/0 names no purpose: {}", stderr(&o));
}

#[test]
fn inverse_a_bip84_account_given_as_pkh_is_refused_naming_wpkh() {
    let (receive, change) = bip84(true);
    let wrong = desc("pkh", SEED, 84, true, 0);
    let (chain, _) = Chain::funded(&[(spk(&receive, 0), 60_000)]);
    let (url, _chain) = serve(chain);
    let person = Person::new("fix-84-as-pkh", &url, vec![receive, change, wrong.clone()]);
    let (f, r) = person.read_chain("before");
    let (o, _) = person.plan(&f, &r, &wrong, "2", "a");
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("gives pkh addresses on the account path m/84h/1h/0h, whose script type is wpkh"),
        "{}",
        stderr(&o)
    );
}

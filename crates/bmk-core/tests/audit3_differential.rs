//! Audit 3, scope "classification": a differential bench between bmk-core and the reference
//! implementation of BIP 362, beyond the 145 vectors, on generated cases.
//!
//! 6000 classifications (an output script, and evidence that is or is not about it: published keys
//! in every encoding and broken ones, revealed scripts, revealed leaves with their paths, a spend
//! count, complete or partial history, BIP 360 active or not) and 2000 transactions (inputs that
//! spend every output type the right way and the wrong way, with what they publish and targets to
//! classify under that evidence alone). The cases are made here by a fixed generator; the
//! reference's answers are committed in `audit3_differential/expected.json` and asked again from
//! the reference itself when `KIT_REFERENCE_DIR` names its checkout (`python3 -I -B`, nothing
//! installed: `audit3_differential/reference.py`).
//!
//!   AUDIT3_WRITE_EXPECTED=1 KIT_REFERENCE_DIR=... cargo test -p bmk-core --test audit3_differential
//!
//! writes the committed answers again from the reference.

use bmk_core::keys::KeyForms;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, BlockHash, Network, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bmk_core::extract::extract;
use bmk_core::hashes::{hash160, sha256};
use bmk_core::leaf::RevealedLeaf;
use bmk_core::{classify, recognize, ChainTip, EvidenceIndex, History, SpendCount};
use serde_json::{json, Value};

const CLASSIFICATIONS: usize = 6000;
const TRANSACTIONS: usize = 2000;
/// The reference implementation's commit the committed answers were asked from.
const REFERENCE_COMMIT: &str = "148e96180470a113fe326ba62279c3f39c648874";

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn a32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.bytes(32));
        out
    }
    fn a20(&mut self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out.copy_from_slice(&self.bytes(20));
        out
    }
}

fn pool() -> Vec<PublicKey> {
    let secp = Secp256k1::new();
    (1u8..=6).map(|n| PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[n; 32]).expect("key"))).collect()
}

fn xonly(k: &PublicKey) -> [u8; 32] {
    let mut x = [0u8; 32];
    x.copy_from_slice(&k.serialize()[1..]);
    x
}

/// The six SEC encodings of the two points that share the key's x-coordinate.
fn sec_forms(k: &PublicKey) -> Vec<Vec<u8>> {
    let secp = Secp256k1::new();
    let mut out = Vec::new();
    for key in [*k, k.negate(&secp)] {
        let full = key.serialize_uncompressed();
        let mut hybrid = full;
        hybrid[0] = 6 + (full[64] & 1);
        out.extend([key.serialize().to_vec(), full.to_vec(), hybrid.to_vec()]);
    }
    out
}

/// A key encoding that is wrong in one way, or small values no one checked.
fn broken(rng: &mut Rng, k: &PublicKey) -> Vec<u8> {
    let full = k.serialize_uncompressed();
    match rng.below(10) {
        0 => [&[0x05][..], &xonly(k)].concat(),
        1 => {
            let mut v = full.to_vec();
            v[64] ^= 1;
            v
        }
        2 => {
            let mut v = full.to_vec();
            v[0] = 7 - (full[64] & 1);
            v
        }
        3 => [&[0x02][..], &[0xff; 32]].concat(),
        4 => {
            let mut v = vec![0x02 + rng.below(2) as u8];
            v.extend([0u8; 31]);
            v.push(rng.below(10) as u8);
            v
        }
        5 => {
            let mut v = full.to_vec();
            v[33..].copy_from_slice(&[0x11; 32]);
            v
        }
        6 => vec![0xff; 32],
        7 => {
            let mut v = vec![0u8; 31];
            v.push(rng.below(10) as u8);
            v
        }
        8 => rng.bytes(34),
        _ => [&[0x04][..], &xonly(k)].concat(),
    }
}

fn push(data: &[u8]) -> Vec<u8> {
    let mut v = match data.len() {
        n if n <= 75 => vec![n as u8],
        n if n <= 255 => vec![0x4c, n as u8],
        n => [&[0x4d][..], &(n as u16).to_le_bytes()].concat(),
    };
    v.extend(data);
    v
}

/// A push that is not always the shortest one.
fn push_odd(rng: &mut Rng, data: &[u8]) -> Vec<u8> {
    let mut v = match rng.below(6) {
        0 if data.len() <= 255 => vec![0x4c, data.len() as u8],
        1 => [&[0x4d][..], &(data.len() as u16).to_le_bytes()].concat(),
        2 => [&[0x4e][..], &(data.len() as u32).to_le_bytes()].concat(),
        _ => return push(data),
    };
    v.extend(data);
    v
}

fn small(n: u8) -> u8 {
    if n == 0 {
        0
    } else {
        0x50 + n
    }
}

fn p2pk(key: &[u8]) -> Vec<u8> {
    [push(key), vec![0xac]].concat()
}

fn multisig(m: u8, keys: &[Vec<u8>], n: u8) -> Vec<u8> {
    let mut v = vec![small(m)];
    for k in keys {
        v.extend(push(k));
    }
    v.extend([small(n), 0xae]);
    v
}

fn p2pkh(h: &[u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], h, &[0x88, 0xac]].concat()
}

fn p2sh(h: &[u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], h, &[0x87]].concat()
}

fn program(version: u8, bytes: &[u8]) -> Vec<u8> {
    [&[small(version), bytes.len() as u8][..], bytes].concat()
}

fn wrapped_key(key_hash: &[u8; 20]) -> Vec<u8> {
    p2sh(&hash160(&program(0, key_hash)))
}

fn wrapped_script(script: &[u8]) -> Vec<u8> {
    p2sh(&hash160(&program(0, &sha256(script))))
}

struct ClassifyCase {
    script: Vec<u8>,
    keys: Vec<Vec<u8>>,
    scripts: Vec<Vec<u8>>,
    leaves: Vec<RevealedLeaf>,
    count: Option<u64>,
    complete: bool,
    active: bool,
}

fn leaf_json(l: &RevealedLeaf) -> Value {
    json!({ "version": l.version(), "script": l.script().to_lower_hex_string(),
            "path": l.path().iter().map(|h| h.to_lower_hex_string()).collect::<Vec<_>>() })
}

impl ClassifyCase {
    fn json(&self) -> Value {
        json!({
            "script": self.script.to_lower_hex_string(),
            "keys": self.keys.iter().map(|k| k.to_lower_hex_string()).collect::<Vec<_>>(),
            "scripts": self.scripts.iter().map(|k| k.to_lower_hex_string()).collect::<Vec<_>>(),
            "leaves": self.leaves.iter().map(leaf_json).collect::<Vec<_>>(),
            "count": self.count, "complete": self.complete, "active": self.active,
        })
    }

    fn kit(&self) -> String {
        let mut index = index(self.complete, self.active);
        for k in &self.keys {
            index.publish_key(k, KeyForms::SecOrXOnly, None);
        }
        for s in &self.scripts {
            index.reveal_script(s, None);
        }
        for l in &self.leaves {
            index.reveal_leaf(l, None);
        }
        let script = ScriptBuf::from_bytes(self.script.clone());
        if let Some(count) = self.count {
            index.set_spend_count(script.clone(), SpendCount { count, first_spend: None });
        }
        let got = classify(&script, &index);
        format!("{} {}", got.level.as_str(), u8::from(got.p2mr_pre_activation))
    }
}

fn index(complete: bool, active: bool) -> EvidenceIndex {
    let tip = ChainTip { height: 0, hash: BlockHash::all_zeros() };
    EvidenceIndex::new(Network::Bitcoin, tip, if complete { History::Complete } else { History::Partial }, active)
}

fn mutate(rng: &mut Rng, mut script: Vec<u8>) -> Vec<u8> {
    if script.is_empty() {
        return vec![rng.next() as u8];
    }
    let at = rng.below(script.len());
    match rng.below(5) {
        0 => script[at] ^= 1 << rng.below(8),
        1 => {
            script.pop();
        }
        2 => script.push(rng.next() as u8),
        3 => script.insert(at, rng.next() as u8),
        _ => script[0] = rng.next() as u8,
    }
    script
}

fn classify_case(rng: &mut Rng, pool: &[PublicKey]) -> ClassifyCase {
    // What the chain could show in this case.
    let mut ids = Vec::new();
    let mut keys = Vec::new();
    let mut scripts = Vec::new();
    let mut leaves = Vec::new();
    for _ in 0..1 + rng.below(3) {
        let id = rng.below(pool.len());
        ids.push(id);
        let mut forms = sec_forms(&pool[id]);
        forms.push(xonly(&pool[id]).to_vec());
        keys.push(if rng.chance(20) { broken(rng, &pool[id]) } else { forms[rng.below(forms.len())].clone() });
    }
    for _ in 0..rng.below(3) {
        let id = rng.below(pool.len());
        ids.push(id);
        let forms = sec_forms(&pool[id]);
        let key = forms[rng.below(6)].clone();
        scripts.push(match rng.below(9) {
            0 => multisig(1, &[key, forms[1].clone()], 2),
            1 => program(0, &hash160(&key)),
            2 => program(0, &sha256(&p2pk(&key))),
            3 => key,
            4 => p2pk(&key),
            5 => vec![1 + rng.below(16) as u8],
            6 => vec![0x81],
            7 => {
                let n = rng.below(40);
                rng.bytes(n)
            }
            _ => [push(&key), push(&rng.bytes(5)), vec![0x4c]].concat(),
        });
    }
    for _ in 0..rng.below(3) {
        let id = rng.below(pool.len());
        ids.push(id);
        let x = xonly(&pool[id]);
        let script = match rng.below(5) {
            0 => [push(&x), vec![0xac]].concat(),
            1 => p2pk(&pool[id].serialize()),
            2 => {
                let n = rng.below(30);
                rng.bytes(n)
            }
            3 => [push(&x), vec![0xac], push(&xonly(&pool[(id + 1) % pool.len()])), vec![0xba]].concat(),
            _ => x.to_vec(),
        };
        let version = [0xc0u8, 0xc2, 0x00, 0xfe, 0x50][rng.below(5)];
        let path = (0..rng.below(4)).map(|_| rng.a32()).collect();
        leaves.push(RevealedLeaf::new(version, script, path).expect("leaf"));
    }
    // The output classified: most often one that commits to something above.
    let id = if rng.chance(80) { ids[rng.below(ids.len())] } else { rng.below(pool.len()) };
    let forms = sec_forms(&pool[id]);
    let key = forms[rng.below(6)].clone();
    let inner =
        if !scripts.is_empty() && rng.chance(70) { scripts[rng.below(scripts.len())].clone() } else { p2pk(&key) };
    let script = match rng.below(13) {
        0 => p2pk(&if rng.chance(30) { broken(rng, &pool[id]) } else { key }),
        1 => {
            let n = rng.below(4);
            let listed: Vec<Vec<u8>> = (0..n)
                .map(|i| if rng.chance(35) { broken(rng, &pool[id]) } else { forms[(i + rng.below(6)) % 6].clone() })
                .collect();
            let said = if rng.chance(12) { n + 1 } else { n };
            multisig(rng.below(n + 2) as u8, &listed, said as u8)
        }
        2 => p2pkh(&hash160(&key)),
        3 => program(0, &hash160(&key)),
        4 => match rng.below(3) {
            0 => p2sh(&hash160(&inner)),
            1 => wrapped_script(&inner),
            _ => wrapped_key(&hash160(&key)),
        },
        5 => program(0, &sha256(&inner)),
        6 => {
            program(1, &if rng.chance(25) { broken(rng, &pool[id])[..32].to_vec() } else { xonly(&pool[id]).to_vec() })
        }
        7 | 8 => {
            let root = if !leaves.is_empty() && rng.chance(80) {
                let nodes = leaves[rng.below(leaves.len())].node_hashes();
                nodes[rng.below(nodes.len())]
            } else {
                rng.a32()
            };
            program(2, &root)
        }
        9 => {
            let (version, len) = (rng.below(17) as u8, 2 + rng.below(39));
            program(version, &rng.bytes(len))
        }
        10 => vec![0x51, 0x02, 0x4e, 0x73],
        11 => [vec![0x6a], push(&key)].concat(),
        _ => {
            let n = rng.below(46);
            rng.bytes(n)
        }
    };
    let script = if rng.chance(12) { mutate(rng, script) } else { script };
    ClassifyCase {
        script,
        keys: keys.into_iter().filter(|_| rng.chance(60)).collect(),
        scripts: scripts.into_iter().filter(|_| rng.chance(60)).collect(),
        leaves: leaves.into_iter().filter(|_| rng.chance(60)).collect(),
        count: [None, Some(0), Some(1), Some(3)][rng.below(4)],
        complete: rng.chance(60),
        active: rng.chance(50),
    }
}

struct TxCase {
    tx: Transaction,
    prevouts: Vec<Option<ScriptBuf>>,
    targets: Vec<Vec<u8>>,
    complete: bool,
    active: bool,
}

impl TxCase {
    fn json(&self) -> Value {
        json!({
            "tx": serialize(&self.tx).to_lower_hex_string(),
            "prevouts": self.prevouts.iter().map(|p| p.as_ref().map(|s| s.as_bytes().to_lower_hex_string())).collect::<Vec<_>>(),
            "targets": self.targets.iter().map(|t| t.to_lower_hex_string()).collect::<Vec<_>>(),
            "complete": self.complete, "active": self.active,
        })
    }

    fn kit(&self) -> String {
        let refs: Vec<Option<&Script>> = self.prevouts.iter().map(|p| p.as_deref()).collect();
        let Ok(e) = extract(&self.tx, &refs) else {
            return "error".to_string();
        };
        let keys = e.all_published_keys().iter().map(|k| k.to_lower_hex_string()).collect::<Vec<_>>().join(",");
        let scripts = e.revealed_scripts.iter().map(|s| s.to_lower_hex_string()).collect::<Vec<_>>().join(",");
        let leaves = e
            .revealed_leaves
            .iter()
            .map(|l| {
                let path: String = l.path().iter().map(|h| h.to_lower_hex_string()).collect();
                format!("{}:{}:{path}", l.version(), l.script().to_lower_hex_string())
            })
            .collect::<Vec<_>>()
            .join("|");
        // The levels through the index, as a facts document's transactions are read.
        let mut index = index(self.complete, self.active);
        index.add_transaction(&self.tx, &refs, None).expect("extracted above");
        let targets = self
            .targets
            .iter()
            .map(|t| classify(Script::from_bytes(t), &index).level.as_str())
            .collect::<Vec<_>>()
            .join(",");
        format!("keys={keys};scripts={scripts};leaves={leaves};targets={targets}")
    }
}

fn tx_case(rng: &mut Rng, pool: &[PublicKey]) -> TxCase {
    let mut input = Vec::new();
    let mut prevouts = Vec::new();
    let mut targets = Vec::new();
    for _ in 0..1 + rng.below(3) {
        let id = rng.below(pool.len());
        let forms = sec_forms(&pool[id]);
        let key = if rng.chance(12) { broken(rng, &pool[id]) } else { forms[rng.below(6)].clone() };
        let x = xonly(&pool[id]);
        let sig = [vec![0x30], rng.bytes(70)].concat();
        let mut script_sig = Vec::new();
        let mut witness: Vec<Vec<u8>> = Vec::new();
        let mut outpoint = OutPoint { txid: Txid::from_byte_array(rng.a32()), vout: rng.below(4) as u32 };
        let kind = rng.below(12);
        let prevout = match kind {
            0 => {
                script_sig = [push(&sig), push_odd(rng, &key)].concat();
                targets.extend([
                    program(0, &hash160(&forms[0])),
                    wrapped_key(&hash160(&forms[3])),
                    p2pkh(&hash160(&forms[rng.below(6)])),
                ]);
                Some(p2pkh(&hash160(&key)))
            }
            1 => {
                script_sig = push(&sig);
                targets.push(p2pkh(&hash160(&forms[0])));
                Some(p2pk(&key))
            }
            2 => {
                let redeem = multisig(1, &[key.clone(), forms[2].clone()], 2);
                script_sig = [vec![0x00], push(&sig), push_odd(rng, &redeem)].concat();
                if rng.chance(10) {
                    script_sig.extend([0x4c, 0x30, 0x01]);
                }
                targets.extend([
                    p2sh(&hash160(&redeem)),
                    program(0, &sha256(&redeem)),
                    wrapped_script(&redeem),
                    p2pkh(&hash160(&forms[4])),
                ]);
                Some(p2sh(&if rng.chance(15) { rng.a20() } else { hash160(&redeem) }))
            }
            3 => {
                let (opcode, item) = if rng.chance(20) {
                    (0x4f, vec![0x81])
                } else {
                    let n = 1 + rng.below(16) as u8;
                    (0x50 + n, vec![n])
                };
                script_sig = vec![opcode];
                targets.extend([p2sh(&hash160(&item)), program(0, &sha256(&item)), wrapped_script(&item)]);
                Some(p2sh(&hash160(&item)))
            }
            4 => {
                let redeem = program(0, &hash160(&key));
                script_sig = push(&redeem);
                witness = vec![sig.clone(), key.clone()];
                targets.extend([p2sh(&hash160(&redeem)), program(0, &hash160(&forms[0])), p2pkh(&hash160(&forms[5]))]);
                Some(p2sh(&hash160(&redeem)))
            }
            5 => {
                let ws = if rng.chance(50) { multisig(2, &[key.clone(), forms[1].clone()], 2) } else { p2pk(&key) };
                let redeem = program(0, &sha256(&ws));
                script_sig = push(&redeem);
                witness = vec![vec![], sig.clone(), if rng.chance(15) { rng.bytes(20) } else { ws.clone() }];
                targets.extend([
                    program(0, &sha256(&ws)),
                    p2sh(&hash160(&ws)),
                    wrapped_script(&ws),
                    p2pkh(&hash160(&forms[2])),
                ]);
                Some(p2sh(&hash160(&redeem)))
            }
            6 => {
                witness = vec![sig.clone(), key.clone()];
                targets.extend([p2pkh(&hash160(&forms[2])), wrapped_key(&hash160(&forms[0]))]);
                Some(program(0, &hash160(&key)))
            }
            7 => {
                let ws = multisig(1, std::slice::from_ref(&key), 1);
                witness = vec![vec![], sig.clone(), ws.clone()];
                targets.extend([
                    program(0, &sha256(&ws)),
                    p2sh(&hash160(&ws)),
                    wrapped_script(&ws),
                    program(0, &hash160(&forms[0])),
                ]);
                Some(program(0, &if rng.chance(15) { rng.a32() } else { sha256(&ws) }))
            }
            8 | 9 => {
                let taproot = kind == 8;
                let other = xonly(&pool[(id + 1) % pool.len()]);
                let leaf_script = match rng.below(4) {
                    0 => [push(&x), vec![0xac]].concat(),
                    1 => p2pk(&forms[0]),
                    2 => {
                        let n = rng.below(34);
                        rng.bytes(n)
                    }
                    _ => [push(&x), vec![0xac], push(&other), vec![0xba]].concat(),
                };
                let internal = xonly(&pool[(id + 2) % pool.len()]);
                let mut control = vec![[0xc0u8, 0xc1, 0xc2, 0x50, 0x51, 0x00, 0x01][rng.below(7)]];
                if taproot {
                    control.extend(if rng.chance(12) { [0xff; 32] } else { internal });
                }
                let depth = match rng.below(12) {
                    0 => 129,
                    n => n % 4,
                };
                let path: Vec<[u8; 32]> = (0..depth).map(|_| rng.a32()).collect();
                for h in &path {
                    control.extend(h);
                }
                if rng.chance(8) {
                    control.push(0);
                }
                if rng.chance(5) {
                    control.truncate(rng.below(3));
                }
                let mut stack: Vec<Vec<u8>> = (0..rng.below(3))
                    .map(|_| match rng.below(3) {
                        0 => sig.clone(),
                        1 => xonly(&pool[rng.below(pool.len())]).to_vec(),
                        _ => rng.bytes(32),
                    })
                    .collect();
                match rng.below(8) {
                    0 => stack = vec![rng.bytes(64)],
                    1 => stack = Vec::new(),
                    _ => stack.extend([leaf_script.clone(), control]),
                }
                if rng.chance(20) {
                    let n = rng.below(5);
                    stack.push([vec![0x50], rng.bytes(n)].concat());
                }
                witness = stack;
                if depth <= 128 {
                    let version = [0xc0u8, 0xc2, 0x50, 0x00][rng.below(4)];
                    let nodes = RevealedLeaf::new(version, leaf_script, path).expect("leaf").node_hashes();
                    targets.extend([program(2, &nodes[rng.below(nodes.len())]), program(2, &nodes[nodes.len() - 1])]);
                }
                targets.extend([
                    p2pkh(&hash160(&forms[0])),
                    program(0, &hash160(&[&[0x02][..], &internal].concat())),
                    program(0, &hash160(&[&[0x03][..], &other].concat())),
                ]);
                Some(program(if taproot { 1 } else { 2 }, &rng.a32()))
            }
            10 => {
                outpoint = OutPoint::null();
                script_sig = [push(&[0x03, 0x01, 0x02]), push(&key)].concat();
                if rng.chance(50) {
                    witness = vec![vec![0u8; 32]];
                }
                targets.push(p2pkh(&hash160(&forms[0])));
                None
            }
            _ => {
                witness = vec![key.clone(), rng.bytes(32), x.to_vec(), forms[1].clone()];
                script_sig = [push(&forms[2]), vec![0x51], push(&rng.bytes(33))].concat();
                targets.extend([p2pkh(&hash160(&forms[0])), program(0, &hash160(&[&[0x02][..], &x].concat()))]);
                let n = 1 + rng.below(30);
                Some(rng.bytes(n))
            }
        };
        input.push(TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::from_bytes(script_sig),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&witness),
        });
        prevouts.push(prevout.map(ScriptBuf::from_bytes));
    }
    let mut output = Vec::new();
    for _ in 0..1 + rng.below(2) {
        let id = rng.below(pool.len());
        let forms = sec_forms(&pool[id]);
        let script = match rng.below(8) {
            0 => p2pk(&forms[rng.below(6)]),
            1 => multisig(1, &[forms[0].clone(), broken(rng, &pool[id])], 2),
            2 => program(1, &xonly(&pool[id])),
            3 => program(1, &[0xff; 32]),
            4 => [vec![0x6a], push(&forms[0])].concat(),
            5 => program(0, &hash160(&forms[0])),
            6 => [push(&forms[1]), push(&rng.bytes(7)), vec![0x75, 0x4c]].concat(),
            _ => {
                let n = rng.below(40);
                rng.bytes(n)
            }
        };
        if rng.chance(50) {
            targets.push(p2pkh(&hash160(&forms[3])));
        }
        output.push(TxOut { value: Amount::from_sat(1000), script_pubkey: ScriptBuf::from_bytes(script) });
    }
    let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input, output };
    TxCase { tx, prevouts, targets, complete: rng.chance(60), active: rng.chance(50) }
}

struct Bench {
    classify: Vec<ClassifyCase>,
    extract: Vec<TxCase>,
    /// The reference's answers, asked now: none when `KIT_REFERENCE_DIR` is not set.
    live: Option<(Vec<String>, Vec<String>)>,
}

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/audit3_differential").join(name)
}

fn ask_reference(cases: &Value) -> Option<(Vec<String>, Vec<String>)> {
    let dir = std::env::var("KIT_REFERENCE_DIR").ok().filter(|d| !d.is_empty())?;
    let head = Command::new("git").args(["-C", &dir, "rev-parse", "HEAD"]).output().expect("git");
    assert_eq!(
        String::from_utf8_lossy(&head.stdout).trim(),
        REFERENCE_COMMIT,
        "the reference checkout is at another commit"
    );
    let mut child = Command::new("python3")
        .args(["-I", "-B"])
        .arg(data("reference.py"))
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    child.stdin.take().expect("stdin").write_all(cases.to_string().as_bytes()).expect("cases");
    let out = child.wait_with_output().expect("reference");
    assert!(out.status.success(), "the reference driver failed");
    let answers: Value = serde_json::from_slice(&out.stdout).expect("answers");
    let list = |k: &str| -> Vec<String> {
        answers[k].as_array().expect("list").iter().map(|a| a.as_str().expect("text").to_string()).collect()
    };
    Some((list("classify"), list("extract")))
}

fn bench() -> &'static Bench {
    static BENCH: OnceLock<Bench> = OnceLock::new();
    BENCH.get_or_init(|| {
        let pool = pool();
        let mut rng = Rng(0x00a3_d1ff_c1a5_51f1);
        let classify: Vec<ClassifyCase> = (0..CLASSIFICATIONS).map(|_| classify_case(&mut rng, &pool)).collect();
        let extract: Vec<TxCase> = (0..TRANSACTIONS).map(|_| tx_case(&mut rng, &pool)).collect();
        let cases = json!({
            "classify": classify.iter().map(ClassifyCase::json).collect::<Vec<_>>(),
            "extract": extract.iter().map(TxCase::json).collect::<Vec<_>>(),
        });
        let live = ask_reference(&cases);
        if std::env::var("AUDIT3_WRITE_EXPECTED").is_ok() {
            let (c, e) = live.as_ref().expect("KIT_REFERENCE_DIR is needed to write the answers");
            let written = json!({
                "reference_commit": REFERENCE_COMMIT,
                "classify": c.iter().map(|a| short(a)).collect::<String>(),
                "extract": e.iter().map(|a| digest(a)).collect::<Vec<_>>(),
            });
            std::fs::write(data("expected.json"), format!("{written}\n")).expect("expected.json");
        }
        Bench { classify, extract, live }
    })
}

/// A classification answer in two characters: the level's letter and the flag.
fn short(answer: &str) -> String {
    let letter = match answer.split(' ').next() {
        Some("EXPOSED_AT_REST") => 'A',
        Some("EXPOSED_ON_SPEND") => 'S',
        Some("UNDETERMINED") => 'U',
        Some("NOT_EXPOSED") => 'N',
        _ => '?',
    };
    format!("{letter}{}", if answer.ends_with('1') { '1' } else { '0' })
}

/// An extraction answer in sixteen hexadecimal digits.
fn digest(answer: &str) -> String {
    sha256(answer.as_bytes())[..8].to_lower_hex_string()
}

fn expected() -> Value {
    let text = std::fs::read_to_string(data("expected.json")).expect("expected.json");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(v["reference_commit"], REFERENCE_COMMIT);
    v
}

#[test]
fn passing_the_kit_gives_the_reference_implementations_level_to_six_thousand_generated_outputs() {
    let b = bench();
    let expected = expected();
    let committed: Vec<String> = expected["classify"]
        .as_str()
        .expect("text")
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    assert_eq!(committed.len(), CLASSIFICATIONS);
    let mut differences = Vec::new();
    for (i, case) in b.classify.iter().enumerate() {
        let kit = case.kit();
        let reference = b.live.as_ref().map(|(c, _)| c[i].clone());
        if short(&kit) != committed[i] || reference.as_ref().is_some_and(|r| *r != kit) {
            differences.push(format!(
                "case {i}: kit {kit}, reference {} (committed {}): {}",
                reference.unwrap_or_default(),
                committed[i],
                case.json()
            ));
        }
    }
    assert!(
        differences.is_empty(),
        "{} difference(s), the first:\n{}",
        differences.len(),
        differences[..differences.len().min(3)].join("\n")
    );
}

#[test]
fn passing_the_kit_reads_from_two_thousand_generated_transactions_what_the_reference_reads() {
    let b = bench();
    let expected = expected();
    let committed = expected["extract"].as_array().expect("list");
    assert_eq!(committed.len(), TRANSACTIONS);
    let mut differences = Vec::new();
    for (i, case) in b.extract.iter().enumerate() {
        let kit = case.kit();
        let reference = b.live.as_ref().map(|(_, e)| e[i].clone());
        if committed[i] != digest(&kit).as_str() || reference.as_ref().is_some_and(|r| *r != kit) {
            differences.push(format!(
                "case {i}:\n kit       {kit}\n reference {}\n {}",
                reference.unwrap_or_default(),
                case.json()
            ));
        }
    }
    assert!(
        differences.is_empty(),
        "{} difference(s), the first:\n{}",
        differences.len(),
        differences[..differences.len().min(2)].join("\n")
    );
}

#[test]
fn inverse_the_committed_answers_are_the_ones_the_reference_gives_when_asked_now() {
    let b = bench();
    let Some((classified, extracted)) = &b.live else {
        eprintln!("KIT_REFERENCE_DIR is not set: the committed answers were not asked again from the reference");
        return;
    };
    let expected = expected();
    assert_eq!(expected["classify"].as_str().expect("text"), classified.iter().map(|a| short(a)).collect::<String>());
    let digests: Vec<Value> = extracted.iter().map(|a| Value::String(digest(a))).collect();
    assert_eq!(expected["extract"].as_array().expect("list"), &digests);
}

#[test]
fn derived_the_generated_cases_reach_every_level_every_output_type_and_every_kind_of_evidence() {
    let b = bench();
    let mut by_type_and_level: BTreeMap<(&'static str, String), usize> = BTreeMap::new();
    let mut flagged = 0;
    for case in &b.classify {
        let answer = case.kit();
        flagged += usize::from(answer.ends_with('1'));
        *by_type_and_level.entry((recognize(&case.script).name(), short(&answer)[..1].to_string())).or_default() += 1;
    }
    let count = |t: &str, l: &str| by_type_and_level.get(&(t, l.to_string())).copied().unwrap_or(0);
    // Hash-committed types reach the three levels; structural types reach two.
    for t in ["p2pkh", "p2wpkh", "p2sh", "p2wsh", "p2mr"] {
        for l in ["A", "S", "U"] {
            assert!(count(t, l) >= 20, "{t} {l}: {} case(s)", count(t, l));
        }
    }
    for t in ["p2pk", "p2ms", "p2tr"] {
        for l in ["A", "U"] {
            assert!(count(t, l) >= 20, "{t} {l}: {} case(s)", count(t, l));
        }
        assert_eq!(count(t, "S"), 0, "{t}");
    }
    for t in ["witness_unknown", "nonstandard"] {
        assert!(count(t, "U") >= 100, "{t}");
        assert_eq!(count(t, "A") + count(t, "S"), 0, "{t}");
    }
    assert!(by_type_and_level.keys().all(|(_, l)| l != "N"), "NOT_EXPOSED is never assigned");
    assert!(flagged >= 100, "{flagged} P2MR outputs before activation");
    // The transactions: most publish a key, many reveal a script or a leaf, and their targets
    // reach the three levels.
    let answers: Vec<String> = b.extract.iter().map(TxCase::kit).collect();
    assert!(answers.iter().all(|a| a != "error"));
    let with = |part: &str| answers.iter().filter(|a| !a.contains(part)).count();
    assert!(
        with("keys=;") >= 1500 && with(";scripts=;") >= 300 && with(";leaves=;") >= 200,
        "{} {} {}",
        with("keys=;"),
        with(";scripts=;"),
        with(";leaves=;")
    );
    for level in ["EXPOSED_AT_REST", "EXPOSED_ON_SPEND", "UNDETERMINED"] {
        assert!(
            answers.iter().filter(|a| a.rsplit('=').next().is_some_and(|t| t.contains(level))).count() >= 300,
            "{level}"
        );
    }
}

//! Audit 3 (funds): where the coins go, from the facts to the plan (`bmk_ops::migrate`), with the
//! kit's own scan in between: the new address a plan takes, what a plan made twice does, the tip a
//! server states, the outputs a plan keeps, and the check after.
//!
//! The facts are synthetic, in the shape `bmk-facts` writes them (a complete history, or a server's
//! partial one with its provenance): confirmed transactions made here, their unspent outputs computed
//! from them. Test keys only, from fixed seeds.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_ops::migrate::{after, plan_keeping, read_plan, PlanRequest, PlanResult};
use bmk_ops::scan::{run, ScanRequest};
use bmk_ops::Failure;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const NEIGHBOURS: u64 = 17;

fn xpriv_on(kind: NetworkKind, seed: u8) -> Xpriv {
    Xpriv::new_master(kind, &[seed; 32]).expect("master")
}

fn xpriv(seed: u8) -> Xpriv {
    xpriv_on(NetworkKind::Test, seed)
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &xpriv(seed))
}

fn script(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

/// A script of no one in the wallets of these tests.
fn stranger() -> ScriptBuf {
    script(&format!("wpkh({}/0/*)", tpub(99)), 0)
}

/// Confirmed transactions, in order, each with its height and the scripts its inputs spend; the
/// scripts of the wallet under test are named so that its unspent outputs can be listed.
#[derive(Clone, Default)]
struct Chain {
    txs: Vec<(Transaction, u64, Vec<ScriptBuf>)>,
    ours: BTreeSet<ScriptBuf>,
    network: &'static str,
    tip: Option<u64>,
}

impl Chain {
    fn new() -> Self {
        Chain { network: "regtest", ..Default::default() }
    }

    fn height(&self) -> u64 {
        100 + self.txs.len() as u64
    }

    fn confirm(&mut self, tx: Transaction, spent: Vec<ScriptBuf>) -> Txid {
        let txid = tx.compute_txid();
        self.txs.push((tx, self.height(), spent));
        txid
    }

    /// A stranger pays `sats` to the wallet's script `to`; the outpoint paid.
    fn pay(&mut self, to: &ScriptBuf, sats: u64) -> OutPoint {
        self.ours.insert(to.clone());
        let mut from = [0u8; 32];
        from[..8].copy_from_slice(&(self.txs.len() as u64 + 1).to_le_bytes());
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array(from), vout: 0 },
                ..Default::default()
            }],
            output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: to.clone() }],
        };
        OutPoint { txid: self.confirm(tx, vec![stranger()]), vout: 0 }
    }

    fn unspent(&self) -> Vec<Value> {
        let spent: BTreeSet<OutPoint> =
            self.txs.iter().flat_map(|(t, _, _)| t.input.iter().map(|i| i.previous_output)).collect();
        let mut out = Vec::new();
        for (tx, height, _) in &self.txs {
            for (vout, o) in tx.output.iter().enumerate() {
                let outpoint = OutPoint { txid: tx.compute_txid(), vout: vout as u32 };
                if self.ours.contains(&o.script_pubkey) && !spent.contains(&outpoint) {
                    out.push(
                        json!({ "outpoint": outpoint.to_string(), "script_pubkey": o.script_pubkey.to_hex_string(),
                                     "value_sats": o.value.to_sat(), "height": height }),
                    );
                }
            }
        }
        out
    }

    /// The facts: a complete history, or a server's partial one that says it was asked about
    /// `derived` wallet scripts and their neighbours.
    fn facts(&self, history: &str, derived: u64) -> String {
        let tip = self.tip.unwrap_or(self.height() + 5);
        let mut v = json!({
            "format": "chain-facts/1",
            "network": self.network,
            "tip": { "height": tip, "hash": format!("{:064x}", tip) },
            "history": history,
            "bip360_active": false,
            "source": "synthetic facts of the third audit, in the shape bmk-facts writes, not chain data",
            "utxos": self.unspent(),
            "transactions": self.txs.iter().map(|(t, height, spent)| json!({
                "txid": t.compute_txid().to_string(), "height": height, "hex": serialize_hex(t),
                "prevout_scripts": spent.iter().map(|s| s.to_hex_string()).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        if history == "partial" {
            v["provenance"] = json!({
                "mode": "light", "server_kind": "esplora", "server": "http://127.0.0.1:3002", "software": null,
                "remote": false, "scripts_asked": derived + NEIGHBOURS, "neighbour_scripts_asked": NEIGHBOURS,
                "merkle_proofs_checked": self.txs.len(), "unconfirmed_ignored": 0,
            });
        }
        serde_json::to_string_pretty(&v).expect("facts")
    }
}

/// The facts of a chain and the report the kit's scan makes of `descriptors` from them.
struct Scanned {
    network: &'static str,
    facts: String,
    report: Value,
    descriptors: Vec<String>,
}

fn scan(chain: &Chain, history: &str, descriptors: &[String]) -> Scanned {
    let report = |facts: &str| {
        run(&ScanRequest {
            network: chain.network.to_string(),
            descriptors: descriptors.to_vec(),
            gap_limit: 20,
            facts: facts.as_bytes().to_vec(),
            ..Default::default()
        })
        .unwrap_or_else(|f| panic!("scan: {f}"))
        .to_value()
    };
    let mut facts = chain.facts(history, 0);
    let mut value = report(&facts);
    if history == "partial" {
        // A server is asked about the scripts the scan derives, no fewer and no more.
        let derived: u64 =
            value["inputs"].as_array().expect("inputs").iter().filter_map(|i| i["scripts"].as_u64()).sum();
        facts = chain.facts(history, derived);
        value = report(&facts);
    }
    Scanned { network: chain.network, facts, report: value, descriptors: descriptors.to_vec() }
}

fn planned(s: &Scanned, destination: &str, keep_undetermined: bool) -> Result<PlanResult, Failure> {
    plan_keeping(
        &PlanRequest {
            network: s.network,
            report: &s.report,
            facts: &s.facts,
            descriptors: &s.descriptors,
            destination,
            fee_rate: FeeRate::from_sat_per_kwu(250),
            max_fee: 1_000_000,
            per_cluster: false,
            include_small: false,
            labels: None,
            accept_partial_history: true,
        },
        keep_undetermined,
    )
}

/// The `outpoint` of each entry of a list.
fn outpoints(list: &Value) -> Vec<String> {
    list.as_array().into_iter().flatten().filter_map(|x| x["outpoint"].as_str().map(str::to_string)).collect()
}

fn inputs_of(plan: &Value) -> BTreeSet<String> {
    plan["transactions"].as_array().into_iter().flatten().flat_map(|t| outpoints(&t["inputs"])).collect()
}

fn paid_by(plan: &Value) -> Vec<(u64, String)> {
    plan["transactions"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|t| t["outputs"].as_array().cloned().unwrap_or_default())
        .map(|o| (o["index"].as_u64().expect("index"), o["script_pubkey"].as_str().expect("script").to_string()))
        .collect()
}

fn taproot(seed: u8) -> String {
    format!("tr({}/0/*)", tpub(seed))
}

fn segwit(seed: u8) -> String {
    format!("wpkh({}/0/*)", tpub(seed))
}

/// A person's wallet: a Taproot account (BIP 86) that received on its first `used` addresses and
/// holds the coins of each, and a SegWit account of the same person that was never used, the
/// destination.
fn taproot_wallet(used: u32) -> (Chain, Vec<String>, String) {
    let (source, destination) = (taproot(51), segwit(52));
    let mut chain = Chain::new();
    for index in 0..used {
        chain.pay(&script(&source, index), 82_000 + u64::from(index));
    }
    (chain, vec![source, destination.clone()], destination)
}

// RED: under a partial history (a server's index: the path of a person without a node, the app's
// default), the first new address is one past the highest index used on ANY chain of the wallet
// (crates/bmk-ops/src/migrate.rs:406 to 412, and bmk_scan::derivation_reach, rule 2), not past the
// last one used on the destination's own chain. A Taproot account that received on 26 addresses,
// migrated to a SegWit account never used, is paid from index 26 of the SegWit receive chain. A wallet
// looks at 20 unused addresses past the last used one (BIP 44, "Address gap limit": "If the software
// hits 20 unused addresses in a row, it expects there are no used addresses beyond this point and
// stops searching the address chain"; the kit's window says "20, as most wallets count",
// desktop/ui/personal.js:347): it looks at indexes 0 to 19, shows a balance of zero after the
// migration, and so does a restore of the seed. The coins are not lost (the keys are the seed's),
// but nothing the person owns shows them, and neither the plan nor the guide says so.
// Severity: HIGH (a real migration misleads the person about where the coins are).
// Fix proposed: start at the first unused index of the destination's own chain, as under a complete
// history, and skip an index only when its key or another form of it was seen (partial_index_fresh
// already checks each index); keep the floor over the other chains only for descriptors that derive
// the same keys. At the least, name in the plan's warnings an index more than 20 past the
// destination's last used one. Published vectors: unchanged (none is made from a partial history).
// API of bmk-core, bmk-inputs, bmk-scan: unchanged if the rule stays in bmk-ops; bmk_scan::
// derivation_reach may keep reading further than needed.
#[test]
fn breaking_under_a_partial_history_the_new_address_stays_within_the_gap_limit_of_its_own_chain() {
    let (chain, descriptors, destination) = taproot_wallet(26);
    let s = scan(&chain, "partial", &descriptors);
    let p = planned(&s, &destination, false).unwrap_or_else(|f| panic!("plan: {f}"));
    let paid = paid_by(&p.value);
    assert_eq!(paid.len(), 26, "each address moves to a new address of its own");
    let index = paid.iter().map(|(index, _)| *index).min().expect("an output");
    let warned = p.warnings.iter().any(|w| w.contains("gap"));
    assert!(
        index < 20 || warned,
        "the destination chain was never used, so a wallet that follows BIP 44's gap limit of 20 looks at its \
         indexes 0 to 19; the plan's first new address is index {index} (it pays {index} to {}) and no warning \
         names the gap: neither the person's wallet nor a restore of the seed sees the coins",
        index + 25
    );
}

/// NEUTRAL. The same wallet read from a complete history is paid at the first unused index of the
/// destination's own chain, 0: the rule of the partial history is the only one that leaves a gap.
#[test]
fn neutral_under_a_complete_history_the_new_address_is_the_first_unused_one_of_its_own_chain() {
    let (chain, descriptors, destination) = taproot_wallet(26);
    let s = scan(&chain, "complete", &descriptors);
    let p = planned(&s, &destination, false).unwrap_or_else(|f| panic!("plan: {f}"));
    let mut indexes: Vec<u64> = paid_by(&p.value).into_iter().map(|(index, _)| index).collect();
    indexes.sort_unstable();
    assert_eq!(indexes, (0..26).collect::<Vec<u64>>(), "26 new addresses in a row from the first of the chain");
    // And a destination already used at its indexes 0 to 2 is paid from 3, whatever the other chains used.
    let mut used = chain.clone();
    for i in 0..3 {
        used.pay(&script(&destination, i), 20_000);
    }
    let s = scan(&used, "complete", &descriptors);
    let p = planned(&s, &destination, false).unwrap_or_else(|f| panic!("plan: {f}"));
    assert_eq!(paid_by(&p.value).into_iter().map(|(index, _)| index).min(), Some(3));
}

// RED: the facts count confirmed transactions only (bmk-sources/src/script_scan.rs:7 and :34: a
// history entry in the mempool is "left out"; the full mode reads blocks only, bmk-sources/src/full.rs), so an address a
// transaction waiting in the mempool already pays is still "fresh". Two plans made one after the
// other, the first signed and sent and still waiting (hours or days at 0.1 sat/vB), that do not
// spend the same outputs pay the same new address: here a person migrates two accounts to the same
// SegWit account, one after the other. Both transactions confirm, and the address the kit calls
// fresh holds two outputs: spending one shows the key of the other, EXPOSED_AT_REST until it moves
// (the very state the migration removes).
// Severity: MEDIUM (no coin lost; the kit's own promise of one new address per migrated script,
// never used, is broken without a word).
// Fix proposed: have the sources name the scripts that transactions waiting in the mempool pay
// (as `mempool_spends` names what they spend) and count them as used when the first fresh index is
// chosen, never as evidence; and say in the plan when the server's mempool could not be read (a
// complete history from a node: read getrawmempool, or say that a plan still waiting must be
// counted). Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged (a new
// optional member of the facts, read by bmk-ops).
#[test]
fn breaking_a_plan_made_while_another_waits_in_the_mempool_never_pays_the_same_new_address() {
    let (first_account, second_account, destination) = (taproot(53), taproot(54), segwit(52));
    let mut chain = Chain::new();
    chain.pay(&script(&first_account, 0), 82_000);
    chain.pay(&script(&second_account, 0), 91_000);
    // The first plan: its transaction is signed and sent, and waits for a block.
    let a = scan(&chain, "complete", &[first_account, destination.clone()]);
    let first = planned(&a, &destination, false).unwrap_or_else(|f| panic!("first plan: {f}"));
    // The second plan, from facts read while the first transaction waits: the same confirmed chain.
    let b = scan(&chain, "complete", &[second_account, destination.clone()]);
    let second = planned(&b, &destination, false).unwrap_or_else(|f| panic!("second plan: {f}"));
    assert!(inputs_of(&first.value).is_disjoint(&inputs_of(&second.value)), "the two transactions do not conflict");
    assert_eq!((inputs_of(&first.value).len(), inputs_of(&second.value).len()), (1, 1));
    assert_ne!(
        paid_by(&first.value),
        paid_by(&second.value),
        "two transactions that both confirm pay the same new address: it holds two outputs, and spending one \
         shows the key of the other"
    );
}

/// A SegWit account key with its origin, as a wallet exports it: `[fingerprint/84h/1h/0h]tpub`.
fn account_key() -> String {
    let secp = Secp256k1::new();
    let master = xpriv(55);
    let path = DerivationPath::from_str("m/84h/1h/0h").expect("path");
    let account = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).expect("account"));
    format!("[{}/84h/1h/0h]{account}", master.fingerprint(&secp))
}

fn plan_to(destination: &str) -> Result<PlanResult, Failure> {
    let source = taproot(51);
    let mut chain = Chain::new();
    chain.pay(&script(&source, 0), 82_000);
    let s = scan(&chain, "complete", &[source, destination.to_string()]);
    planned(&s, destination, false)
}

/// NEUTRAL. A destination on the receive chain (0) or the change chain (1) of its BIP 84 account
/// is taken, as before.
#[test]
fn neutral_a_destination_on_the_receive_or_the_change_chain_of_its_account_is_taken() {
    for chain in ["0", "1"] {
        let destination = format!("wpkh({}/{chain}/*)", account_key());
        let p = plan_to(&destination).unwrap_or_else(|f| panic!("chain {chain}: {f}"));
        assert_eq!(paid_by(&p.value)[0], (0, script(&destination, 0).to_hex_string()));
    }
}

// RED: the destination is held to the script type of its account's purpose (BIP 44, 49, 84, 86:
// bmk_inputs::account::off_purpose), and to nothing else of the path. BIP 44 fixes five levels,
// m / purpose' / coin_type' / account' / change / address_index, with change 0 (receive) or 1
// (change): a wallet, and a restore of the seed, derive those two chains only. A destination written
// one level short ([fp/84h/1h/0h]tpub/*, the address index straight under the account: what a
// person gets who adds "/*" to the key the kit asked an origin for) or on another chain (/7/*) is
// taken, and the plan pays m/84h/1h/0h/0 or m/84h/1h/0h/7/0, where no wallet looks.
// Severity: MEDIUM (the same blindness as a destination off its purpose, audit B3, reached by a
// hand-written descriptor only).
// Fix proposed: in plan_keeping, beside off_purpose, refuse a single-key destination whose origin
// names a BIP 44, 49, 84 or 86 purpose unless its path is purpose'/coin'/account'/c/* with c 0 or 1
// (and say which path a wallet looks at). Published vectors: unchanged (their destinations have no
// origin). API: a new function in bmk-inputs::account (addition only).
#[test]
fn breaking_a_destination_off_the_receive_and_change_chains_of_its_account_is_refused() {
    let mut taken = Vec::new();
    for tail in ["*", "7/*"] {
        let destination = format!("wpkh({}/{tail})", account_key());
        if let Ok(p) = plan_to(&destination) {
            taken.push(format!("m/84h/1h/0h/{tail} taken: pays {}", paid_by(&p.value)[0].1));
        }
    }
    assert!(taken.is_empty(), "a path no wallet derives is taken as the destination: {taken:?}");
}

// RED: the lock time of every transaction is the tip height the facts state, taken as it is
// (crates/bmk-ops/src/migrate.rs:416 to 419: any height below 500,000,000). Under a partial history
// that height is a server's word. A transaction whose lock time is above the chain's tip is not
// final: Bitcoin Core refuses it ("non-final", held by audit3_core_oracle.rs:
// inverse_a_lock_time_one_block_above_the_tip_is_not_final_for_core) until the chain reaches that
// height. A server that overstates the tip, by a lie or a fault, gets a signed transaction no node
// takes for as long as it chose; the plan says nothing, and the fee bump (same chain data) keeps the
// same lock time.
// Severity: LOW (no coin moves; the migration does not happen and nothing says why).
// Fix proposed: on bitcoin, testnet4 and signet, refuse a tip no chain of that network can have
// reached (above twice the height its age gives at ten minutes a block), which stops an absurd
// height; for a lie of a few blocks, the step that sends reads the tip again and names a lock time
// above it. Published vectors: unchanged. API: unchanged.
#[test]
fn breaking_a_tip_height_no_chain_has_reached_is_refused_or_named_before_signing() {
    let secp = Secp256k1::new();
    let xpub = |seed: u8| Xpub::from_priv(&secp, &xpriv_on(NetworkKind::Main, seed));
    let (source, destination) = (format!("tr({}/0/*)", xpub(56)), format!("wpkh({}/0/*)", xpub(57)));
    let mut chain = Chain { network: "bitcoin", ..Default::default() };
    chain.pay(&script(&source, 0), 82_000);
    // Block 400,000,000 is some 7,600 years of blocks away.
    chain.tip = Some(400_000_000);
    let s = scan(&chain, "partial", &[source, destination.clone()]);
    match planned(&s, &destination, false) {
        Err(_) => {}
        Ok(p) => {
            let tx: Transaction =
                deserialize_hex(p.value["transactions"][0]["unsigned_tx"].as_str().expect("hex")).expect("transaction");
            assert!(
                p.warnings.iter().any(|w| w.contains("lock time")),
                "a plan is made with the lock time {} and no word of it: no node takes its transaction before \
                 that block; warnings: {:?}",
                tx.lock_time,
                p.warnings
            );
        }
    }
}

/// Spends `outpoint`, an output of `sats` on the wpkh script of `seed` at `m/0/index`, to
/// `outputs`, with a real signature: its witness shows the key.
fn spend_wpkh(seed: u8, index: u32, unsigned: &Transaction, input: usize, sats: u64) -> Witness {
    let secp = Secp256k1::new();
    let child = xpriv(seed)
        .derive_priv(&secp, &DerivationPath::from_str(&format!("m/0/{index}")).expect("path"))
        .expect("child");
    let public = child.private_key.public_key(&secp);
    let spk = ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(public).wpubkey_hash());
    let hash = SighashCache::new(unsigned)
        .p2wpkh_signature_hash(input, &spk, Amount::from_sat(sats), EcdsaSighashType::All)
        .expect("sighash");
    let signature = secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &child.private_key);
    Witness::p2wpkh(&bitcoin::ecdsa::Signature::sighash_all(signature), &public)
}

// RED: an output of at most 10,000 sats stays where it is (it may carry an inscription), and "the
// other outputs of that script still move together" (crates/bmk-plan/src/lib.rs:472). When the
// script's key is not yet on the chain (UNDETERMINED under a partial history: an address that
// received twice and never spent), the plan's own transaction publishes that key: the small output
// the plan left there for its safety becomes EXPOSED_AT_REST by the kit's doing. The plan says
// nothing of it, and the kit's own check after then fails for good on "a kept output did not move
// and kept its level".
// Severity: MEDIUM (at most 10,000 sats by face value, more if it carries an inscription; and a
// migration that did what its plan said is reported as not complete, for ever).
// Fix proposed: when a script moves and leaves a small output behind while the facts do not show
// its key yet, either keep the whole script (reason `small`) or name the output in a warning
// ("the transaction shows the key of the address that still holds ..."); and let the check after
// accept the level change the plan itself causes. Published vectors: unchanged (no case keeps a
// small output on a moved script at UNDETERMINED). API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_small_output_left_on_an_address_the_plan_spends_is_named_and_the_check_after_can_hold() {
    let (source, destination) = (segwit(58), segwit(52));
    let address = script(&source, 3);
    let mut chain = Chain::new();
    let large = chain.pay(&address, 50_000);
    let small = chain.pay(&address, 5_000);
    let descriptors = vec![source, destination.clone()];
    let before = scan(&chain, "partial", &descriptors);
    let levels: Vec<&str> =
        before.report["outputs"].as_array().expect("outputs").iter().map(|o| o["level"].as_str().expect("l")).collect();
    assert_eq!(levels, ["UNDETERMINED", "UNDETERMINED"], "an address that never spent: its key is not on the chain");
    let p = planned(&before, &destination, false).unwrap_or_else(|f| panic!("plan: {f}"));
    assert_eq!(inputs_of(&p.value), BTreeSet::from([large.to_string()]), "the large output moves");
    assert_eq!(p.value["kept"], json!([{ "outpoint": small.to_string(), "reason": "small" }]), "the small one stays");
    let named = p.warnings.iter().any(|w| w.contains(&small.to_string()));

    // The plan's transaction, signed, confirms; the facts are read again and the wallet scanned.
    let mut tx: Transaction =
        deserialize_hex(p.value["transactions"][0]["unsigned_tx"].as_str().expect("hex")).expect("transaction");
    tx.input[0].witness = spend_wpkh(58, 3, &tx.clone(), 0, 50_000);
    let mut later = chain.clone();
    later.ours.insert(tx.output[0].script_pubkey.clone());
    later.confirm(tx, vec![address]);
    let then = scan(&later, "partial", &descriptors);
    let kept_now = then.report["outputs"]
        .as_array()
        .expect("outputs")
        .iter()
        .find(|o| o["outpoint"] == small.to_string())
        .expect("the small output is still there")["level"]
        .clone();
    let plan = read_plan(p.value.clone()).unwrap_or_else(|f| panic!("plan read: {f}"));
    let check = after(&plan, &before.report, &then.report, 1).unwrap_or_else(|f| panic!("after: {f}"));
    let failed: Vec<String> =
        check.checks.iter().filter(|c| !c.ok).map(|c| format!("{} ({})", c.name, c.detail)).collect();
    assert!(
        named && check.ok(),
        "the plan's transaction showed the key of the address that still holds the small output (now {kept_now}); \
         named in the plan's warnings: {named}; the check after fails on: {failed:?}"
    );
}

/// splitmix64: the same wallets on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n
    }
}

/// A wallet a server's partial history describes: SegWit addresses that received one to three times,
/// some of which spent once before (their key is on the chain), and Taproot outputs.
fn mixed_wallet(n: u64) -> (Chain, Vec<String>, String) {
    let mut rng = Rng(0xC0FFEE + n);
    let (seg, tap, destination) = (segwit(61), taproot(62), segwit(63));
    let mut chain = Chain::new();
    let sats = |rng: &mut Rng| match rng.below(4) {
        0 => 600 + rng.below(9_401),
        _ => 10_001 + rng.below(3_000_000),
    };
    for index in 0..7u32 {
        if rng.below(2) == 0 {
            continue;
        }
        let address = script(&seg, index);
        if rng.below(2) == 0 {
            // It spent once: a transaction the server lists shows its key.
            let spent = chain.pay(&address, 30_000);
            let mut tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn { previous_output: spent, ..Default::default() }],
                output: vec![TxOut { value: Amount::from_sat(29_000), script_pubkey: stranger() }],
            };
            tx.input[0].witness = spend_wpkh(61, index, &tx.clone(), 0, 30_000);
            chain.confirm(tx, vec![address.clone()]);
        }
        for _ in 0..1 + rng.below(3) {
            let v = sats(&mut rng);
            chain.pay(&address, v);
        }
    }
    for _ in 0..rng.below(3) {
        let v = sats(&mut rng);
        chain.pay(&script(&tap, rng.below(5) as u32), v);
    }
    (chain, vec![seg, tap, destination.clone()], destination)
}

/// What a plan does with each output of the report: the inputs it spends, the outputs it keeps
/// with their reason, and the sats in and out.
struct Told {
    spent: BTreeSet<String>,
    kept: BTreeMap<String, String>,
    sats_out_and_fee: u64,
}

fn told(p: &PlanResult) -> Told {
    let spent = inputs_of(&p.value);
    let mut kept = BTreeMap::new();
    for k in p.value["kept"].as_array().into_iter().flatten() {
        let before =
            kept.insert(k["outpoint"].as_str().expect("o").to_string(), k["reason"].as_str().expect("r").to_string());
        assert!(before.is_none(), "an output kept twice");
    }
    let mut sats = 0;
    for t in p.value["transactions"].as_array().into_iter().flatten() {
        sats += t["fee_sats"].as_u64().expect("fee");
        sats +=
            t["outputs"].as_array().expect("outputs").iter().map(|o| o["value_sats"].as_u64().expect("v")).sum::<u64>();
    }
    assert_eq!(p.moving, spent.len(), "the count of moving outputs");
    assert_eq!(p.kept, kept.len(), "the count of kept outputs");
    assert_eq!(p.transactions, p.value["transactions"].as_array().map_or(0, Vec::len));
    Told { spent, kept, sats_out_and_fee: sats }
}

// Each plan derives 1,000 indexes of each descriptor to find the last one used: a few dozen wallets.
const MIXED: u64 = 24;

/// PASSING. keep_undetermined on generated wallets read from a partial history: every output whose
/// key the facts show and that is above the small threshold moves; every output at UNDETERMINED
/// stays, with that reason, and no address at that level is cut in two; every output is spent or
/// kept, once; the counts the plan states are those of its file, and the sats spent are the sats
/// paid plus the fees.
#[test]
fn passing_keep_undetermined_moves_every_shown_key_keeps_every_other_address_whole_and_counts_right() {
    let (mut plans, mut at_rest, mut undetermined) = (0, 0, 0);
    for n in 0..MIXED {
        let (chain, descriptors, destination) = mixed_wallet(n);
        let s = scan(&chain, "partial", &descriptors);
        let outputs = s.report["outputs"].as_array().expect("outputs").clone();
        let level = |o: &Value| o["level"].as_str().expect("level").to_string();
        let sats = |o: &Value| o["value_sats"].as_u64().expect("sats");
        let must_move: Vec<&Value> =
            outputs.iter().filter(|o| level(o) == "EXPOSED_AT_REST" && sats(o) > 10_000).collect();
        let p = match planned(&s, &destination, true) {
            Ok(p) => p,
            Err(f) => {
                assert!(must_move.is_empty(), "wallet {n}: {f}, while {} outputs show their key", must_move.len());
                assert!(f.message.contains("nothing to move"), "wallet {n}: {f}");
                continue;
            }
        };
        let t = told(&p);
        assert!(
            t.spent.is_disjoint(&t.kept.keys().cloned().collect::<BTreeSet<String>>()),
            "wallet {n}: spent and kept"
        );
        assert_eq!(t.spent.len() + t.kept.len(), outputs.len(), "wallet {n}: every output spent or kept");
        let mut sats_in = 0;
        for o in &outputs {
            let outpoint = o["outpoint"].as_str().expect("outpoint");
            match (level(o).as_str(), sats(o) > 10_000) {
                ("EXPOSED_AT_REST", true) => {
                    assert!(t.spent.contains(outpoint), "wallet {n}: {outpoint} shows its key and stays");
                    sats_in += sats(o);
                    at_rest += 1;
                }
                ("EXPOSED_AT_REST", false) => {
                    assert_eq!(t.kept.get(outpoint).map(String::as_str), Some("small"), "wallet {n}")
                }
                ("UNDETERMINED", _) => {
                    assert_eq!(
                        t.kept.get(outpoint).map(String::as_str),
                        Some("undetermined"),
                        "wallet {n}: {outpoint}"
                    );
                    undetermined += 1;
                }
                (other, _) => panic!("wallet {n}: a level the generator should not reach: {other}"),
            }
        }
        assert_eq!(sats_in, t.sats_out_and_fee, "wallet {n}: sats spent = sats paid + fees");
        plans += 1;
    }
    eprintln!("audit3: keep_undetermined: {plans} plans, {at_rest} outputs moved, {undetermined} kept as undetermined");
    assert!(plans > 12 && at_rest > 24 && undetermined > 24, "the generator must reach both levels");
}

/// INVERSE. Without keep_undetermined the same wallets move the outputs at UNDETERMINED too: what
/// the option keeps beyond the plan without it is exactly those outputs, above the small threshold,
/// and no output is ever kept with the reason `undetermined`.
#[test]
fn inverse_without_keep_undetermined_exactly_the_undetermined_outputs_above_the_threshold_move_too() {
    let mut compared = 0;
    for n in 0..MIXED {
        let (chain, descriptors, destination) = mixed_wallet(n);
        let s = scan(&chain, "partial", &descriptors);
        let (Ok(keeping), Ok(moving)) = (planned(&s, &destination, true), planned(&s, &destination, false)) else {
            continue;
        };
        let (k, m) = (told(&keeping), told(&moving));
        assert!(m.kept.values().all(|r| r != "undetermined"), "wallet {n}");
        let more: BTreeSet<String> = m.spent.difference(&k.spent).cloned().collect();
        let expected: BTreeSet<String> = s.report["outputs"]
            .as_array()
            .expect("outputs")
            .iter()
            .filter(|o| o["level"] == "UNDETERMINED" && o["value_sats"].as_u64().expect("sats") > 10_000)
            .map(|o| o["outpoint"].as_str().expect("outpoint").to_string())
            .collect();
        assert_eq!(more, expected, "wallet {n}");
        assert!(k.spent.is_subset(&m.spent), "wallet {n}: what moves when keeping moves without it too");
        compared += 1;
    }
    assert!(compared > 12, "{compared} wallets compared");
}

/// DERIVED. A plan that keeps the outputs at UNDETERMINED writes each of them in its file, in the
/// report's order, under a digest that holds, and the next step reads it.
#[test]
fn derived_a_plan_that_keeps_undetermined_outputs_is_read_by_the_next_step_with_its_digest() {
    let (chain, descriptors, destination) = (0..MIXED)
        .map(mixed_wallet)
        .find(|(c, d, dest)| planned(&scan(c, "partial", d), dest, true).is_ok_and(|p| p.kept > 0))
        .expect("a wallet that keeps something");
    let s = scan(&chain, "partial", &descriptors);
    let p = planned(&s, &destination, true).expect("plan");
    assert!(bmk_plan::digest_holds(&p.value));
    let kept = outpoints(&p.value["kept"]);
    let in_order: Vec<String> = outpoints(&s.report["outputs"]).into_iter().filter(|o| kept.contains(o)).collect();
    assert_eq!(kept, in_order, "the kept outputs in the report's order");
    let read = read_plan(p.value.clone()).unwrap_or_else(|f| panic!("read: {f}"));
    assert_eq!(read.txs.len(), p.transactions);
}

/// DERIVED. A rate written in sat/vB with up to three decimals is never rounded below what was
/// written, never more than 0.004 sat/vB above it, and is refused under 0.1. At that lowest rate the
/// fee of any weight covers 100 sat/kvB of its virtual size even rounded up, the strictest reading
/// of a node's minimum (`minrelaytxfee`, read from Bitcoin Core 32.1 by audit3_core_oracle.rs).
#[test]
fn derived_a_decimal_rate_is_never_rounded_below_what_was_written_nor_below_the_relay_minimum() {
    for thousandths in 0..=5_000u64 {
        let text = format!("{}.{:03}", thousandths / 1_000, thousandths % 1_000);
        match bmk_ops::migrate::fee_rate(&text) {
            Ok(rate) => {
                let kvb = rate.to_sat_per_kwu() * 4;
                assert!(thousandths >= 100, "{text} is taken");
                assert!(kvb >= thousandths && kvb < thousandths + 4, "{text} sat/vB is kept as {kvb} sat/kvB");
            }
            Err(f) => assert!(thousandths < 100, "{text} is refused: {f}"),
        }
    }
    let lowest = bmk_ops::migrate::fee_rate("0.1").expect("0.1 sat/vB");
    for weight in 300..=400_000u64 {
        let fee = lowest.fee_wu(bitcoin::Weight::from_wu(weight)).expect("fee").to_sat();
        assert!(fee >= (100 * weight.div_ceil(4)).div_ceil(1_000), "{weight} weight units: {fee} sats");
    }
}

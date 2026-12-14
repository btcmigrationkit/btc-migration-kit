//! Audit 3 (funds): Bitcoin Core 32.1 as the oracle, on regtest, with its default relay policy
//! (`-acceptnonstdtxn=0`: what a node of the main network relays).
//!
//! The kit plans (`bmk_plan::plan`), writes the plan and reads it back (`read_plan`), writes the
//! PSBTs (`psbts`), reads Bitcoin Core's answers (`answer`) and finalizes (`finalize`); Bitcoin Core
//! funds the scripts, signs as the signer and the cosigners (wallets holding the test keys), and
//! says what its mempool takes (`testmempoolaccept`, `sendrawtransaction`).
//!
//! Every test is ignored by default: it needs the container `audit3-fonds-core`, which
//! `crates/bmk-ops/tests/audit3_core_oracle.sh` starts, runs these tests against (`--ignored
//! --test-threads=1`) and removes. Test keys only, from fixed seeds.

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    absolute, Amount, FeeRate, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bmk_core::Level;
use bmk_ops::migrate::{answer, fee_rate, finalize, psbts, read_plan, signer, PlanFile, MIN_FEE_RATE_SAT_KVB};
use bmk_plan::{Candidate, Destination, Grouping, Options, Plan, PlannedTransaction, Warning};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const CONTAINER: &str = "audit3-fonds-core";

/// One call of bitcoin-cli in the container. Large arguments (a PSBT of a thousand inputs does not
/// fit a command line) are copied into the container as a file, one per line, which bitcoin-cli
/// reads as its standard input; no call attaches the standard input of `docker exec`.
fn cli(wallet: Option<&str>, method: &str, args: &[String]) -> Result<String, String> {
    static FILES: AtomicU32 = AtomicU32::new(0);
    let wallet = wallet.map(|w| format!("-rpcwallet={w}"));
    let mut c = Command::new("docker");
    c.args(["exec", "-u", "bitcoin", CONTAINER]);
    if args.iter().any(|a| a.len() > 60_000) {
        let name = format!("audit3-fonds-args-{}-{}", std::process::id(), FILES.fetch_add(1, Ordering::SeqCst));
        let host = std::env::temp_dir().join(&name);
        std::fs::write(&host, args.join("\n")).map_err(|e| e.to_string())?;
        let copied = Command::new("docker")
            .args(["cp", &host.display().to_string(), &format!("{CONTAINER}:/tmp/{name}")])
            .output()
            .map_err(|e| format!("docker cp: {e}"))?;
        let _ = std::fs::remove_file(&host);
        if !copied.status.success() {
            return Err(String::from_utf8_lossy(&copied.stderr).trim().to_string());
        }
        let call = format!(
            "bitcoin-cli -regtest -datadir=/home/bitcoin/.bitcoin {} -stdin {method} < /tmp/{name}",
            wallet.unwrap_or_default()
        );
        c.args(["sh", "-c", &call]);
    } else {
        c.args(["bitcoin-cli", "-regtest", "-datadir=/home/bitcoin/.bitcoin"]);
        c.args(wallet);
        c.arg(method).args(args);
    }
    let out = c.stdin(Stdio::null()).output().map_err(|e| format!("docker: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn rpc(wallet: Option<&str>, method: &str, args: &[&str]) -> Value {
    let owned: Vec<String> = args.iter().map(ToString::to_string).collect();
    let out = cli(wallet, method, &owned).unwrap_or_else(|e| panic!("{method}: {e}"));
    serde_json::from_str(&out).unwrap_or(Value::String(out))
}

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &xpriv(seed))
}

/// The source scripts: P2PK, P2PKH, P2WPKH, P2SH-P2WPKH, P2TR (key path), P2WSH 2-of-3, P2SH 2-of-3,
/// P2SH-P2WSH sorted 2-of-3, bare 1-of-3. `@a`, `@b`, `@c` are the three keys (no base58 has an `@`).
const SOURCES: [&str; 9] = [
    "pk(@a/0/*)",
    "pkh(@a/1/*)",
    "wpkh(@a/2/*)",
    "sh(wpkh(@a/3/*))",
    "tr(@a/4/*)",
    "wsh(multi(2,@a/5/*,@b/5/*,@c/5/*))",
    "sh(multi(2,@a/6/*,@b/6/*,@c/6/*))",
    "sh(wsh(sortedmulti(2,@a/7/*,@b/7/*,@c/7/*)))",
    "multi(1,@a/8/*,@b/8/*,@c/8/*)",
];
const DESTINATIONS: [&str; 5] = [
    "wpkh(@a/0/*)",
    "sh(wpkh(@a/0/*))",
    "pkh(@a/0/*)",
    "wsh(multi(2,@a/0/*,@b/0/*,@c/0/*))",
    "sh(wsh(multi(2,@a/0/*,@b/0/*,@c/0/*)))",
];

/// A template with its keys: public ones, but the private one of `holder` (`a`, `b` or `c`).
fn filled(template: &str, seeds: [u8; 3], holder: Option<char>) -> String {
    let mut text = template.to_string();
    for (name, seed) in ['a', 'b', 'c'].into_iter().zip(seeds) {
        let key = if holder == Some(name) { xpriv(seed).to_string() } else { tpub(seed).to_string() };
        text = text.replace(&format!("@{name}"), &key);
    }
    text
}

fn source(kind: usize) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(&filled(SOURCES[kind], [11, 12, 13], None)).expect("source")
}

fn destination(kind: usize) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(&filled(DESTINATIONS[kind], [21, 22, 23], None)).expect("destination")
}

/// Bitcoin Core's dust threshold at its default `-dustrelayfee` (3,000 sat/kvB), as the generated
/// wallets of `bmk-plan/tests/audit3_funds_invariants.rs` compute it; held against the node below.
fn core_dust(script: &ScriptBuf) -> u64 {
    let spend = if script.is_witness_program() { 67 } else { 148 };
    (8 + 1 + script.len() as u64 + spend) * 3
}

/// What the node says of its own policy, and the miner's address.
struct Env {
    miner: String,
    miner_script: ScriptBuf,
    min_relay_sat_kvb: u64,
    incremental_sat_kvb: u64,
}

fn sats(btc: &Value) -> u64 {
    (btc.as_f64().expect("an amount") * 1e8).round() as u64
}

fn import(wallet: &str, holder: char, kinds: &[usize]) {
    let list: Vec<Value> = kinds
        .iter()
        .map(|&k| {
            let d = filled(SOURCES[k], [11, 12, 13], Some(holder));
            let sum = rpc(None, "getdescriptorinfo", &[&d])["checksum"].as_str().expect("checksum").to_string();
            json!({ "desc": format!("{d}#{sum}"), "timestamp": "now", "range": [0, if k == 4 { 1_400 } else { 60 }] })
        })
        .collect();
    let out = rpc(Some(wallet), "importdescriptors", &[&Value::Array(list).to_string()]);
    assert!(out.as_array().expect("results").iter().all(|r| r["success"] == true), "{wallet}: {out}");
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let version = rpc(None, "getnetworkinfo", &[]);
        assert_eq!(version["subversion"], "/Satoshi:32.1.0/", "the oracle is Bitcoin Core 32.1");
        for (wallet, blank) in [("miner", "false"), ("cosa", "true"), ("cosb", "true"), ("cosc", "true")] {
            let made = cli(None, "createwallet", &[wallet.to_string(), "false".to_string(), blank.to_string()]);
            if made.is_err() {
                let _ = cli(None, "loadwallet", &[wallet.to_string()]);
            }
        }
        import("cosa", 'a', &[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        import("cosb", 'b', &[5, 6, 7, 8]);
        import("cosc", 'c', &[5, 6, 7, 8]);
        let miner = rpc(Some("miner"), "getnewaddress", &[]).as_str().expect("address").to_string();
        let info = rpc(Some("miner"), "getaddressinfo", &[&miner]);
        let miner_script = ScriptBuf::from_hex(info["scriptPubKey"].as_str().expect("script")).expect("hex");
        if rpc(None, "getblockcount", &[]).as_u64().expect("count") < 120 {
            rpc(None, "generatetoaddress", &["120", &miner]);
        }
        let policy = rpc(None, "getmempoolinfo", &[]);
        Env {
            miner,
            miner_script,
            min_relay_sat_kvb: sats(&policy["minrelaytxfee"]),
            incremental_sat_kvb: sats(&policy["incrementalrelayfee"]),
        }
    })
}

/// One test at a time: they share a chain and a mempool.
fn alone() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    let guard = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    env();
    guard
}

fn height() -> u32 {
    rpc(None, "getblockcount", &[]).as_u64().expect("count") as u32
}

fn mine(blocks: u32) -> Vec<String> {
    let hashes = rpc(None, "generatetoaddress", &[&blocks.to_string(), &env().miner]);
    hashes.as_array().expect("hashes").iter().map(|h| h.as_str().expect("hash").to_string()).collect()
}

/// A confirmed transaction of the miner that pays `outputs`: mined at once, whatever the policy.
fn fund(outputs: &[(ScriptBuf, u64)]) -> Transaction {
    let e = env();
    let need: u64 = outputs.iter().map(|(_, v)| v).sum::<u64>() + 1_000_000;
    let query = json!({ "minimumAmount": need as f64 / 1e8 }).to_string();
    let unspent = rpc(Some("miner"), "listunspent", &["1", "9999999", "[]", "true", &query]);
    let coin = unspent.as_array().and_then(|a| a.first()).expect("the miner holds a coin large enough").clone();
    let mut output: Vec<TxOut> =
        outputs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect();
    output.push(TxOut { value: Amount::from_sat(sats(&coin["amount"]) - need), script_pubkey: e.miner_script.clone() });
    let tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_str(coin["txid"].as_str().expect("txid")).expect("txid"),
                vout: coin["vout"].as_u64().expect("vout") as u32,
            },
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output,
    };
    let signed = rpc(Some("miner"), "signrawtransactionwithwallet", &[&serialize_hex(&tx)]);
    assert_eq!(signed["complete"], true, "the miner signs its funding: {signed}");
    let hex = signed["hex"].as_str().expect("hex").to_string();
    rpc(None, "generateblock", &[&e.miner, &json!([hex]).to_string()]);
    deserialize_hex(&hex).expect("the funding transaction")
}

fn candidate(kind: usize, index: u32, outpoint: OutPoint, value: u64, cluster: Option<&str>) -> Candidate {
    let d = source(kind).at_derivation_index(index).expect("index");
    Candidate {
        outpoint,
        value: Amount::from_sat(value),
        script_pubkey: d.script_pubkey(),
        level: Level::ExposedAtRest,
        descriptor: Some(d),
        cluster: cluster.map(str::to_string),
    }
}

/// Funds one output per `(kind, index, sats)`: the funding transaction and the candidates.
fn fund_coins(spec: &[(usize, u32, u64)]) -> (Transaction, Vec<Candidate>) {
    let outputs: Vec<(ScriptBuf, u64)> =
        spec.iter().map(|&(k, i, v)| (source(k).at_derivation_index(i).expect("index").script_pubkey(), v)).collect();
    let tx = fund(&outputs);
    let txid = tx.compute_txid();
    let coins = spec
        .iter()
        .enumerate()
        .map(|(n, &(k, i, v))| candidate(k, i, OutPoint { txid, vout: n as u32 }, v, None))
        .collect();
    (tx, coins)
}

/// New destination indexes for each test.
fn fresh(count: u32) -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(count, Ordering::SeqCst)
}

/// The plan of `candidates`, as the planner makes it, written and read back as `bmk psbt` reads it.
fn make(
    candidates: &[Candidate],
    dest: usize,
    first: u32,
    rate: FeeRate,
    tip: Option<u32>,
    grouping: Grouping,
) -> Result<(Plan, PlanFile), String> {
    let to = Destination { descriptor: destination(dest), first_fresh_index: first };
    let options = Options {
        fee_rate: rate,
        max_fee: Amount::from_sat(10_000_000),
        grouping,
        include_small: true,
        tip_height: tip.map(|h| absolute::Height::from_consensus(h).expect("height")),
    };
    let plan = bmk_plan::plan(candidates, &to, &options).map_err(|e| e.to_string())?;
    let value = plan.to_value_with(json!({
        "network": "regtest", "destination": to.descriptor.to_string(), "first_fresh_index": first,
        "max_fee_sats": 10_000_000u64, "lock_time": tip.unwrap_or(0),
    }));
    let file = read_plan(value).map_err(|f| f.message)?;
    Ok((plan, file))
}

fn kwu(rate: u64) -> FeeRate {
    FeeRate::from_sat_per_kwu(rate)
}

/// The kit's PSBT of each transaction of the plan, for Bitcoin Core.
fn ours(file: &PlanFile, prev: Option<&str>) -> Vec<Psbt> {
    psbts(file, prev, signer("bitcoin-core").expect("signer"))
        .unwrap_or_else(|f| panic!("psbt: {f}"))
        .iter()
        .map(|w| Psbt::deserialize(&w.bytes).expect("a version 0 PSBT"))
        .collect()
}

/// Bitcoin Core signs `psbt` with the keys of `wallet`: its answer, in base64.
fn core_sign(wallet: &str, psbt: &str, sighash: &str, finalized: bool) -> Result<String, String> {
    let args = [psbt.to_string(), "true".to_string(), sighash.to_string(), "true".to_string(), finalized.to_string()];
    let out = cli(Some(wallet), "walletprocesspsbt", &args)?;
    let v: Value = serde_json::from_str(&out).map_err(|e| e.to_string())?;
    Ok(v["psbt"].as_str().ok_or("no psbt in the answer")?.to_string())
}

/// The kit reads the answers and finalizes transaction `n` of the plan.
fn kit_finalize(file: &PlanFile, n: usize, own: &Psbt, answers: &[String]) -> Result<Transaction, String> {
    let read: Vec<Psbt> = answers.iter().map(|a| answer(a.as_bytes())).collect::<Result<_, _>>()?;
    finalize(file, n, own, &read).map(|f| f.tx).map_err(|f| f.message)
}

/// Plans, has `wallets` sign each transaction, finalizes: the plan and its transactions.
fn migrate(
    candidates: &[Candidate],
    dest: usize,
    first: u32,
    rate: FeeRate,
    tip: Option<u32>,
    prev: Option<&str>,
    wallets: &[&str],
) -> (Plan, Vec<Transaction>) {
    let (plan, file) =
        make(candidates, dest, first, rate, tip, Grouping::OneTransaction).unwrap_or_else(|e| panic!("plan: {e}"));
    let own = ours(&file, prev);
    let txs = own
        .iter()
        .enumerate()
        .map(|(n, psbt)| {
            let answers: Vec<String> = wallets
                .iter()
                .map(|w| core_sign(w, &psbt.to_string(), "DEFAULT", false).unwrap_or_else(|e| panic!("{w} signs: {e}")))
                .collect();
            kit_finalize(&file, n, psbt, &answers).unwrap_or_else(|e| panic!("transaction {n}: {e}"))
        })
        .collect();
    (plan, txs)
}

fn accept(tx: &Transaction) -> Value {
    rpc(None, "testmempoolaccept", &[&json!([serialize_hex(tx)]).to_string()])[0].clone()
}

fn reason(v: &Value) -> String {
    v["reject-reason"].as_str().unwrap_or("none").to_string()
}

/// Bitcoin Core takes `tx`, and what it says of it is what the plan said: the fee, a size within
/// the bound, a rate at or above its minimum, the txid fixed before signing.
fn taken(planned: &PlannedTransaction, tx: &Transaction, what: &str) {
    let v = accept(tx);
    assert_eq!(v["allowed"], true, "{what}: Bitcoin Core refuses the transaction: {}", reason(&v));
    let fee = sats(&v["fees"]["base"]);
    let vsize = v["vsize"].as_u64().expect("vsize");
    assert_eq!(fee, planned.fee.to_sat(), "{what}: the fee Bitcoin Core counts is the plan's");
    assert!(tx.weight() <= planned.weight, "{what}: {} weight units signed, {} planned", tx.weight(), planned.weight);
    assert!(vsize <= planned.weight.to_vbytes_ceil(), "{what}: {vsize} vB for Bitcoin Core");
    assert!(fee * 1_000 >= env().min_relay_sat_kvb * vsize, "{what}: under the node's minimum relay fee");
    let mut unsigned = tx.clone();
    for txin in &mut unsigned.input {
        txin.script_sig = ScriptBuf::new();
        txin.witness = Witness::new();
    }
    assert_eq!(
        serialize(&unsigned),
        serialize(&planned.unsigned_tx),
        "{what}: the plan's transaction, signatures aside"
    );
    if let Some(txid) = planned.txid {
        assert_eq!(v["txid"], txid.to_string(), "{what}: the txid fixed before signing");
    }
}

fn signers_of(kind: usize) -> &'static [&'static str] {
    match kind {
        5..=7 => &["cosa", "cosb"],
        8 => &["cosc"],
        _ => &["cosa"],
    }
}

/// Every source type alone, to each destination type in turn, then every type in one transaction.
fn every_type_at(rate: FeeRate, base: u32) {
    let spec: Vec<(usize, u32, u64)> =
        (0..9).flat_map(|k| [(k, base, 60_000 + 1_000 * k as u64), (k, base + 1, 45_000)]).collect();
    let (funding, coins) = fund_coins(&spec);
    let prev = serialize_hex(&funding);
    let tip = Some(height());
    for kind in 0..9 {
        let (plan, txs) =
            migrate(&coins[2 * kind..2 * kind + 2], kind % 5, fresh(2), rate, tip, Some(&prev), signers_of(kind));
        taken(&plan.transactions[0], &txs[0], &format!("{} to {}", SOURCES[kind], DESTINATIONS[kind % 5]));
    }
    let (plan, txs) = migrate(&coins, 0, fresh(18), rate, tip, Some(&prev), &["cosa", "cosb"]);
    assert_eq!(txs[0].input.len(), 18);
    taken(&plan.transactions[0], &txs[0], "the nine types in one transaction");
}

/// PASSING. For each script type and the multisigs, Bitcoin Core signs, the kit finalizes, and
/// Bitcoin Core's mempool takes the transaction under its default policy, with the plan's fee, a
/// size within the plan's bound and the txid the plan fixed.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn passing_core_signs_the_kit_finalizes_and_core_takes_every_script_type_at_one_sat_per_vbyte() {
    let _alone = alone();
    every_type_at(kwu(250), 0);
}

/// DERIVED. The kit's lowest rate, 0.1 sat/vB as a person writes it, is Bitcoin Core 32.1's own
/// default minimum (`minrelaytxfee`, read from the node, not supposed), and a transaction of each
/// type planned at that rate is taken; a rate one thousandth lower is refused by the kit.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn derived_a_transaction_at_a_tenth_of_a_sat_per_vbyte_is_taken_by_a_default_core() {
    let _alone = alone();
    assert_eq!(env().min_relay_sat_kvb, MIN_FEE_RATE_SAT_KVB, "the kit's minimum is the node's minrelaytxfee");
    let lowest = fee_rate("0.1").expect("0.1 sat/vB is taken");
    assert_eq!(lowest.to_sat_per_kwu() * 4, env().min_relay_sat_kvb);
    assert!(fee_rate("0.099").is_err(), "a rate under the node's minimum is refused by the kit");
    every_type_at(lowest, 4);
    eprintln!(
        "audit3: minrelaytxfee {} sat/kvB, incrementalrelayfee {} sat/kvB (getmempoolinfo)",
        env().min_relay_sat_kvb,
        env().incremental_sat_kvb
    );
}

/// DERIVED. An output the fee brings down to the kit's dust threshold is taken by Bitcoin Core for
/// each destination type, and the same output one sat lower, which the kit refuses to plan, is
/// "dust" for Bitcoin Core: the kit's threshold is the node's, to the sat.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn derived_an_output_at_the_kit_s_dust_threshold_is_taken_and_one_sat_less_is_dust_for_core() {
    let _alone = alone();
    let rate = kwu(250);
    // The fee of one Taproot input to each destination type: it does not depend on the amount.
    let fees: Vec<u64> = (0..5)
        .map(|d| {
            let dry = candidate(4, 100, OutPoint { txid: Txid::from_byte_array([7; 32]), vout: 0 }, 100_000, None);
            make(&[dry], d, 0, rate, None, Grouping::OneTransaction).expect("dry plan").0.transactions[0].fee.to_sat()
        })
        .collect();
    let floors: Vec<u64> =
        (0..5).map(|d| core_dust(&destination(d).at_derivation_index(0).expect("i").script_pubkey())).collect();
    assert_eq!(floors, [294, 540, 546, 330, 540]);
    let spec: Vec<(usize, u32, u64)> = (0..5)
        .flat_map(|d| [(4, 20 + d as u32, floors[d] + fees[d]), (4, 30 + d as u32, floors[d] + fees[d] - 1)])
        .collect();
    let (_, coins) = fund_coins(&spec);
    let tip = Some(height());
    for d in 0..5 {
        let first = fresh(2);
        let (plan, txs) = migrate(&coins[2 * d..2 * d + 1], d, first, rate, tip, None, &["cosa"]);
        assert_eq!(plan.transactions[0].outputs[0].value.to_sat(), floors[d], "the output is at the threshold");
        taken(&plan.transactions[0], &txs[0], &format!("an output of {} sats to {}", floors[d], DESTINATIONS[d]));
        // One sat less: the kit makes no plan, and the transaction made by hand is dust for the node.
        let short = &coins[2 * d + 1];
        let refused = make(std::slice::from_ref(short), d, first + 1, rate, tip, Grouping::OneTransaction);
        assert!(refused.is_err(), "the kit plans an output under the threshold");
        let by_hand = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: short.outpoint,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(floors[d] - 1),
                script_pubkey: destination(d).at_derivation_index(first + 1).expect("index").script_pubkey(),
            }],
        };
        let signed = rpc(Some("cosa"), "signrawtransactionwithwallet", &[&serialize_hex(&by_hand)]);
        assert_eq!(signed["complete"], true, "{signed}");
        let v = rpc(None, "testmempoolaccept", &[&json!([signed["hex"]]).to_string()])[0].clone();
        assert_eq!((v["allowed"].clone(), reason(&v)), (json!(false), "dust".to_string()), "{}: {v}", DESTINATIONS[d]);
    }
}

/// PASSING. A wallet too heavy for one transaction: each transaction of the cut, signed by Bitcoin
/// Core and finalized by the kit, is taken on its own, both sit in the mempool together and both
/// confirm.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn passing_every_transaction_of_a_plan_cut_by_weight_is_taken_by_core_and_confirms() {
    let _alone = alone();
    let mut coins = Vec::new();
    for part in 0..2u32 {
        let spec: Vec<(usize, u32, u64)> = (0..600).map(|i| (4, 100 + part * 600 + i, 20_000)).collect();
        coins.extend(fund_coins(&spec).1);
    }
    let (plan, txs) = migrate(&coins, 0, fresh(1_200), kwu(250), Some(height()), None, &["cosa"]);
    assert!(txs.len() > 1, "1,200 Taproot scripts do not fit one transaction");
    assert!(plan.warnings.iter().any(|w| matches!(w, Warning::CutByWeight { .. })), "the cut is said");
    let mut spent = BTreeSet::new();
    for (n, (planned, tx)) in plan.transactions.iter().zip(&txs).enumerate() {
        taken(planned, tx, &format!("transaction {n} of the cut ({} inputs)", tx.input.len()));
        assert!(tx.input.iter().all(|i| spent.insert(i.previous_output)), "an input in two transactions");
    }
    assert_eq!(spent.len(), 1_200);
    let sent: Vec<String> = txs
        .iter()
        .map(|tx| rpc(None, "sendrawtransaction", &[&serialize_hex(tx)]).as_str().expect("txid").to_string())
        .collect();
    mine(1);
    for txid in &sent {
        let confirmed = rpc(None, "getrawtransaction", &[txid, "1"]);
        assert!(confirmed["confirmations"].as_u64().unwrap_or(0) >= 1, "{txid} did not confirm");
    }
    eprintln!(
        "audit3: the cut: {} transactions of {:?} inputs",
        txs.len(),
        txs.iter().map(|t| t.input.len()).collect::<Vec<_>>()
    );
}

/// 840 outputs of 12,000 sats on two bare 1-of-3 multisig scripts, 420 each.
fn bare_coins() -> &'static [Candidate] {
    static COINS: OnceLock<Vec<Candidate>> = OnceLock::new();
    COINS.get_or_init(|| {
        let mut coins = Vec::new();
        for script in [20, 21] {
            let spec: Vec<(usize, u32, u64)> = (0..420).map(|_| (8, script, 12_000)).collect();
            coins.extend(fund_coins(&spec).1);
        }
        coins
    })
}

/// The plan of `a` outputs of the first bare multisig script and `b` of the second, each of its
/// transactions signed by Bitcoin Core's wallet: the plan, and what the node says of each.
fn bare_multisig_plan(a: usize, b: usize) -> (Plan, Vec<Value>) {
    let coins: Vec<Candidate> = bare_coins()[..a].iter().chain(&bare_coins()[420..420 + b]).cloned().collect();
    let (plan, _) = make(&coins, 0, fresh(2), kwu(250), Some(height()), Grouping::OneTransaction).expect("plan");
    let said = plan
        .transactions
        .iter()
        .map(|t| {
            assert!(t.weight <= bmk_plan::MAX_STANDARD_WEIGHT);
            let signed = rpc(Some("cosa"), "signrawtransactionwithwallet", &[&serialize_hex(&t.unsigned_tx)]);
            assert_eq!(signed["complete"], true, "Bitcoin Core signs the {} inputs", t.inputs.len());
            rpc(None, "testmempoolaccept", &[&json!([signed["hex"]]).to_string()])[0].clone()
        })
        .collect();
    (plan, said)
}

/// NEUTRAL. 833 outputs of two bare 1-of-3 multisig scripts in one transaction, under the weight a
/// node relays: Bitcoin Core takes it (2,499 signature operations in the scripts it spends).
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn neutral_a_plan_of_833_bare_multisig_outputs_is_one_transaction_core_takes() {
    let _alone = alone();
    let (plan, said) = bare_multisig_plan(416, 417);
    assert_eq!(plan.transactions.len(), 1);
    assert_eq!(said[0]["allowed"], true, "{} weight units planned: {}", plan.transactions[0].weight, reason(&said[0]));
}

// RED: the planner cuts a transaction by weight only (MAX_STANDARD_WEIGHT, crates/bmk-plan/src/
// lib.rs:74). Bitcoin Core 32.1 also refuses to relay a transaction whose inputs spend scripts
// holding more than 2,500 legacy signature operations together (MAX_TX_LEGACY_SIGOPS,
// src/policy/policy.h:46 at the tag v32.1; the node answers "bad-txns-nonstandard-inputs", and the
// neutral case above, one input fewer, is taken). 834 outputs of bare 1-of-3
// multisig scripts (3 operations each, 2,502) weigh under 400,000 units: the plan makes one
// transaction, the signers sign 834 inputs, and no node relays it.
// Severity: MEDIUM (a real migration of such a wallet fails at broadcast, after signing; rare: bare
// multisig, hundreds of outputs).
// Fix proposed: count the legacy signature operations of the spent scripts (accurate count: n of a
// bare m-of-n, 1 of P2PK and P2PKH, those of a P2SH redeem script) and cut a transaction before
// 2,500 as it is cut before 400,000 weight units; a single script above the limit is refused with
// its own error, as TooHeavy is. Published vectors: unchanged (no case comes near). API: a new
// PlanError variant (bmk-plan; the enum is non_exhaustive).
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn breaking_a_plan_of_834_bare_multisig_outputs_is_made_of_transactions_core_takes() {
    let _alone = alone();
    let (plan, said) = bare_multisig_plan(417, 417);
    let refused: Vec<String> = plan
        .transactions
        .iter()
        .zip(&said)
        .filter(|(_, v)| v["allowed"] != true)
        .map(|(t, v)| format!("{} inputs, {} weight units planned: {}", t.inputs.len(), t.weight, reason(v)))
        .collect();
    assert!(
        refused.is_empty(),
        "a transaction under the 400,000 weight units a node relays, and Bitcoin Core 32.1 refuses it: {refused:?}"
    );
}

fn in_mempool(txid: &Txid) -> bool {
    cli(None, "getmempoolentry", &[txid.to_string()]).is_ok()
}

/// Three coins of three types (one legacy: its transaction has no txid before signing).
fn three_coins(index: u32) -> (String, Vec<Candidate>) {
    let (funding, coins) = fund_coins(&[(2, index, 80_000), (4, index, 70_000), (1, index, 60_000)]);
    (serialize_hex(&funding), coins)
}

/// PASSING. The fee bump as the window proposes it (one sat/vB more, or half as much again): the
/// plan made again spends the same outputs to the same addresses, Bitcoin Core takes it as the
/// replacement of the transaction that waits, and that one leaves the mempool.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn passing_the_fee_bump_the_window_proposes_replaces_the_waiting_transaction_in_core_s_mempool() {
    let _alone = alone();
    for (n, (was, to)) in [(25u64, 275u64), (250, 500), (1_000, 1_500)].into_iter().enumerate() {
        let (prev, coins) = three_coins(40 + n as u32);
        let (first, tip) = (fresh(3), Some(height()));
        let (plan, txs) = migrate(&coins, 0, first, kwu(was), tip, Some(&prev), &["cosa"]);
        taken(&plan.transactions[0], &txs[0], "the first transaction");
        rpc(None, "sendrawtransaction", &[&serialize_hex(&txs[0])]);
        let (again, raised) = migrate(&coins, 0, first, kwu(to), tip, Some(&prev), &["cosa"]);
        assert_eq!(
            txs[0].output.iter().map(|o| &o.script_pubkey).collect::<Vec<_>>(),
            raised[0].output.iter().map(|o| &o.script_pubkey).collect::<Vec<_>>(),
            "the same new addresses"
        );
        taken(&again.transactions[0], &raised[0], &format!("the replacement at {to} sat/kwu of one at {was}"));
        rpc(None, "sendrawtransaction", &[&serialize_hex(&raised[0])]);
        assert!(
            !in_mempool(&txs[0].compute_txid()) && in_mempool(&raised[0].compute_txid()),
            "{was} to {to}: replaced"
        );
    }
    mine(1);
}

/// DERIVED. What Bitcoin Core asks of a replacement, read from the node: the fee must grow by its
/// `incrementalrelayfee` on the replacement's size. The lowest rate of the kit that pays it is taken.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn derived_core_takes_a_replacement_once_it_adds_its_incremental_relay_fee_on_the_replacement_s_size() {
    let _alone = alone();
    let (prev, coins) = three_coins(46);
    let (first, tip) = (fresh(3), Some(height()));
    let (plan, txs) = migrate(&coins, 0, first, kwu(250), tip, Some(&prev), &["cosa"]);
    rpc(None, "sendrawtransaction", &[&serialize_hex(&txs[0])]);
    let paid = plan.transactions[0].fee.to_sat();
    let more = (env().incremental_sat_kvb * plan.transactions[0].weight.to_vbytes_ceil()).div_ceil(1_000);
    let enough = (251..)
        .find(|r| {
            make(&coins, 0, first, kwu(*r), tip, Grouping::OneTransaction).expect("plan").0.transactions[0].fee.to_sat()
                >= paid + more
        })
        .expect("a rate");
    let (again, raised) = migrate(&coins, 0, first, kwu(enough), tip, Some(&prev), &["cosa"]);
    taken(&again.transactions[0], &raised[0], &format!("the replacement at {enough} sat/kwu"));
    eprintln!("audit3: a transaction at 250 sat/kwu ({paid} sats) is replaced from {enough} sat/kwu ({} sats): {more} sats more, incrementalrelayfee {} sat/kvB", again.transactions[0].fee.to_sat(), env().incremental_sat_kvb);
    mine(1);
}

// RED: a plan made again at a higher rate while the first transaction waits is announced as its
// replacement whatever the raise ("this plan replaces it (the fee bump)", crates/bmk-ops/src/
// migrate.rs:555; the planner test passing_every_input_signals_replacement_and_a_plan_made_again_
// at_a_higher_rate_replaces_the_first says the same). Bitcoin Core takes a replacement only if its
// fee grows by incrementalrelayfee (100 sat/kvB in 32.1, read from the node: getmempoolinfo) on
// its size. The next rate the kit knows above 1 sat/vB (251 sat per 1,000 weight units, 1.004
// sat/vB) is refused ("insufficient fee"): the person signs again for nothing.
// Severity: LOW (nothing moves; the refusal comes at broadcast, after the signers signed).
// Fix proposed: say the minimum in that warning (the first fee plus the node's incremental relay
// fee on the new size), and have `bmk-facts esplora` record the fee and size of the waiting
// transaction in `mempool_spends` so that the plan refuses a raise no node takes. Published
// vectors: unchanged. API: unchanged (a text, and optional members of the facts).
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn breaking_a_plan_made_again_at_the_next_higher_rate_replaces_the_transaction_that_waits() {
    let _alone = alone();
    let (prev, coins) = three_coins(48);
    let (first, tip) = (fresh(3), Some(height()));
    let (plan, txs) = migrate(&coins, 0, first, kwu(250), tip, Some(&prev), &["cosa"]);
    rpc(None, "sendrawtransaction", &[&serialize_hex(&txs[0])]);
    let (again, raised) = migrate(&coins, 0, first, kwu(251), tip, Some(&prev), &["cosa"]);
    let v = accept(&raised[0]);
    mine(1);
    assert_eq!(
        v["allowed"],
        true,
        "the plan made again pays {} sats where the first paid {}, and Bitcoin Core 32.1 refuses it as a \
         replacement: {}",
        again.transactions[0].fee.to_sat(),
        plan.transactions[0].fee.to_sat(),
        reason(&v)
    );
}

fn unspent_on(script: &ScriptBuf) -> Vec<String> {
    let scan = rpc(None, "scantxoutset", &["start", &json!([format!("raw({})", script.to_hex_string())]).to_string()]);
    scan["unspents"]
        .as_array()
        .expect("unspents")
        .iter()
        .map(|u| u["txid"].as_str().expect("txid").to_string())
        .collect()
}

/// INVERSE. The first transaction confirms while its replacement is being signed: Bitcoin Core
/// refuses the replacement (its inputs are spent) and each new address holds one output, the first
/// transaction's. The block is then reorganised away: the first transaction is back in the mempool,
/// the replacement takes its place and confirms, and each new address still holds one output, now
/// the replacement's. No address is paid twice either way.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn inverse_the_first_transaction_confirmed_refuses_its_replacement_and_a_reorganisation_lets_it_in() {
    let _alone = alone();
    let (prev, coins) = three_coins(50);
    let (first, tip) = (fresh(3), Some(height()));
    let (_, txs) = migrate(&coins, 0, first, kwu(250), tip, Some(&prev), &["cosa"]);
    let (_, raised) = migrate(&coins, 0, first, kwu(500), tip, Some(&prev), &["cosa"]);
    let (one, two) = (txs[0].compute_txid().to_string(), raised[0].compute_txid().to_string());
    rpc(None, "sendrawtransaction", &[&serialize_hex(&txs[0])]);
    let block = mine(1).remove(0);
    let v = accept(&raised[0]);
    assert_eq!(v["allowed"], false, "the replacement of a confirmed transaction is refused");
    eprintln!("audit3: the replacement of a confirmed transaction: {}", reason(&v));
    for o in &txs[0].output {
        assert_eq!(unspent_on(&o.script_pubkey), vec![one.clone()], "one output on each new address");
    }
    // The reorganisation: the block is no longer part of the chain.
    rpc(None, "invalidateblock", &[&block]);
    assert!(in_mempool(&txs[0].compute_txid()), "the first transaction is back in the mempool");
    let v = accept(&raised[0]);
    assert_eq!(v["allowed"], true, "after the reorganisation the replacement is taken: {}", reason(&v));
    rpc(None, "sendrawtransaction", &[&serialize_hex(&raised[0])]);
    mine(2);
    for o in &raised[0].output {
        assert_eq!(unspent_on(&o.script_pubkey), vec![two.clone()], "one output on each new address");
    }
    assert!(
        cli(None, "gettxout", &[one, "0".to_string()]).is_ok_and(|out| out.is_empty()),
        "the first transaction's outputs do not exist"
    );
}

/// INVERSE. The lock time is the tip the facts state. At the real tip, or one block under, Bitcoin
/// Core takes the transaction; one block above, it is not final and Bitcoin Core refuses it, until
/// that block is mined.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn inverse_a_lock_time_one_block_above_the_tip_is_not_final_for_core() {
    let _alone = alone();
    let (_, coins) = fund_coins(&[(4, 60, 90_000)]);
    let (tip, first) = (height(), fresh(1));
    let at = |lock: u32| migrate(&coins, 0, first, kwu(250), Some(lock), None, &["cosa"]);
    for lock in [tip, tip - 1] {
        let (plan, txs) = at(lock);
        assert_eq!(txs[0].lock_time.to_consensus_u32(), lock);
        taken(&plan.transactions[0], &txs[0], &format!("a lock time of {lock} at the tip {tip}"));
    }
    let (plan, txs) = at(tip + 1);
    let v = accept(&txs[0]);
    assert_eq!(
        (v["allowed"].clone(), reason(&v)),
        (json!(false), "non-final".to_string()),
        "one block above the tip: {v}"
    );
    mine(1);
    taken(&plan.transactions[0], &txs[0], "the same transaction once that block is mined");
}

/// BREAKING. An answer Bitcoin Core signs with any sighash type but ALL (DEFAULT for Taproot) is
/// refused by the kit, whether Bitcoin Core finalized it or not; with ALL or DEFAULT it finalizes to
/// a transaction Bitcoin Core takes.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn breaking_an_answer_signed_with_any_sighash_type_but_all_is_refused() {
    let _alone = alone();
    let (funding, coins) = fund_coins(&[(2, 52, 80_000), (1, 52, 70_000), (4, 52, 60_000), (3, 52, 50_000)]);
    let (plan, file) = make(&coins, 0, fresh(4), kwu(250), Some(height()), Grouping::OneTransaction).expect("plan");
    let own = ours(&file, Some(&serialize_hex(&funding))).remove(0);
    for good in ["DEFAULT", "ALL"] {
        let a = core_sign("cosa", &own.to_string(), good, false).expect("signed");
        let tx = kit_finalize(&file, 0, &own, &[a]).unwrap_or_else(|e| panic!("{good}: {e}"));
        taken(&plan.transactions[0], &tx, &format!("signed with {good}"));
    }
    let mut refused = 0;
    for other in ["NONE", "SINGLE", "ALL|ANYONECANPAY", "NONE|ANYONECANPAY", "SINGLE|ANYONECANPAY"] {
        for finalized in [false, true] {
            // Bitcoin Core may itself refuse to sign with that type: then there is no answer to read.
            let Ok(a) = core_sign("cosa", &own.to_string(), other, finalized) else { continue };
            let got = kit_finalize(&file, 0, &own, &[a]);
            assert!(got.is_err(), "an answer signed with {other} (finalized by the signer: {finalized}) is finalized");
            refused += 1;
        }
    }
    assert!(refused >= 5, "Bitcoin Core signed with too few of the other types to tell: {refused}");
    eprintln!("audit3: {refused} answers signed with another sighash type, all refused");
}

/// PASSING. The partial signatures of the three multisig types, from three cosigners, in every
/// order and every number: one alone is refused; any two or the three, in any order, finalize to
/// the same transaction for the same cosigners, which Bitcoin Core takes; so does one PSBT signed by
/// two cosigners in turn.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn passing_the_partial_signatures_of_a_multisig_finalize_in_every_order_to_a_transaction_core_takes() {
    let _alone = alone();
    let (funding, coins) = fund_coins(&[(5, 54, 80_000), (6, 54, 70_000), (7, 54, 60_000)]);
    let (plan, file) = make(&coins, 3, fresh(3), kwu(250), Some(height()), Grouping::OneTransaction).expect("plan");
    let own = ours(&file, Some(&serialize_hex(&funding))).remove(0);
    let names = ["cosa", "cosb", "cosc"];
    let answers: Vec<String> =
        names.iter().map(|w| core_sign(w, &own.to_string(), "DEFAULT", false).expect("signed")).collect();
    for alone in &answers {
        assert!(
            kit_finalize(&file, 0, &own, std::slice::from_ref(alone)).is_err(),
            "one signature of two is finalized"
        );
    }
    let orders: [&[usize]; 12] = [
        &[0, 1],
        &[1, 0],
        &[0, 2],
        &[2, 0],
        &[1, 2],
        &[2, 1],
        &[0, 1, 2],
        &[0, 2, 1],
        &[1, 0, 2],
        &[1, 2, 0],
        &[2, 0, 1],
        &[2, 1, 0],
    ];
    let mut by_set: std::collections::BTreeMap<Vec<usize>, Vec<u8>> = std::collections::BTreeMap::new();
    for order in orders {
        let given: Vec<String> = order.iter().map(|i| answers[*i].clone()).collect();
        let tx = kit_finalize(&file, 0, &own, &given).unwrap_or_else(|e| panic!("cosigners {order:?}: {e}"));
        taken(&plan.transactions[0], &tx, &format!("cosigners {order:?}"));
        let mut set = order.to_vec();
        set.sort_unstable();
        let bytes = serialize(&tx);
        assert_eq!(
            by_set.entry(set).or_insert_with(|| bytes.clone()),
            &bytes,
            "cosigners {order:?}: the order changes the transaction"
        );
    }
    // One PSBT that goes from a cosigner to the next.
    let passed_on = core_sign("cosc", &answers[1], "DEFAULT", false).expect("signed in turn");
    let tx = kit_finalize(&file, 0, &own, std::slice::from_ref(&passed_on)).expect("signed in turn");
    taken(&plan.transactions[0], &tx, "one PSBT signed by two cosigners in turn");
    assert_eq!(serialize(&tx), by_set[&vec![1, 2]], "the same transaction as their two answers");

    // NEUTRAL part: the same answer as a version 2 PSBT (BIP 370) finalizes to the same transaction.
    let v0 = answer(passed_on.as_bytes()).expect("answer").serialize();
    let v2 = bmk_psbt::convert(&v0, bmk_psbt::PsbtVersion::V2, false).expect("version 2").bytes;
    assert_ne!(v0, v2);
    let from_v2 = finalize(&file, 0, &own, &[answer(&v2).expect("a version 2 answer")]).expect("finalized").tx;
    assert_eq!(serialize(&from_v2), serialize(&tx), "a version 2 answer gives the same transaction");
}

/// DERIVED. The transaction Bitcoin Core finalized, given back as the answer with one bit changed
/// at each byte in turn: the kit refuses it or finalizes the plan's transaction byte for byte (a
/// byte it never reads from an answer: a key or a script it rebuilds itself); it never panics and
/// never gives another transaction.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn derived_a_finalized_transaction_altered_at_any_byte_is_refused_or_finalizes_to_the_plan_s() {
    let _alone = alone();
    let (funding, coins) = fund_coins(&[
        (0, 56, 80_000),
        (1, 56, 70_000),
        (2, 56, 60_000),
        (3, 56, 50_000),
        (4, 56, 40_000),
        (8, 56, 30_000),
    ]);
    let (plan, file) = make(&coins, 0, fresh(6), kwu(250), Some(height()), Grouping::OneTransaction).expect("plan");
    let own = ours(&file, Some(&serialize_hex(&funding))).remove(0);
    let signed = core_sign("cosa", &own.to_string(), "DEFAULT", true).expect("signed");
    let done = rpc(None, "finalizepsbt", &[&signed, "true"]);
    assert_eq!(done["complete"], true, "Bitcoin Core finalizes: {done}");
    let core_tx: Transaction = deserialize_hex(done["hex"].as_str().expect("hex")).expect("transaction");
    let raw = serialize(&core_tx);
    let reference = kit_finalize(&file, 0, &own, &[raw.to_lower_hex_string()]).expect("the transaction as the answer");
    assert_eq!(serialize(&reference), raw, "the kit rebuilds the transaction Bitcoin Core finalized, byte for byte");
    taken(&plan.transactions[0], &reference, "the six single-signature types");
    let (mut refused, mut same) = (0, 0);
    for at in 0..raw.len() {
        for bit in [0x01u8, 0x80] {
            let mut changed = raw.clone();
            changed[at] ^= bit;
            let hex = changed.to_lower_hex_string();
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| kit_finalize(&file, 0, &own, &[hex])));
            match outcome {
                Err(_) => panic!("byte {at} xor {bit:#04x}: the kit panics on the answer"),
                Ok(Err(_)) => refused += 1,
                Ok(Ok(tx)) => {
                    assert_eq!(serialize(&tx), raw, "byte {at} xor {bit:#04x}: another transaction comes out");
                    same += 1;
                }
            }
        }
    }
    eprintln!(
        "audit3: {} bytes, two bits each: {refused} answers refused, {same} finalized to the plan's transaction",
        raw.len()
    );
    assert!(refused > same, "most changes touch what the kit checks");
}

/// BREAKING. A valid answer for another transaction of the same plan is refused, as the kit's
/// own PSBT of that other transaction is; each answer finalizes its own transaction.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn breaking_a_valid_answer_for_another_transaction_of_the_same_plan_is_refused() {
    let _alone = alone();
    let (_, mut coins) = fund_coins(&[(4, 58, 80_000), (4, 59, 70_000)]);
    coins[0].cluster = Some("savings".to_string());
    coins[1].cluster = Some("spending".to_string());
    let (plan, file) = make(&coins, 0, fresh(2), kwu(250), Some(height()), Grouping::OnePerCluster).expect("plan");
    assert_eq!(plan.transactions.len(), 2, "one transaction per label");
    let own = ours(&file, None);
    let answers: Vec<String> =
        own.iter().map(|p| core_sign("cosa", &p.to_string(), "DEFAULT", false).expect("signed")).collect();
    for (n, other) in [(0, 1), (1, 0)] {
        let wrong = kit_finalize(&file, n, &own[n], std::slice::from_ref(&answers[other]))
            .expect_err("another transaction's answer");
        assert!(wrong.contains("not the plan's transaction"), "{wrong}");
        let wrong = kit_finalize(&file, n, &own[other], std::slice::from_ref(&answers[n]))
            .expect_err("another transaction's PSBT");
        assert!(wrong.contains("not the plan's transaction"), "{wrong}");
        let tx = kit_finalize(&file, n, &own[n], std::slice::from_ref(&answers[n])).expect("its own answer");
        taken(&plan.transactions[n], &tx, &format!("transaction {n} of the plan"));
    }
}

/// BREAKING. A legacy input (its signature commits to no amount) without its full previous
/// transaction: the kit writes no PSBT for it, and with a PSBT stripped of that transaction it
/// refuses to finalize an answer Bitcoin Core signed; with it, the transaction is finalized and
/// taken. A Taproot input needs none.
#[test]
#[ignore = "needs the container audit3-fonds-core: run crates/bmk-ops/tests/audit3_core_oracle.sh"]
fn breaking_a_legacy_input_without_its_previous_transaction_gets_no_psbt_and_no_finalization() {
    let _alone = alone();
    let (funding, coins) = fund_coins(&[(1, 57, 80_000), (0, 57, 70_000), (4, 57, 60_000)]);
    let (plan, file) = make(&coins, 0, fresh(3), kwu(250), Some(height()), Grouping::OneTransaction).expect("plan");
    let none =
        psbts(&file, None, signer("bitcoin-core").expect("signer")).err().expect("no PSBT without the transaction");
    assert!(none.message.contains(&funding.compute_txid().to_string()), "the refusal names the transaction: {none}");
    let own = ours(&file, Some(&serialize_hex(&funding))).remove(0);
    let signed = core_sign("cosa", &own.to_string(), "DEFAULT", false).expect("signed");
    let mut stripped = own.clone();
    for input in &mut stripped.inputs {
        input.non_witness_utxo = None;
    }
    let refused =
        kit_finalize(&file, 0, &stripped, std::slice::from_ref(&signed)).expect_err("no proof of the amounts");
    assert!(refused.contains("a legacy input, whose amount only its full previous transaction proves"), "{refused}");
    let tx = kit_finalize(&file, 0, &own, &[signed]).expect("with the previous transaction");
    taken(&plan.transactions[0], &tx, "two legacy inputs and a Taproot one");
}

//! The matrix on the main network of 2026-12-14 (`examples/mainnet-matrix-2026-12/`): the migrations
//! version 0.1.3 made on Bitcoin's main network before its release, each by a path the proof of 0.1.2
//! had not taken, the chain read through public servers, the transactions signed by Bitcoin Core and
//! by Locker Vault. Replayed here offline with the kit as it is now, from the folder's files, in the
//! five classes. The files are those the kit wrote in 0.1.3, and stay so: a later version takes the
//! same decisions on the same facts, and where a fix made after a migration changed what the kit
//! says, the difference is named with its commit.
//!
//!   PASSING   for each migration, the facts give the report, the report and the facts the plan, the
//!             plan its PSBT, and the signers' answers the transaction that was sent, to the byte; the
//!             facts read after give the report after, and the check after holds:
//!             * three address types (legacy, nested SegWit, SegWit), by the command line and by the
//!               local API, whose results the folder keeps too;
//!             * small Taproot outputs, from the window's files: the first plan at both rates the
//!               window made it at, and the PSBT and the transaction of each step. The window keeps
//!               the report it reads after a transaction, not the facts: its second and third plans
//!               cannot be made again (DERIVED holds them to their reports), but their PSBTs and
//!               transactions are, and the window's last check holds;
//!             * the 2-of-3 multisig under the custodian's gate, the answer of its two cosigners
//!               finalized, the log the replay writes holding the custodian's events for the same
//!               steps; since 0472781 the gate prints every check, held or not, where the kit of the
//!               migration printed the two quorums only;
//!             * the Locker Vault account: the reports of its watch-only code, of its four chains and
//!               of Bitcoin Core's descriptors of the same account, the plan, the PSBT and the parts of
//!               the code shown to its camera, the transaction from the parts of its answer, whose
//!               advice since 3959cc0 posts the hex alone; read again later, the plan made from the code
//!               itself (af0db70), and the plan without the small outputs refused, which since f1eaabf
//!               says the output stays for being small, where the kit of that reading said that no
//!               output was exposed at rest or undetermined;
//!   BREAKING  a signature changed in each signer's answer (Bitcoin Core's Schnorr and ECDSA, a
//!             cosigner's of the multisig, Locker Vault's), facts that are not the report's, a plan
//!             whose fee was rewritten, the multisig with one cosigner's answer or one approval of its
//!             plan: each is refused, and nothing is written;
//!   NEUTRAL   the replay leaves every file of the folder as it is; the custodian's log, copied and
//!             appended to by the gate, keeps its lines first, its chain and its checkpoint; the wallet
//!             of the small Taproot outputs as it was pasted, in Bitcoin Core's notation, gives the
//!             report of the window's reading, to the byte;
//!   INVERSE   each transaction gives back its txid, spends exactly the inputs of its plan and pays its
//!             outputs, at its fee, and nothing else: without its signatures it is the plan's unsigned
//!             transaction; the return spends exactly what the confirmed migrations paid but the three
//!             address types', and pays the proof's wallet; Locker Vault's code, its four chains and
//!             Bitcoin Core's descriptors of the account find the same output;
//!   DERIVED   the guide's page on the matrix and the folder's README cite exactly the txids the chain
//!             holds, each linked to mempool.space, and the replaced one by its short form only; the
//!             custodian's log is made again line by line from the steps at the times it recorded, its
//!             checkpoint verified, and both exports to the byte; every report holds its digest and the
//!             SHA-256 of its facts, every plan names its report; SHA256SUMS holds and covers every
//!             file.
//!
//! Public data only: public descriptors, Locker Vault's watch-only code, chain data, reports, plans,
//! PSBTs, signers' answers, transactions, and the custodian's policy, approvals, log and exports.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::DisplayHex as _;
use bitcoin::psbt::Psbt;
use bitcoin::{ScriptBuf, Transaction, Witness};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// The version of the kit that made the matrix's files.
const MATRIX_VERSION: &str = "0.1.3";
/// This version of the kit.
const KIT_VERSION: &str = env!("CARGO_PKG_VERSION");

fn matrix(file: &str) -> PathBuf {
    Path::new(ROOT).join("examples/mainnet-matrix-2026-12").join(file)
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn json(path: &Path) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|x| (*x).to_string()).collect()
}

fn bmk(args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// Asserts that a command of the kit succeeded.
fn ok(o: &Output, what: &str) {
    assert_eq!(code(o), 0, "{what}: {}", stderr(o));
}

/// A fresh directory for one test's files.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bmk-mainnet-matrix-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn txids() -> Value {
    json(&matrix("txids.json"))
}

/// The migrations' transactions: the folder of each, its txid and its outcome, in the order they were
/// sent.
fn migrations() -> Vec<(String, String, String)> {
    txids()["migrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let field = |k: &str| m[k].as_str().unwrap().to_string();
            (field("dir"), field("txid"), field("outcome"))
        })
        .collect()
}

/// The txid of the transaction whose folder is `dir`.
fn txid_of(dir: &str) -> String {
    migrations().into_iter().find(|(d, _, _)| d == dir).unwrap_or_else(|| panic!("{dir}: no transaction")).1
}

/// The plan of a transaction's folder and the transaction finalized: the window saves it as
/// `tx-1.hex`, the command line where `--out` said.
fn plan_and_transaction(dir: &str) -> (PathBuf, PathBuf) {
    let tx = if dir.starts_with("small-taproot/") { "tx-1.hex" } else { "tx.hex" };
    (matrix(&format!("{dir}/plan.json")), matrix(&format!("{dir}/{tx}")))
}

/// Line `n` (from 1) of a file of the folder.
fn nth_line(file: &str, n: usize) -> String {
    read(&matrix(file)).lines().nth(n - 1).unwrap_or_else(|| panic!("{file}: no line {n}")).trim().to_string()
}

/// `--descriptor D` for each line of a file of the folder, in its order.
fn descriptor_args(file: &str) -> Vec<String> {
    read(&matrix(file))
        .lines()
        .filter(|l| !l.trim().is_empty())
        .flat_map(|l| ["--descriptor".to_string(), l.trim().to_string()])
        .collect()
}

/// `bmk scan` of `facts` for a wallet given by `wallet` (its `--descriptor` and `--descriptor-file`
/// arguments).
fn scan(facts: &Path, wallet: &[String], out: &Path) -> Output {
    let mut a = strings(&["scan", "--facts"]);
    a.push(s(facts));
    a.extend(strings(&["--network", "bitcoin"]));
    a.extend_from_slice(wallet);
    a.extend(["--out".to_string(), s(out)]);
    bmk(&a)
}

/// How a migration called `bmk plan`, but for its report and its facts: its wallet, its destination,
/// its rate, its ceiling and its options. Each read a server's index and accepted its partial history.
struct Planned {
    wallet: Vec<String>,
    destination: String,
    rate: &'static str,
    max_fee: &'static str,
    options: Vec<String>,
}

impl Planned {
    fn run(&self, report: &Path, facts: &Path, out: &Path) -> Output {
        let mut a = strings(&["plan", "--report"]);
        a.push(s(report));
        a.extend(["--facts".to_string(), s(facts)]);
        a.extend(strings(&["--accept-partial-history", "--network", "bitcoin"]));
        a.extend_from_slice(&self.wallet);
        a.extend(["--destination".to_string(), self.destination.clone()]);
        a.extend(strings(&["--fee-rate", self.rate, "--max-fee", self.max_fee]));
        a.extend_from_slice(&self.options);
        a.extend(["--out".to_string(), s(out)]);
        bmk(&a)
    }
}

/// The three address types: six descriptors, the destination the fifth (SegWit, receive).
fn three_address_types() -> Planned {
    Planned {
        wallet: descriptor_args("three-address-types/descriptors.txt"),
        destination: nth_line("three-address-types/descriptors.txt", 5),
        rate: "1.5",
        max_fee: "1500",
        options: strings(&["--include-small"]),
    }
}

/// The small Taproot outputs at `rate`, as the window called it: the four descriptors as it read
/// them, the destination the third (SegWit, receive), one transaction per BIP 329 label.
fn small_taproot(rate: &'static str) -> Planned {
    Planned {
        wallet: descriptor_args("small-taproot/descriptors.txt"),
        destination: nth_line("small-taproot/descriptors.txt", 3),
        rate,
        max_fee: "1500",
        options: vec![
            "--per-cluster".to_string(),
            "--include-small".to_string(),
            "--labels".to_string(),
            s(&matrix("small-taproot/labels.jsonl")),
        ],
    }
}

/// The multisig: its receive and change chains, the destination its receive chain.
fn multisig() -> Planned {
    Planned {
        wallet: descriptor_args("multisig/descriptors.txt"),
        destination: nth_line("multisig/descriptors.txt", 1),
        rate: "1",
        max_fee: "400",
        options: strings(&["--include-small"]),
    }
}

/// The Locker Vault account: its four chains, the destination its SegWit receive chain.
fn vault_account() -> Planned {
    Planned {
        wallet: descriptor_args("vault-account/descriptors.txt"),
        destination: nth_line("vault-account/descriptors.txt", 1),
        rate: "1",
        max_fee: "200",
        options: strings(&["--include-small"]),
    }
}

/// The Locker Vault account read again: its watch-only code given as a file, the destination given
/// beside it.
fn vault_read_again(include_small: bool) -> Planned {
    let destination = nth_line("vault-account/recheck/destination.txt", 1);
    Planned {
        wallet: vec![
            "--descriptor-file".to_string(),
            s(&matrix("vault-account/vault.ur.txt")),
            "--descriptor".to_string(),
            destination.clone(),
        ],
        destination,
        rate: "1",
        max_fee: "200",
        options: if include_small { strings(&["--include-small"]) } else { Vec::new() },
    }
}

/// `bmk psbt` of a plan for `signer`, with the custodian's gate when `gate` gives it.
fn psbt(plan: &Path, facts: &Path, signer: &str, out_dir: &Path, gate: &[String]) -> Output {
    let mut a = strings(&["psbt", "--plan"]);
    a.push(s(plan));
    a.extend(["--facts".to_string(), s(facts), "--signer".to_string(), signer.to_string()]);
    a.extend(["--out-dir".to_string(), s(out_dir)]);
    a.extend_from_slice(gate);
    bmk(&a)
}

/// `bmk finalize` of the plan's first transaction, from its PSBT and the signers' answers, with the
/// custodian's gate when `gate` gives it.
fn finalize(plan: &Path, psbt: &Path, answers: &[PathBuf], out: &Path, gate: &[String]) -> Output {
    let mut a = strings(&["finalize", "--plan"]);
    a.push(s(plan));
    a.extend(["--psbt".to_string(), s(psbt)]);
    for answer in answers {
        a.extend(["--answer".to_string(), s(answer)]);
    }
    a.extend(["--out".to_string(), s(out)]);
    a.extend_from_slice(gate);
    bmk(&a)
}

/// `bmk after`, each planned output needing `confirmations`.
fn after(plan: &Path, before: &Path, after: &Path, confirmations: &str) -> Output {
    let mut a = strings(&["after", "--plan"]);
    a.extend([s(plan), "--before".to_string(), s(before), "--after".to_string(), s(after)]);
    a.extend(strings(&["--min-confirmations", confirmations]));
    bmk(&a)
}

/// The custodian's gate of the multisig: its policy, the approvals `approvals` and the log `log`.
fn gate(approvals: &Path, log: &Path) -> Vec<String> {
    vec![
        "--policy".to_string(),
        s(&matrix("multisig/custody/policy.json")),
        "--approvals".to_string(),
        s(approvals),
        "--log".to_string(),
        s(log),
    ]
}

/// A report of the matrix as this version of the kit writes it from the same facts: the same text,
/// but for the tool's version it names and the digest over its content, should this version not be
/// 0.1.3, which made it.
fn report_at_this_version(report: &str) -> String {
    let was: Value = serde_json::from_str(report).unwrap();
    assert_eq!(was["tool"]["version"], MATRIX_VERSION, "the matrix's report names the version that made it");
    let old = was["digest"].as_str().unwrap();
    assert_eq!(bmk_scan::canonical::report_digest(&was), old, "the matrix's report holds its digest");
    if KIT_VERSION == MATRIX_VERSION {
        return report.to_string();
    }
    let named = format!("\"name\": \"btc-migration-kit\",\n    \"version\": \"{MATRIX_VERSION}\"");
    assert_eq!(report.matches(&named).count(), 1, "the tool named once");
    let text = report.replace(&named, &named.replace(MATRIX_VERSION, KIT_VERSION));
    let digest = bmk_scan::canonical::report_digest(&serde_json::from_str(&text).unwrap());
    assert_eq!(text.matches(old).count(), 1, "the digest written once");
    text.replace(old, &digest)
}

/// Asserts that `made`, which the replay wrote, is the folder's `file` to the byte.
fn same(made: &Path, file: &str, what: &str) {
    assert_eq!(read(made), read(&matrix(file)), "{what}");
}

/// Asserts that the report `made` is the folder's `file`, as this version writes it.
fn same_report(made: &Path, file: &str, what: &str) {
    assert_eq!(read(made), report_at_this_version(&read(&matrix(file))), "{what}");
}

/// Asserts that a finalization was refused for its signatures, and wrote no transaction.
fn refused(o: &Output, out: &Path, what: &str) {
    assert_eq!(code(o), 7, "{what}: {}", stderr(o));
    assert!(stderr(o).contains("not finalized"), "{what}: {}", stderr(o));
    assert!(!out.exists(), "{what}: no transaction written");
}

/// Asserts that a finalization's messages give the txid of the folder `dir`.
fn finalized(o: &Output, dir: &str) {
    let txid = txid_of(dir);
    assert!(stderr(o).contains(&format!("finalized: txid {txid}")), "{dir}: {}", stderr(o));
}

/// The three address types made again in `dir` by the command line.
fn replay_three_address_types(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let at = |f: &str| matrix(&format!("three-address-types/{f}"));
    let wallet = descriptor_args("three-address-types/descriptors.txt");
    ok(&scan(&at("facts.json"), &wallet, &dir.join("report.json")), "the report");
    same_report(&dir.join("report.json"), "three-address-types/report.json", "the report");
    ok(&three_address_types().run(&at("report.json"), &at("facts.json"), &dir.join("plan.json")), "the plan");
    same(&dir.join("plan.json"), "three-address-types/plan.json", "the plan");
    ok(&psbt(&at("plan.json"), &at("facts.json"), "bitcoin-core", dir, &[]), "the PSBT");
    same(&dir.join("tx-0.psbt.txt"), "three-address-types/tx-0.psbt.txt", "the PSBT");
    let o = finalize(&at("plan.json"), &at("tx-0.psbt.txt"), &[at("tx-0.signed.psbt.txt")], &dir.join("tx.hex"), &[]);
    ok(&o, "the transaction");
    same(&dir.join("tx.hex"), "three-address-types/tx.hex", "the finalized transaction");
    finalized(&o, "three-address-types");
    ok(&scan(&at("after/facts-after.json"), &wallet, &dir.join("report-after.json")), "the report after");
    same_report(&dir.join("report-after.json"), "three-address-types/after/report-after.json", "the report after");
    ok(&after(&at("plan.json"), &at("report.json"), &at("after/report-after.json"), "6"), "the check after");
}

/// The small Taproot outputs made again in `dir`: the report and the first plan at both rates, then
/// the PSBT and the transaction of each step, the previous transaction of their inputs (the funding)
/// read from the facts before; the second and third plans' own facts were not kept.
fn replay_small_taproot(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let at = |f: &str| matrix(&format!("small-taproot/{f}"));
    ok(&scan(&at("facts.json"), &descriptor_args("small-taproot/descriptors.txt"), &dir.join("report.json")), "report");
    same_report(&dir.join("report.json"), "small-taproot/report.json", "the report");
    for (rate, file) in [("0.5", "1-first/plan-at-0.5.json"), ("1.5", "1-first/plan.json")] {
        let out = dir.join(format!("plan-{rate}.json"));
        ok(&small_taproot(rate).run(&at("report.json"), &at("facts.json"), &out), "the first plan");
        same(&out, &format!("small-taproot/{file}"), &format!("the first plan at {rate} sat/vB"));
    }
    for step in ["1-first", "2-second", "3-raised"] {
        let made = dir.join(step);
        let plan = at(&format!("{step}/plan.json"));
        ok(&psbt(&plan, &at("facts.json"), "bitcoin-core", &made, &[]), step);
        same(&made.join("tx-0.psbt.txt"), &format!("small-taproot/{step}/tx-1.psbt.txt"), &format!("{step}: the PSBT"));
        let answer = at(&format!("{step}/tx-1.signed.psbt.txt"));
        let o = finalize(&plan, &at(&format!("{step}/tx-1.psbt.txt")), &[answer], &made.join("tx.hex"), &[]);
        ok(&o, step);
        same(&made.join("tx.hex"), &format!("small-taproot/{step}/tx-1.hex"), &format!("{step}: the transaction"));
        finalized(&o, &format!("small-taproot/{step}"));
    }
    // The window's last check: the raised plan, the report it was made from, the report after.
    ok(&after(&at("3-raised/plan.json"), &at("3-raised/report.json"), &at("after/report-after.json"), "6"), "after");
}

/// The multisig made again in `dir`, the custodian's gate appending to `log`.
fn replay_multisig(dir: &Path, log: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let at = |f: &str| matrix(&format!("multisig/{f}"));
    let wallet = descriptor_args("multisig/descriptors.txt");
    ok(&scan(&at("facts.json"), &wallet, &dir.join("report.json")), "the report");
    same_report(&dir.join("report.json"), "multisig/report.json", "the report");
    ok(&multisig().run(&at("report.json"), &at("facts.json"), &dir.join("plan.json")), "the plan");
    same(&dir.join("plan.json"), "multisig/plan.json", "the plan");
    let gate = gate(&at("custody/approvals.jsonl"), log);
    let o = psbt(&at("plan.json"), &at("facts.json"), "bitcoin-core", dir, &gate);
    ok(&o, "the PSBT");
    same(&dir.join("tx-0.psbt.txt"), "multisig/psbt/tx-0.psbt.txt", "the PSBT, under the custodian's gate");
    // Since 0472781 the gate prints every check, held or not; the kit of the migration printed the two
    // quorums only.
    for line in [
        "ok   the fee rate is under the policy's: 1 sat/vB, at most 2",
        "ok   plan approved by 2 of 2 needed: Treasury, Risk",
    ] {
        assert!(stderr(&o).contains(line), "{line}: {}", stderr(&o));
    }
    let o = finalize(&at("plan.json"), &at("psbt/tx-0.psbt.txt"), &[at("answer.psbt.txt")], &dir.join("tx.hex"), &gate);
    ok(&o, "the transaction");
    same(&dir.join("tx.hex"), "multisig/tx.hex", "the finalized transaction, with both cosigners' signatures");
    finalized(&o, "multisig");
    ok(&scan(&at("after/facts-after.json"), &wallet, &dir.join("report-after.json")), "the report after");
    same_report(&dir.join("report-after.json"), "multisig/after/report-after.json", "the report after");
    ok(&after(&at("plan.json"), &at("report.json"), &at("after/report-after.json"), "1"), "the check after");
}

/// The Locker Vault account made again in `dir`, then its second reading.
fn replay_vault_account(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let at = |f: &str| matrix(&format!("vault-account/{f}"));
    // The account given three ways to the scan, from the same facts: Locker Vault's watch-only code,
    // its four chains, Bitcoin Core's descriptors of the same account.
    let singles = descriptor_args("vault-account/descriptors.txt");
    for (wallet, report) in [
        (vec!["--descriptor-file".to_string(), s(&at("vault.ur.txt"))], "report.json"),
        (singles.clone(), "report-singles.json"),
        (vec!["--descriptor-file".to_string(), s(&at("mirror-descriptors.txt"))], "report-mirror.json"),
    ] {
        ok(&scan(&at("facts.json"), &wallet, &dir.join(report)), report);
        same_report(&dir.join(report), &format!("vault-account/{report}"), report);
    }
    ok(&vault_account().run(&at("report-singles.json"), &at("facts.json"), &dir.join("plan.json")), "the plan");
    same(&dir.join("plan.json"), "vault-account/plan.json", "the plan");
    ok(&psbt(&at("plan.json"), &at("facts.json"), "locker-vault", dir, &[]), "the PSBT");
    same(&dir.join("tx-0.psbt.txt"), "vault-account/psbt/tx-0.psbt.txt", "the PSBT");
    same(&dir.join("tx-0.ur.txt"), "vault-account/psbt/tx-0.ur.txt", "the parts of the code shown to its camera");
    let o = finalize(&at("plan.json"), &at("psbt/tx-0.psbt.txt"), &[at("answer.ur.txt")], &dir.join("tx.hex"), &[]);
    ok(&o, "the transaction");
    same(&dir.join("tx.hex"), "vault-account/tx.hex", "the finalized transaction, from the parts of its answer");
    finalized(&o, "vault-account");
    // Since 3959cc0 the advice posts the hex alone: the migration found mempool.space refusing the
    // file's line break.
    assert!(stderr(&o).contains("POST the hex alone"), "{}", stderr(&o));
    ok(&scan(&at("after/facts-after.json"), &singles, &dir.join("report-after.json")), "the report after");
    same_report(&dir.join("report-after.json"), "vault-account/after/report-after.json", "the report after");
    ok(&after(&at("plan.json"), &at("report-singles.json"), &at("after/report-after.json"), "1"), "the check after");

    // Read again later: the scan and the plan given the account's code itself, the destination beside it.
    let again = |f: &str| at(&format!("recheck/{f}"));
    ok(&scan(&again("facts.json"), &vault_read_again(true).wallet, &dir.join("again.json")), "read again");
    same_report(&dir.join("again.json"), "vault-account/recheck/report.json", "read again: the report");
    let plan = dir.join("again-plan.json");
    ok(&vault_read_again(true).run(&again("report.json"), &again("facts.json"), &plan), "read again: the plan");
    same(&plan, "vault-account/recheck/plan.json", "read again: the plan made from the code");
    // Without the small outputs, no plan; since f1eaabf the refusal says why, where the kit of that
    // reading (af0db70) said that no output was exposed at rest or undetermined.
    let none = dir.join("again-plan-without-small.json");
    let o = vault_read_again(false).run(&again("report.json"), &again("facts.json"), &none);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("the 1 output(s) exposed at rest or undetermined are of 10,000 sats or less"),
        "{}",
        stderr(&o)
    );
    assert!(!stderr(&o).contains("no output is exposed at rest or undetermined"), "{}", stderr(&o));
    assert!(!none.exists(), "no plan written");
}

/// The local API's result for `method`, called as its caller called it.
fn call(method: &str, params: Value) -> Value {
    bmk_api::call(method, &params, &bmk_api::Server::default())
        .result
        .unwrap_or_else(|e| panic!("{method}: {}", e.message))
}

/// Every file of the folder, by its path in the folder, with its SHA-256 (hidden files aside).
fn folder_sums() -> BTreeMap<String, String> {
    fn walk(dir: &Path, base: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
                continue;
            }
            if path.is_dir() {
                walk(&path, base, out);
            } else {
                let name = path.strip_prefix(base).unwrap().to_str().unwrap().replace('\\', "/");
                out.insert(name, sha256::Hash::hash(&std::fs::read(&path).unwrap()).to_string());
            }
        }
    }
    let base = matrix("");
    let mut out = BTreeMap::new();
    walk(&base, &base, &mut out);
    out
}

/// The 64-hex words of a text, as a set.
fn hex64(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|w| w.len() == 64 && w.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)))
        .map(str::to_string)
        .collect()
}

#[test]
fn passing_three_address_types_are_made_again_to_the_byte_by_the_command_line_and_by_the_local_api() {
    let dir = scratch("three");
    replay_three_address_types(&dir);

    // The local API, called as its caller called it: the same report, plan and transaction, and the
    // results the caller saved.
    let at = |f: &str| matrix(&format!("three-address-types/{f}"));
    let descriptors: Vec<String> =
        read(&at("descriptors.txt")).lines().filter(|l| !l.trim().is_empty()).map(|l| l.trim().to_string()).collect();
    let facts = read(&at("facts.json"));
    let scanned = call("scan", json!({ "network": "bitcoin", "descriptors": descriptors, "facts": facts }));
    let report = report_at_this_version(&read(&at("report.json")));
    assert_eq!(scanned["report"].as_str(), Some(report.as_str()), "the API's report");
    let planned = call(
        "plan",
        json!({
            "network": "bitcoin",
            "report": read(&at("report.json")),
            "facts": facts,
            "descriptors": descriptors,
            "destination": nth_line("three-address-types/descriptors.txt", 5),
            "fee_rate": 1.5,
            "max_fee": 1500,
            "include_small": true,
            "accept_partial_history": true,
        }),
    );
    assert_eq!(planned["plan"].as_str(), Some(read(&at("plan.json")).as_str()), "the API's plan");
    let written = call("psbt", json!({ "plan": read(&at("plan.json")), "facts": facts, "signer": "bitcoin-core" }));
    assert_eq!(written, json(&at("api-psbt.json")), "the API's PSBT");
    let done = call(
        "finalize",
        json!({
            "plan": read(&at("plan.json")),
            "transaction": 0,
            "psbt": read(&at("tx-0.psbt.txt")).trim(),
            "answers": [read(&at("tx-0.signed.psbt.txt")).trim()],
        }),
    );
    assert_eq!(done, json(&at("api-finalize.json")), "the API's transaction");
    assert_eq!(format!("{}\n", done["hex"].as_str().unwrap()), read(&at("tx.hex")), "the command line's transaction");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_small_taproot_outputs_are_made_again_from_the_windows_files_all_but_the_plans_without_their_facts() {
    let dir = scratch("taproot");
    replay_small_taproot(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_the_multisig_is_made_again_under_the_custodians_gate_with_its_two_cosigners_answer() {
    let dir = scratch("multisig");
    let log = dir.join("audit.log");
    replay_multisig(&dir, &log);
    // The log the replay wrote holds the custodian's events for the same steps: the gate of bmk psbt,
    // the PSBT written, the gate of bmk finalize, the transaction finalized.
    let events = |text: &str| -> Vec<Value> {
        text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["event"].clone()).collect()
    };
    let custodian = events(&read(&matrix("multisig/custody/audit.log")));
    assert_eq!(events(&read(&log)), custodian[1..5].to_vec(), "the replay's log");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_the_vault_account_is_made_again_from_its_code_and_from_the_parts_of_its_answer() {
    let dir = scratch("vault");
    replay_vault_account(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breaking_a_signature_changed_in_each_signers_answer_is_refused_and_no_transaction_is_written() {
    let dir = scratch("signatures");
    let write = |name: &str, answer: &Psbt| {
        let path = dir.join(name);
        std::fs::write(&path, format!("{answer}\n")).unwrap();
        path
    };
    let flip = |bytes: &mut [u8]| bytes[10] ^= 1;

    // Bitcoin Core's Schnorr signature, in its answer for the small Taproot outputs: finalized as it
    // signs by default, the signature the witness's only item.
    let at = |f: &str| matrix(&format!("small-taproot/1-first/{f}"));
    let mut answer = Psbt::from_str(read(&at("tx-1.signed.psbt.txt")).trim()).unwrap();
    let witness = answer.inputs[0].final_script_witness.take().expect("Bitcoin Core finalized its answer");
    let mut items: Vec<Vec<u8>> = witness.iter().map(<[u8]>::to_vec).collect();
    flip(&mut items[0]);
    answer.inputs[0].final_script_witness = Some(Witness::from_slice(&items));
    let out = dir.join("taproot.hex");
    let o = finalize(&at("plan.json"), &at("tx-1.psbt.txt"), &[write("taproot.psbt.txt", &answer)], &out, &[]);
    refused(&o, &out, "Bitcoin Core's Schnorr signature");

    // Bitcoin Core's ECDSA signature, in its answer for the three address types: the SegWit input's,
    // the first item of a witness that no script comes with.
    let at = |f: &str| matrix(&format!("three-address-types/{f}"));
    let mut answer = Psbt::from_str(read(&at("tx-0.signed.psbt.txt")).trim()).unwrap();
    let n = answer
        .inputs
        .iter()
        .position(|i| i.final_script_sig.is_none() && i.final_script_witness.is_some())
        .expect("the SegWit input");
    let witness = answer.inputs[n].final_script_witness.take().unwrap();
    let mut items: Vec<Vec<u8>> = witness.iter().map(<[u8]>::to_vec).collect();
    flip(&mut items[0]);
    answer.inputs[n].final_script_witness = Some(Witness::from_slice(&items));
    let out = dir.join("segwit.hex");
    let o = finalize(&at("plan.json"), &at("tx-0.psbt.txt"), &[write("segwit.psbt.txt", &answer)], &out, &[]);
    refused(&o, &out, "Bitcoin Core's ECDSA signature");

    // One of the two cosigners' signatures, in the multisig's answer.
    let at = |f: &str| matrix(&format!("multisig/{f}"));
    let mut answer = Psbt::from_str(read(&at("answer.psbt.txt")).trim()).unwrap();
    let key = *answer.inputs[0].partial_sigs.keys().next().expect("the cosigners' signatures");
    let mut bytes = answer.inputs[0].partial_sigs.remove(&key).unwrap().to_vec();
    flip(&mut bytes);
    answer.inputs[0].partial_sigs.insert(key, bitcoin::ecdsa::Signature::from_slice(&bytes).unwrap());
    let out = dir.join("multisig.hex");
    let o = finalize(&at("plan.json"), &at("psbt/tx-0.psbt.txt"), &[write("multisig.psbt.txt", &answer)], &out, &[]);
    refused(&o, &out, "a cosigner's signature");

    // Locker Vault's signature, in its answer read from its parts: the Schnorr signature of the key path.
    let at = |f: &str| matrix(&format!("vault-account/{f}"));
    let mut answer = bmk_ops::migrate::answer(read(&at("answer.ur.txt")).as_bytes()).unwrap();
    let mut signature = answer.inputs[0].tap_key_sig.take().expect("Locker Vault signed by the key path");
    let mut bytes = signature.signature.serialize();
    flip(&mut bytes);
    signature.signature = bitcoin::secp256k1::schnorr::Signature::from_slice(&bytes).unwrap();
    answer.inputs[0].tap_key_sig = Some(signature);
    let out = dir.join("vault.hex");
    let o = finalize(&at("plan.json"), &at("psbt/tx-0.psbt.txt"), &[write("vault.psbt.txt", &answer)], &out, &[]);
    refused(&o, &out, "Locker Vault's signature");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breaking_facts_that_are_not_the_reports_are_refused_by_every_plan_and_no_plan_is_written() {
    let dir = scratch("facts");
    for (n, (what, planned, report, facts)) in [
        (
            "three address types",
            three_address_types(),
            "three-address-types/report.json",
            "three-address-types/facts.json",
        ),
        ("small Taproot outputs", small_taproot("1.5"), "small-taproot/report.json", "small-taproot/facts.json"),
        ("the multisig", multisig(), "multisig/report.json", "multisig/facts.json"),
        ("Locker Vault", vault_account(), "vault-account/report-singles.json", "vault-account/facts.json"),
        (
            "Locker Vault read again",
            vault_read_again(true),
            "vault-account/recheck/report.json",
            "vault-account/recheck/facts.json",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        // One more space in the facts' account of their source.
        let text = read(&matrix(facts));
        let changed = text.replacen("light mode", "light  mode", 1);
        assert_ne!(changed, text, "{what}");
        let file = dir.join(format!("facts-{n}.json"));
        std::fs::write(&file, changed).unwrap();
        let out = dir.join(format!("plan-{n}.json"));
        let o = planned.run(&matrix(report), &file, &out);
        assert_eq!(code(&o), 4, "{what}: {}", stderr(&o));
        assert!(stderr(&o).contains("facts refused"), "{what}: {}", stderr(&o));
        assert!(!out.exists(), "{what}: no plan written");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breaking_a_plan_whose_fee_was_rewritten_is_refused_and_no_transaction_is_written() {
    let dir = scratch("fee");
    for (n, (what, plan, psbt, answer)) in [
        (
            "three address types",
            "three-address-types/plan.json",
            "three-address-types/tx-0.psbt.txt",
            "three-address-types/tx-0.signed.psbt.txt",
        ),
        (
            "small Taproot outputs",
            "small-taproot/3-raised/plan.json",
            "small-taproot/3-raised/tx-1.psbt.txt",
            "small-taproot/3-raised/tx-1.signed.psbt.txt",
        ),
        ("the multisig", "multisig/plan.json", "multisig/psbt/tx-0.psbt.txt", "multisig/answer.psbt.txt"),
        ("Locker Vault", "vault-account/plan.json", "vault-account/psbt/tx-0.psbt.txt", "vault-account/answer.ur.txt"),
    ]
    .into_iter()
    .enumerate()
    {
        // One sat less to the first new address, one more to the miners.
        let mut rewritten = json(&matrix(plan));
        let t = &mut rewritten["transactions"][0];
        t["fee_sats"] = Value::from(t["fee_sats"].as_u64().unwrap() + 1);
        t["outputs"][0]["value_sats"] = Value::from(t["outputs"][0]["value_sats"].as_u64().unwrap() - 1);
        let file = dir.join(format!("plan-{n}.json"));
        std::fs::write(&file, serde_json::to_string_pretty(&rewritten).unwrap()).unwrap();
        let out = dir.join(format!("tx-{n}.hex"));
        let o = finalize(&file, &matrix(psbt), &[matrix(answer)], &out, &[]);
        assert_ne!(code(&o), 0, "{what}: {}", stderr(&o));
        assert!(!out.exists(), "{what}: no transaction written");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn breaking_the_multisig_with_one_cosigners_answer_or_one_approval_of_its_plan_is_refused() {
    let dir = scratch("quorum");
    let at = |f: &str| matrix(&format!("multisig/{f}"));

    // The first cosigner's answer alone: one signature of the two the script needs.
    let out = dir.join("tx.hex");
    let o = finalize(&at("plan.json"), &at("psbt/tx-0.psbt.txt"), &[at("answer-ms1.psbt.txt")], &out, &[]);
    refused(&o, &out, "one cosigner's answer");

    // The plan approved by one of the two approvers the policy needs: the gate refuses before anything
    // is written, and logs its refusal.
    let policy = json(&at("custody/policy.json"));
    let approvers = policy["approvals"]["approvers"].as_array().unwrap();
    let risk = &approvers.iter().find(|a| a["name"] == "Risk").expect("an approver named Risk")["key"];
    let approvals: String = read(&at("custody/approvals.jsonl"))
        .lines()
        .filter(|l| {
            let a: Value = serde_json::from_str(l).unwrap();
            a["kind"] != "plan" || a["key"] != *risk
        })
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(approvals.lines().count(), 3, "both approvals of the policy, one of the plan");
    let file = dir.join("approvals.jsonl");
    std::fs::write(&file, approvals).unwrap();
    let log = dir.join("audit.log");
    let o = psbt(&at("plan.json"), &at("facts.json"), "bitcoin-core", &dir.join("psbt"), &gate(&file, &log));
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("FAIL plan approved by 1 of 2 needed: Treasury"), "{}", stderr(&o));
    assert!(!dir.join("psbt").join("tx-0.psbt.txt").exists(), "no PSBT written");
    let logged: Value = serde_json::from_str(read(&log).lines().last().expect("the refusal logged")).unwrap();
    assert_eq!(logged["event"]["ok"], json!(false), "the refusal, in the log");
    assert_eq!(logged["event"]["approved_by"], json!(["Treasury"]), "the refusal, in the log");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn neutral_the_replay_leaves_the_folder_as_it_is_and_the_custodians_log_keeps_its_lines_and_its_chain() {
    let before = folder_sums();
    let dir = scratch("neutral");
    replay_three_address_types(&dir.join("three"));
    replay_small_taproot(&dir.join("taproot"));
    replay_vault_account(&dir.join("vault"));

    // The gate appending to a copy of the custodian's log: its lines first and unchanged, then the
    // replay's four (the gate of bmk psbt, the PSBT written, the gate of bmk finalize, the transaction
    // finalized); its chain and its checkpoint hold.
    let log = dir.join("audit.log");
    std::fs::copy(matrix("multisig/custody/audit.log"), &log).unwrap();
    replay_multisig(&dir.join("multisig"), &log);
    let custodian = read(&matrix("multisig/custody/audit.log"));
    let grown = read(&log);
    assert!(grown.starts_with(&custodian), "the custodian's lines, first and unchanged");
    assert_eq!(grown.lines().count(), custodian.lines().count() + 4, "the replay's four lines");
    let policy = bmk_custody::policy::parse(&std::fs::read(matrix("multisig/custody/policy.json")).unwrap()).unwrap();
    let held = bmk_custody::log::verify(&grown, &policy.approvers);
    assert!(held.ok(), "{:?}", held.problems);
    assert_eq!(held.checkpoints, vec![(5, "Risk".to_string())], "the custodian's checkpoint");

    // The wallet of the small Taproot outputs as it was pasted, in Bitcoin Core's notation (h, no
    // checksum), gives the report of the window's reading (', checksums), to the byte.
    let pasted = dir.join("pasted.json");
    ok(
        &scan(&matrix("small-taproot/facts.json"), &descriptor_args("small-taproot/wallet-input.txt"), &pasted),
        "pasted",
    );
    same_report(&pasted, "small-taproot/report.json", "the wallet as it was pasted");

    assert_eq!(folder_sums(), before, "the folder, after the replay");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inverse_each_transaction_gives_back_its_txid_spends_exactly_its_plans_inputs_and_pays_its_outputs() {
    let fees: BTreeMap<String, u64> = txids()["migrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["dir"].as_str().unwrap().to_string(), m["fee_sats"].as_u64().unwrap()))
        .collect();
    for (dir, txid, _) in migrations() {
        let (plan_file, tx_file) = plan_and_transaction(&dir);
        let plan = json(&plan_file);
        let t = &plan["transactions"][0];
        let tx: Transaction = deserialize_hex(read(&tx_file).trim()).unwrap();
        assert_eq!(tx.compute_txid().to_string(), txid, "{dir}");
        // A plan fixes the txid unless an input is legacy, whose signature the txid covers.
        if let Some(planned) = t["txid"].as_str() {
            assert_eq!(planned, txid, "{dir}: the plan's txid");
        }
        let spends: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
        let inputs: Vec<String> =
            t["inputs"].as_array().unwrap().iter().map(|i| i["outpoint"].as_str().unwrap().to_string()).collect();
        assert_eq!(spends, inputs, "{dir}: the plan's inputs, in its order");
        let pays: Vec<(String, u64)> =
            tx.output.iter().map(|o| (o.script_pubkey.as_bytes().to_lower_hex_string(), o.value.to_sat())).collect();
        let outputs: Vec<(String, u64)> = t["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| (o["script_pubkey"].as_str().unwrap().to_string(), o["value_sats"].as_u64().unwrap()))
            .collect();
        assert_eq!(pays, outputs, "{dir}: the plan's outputs, in its order");
        let spent: u64 = t["inputs"].as_array().unwrap().iter().map(|i| i["value_sats"].as_u64().unwrap()).sum();
        let paid: u64 = pays.iter().map(|(_, v)| v).sum();
        assert_eq!(spent - paid, t["fee_sats"].as_u64().unwrap(), "{dir}: the plan's fee");
        assert_eq!(spent - paid, fees[&dir], "{dir}: the fee txids.json gives");
        // Nothing else: without its signatures, the transaction is the plan's unsigned one, its version,
        // sequences and lock time included.
        let mut bare = tx;
        for input in &mut bare.input {
            input.script_sig = ScriptBuf::new();
            input.witness = Witness::new();
        }
        assert_eq!(serialize_hex(&bare), t["unsigned_tx"].as_str().unwrap(), "{dir}: the unsigned transaction");
    }
}

#[test]
fn inverse_the_return_spends_exactly_what_the_confirmed_migrations_paid_but_the_first_and_pays_the_proofs_wallet() {
    let ids = txids();
    let tx: Transaction = deserialize_hex(read(&matrix("return/tx.hex")).trim()).unwrap();
    assert_eq!(tx.compute_txid().to_string(), ids["return"]["txid"].as_str().unwrap(), "the return's txid");
    // Every output of each confirmed migration, but the three address types', which wait for the next.
    let mut paid: BTreeMap<String, u64> = BTreeMap::new();
    for (dir, _, outcome) in migrations() {
        if outcome != "confirmed" || dir == "three-address-types" {
            continue;
        }
        let made: Transaction = deserialize_hex(read(&plan_and_transaction(&dir).1).trim()).unwrap();
        for (n, o) in made.output.iter().enumerate() {
            paid.insert(format!("{}:{n}", made.compute_txid()), o.value.to_sat());
        }
    }
    let spent: BTreeSet<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
    assert_eq!(spent.len(), tx.input.len(), "no output spent twice");
    assert_eq!(spent, paid.keys().cloned().collect::<BTreeSet<_>>(), "what the migrations paid, all of it");
    // One output, to index 2 of the SegWit receive chain of the proof's wallet (its third descriptor).
    let proof = Path::new(ROOT).join("examples/mainnet-proof-2026-12/descriptors.txt");
    let receive = read(&proof).lines().nth(2).unwrap().trim().to_string();
    let script =
        Descriptor::<DescriptorPublicKey>::from_str(&receive).unwrap().at_derivation_index(2).unwrap().script_pubkey();
    assert_eq!(tx.output.len(), 1, "one output");
    assert_eq!(tx.output[0].script_pubkey, script, "the proof's wallet, index 2 of its SegWit receive chain");
    let fee = paid.values().sum::<u64>() - tx.output[0].value.to_sat();
    assert_eq!(fee, ids["return"]["fee_sats"].as_u64().unwrap(), "the return's fee");
}

#[test]
fn inverse_the_vault_accounts_code_its_four_chains_and_bitcoin_cores_descriptors_find_the_same_outputs() {
    let reports: Vec<Value> = ["report.json", "report-singles.json", "report-mirror.json"]
        .iter()
        .map(|r| json(&matrix(&format!("vault-account/{r}"))))
        .collect();
    // Each output, but for which input of the scan derived it.
    let outputs = |r: &Value| -> Vec<Value> {
        r["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                let mut o = o.clone();
                o.as_object_mut().unwrap().remove("source");
                o
            })
            .collect()
    };
    let scripts =
        |r: &Value| -> u64 { r["inputs"].as_array().unwrap().iter().map(|i| i["scripts"].as_u64().unwrap()).sum() };
    let checksums = |r: &Value| -> BTreeSet<String> {
        r["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|i| i["descriptor_checksums"].as_array().unwrap().iter())
            .map(|c| c.as_str().unwrap().to_string())
            .collect()
    };
    for r in &reports[1..] {
        assert_eq!(r["facts"], reports[0]["facts"], "the same facts");
        assert_eq!(outputs(r), outputs(&reports[0]), "the same outputs");
        assert_eq!(r["summary"], reports[0]["summary"], "the same summary");
        assert_eq!(scripts(r), scripts(&reports[0]), "the same number of scripts");
    }
    assert_eq!(outputs(&reports[0]).len(), 1, "the account's Taproot output");
    // Bitcoin Core's descriptors are the four chains, each under its checksum; the code gives two.
    assert_eq!(checksums(&reports[1]), checksums(&reports[2]), "Bitcoin Core's descriptors, the four chains");
    assert_eq!((checksums(&reports[0]).len(), checksums(&reports[1]).len()), (2, 4));
}

#[test]
fn derived_the_guide_and_the_readme_cite_exactly_the_txids_the_chain_holds_and_the_sums_hold_for_every_file() {
    let ids = txids();
    let mut want: BTreeSet<String> = BTreeSet::new();
    want.insert(ids["funding"]["txid"].as_str().unwrap().to_string());
    for k in ids["keys_made_visible"].as_array().unwrap() {
        want.insert(k["txid"].as_str().unwrap().to_string());
    }
    let mut replaced = Vec::new();
    for (_, txid, outcome) in migrations() {
        if outcome == "confirmed" {
            want.insert(txid);
        } else {
            assert_eq!(outcome, "replaced");
            replaced.push(txid);
        }
    }
    want.insert(ids["return"]["txid"].as_str().unwrap().to_string());
    for page in ["docs/guide/mainnet-matrix.md", "examples/mainnet-matrix-2026-12/README.md"] {
        let text = read(&Path::new(ROOT).join(page));
        assert_eq!(hex64(&text), want, "{page}: the txids it cites in full");
        for t in &want {
            assert!(text.contains(&format!("https://mempool.space/tx/{t}")), "{page}: {t} not linked to mempool.space");
        }
        // A replaced transaction is not on the chain, and its page may be gone: named by its short form.
        for t in &replaced {
            let short = format!("{}...{}", &t[..8], &t[60..]);
            assert!(text.contains(&short), "{page}: {short}");
        }
    }
    // SHA256SUMS holds, and lists every file of the folder but itself and the README.
    let mut listed = BTreeSet::new();
    for line in read(&matrix("SHA256SUMS")).lines() {
        let (sum, file) = line.split_once("  ").unwrap();
        let bytes = std::fs::read(matrix(file)).unwrap();
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), sum, "{file}");
        listed.insert(file.to_string());
    }
    let mut every: BTreeSet<String> = folder_sums().into_keys().collect();
    every.remove("SHA256SUMS");
    every.remove("README.md");
    assert_eq!(listed, every, "SHA256SUMS lists every file of the folder");
}

#[test]
fn derived_the_custodians_log_is_made_again_from_the_steps_at_its_times_and_its_exports_to_the_byte() {
    let at = |f: &str| matrix(&format!("multisig/{f}"));
    let policy_bytes = std::fs::read(at("custody/policy.json")).unwrap();
    let approvals = read(&at("custody/approvals.jsonl"));
    let plan = json(&at("plan.json"));
    let log = read(&at("custody/audit.log"));
    let lines: Vec<&str> = log.lines().collect();
    let time = |n: usize| serde_json::from_str::<Value>(lines[n]).unwrap()["time"].as_u64().unwrap();
    // The plan held to the policy and its approvals at the time of an entry (the policy has no hours).
    let checked = |n: usize, step: &str| {
        let (_, e) = bmk_ops::custody::check(&policy_bytes, &approvals, &plan, time(n)).unwrap();
        bmk_ops::custody::checked_event(&e, step)
    };
    let (policy, _) = bmk_ops::custody::check(&policy_bytes, &approvals, &plan, time(0)).unwrap();

    // The log holds: its chain, its times, and its checkpoint, signed by one of the policy's approvers.
    let held = bmk_custody::log::verify(&log, &policy.approvers);
    assert!(held.ok(), "{:?}", held.problems);
    assert_eq!((held.entries, held.checkpoints), (8, vec![(5, "Risk".to_string())]));

    // Its first five lines, each made again at the time it records: the check by bmk-custody, the gate
    // of bmk psbt, the PSBT written, the gate of bmk finalize, the transaction finalized.
    let digest = &plan["digest"];
    let events = [
        checked(0, "check"),
        checked(1, "psbt"),
        json!({ "kind": "psbts-written", "plan": digest, "signer": "bitcoin-core", "transactions": 1 }),
        checked(3, "finalize"),
        json!({ "kind": "finalized", "plan": digest, "transaction": 0, "txid": txid_of("multisig") }),
    ];
    let mut prev = bmk_custody::log::GENESIS;
    for (n, event) in events.iter().enumerate() {
        let made = bmk_custody::log::line(n as u64, time(n), &prev, &policy.digest, event);
        assert_eq!(made, lines[n], "line {}", n + 1);
        prev = bmk_custody::sha256(lines[n].as_bytes());
    }

    // After the checkpoint, the two exports: each made again at its time from the plan, the reports and
    // the log as it stood, to the byte, and the line that ties it to the log.
    let before = json(&at("report.json"));
    let report_after = json(&at("after/report-after.json"));
    for (n, name, after) in [(6_usize, "export-before-confirmation", None), (7, "export", Some((&report_after, 1_u64)))]
    {
        let published = json(&at(&format!("custody/{name}.json")));
        let text: String = lines[..n].iter().map(|l| format!("{l}\n")).collect();
        let e = bmk_custody::export::export(&bmk_custody::export::ExportInput {
            plan: &plan,
            before: &before,
            after,
            policy: &policy,
            log_text: &text,
            at: published["time"].as_u64().unwrap(),
        })
        .unwrap();
        let mut made = serde_json::to_string_pretty(&e.json).unwrap();
        made.push('\n');
        assert_eq!(made, read(&at(&format!("custody/{name}.json"))), "{name}.json");
        assert_eq!(e.csv, read(&at(&format!("custody/{name}.csv"))), "{name}.csv");
        let event = json!({ "kind": "exported", "export": e.json["digest"], "plan": e.json["plan_digest"] });
        let prev = bmk_custody::sha256(lines[n - 1].as_bytes());
        assert_eq!(
            bmk_custody::log::line(n as u64, time(n), &prev, &policy.digest, &event),
            lines[n],
            "line {}",
            n + 1
        );
    }
}

#[test]
fn derived_every_report_holds_its_digest_and_its_facts_and_every_plan_names_its_report() {
    // Each report, with the facts it was computed from when the folder has them: the window keeps none
    // after a transaction.
    let reports = [
        ("three-address-types/report.json", Some("three-address-types/facts.json")),
        ("three-address-types/after/report-after.json", Some("three-address-types/after/facts-after.json")),
        ("small-taproot/report.json", Some("small-taproot/facts.json")),
        ("small-taproot/2-second/report.json", None),
        ("small-taproot/3-raised/report.json", None),
        ("small-taproot/after/report-after.json", None),
        ("multisig/report.json", Some("multisig/facts.json")),
        ("multisig/after/report-after.json", Some("multisig/after/facts-after.json")),
        ("vault-account/report.json", Some("vault-account/facts.json")),
        ("vault-account/report-singles.json", Some("vault-account/facts.json")),
        ("vault-account/report-mirror.json", Some("vault-account/facts.json")),
        ("vault-account/after/report-after.json", Some("vault-account/after/facts-after.json")),
        ("vault-account/recheck/report.json", Some("vault-account/recheck/facts.json")),
    ];
    for (report, facts) in reports {
        let r = json(&matrix(report));
        assert_eq!(r["tool"]["version"], MATRIX_VERSION, "{report}");
        assert_eq!(bmk_scan::canonical::report_digest(&r), r["digest"].as_str().unwrap(), "{report}: its digest");
        if let Some(facts) = facts {
            let sum = sha256::Hash::hash(&std::fs::read(matrix(facts)).unwrap()).to_string();
            assert_eq!(r["facts"]["sha256"].as_str(), Some(sum.as_str()), "{report}: the SHA-256 of {facts}");
        }
    }
    // Those are every report of the folder.
    let listed: BTreeSet<String> = reports.iter().map(|(r, _)| (*r).to_string()).collect();
    let found: BTreeSet<String> = folder_sums()
        .into_keys()
        .filter(|f| f.ends_with(".json") && json(&matrix(f))["format"] == "exposure-report/1")
        .collect();
    assert_eq!(found, listed, "every report of the folder");

    // Each plan holds its digest and names the report it was made from.
    for (plan, report) in [
        ("three-address-types/plan.json", "three-address-types/report.json"),
        ("small-taproot/1-first/plan-at-0.5.json", "small-taproot/report.json"),
        ("small-taproot/1-first/plan.json", "small-taproot/report.json"),
        ("small-taproot/2-second/plan.json", "small-taproot/2-second/report.json"),
        ("small-taproot/3-raised/plan.json", "small-taproot/3-raised/report.json"),
        ("multisig/plan.json", "multisig/report.json"),
        ("vault-account/plan.json", "vault-account/report-singles.json"),
        ("vault-account/recheck/plan.json", "vault-account/recheck/report.json"),
    ] {
        let p = json(&matrix(plan));
        assert!(bmk_plan::digest_holds(&p), "{plan}: its digest");
        assert_eq!(p["context"]["report_digest"], json(&matrix(report))["digest"], "{plan}: made from {report}");
    }

    // The window's reports, one after the other, each read at a later tip.
    let tips: Vec<u64> = [
        "small-taproot/report.json",
        "small-taproot/2-second/report.json",
        "small-taproot/3-raised/report.json",
        "small-taproot/after/report-after.json",
    ]
    .iter()
    .map(|r| json(&matrix(r))["facts"]["tip"]["height"].as_u64().unwrap())
    .collect();
    assert!(tips.windows(2).all(|w| w[0] < w[1]), "{tips:?}");
}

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
//!             * the local API alone: every call it was made, made again, gives the answer it gave,
//!               and the command line makes the same reports, plans, PSBTs and transactions from the
//!               folder's files. Each plan is made as it was, without the plan before it: the second
//!               and the third each hold a second transaction that moves the first one's output again,
//!               never signed, and so the check after of any of the three says not complete; since
//!               ee9ef91 the check after says that a transaction whose inputs another one spent will
//!               not arrive, where the kit of the migration counted its outputs' confirmations, 0 of 6,
//!               as if it waited; since 0a1f061 (the external audit of 2026-12-16) the first plan
//!               checked alone alerts on the inputs the second plan's transaction spent, and the
//!               check after answers more members, while since 30dd1ad finalize holds more checks;
//!             * the window once more, on the code that became the release, as the proof of 0.1.2
//!               went: the report and the first plan from the wallet as it was pasted, the PSBT and the
//!               transaction of both versions (the raised plan, made from facts the window did not
//!               keep, is held to its report by DERIVED); the check after of the raised plan, alone or
//!               with the first one before it, says complete at six confirmations, and not yet at two,
//!               nor while the first transaction waited;
//!             * the command line of the release 0.1.3 as downloaded (`--keep-undetermined` given, with
//!               no output at UNDETERMINED to keep): the report, the plan, the PSBT and the transaction
//!               the release wrote, made again by the kit as it is now, and the check after;
//!             * the hardware signers on their official emulators (Coldcard Mk4 and Q, Jade, Keystone 3
//!               Pro, Krux, Passport, SeedSigner) and Sparrow: from each one's public export, the
//!               plan, the PSBT and the code shown to the device, and the transaction from the device's
//!               answer, to the byte, and the check after; the reports too, but where 0.1.4 reads an
//!               export otherwise, named with its commit (f057082: a generic JSON export is no longer
//!               called a Coldcard's in the warnings, and a key with its origin is read as the one
//!               script type its purpose names). Exports 0.1.3 refused are read since 0.1.4: the
//!               Keystone's (ef2481d), SeedSigner's late parts (f057082), and the Jade's account as
//!               the destination's own chain under a partial history (52be3db);
//!   BREAKING  a signature changed in each signer's answer (Bitcoin Core's Schnorr and ECDSA, a
//!             cosigner's of the multisig, Locker Vault's), by the command line and by the local API,
//!             facts that are not the report's, a plan whose fee was rewritten, the multisig with one
//!             cosigner's answer or one approval of its plan: each is refused, and nothing is written;
//!   NEUTRAL   the replay leaves every file of the folder as it is; the custodian's log, copied and
//!             appended to by the gate, keeps its lines first, its chain and its checkpoint; the wallet
//!             of the small Taproot outputs as it was pasted, in Bitcoin Core's notation, gives the
//!             report of the window's reading, to the byte; the release's plan made without
//!             `--keep-undetermined` is the same, its report having no output at UNDETERMINED;
//!   INVERSE   each transaction gives back its txid, spends exactly the inputs of its plan and pays its
//!             outputs, at its fee, and nothing else: without its signatures it is the plan's unsigned
//!             transaction; each raise spends what the transaction it replaces spent, pays the same
//!             addresses, at a higher rate, and its own size on top of the replaced fee (BIP 125); the
//!             return spends exactly what the migrations it names paid, and pays the proof's wallet;
//!             the funding of the window's last migration spends the return's output and the first
//!             funding's change, both the proof wallet's, and pays the output the migration moved; the
//!             funding of the release's migration spends every output the local API's confirmed
//!             transactions paid, and pays the output that migration moved;
//!             Locker Vault's code, its four chains and Bitcoin Core's descriptors of the account find
//!             the same output; each signer's return spends its migration's output and pays the proof
//!             wallet's receive address it names; each funding spends outputs the folder's transactions
//!             paid, and every coin a signer moved was paid by a funding or an exposure of the folder;
//!   DERIVED   the guide's page on the matrix and the folder's README cite exactly the txids the chain
//!             holds, each linked to mempool.space, and the replaced ones by their short form only; the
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

/// A transaction a migration sent, as `txids.json` gives it.
struct Sent {
    /// The folder of the plan it was made from (`plan.json`).
    dir: String,
    /// Its index among the plan's transactions.
    transaction: usize,
    /// The file of its hex, in the folder.
    hex: String,
    txid: String,
    /// `confirmed` or `replaced`.
    outcome: String,
}

impl Sent {
    fn plan(&self) -> Value {
        json(&matrix(&format!("{}/plan.json", self.dir)))
    }

    fn tx(&self) -> Transaction {
        deserialize_hex(read(&matrix(&self.hex)).trim()).unwrap()
    }
}

/// The migrations' transactions, in the order they were sent.
fn migrations() -> Vec<Sent> {
    txids()["migrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let field = |k: &str| m[k].as_str().unwrap().to_string();
            Sent {
                dir: field("dir"),
                transaction: usize::try_from(m["transaction"].as_u64().unwrap()).unwrap(),
                hex: field("hex"),
                txid: field("txid"),
                outcome: field("outcome"),
            }
        })
        .collect()
}

/// The txid of the transaction made from the plan of the folder `dir`.
fn txid_of(dir: &str) -> String {
    migrations().into_iter().find(|m| m.dir == dir).unwrap_or_else(|| panic!("{dir}: no transaction")).txid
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

/// The steps of the local API: the folder of each, the rate and the ceiling of its plan, and the
/// transaction of the plan that was sent (the first plan's second, label `A`; then label `B`).
const LOCAL_API: [(&str, &str, &str, usize); 3] =
    [("1-first", "1", "250", 1), ("2-rest", "0.1", "40", 0), ("3-raised", "1.1", "260", 0)];

/// A plan of the local API at `rate` under `max_fee`, as the command line makes it: the account's two
/// chains, the destination its receive chain, one transaction per BIP 329 label.
fn local_api(rate: &'static str, max_fee: &'static str) -> Planned {
    Planned {
        wallet: descriptor_args("local-api/descriptors.txt"),
        destination: nth_line("local-api/descriptors.txt", 1),
        rate,
        max_fee,
        options: vec![
            "--per-cluster".to_string(),
            "--include-small".to_string(),
            "--labels".to_string(),
            s(&matrix("local-api/labels.jsonl")),
        ],
    }
}

/// The window's last migration's first plan, as the window called it: the wallet as it was pasted,
/// the destination its third descriptor (the proof wallet's SegWit receive chain), 0.1 sat/vB under 300
/// sats.
fn window_raise() -> Planned {
    Planned {
        wallet: descriptor_args("window-raise/wallet-input.txt"),
        destination: nth_line("window-raise/wallet-input.txt", 3),
        rate: "0.1",
        max_fee: "300",
        options: Vec::new(),
    }
}

/// The migration with the command line of the release, as it was called: the wallet as it was pasted
/// for the window's last migration, the destination its third descriptor (the proof wallet's SegWit
/// receive chain), 1 sat/vB under 150 sats, the small outputs included and the outputs at UNDETERMINED
/// kept where they are.
fn release_cli() -> Planned {
    Planned {
        wallet: descriptor_args("release-cli/wallet-input.txt"),
        destination: nth_line("release-cli/wallet-input.txt", 3),
        rate: "1",
        max_fee: "150",
        options: strings(&["--include-small", "--keep-undetermined"]),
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

/// `bmk finalize` of the plan's transaction `n`, from its PSBT and one signer's answer.
fn finalize_nth(plan: &Path, n: usize, psbt: &Path, answer: &Path, out: &Path) -> Output {
    let mut a = strings(&["finalize", "--plan"]);
    a.push(s(plan));
    a.extend(["--transaction".to_string(), n.to_string(), "--psbt".to_string(), s(psbt)]);
    a.extend(["--answer".to_string(), s(answer), "--out".to_string(), s(out)]);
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

/// The commit that changed what the check after says of a planned output that will not arrive (the
/// third gap the migration through the local API found).
const GAP3_FIX: &str = "ee9ef91";

/// An answer of the local API's check after, as this version gives it: since `GAP3_FIX`, a planned output
/// whose transaction's spent outputs are all gone while none of its own is at the tip read says it will
/// not arrive, naming a transaction that pays its address in its place when the report after shows
/// one, where the kit of the migration counted its confirmations, 0 of 6, as for a transaction waiting
/// for a block. Here: the first plan's transaction 0, never sent, whose inputs the raise spent; and the
/// second plan's transaction 0, sent, which the raise replaced and which pays the same two addresses.
fn after_at_this_version(mut answered: Value) -> (Value, usize) {
    let never_sent =
        json(&matrix("local-api/1-first/plan.json"))["transactions"][0]["txid"].as_str().unwrap().to_string();
    let (replaced, raise) = (txid_of("local-api/2-rest"), txid_of("local-api/3-raised"));
    let mut changed = 0;
    for c in answered["checks"].as_array_mut().unwrap() {
        let detail = c["detail"].as_str().unwrap().to_string();
        let Some(head) = detail.strip_suffix(", 0 confirmation(s), 6 asked") else { continue };
        let gone = "will not arrive: the outputs its transaction spends are gone";
        if head.starts_with(&format!("{never_sent}:")) {
            c["detail"] = json!(format!("{head}, {gone}, and it is not at the tip read"));
            changed += 1;
        } else if head.starts_with(&format!("{replaced}:")) {
            c["detail"] = json!(format!("{head}, {gone}, and {raise} pays this address in its place"));
            changed += 1;
        }
    }
    (answered, changed)
}

/// The commit of the external audit of 2026-12-16 that checks the kit's own PSBT like an answer
/// (BMK-PSBT-01 to 05): two checks more than the kit of the migration held, one for the whole
/// transaction (the plan lists one input for each input of its transaction) and one for each input
/// (the descriptor gives the script of the output spent).
const FINALIZE_CHECKS_FIX: &str = "30dd1ad";

/// The commit of the same audit that adds to the check after what it found (BMK-BCAST-01 to 14): an
/// alert on planned inputs a transaction no version of the plan made spends, each check's kind,
/// transaction and outpoint, each transaction's family, and the notes on the server's history.
const CHECK_AFTER_FIX: &str = "0a1f061";

/// An answer of the local API's finalize, as this version gives it: since `FINALIZE_CHECKS_FIX`, one
/// check more for the transaction and one more for each of its inputs; the transaction, its txid and
/// its signatures as they were.
fn finalize_at_this_version(mut answered: Value) -> Value {
    let transaction: Transaction = deserialize_hex(answered["hex"].as_str().unwrap()).unwrap();
    let checks_then = answered["checks"].as_u64().unwrap();
    let checks_added = 1 + transaction.input.len() as u64;
    answered["checks"] = json!(checks_then + checks_added);
    answered
}

/// The members `CHECK_AFTER_FIX` added to an answer of the check after, the whole answer's and each
/// check's, taken out of `answer`: what is left is an answer as the kit of the migration gave it.
/// Each one must be there.
fn members_the_audit_added_to_the_check_after(mut answer: Value) -> (Value, Value) {
    let answer_object = answer.as_object_mut().unwrap();
    let mut added = serde_json::Map::new();
    for member in ["alert", "spent_elsewhere", "transactions", "notes"] {
        let value = answer_object.remove(member).unwrap_or_else(|| panic!("{CHECK_AFTER_FIX}: no {member}"));
        added.insert(member.to_string(), value);
    }
    for check in answer_object["checks"].as_array_mut().unwrap() {
        let check_object = check.as_object_mut().unwrap();
        for member in ["kind", "transaction", "outpoint"] {
            assert!(check_object.remove(member).is_some(), "{CHECK_AFTER_FIX}: a check without its {member}");
        }
    }
    (answer, Value::Object(added))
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

/// The migration through the local API made again in `dir` by the command line, from the files the
/// API's answers are: each step's report, plan (as it was made, without the plan before it), the PSBT
/// of both its transactions, and the one sent; then the report after, and the check after of each
/// plan, which says not complete: each holds a transaction that was never sent.
fn replay_local_api(dir: &Path) {
    let at = |f: &str| matrix(&format!("local-api/{f}"));
    let wallet = descriptor_args("local-api/descriptors.txt");
    for (step, rate, max_fee, sent) in LOCAL_API {
        let made = dir.join(step);
        std::fs::create_dir_all(&made).unwrap();
        let file = |f: &str| at(&format!("{step}/{f}"));
        let folder = |f: &str| format!("local-api/{step}/{f}");
        ok(&scan(&file("facts.json"), &wallet, &made.join("report.json")), step);
        same_report(&made.join("report.json"), &folder("report.json"), &format!("{step}: the report"));
        ok(&local_api(rate, max_fee).run(&file("report.json"), &file("facts.json"), &made.join("plan.json")), step);
        same(&made.join("plan.json"), &folder("plan.json"), &format!("{step}: the plan at {rate} sat/vB"));
        ok(&psbt(&file("plan.json"), &file("facts.json"), "bitcoin-core", &made, &[]), step);
        for n in 0..2 {
            let name = format!("tx-{n}.psbt.txt");
            same(&made.join(&name), &folder(&name), &format!("{step}: the PSBT of transaction {n}"));
        }
        let unsigned = file(&format!("tx-{sent}.psbt.txt"));
        let answer = file(&format!("tx-{sent}.signed.psbt.txt"));
        let o = finalize_nth(&file("plan.json"), sent, &unsigned, &answer, &made.join("tx.hex"));
        ok(&o, step);
        same(&made.join("tx.hex"), &folder(&format!("tx-{sent}.hex")), &format!("{step}: the transaction sent"));
        finalized(&o, &format!("local-api/{step}"));
    }
    ok(&scan(&at("after/facts-after.json"), &wallet, &dir.join("report-after.json")), "the report after");
    same_report(&dir.join("report-after.json"), "local-api/after/report-after.json", "the report after");
    // Since CHECK_AFTER_FIX (BMK-BCAST-05, 06), the first plan checked alone alerts, exit 8: its
    // transaction 0, never sent, lost its inputs to a transaction of the second plan, which it does
    // not know of. Given the two plans after it as versions, it says not complete, as each plan did.
    for (step, ..) in LOCAL_API {
        let file = |f: &str| at(&format!("{step}/{f}"));
        let o = after(&file("plan.json"), &file("report.json"), &at("after/report-after.json"), "6");
        let is_first_plan = step == "1-first";
        let expected_code = if is_first_plan { 8 } else { 7 };
        assert_eq!(code(&o), expected_code, "{step}: the check after, not complete: {}", stderr(&o));
        assert_eq!(stderr(&o).contains("ALERT: tx-0:"), is_first_plan, "{step}: {}", stderr(&o));
    }
    let mut with_the_plans_after = strings(&["after", "--plan"]);
    with_the_plans_after.push(s(&at("1-first/plan.json")));
    for later in ["2-rest", "3-raised"] {
        with_the_plans_after.extend(["--earlier-plan".to_string(), s(&at(&format!("{later}/plan.json")))]);
    }
    with_the_plans_after.extend(["--before".to_string(), s(&at("1-first/report.json"))]);
    with_the_plans_after.extend(["--after".to_string(), s(&at("after/report-after.json"))]);
    with_the_plans_after.extend(strings(&["--min-confirmations", "6"]));
    let o = bmk(&with_the_plans_after);
    assert_eq!(code(&o), 7, "the first plan with the two after it: not complete, no alert: {}", stderr(&o));
    assert!(!stderr(&o).contains("ALERT"), "{}", stderr(&o));
}

/// The window's last migration made again in `dir`: the report and the first plan; the PSBT and the
/// transaction of both versions, the raised plan's input read from the facts before (the window did
/// not keep those it was made from); then the window's checks after: complete with the raised plan,
/// alone or with the first one before it (`--earlier-plan`), not yet at two confirmations, nor for the
/// first plan while its transaction waited.
fn replay_window_raise(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let at = |f: &str| matrix(&format!("window-raise/{f}"));
    let wallet = descriptor_args("window-raise/wallet-input.txt");
    ok(&scan(&at("facts.json"), &wallet, &dir.join("report.json")), "the report");
    same_report(&dir.join("report.json"), "window-raise/report.json", "the report");
    ok(&window_raise().run(&at("report.json"), &at("facts.json"), &dir.join("plan.json")), "the first plan");
    same(&dir.join("plan.json"), "window-raise/1-first/plan.json", "the first plan, at 0.1 sat/vB");
    for step in ["1-first", "2-raised"] {
        let made = dir.join(step);
        let plan = at(&format!("{step}/plan.json"));
        ok(&psbt(&plan, &at("facts.json"), "bitcoin-core", &made, &[]), step);
        let file = |f: &str| format!("window-raise/{step}/{f}");
        same(&made.join("tx-0.psbt.txt"), &file("tx-1.psbt.txt"), &format!("{step}: the PSBT"));
        let answer = at(&format!("{step}/tx-1.signed.psbt.txt"));
        let o = finalize(&plan, &at(&format!("{step}/tx-1.psbt.txt")), &[answer], &made.join("tx.hex"), &[]);
        ok(&o, step);
        same(&made.join("tx.hex"), &file("tx-1.hex"), &format!("{step}: the transaction"));
        finalized(&o, &format!("window-raise/{step}"));
    }
    let raised = (at("2-raised/plan.json"), at("2-raised/report.json"));
    ok(&after(&raised.0, &raised.1, &at("after/report-after.json"), "6"), "the raised plan, six confirmations");
    let mut both = strings(&["after", "--plan"]);
    both.extend([s(&raised.0), "--earlier-plan".to_string(), s(&at("1-first/plan.json"))]);
    both.extend(["--before".to_string(), s(&raised.1), "--after".to_string(), s(&at("after/report-after.json"))]);
    ok(&bmk(&both), "both versions of the plan, six confirmations");
    let o = after(&raised.0, &raised.1, &at("after/report-confirming.json"), "6");
    assert_eq!(code(&o), 7, "two confirmations of six, not yet: {}", stderr(&o));
    let o = after(&at("1-first/plan.json"), &at("report.json"), &at("2-raised/report.json"), "6");
    assert_eq!(code(&o), 7, "the first transaction waiting, not yet: {}", stderr(&o));
}

/// The migration with the command line of the release made again in `dir`: the report, the plan, the
/// PSBT and the transaction the release wrote, then the report after and the check after.
fn replay_release_cli(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    let at = |f: &str| matrix(&format!("release-cli/{f}"));
    let wallet = descriptor_args("release-cli/wallet-input.txt");
    ok(&scan(&at("facts.json"), &wallet, &dir.join("report.json")), "the report");
    same_report(&dir.join("report.json"), "release-cli/report.json", "the report");
    ok(&release_cli().run(&at("report.json"), &at("facts.json"), &dir.join("plan.json")), "the plan");
    same(&dir.join("plan.json"), "release-cli/plan.json", "the plan");
    ok(&psbt(&at("plan.json"), &at("facts.json"), "bitcoin-core", dir, &[]), "the PSBT");
    same(&dir.join("tx-0.psbt.txt"), "release-cli/tx-0.psbt.txt", "the PSBT");
    let o = finalize(&at("plan.json"), &at("tx-0.psbt.txt"), &[at("tx-0.signed.psbt.txt")], &dir.join("tx.hex"), &[]);
    ok(&o, "the transaction");
    same(&dir.join("tx.hex"), "release-cli/tx.hex", "the finalized transaction");
    finalized(&o, "release-cli");
    ok(&scan(&at("after/facts-after.json"), &wallet, &dir.join("report-after.json")), "the report after");
    same_report(&dir.join("report-after.json"), "release-cli/after/report-after.json", "the report after");
    ok(&after(&at("plan.json"), &at("report.json"), &at("after/report-after.json"), "6"), "the check after");
}

/// How each signer's migration was played: its folder, the signer `bmk psbt` was given, the inputs of
/// the scan (`--descriptor-file`, `--xpub` and `--descriptor` arguments, the destination last) and
/// those of the plan, the rate and the ceiling, the device's answer, the file of the code shown to
/// it (none for a file on a card), the confirmations its check after asked, and what 0.1.4 reads
/// otherwise in its reports.
struct Signer {
    dir: &'static str,
    signer: &'static str,
    scan: Vec<String>,
    plan: Vec<String>,
    rate: &'static str,
    max_fee: &'static str,
    answer: &'static str,
    code: Option<&'static str>,
    confirmations: &'static str,
    reading: Reading,
}

/// What 0.1.4 reads otherwise in a signer's reports than 0.1.3 did, since f057082.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reading {
    /// Nothing: the reports are made again to the byte.
    Same,
    /// A generic JSON export (a Coldcard's, a Passport's) is no longer called a Coldcard's in the warning
    /// on its multisig sections.
    GenericJson,
    /// A key with its origin is read as the one script type its purpose names, not as four.
    KeyWithOrigin,
}

/// The commit of 0.1.4 that reads the signers' exports otherwise (`Reading`).
const READING_FIX: &str = "f057082";

/// Each signer's migration, as it was played.
fn signers() -> Vec<Signer> {
    let line = |dir: &str, file: &str| nth_line(&format!("signers/{dir}/{file}"), 1);
    let file = |dir: &str, f: &str| s(&matrix(&format!("signers/{dir}/{f}")));
    let with_destination = |dir: &str, mut inputs: Vec<String>| {
        inputs.extend(["--descriptor".to_string(), line(dir, "destination.txt")]);
        inputs
    };
    let files = |dir: &str, names: &[&str]| -> Vec<String> {
        names.iter().flat_map(|n| ["--descriptor-file".to_string(), file(dir, n)]).collect()
    };
    let mut out = Vec::new();
    for (dir, signer, code, answer) in [
        ("coldcard-mk4", "coldcard-mk4", None, "tx-0-final.txn"),
        ("coldcard-q", "coldcard-q", Some("tx-0.bbqr.txt"), "answer-qr.txt"),
    ] {
        let inputs = with_destination(dir, files(dir, &["coldcard-export.json"]));
        out.push(Signer {
            dir,
            signer,
            scan: inputs.clone(),
            plan: inputs,
            rate: "1",
            max_fee: "300",
            answer,
            code,
            confirmations: "1",
            reading: Reading::GenericJson,
        });
    }
    let jade = with_destination("jade", files("jade", &["export-tr.ur.txt", "export-wpkh.ur.txt"]));
    out.push(Signer {
        dir: "jade",
        signer: "jade",
        scan: jade.clone(),
        plan: jade,
        rate: "1",
        max_fee: "150",
        answer: "answer.ur.txt",
        code: Some("tx-0.ur.txt"),
        confirmations: "1",
        reading: Reading::Same,
    });
    let keystone = with_destination("keystone-3-pro", files("keystone-3-pro", &["descriptors.txt"]));
    out.push(Signer {
        dir: "keystone-3-pro",
        signer: "keystone-3-pro",
        scan: keystone.clone(),
        plan: keystone,
        rate: "1",
        max_fee: "150",
        answer: "answer.ur.txt",
        code: Some("tx-0.ur.txt"),
        confirmations: "1",
        reading: Reading::Same,
    });
    // Krux: its two keys with their origin to the scan; to the plan, the four descriptors bmk scan of
    // 0.1.3 derived from each, since bmk plan of 0.1.3 took no --xpub.
    let keys = [line("krux", "krux-tr-xpub.txt"), line("krux", "krux-wpkh-xpub.txt")];
    let mut plan = Vec::new();
    for k in &keys {
        for d in [
            format!("pkh({k}/<0;1>/*)"),
            format!("sh(wpkh({k}/<0;1>/*))"),
            format!("wpkh({k}/<0;1>/*)"),
            format!("tr({k}/<0;1>/*)"),
        ] {
            plan.extend(["--descriptor".to_string(), d]);
        }
    }
    let scan = keys.iter().flat_map(|k| ["--xpub".to_string(), k.clone()]).collect();
    out.push(Signer {
        dir: "krux",
        signer: "krux",
        scan: with_destination("krux", scan),
        plan: with_destination("krux", plan),
        rate: "1.1",
        max_fee: "300",
        answer: "tx-0.answer.bbqr.txt",
        code: Some("tx-0.bbqr.txt"),
        confirmations: "1",
        reading: Reading::KeyWithOrigin,
    });
    let passport = with_destination("passport", files("passport", &["passport-sparrow.json"]));
    out.push(Signer {
        dir: "passport",
        signer: "passport",
        scan: passport.clone(),
        plan: passport,
        rate: "1.1",
        max_fee: "300",
        answer: "tx-0.answer.ur.txt",
        code: Some("tx-0.ur.txt"),
        confirmations: "6",
        reading: Reading::GenericJson,
    });
    let seedsigner =
        with_destination("seedsigner", files("seedsigner", &["seedsigner-tr.ur.txt", "seedsigner-wpkh.ur.txt"]));
    out.push(Signer {
        dir: "seedsigner",
        signer: "seedsigner",
        scan: seedsigner.clone(),
        plan: seedsigner,
        rate: "1.1",
        max_fee: "300",
        answer: "tx-0.answer.ur.txt",
        code: Some("tx-0.ur.txt"),
        confirmations: "1",
        reading: Reading::Same,
    });
    let sparrow = with_destination("sparrow", files("sparrow", &["taproot-rc.txt", "segwit-rc.txt"]));
    out.push(Signer {
        dir: "sparrow",
        signer: "sparrow",
        scan: sparrow.clone(),
        plan: sparrow,
        rate: "1",
        max_fee: "300",
        answer: "tx-0.txn",
        code: Some("tx-0.ur.txt"),
        confirmations: "1",
        reading: Reading::Same,
    });
    out
}

impl Signer {
    fn at(&self, f: &str) -> PathBuf {
        matrix(&format!("signers/{}/{f}", self.dir))
    }

    fn file(&self, f: &str) -> String {
        format!("signers/{}/{f}", self.dir)
    }

    fn planned(&self) -> Planned {
        Planned {
            wallet: self.plan.clone(),
            destination: nth_line(&self.file("destination.txt"), 1),
            rate: self.rate,
            max_fee: self.max_fee,
            options: strings(&["--include-small"]),
        }
    }

    /// Asserts that the report `made` is the folder's `file` as this version writes it: to the byte, but
    /// where 0.1.4 reads the export otherwise (`READING_FIX`).
    fn same_report(&self, made: &Path, file: &str) {
        let what = format!("{}: {file}", self.dir);
        let published = read(&self.at(file));
        match self.reading {
            Reading::Same => same_report(made, &self.file(file), &what),
            Reading::GenericJson => {
                // The warning on the multisig sections names the generic JSON format.
                let text = report_at_this_version(&published);
                let named = text
                    .replace(
                        "of the Coldcard export name one cosigner's key",
                        "of the generic JSON export (Coldcard's format, which a Passport writes too) name one cosigner's key",
                    )
                    .replace("give the wallet's Coldcard multisig setup file", "give the wallet's multisig setup file");
                assert_ne!(named, text, "{what}: the warning {READING_FIX} renamed");
                let renamed: Value = serde_json::from_str(&named).unwrap();
                let old = renamed["digest"].as_str().unwrap();
                assert_eq!(named.matches(old).count(), 1, "{what}: the digest written once");
                let want = named.replace(old, &bmk_scan::canonical::report_digest(&renamed));
                assert_eq!(read(made), want, "{what}: the report, its warning as {READING_FIX} writes it");
            }
            Reading::KeyWithOrigin => {
                // Each key with its origin is read as the script type its purpose names: one of the four
                // descriptors 0.1.3 derived from it, and its scripts only; nothing else changes.
                let made: Value = json(made);
                let mut want: Value = serde_json::from_str(&report_at_this_version(&published)).unwrap();
                let inputs = want["inputs"].as_array_mut().unwrap();
                for (n, input) in inputs.iter_mut().enumerate() {
                    if input["kind"] != "xpub" {
                        continue;
                    }
                    let now = &made["inputs"][n];
                    let one = now["descriptor_checksums"].as_array().unwrap();
                    let four = input["descriptor_checksums"].as_array().unwrap();
                    assert_eq!((one.len(), four.len()), (1, 4), "{what}: input {n}");
                    assert!(four.contains(&one[0]), "{what}: input {n}, one of the four");
                    assert!(now["scripts"].as_u64() < input["scripts"].as_u64(), "{what}: input {n}, fewer scripts");
                    input["descriptor_checksums"] = now["descriptor_checksums"].clone();
                    input["scripts"] = now["scripts"].clone();
                }
                want["digest"] = made["digest"].clone();
                assert_eq!(made, want, "{what}: the report, each key read as {READING_FIX} reads it");
                assert_eq!(bmk_scan::canonical::report_digest(&made), made["digest"].as_str().unwrap(), "{what}");
            }
        }
    }
}

/// A signer's migration made again in `dir`: the report, the plan, the PSBT and the code shown to the
/// device, the transaction from its answer, the report after and the check after.
fn replay_signer(signer: &Signer, dir: &Path) {
    let made = dir.join(signer.dir);
    std::fs::create_dir_all(&made).unwrap();
    let (at, what) = (|f: &str| signer.at(f), signer.dir);
    ok(&scan(&at("facts.json"), &signer.scan, &made.join("report.json")), what);
    signer.same_report(&made.join("report.json"), "report.json");
    ok(&signer.planned().run(&at("report.json"), &at("facts.json"), &made.join("plan.json")), what);
    same(&made.join("plan.json"), &signer.file("plan.json"), &format!("{what}: the plan"));
    ok(&psbt(&at("plan.json"), &at("facts.json"), signer.signer, &made, &[]), what);
    same(&made.join("tx-0.psbt.txt"), &signer.file("tx-0.psbt.txt"), &format!("{what}: the PSBT"));
    if let Some(code) = signer.code {
        same(&made.join(code), &signer.file(code), &format!("{what}: the code shown to the device"));
    }
    let o = finalize(&at("plan.json"), &at("tx-0.psbt.txt"), &[at(signer.answer)], &made.join("tx.hex"), &[]);
    ok(&o, what);
    same(&made.join("tx.hex"), &signer.file("tx.hex"), &format!("{what}: the transaction from the device's answer"));
    finalized(&o, &format!("signers/{what}"));
    ok(&scan(&at("after/facts-after.json"), &signer.scan, &made.join("report-after.json")), what);
    signer.same_report(&made.join("report-after.json"), "after/report-after.json");
    let check = after(&at("plan.json"), &at("report.json"), &at("after/report-after.json"), signer.confirmations);
    ok(&check, &format!("{what}: the check after"));
}

/// Every call the local API was made in the migration through it, in its order: its name, its method
/// and its parameters, and the result it answered.
fn local_api_calls() -> Vec<(String, String, Value, Value)> {
    let dir = matrix("local-api/api");
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().to_str()?.strip_suffix(".request.json").map(str::to_string))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let request = json(&dir.join(format!("{name}.request.json")));
            let response = json(&dir.join(format!("{name}.response.json")));
            assert_eq!(request["id"], response["id"], "{name}: the answer to the request");
            let method = request["method"].as_str().unwrap().to_string();
            (name, method, request["params"].clone(), response["result"].clone())
        })
        .collect()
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
    let recorded = finalize_at_this_version(json(&at("api-finalize.json")));
    assert_eq!(done, recorded, "the API's transaction, with the checks {FINALIZE_CHECKS_FIX} added");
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
fn passing_the_local_api_answers_each_call_as_it_did_and_the_command_line_makes_the_same_files() {
    // Each call made again gives the answer it gave: a getinfo names this version, a scan's report
    // is as this version writes it, a finalize holds the checks FINALIZE_CHECKS_FIX added, and a check
    // after gives its answer of then beside the members CHECK_AFTER_FIX added.
    let mut said_otherwise = Vec::new();
    let mut added_by_the_audit = Vec::new();
    for (name, method, params, mut answered) in local_api_calls() {
        if method == "getinfo" {
            answered["version"] = Value::from(KIT_VERSION);
        }
        if method == "scan" {
            answered["report"] = Value::from(report_at_this_version(answered["report"].as_str().unwrap()));
        }
        if method == "finalize" {
            answered = finalize_at_this_version(answered);
        }
        let answer_now = call(&method, params);
        if method == "after" {
            let (was, changed) = after_at_this_version(answered);
            said_otherwise.push((name.clone(), changed));
            let (answer_as_before, added) = members_the_audit_added_to_the_check_after(answer_now);
            assert_eq!(answer_as_before, was, "{name}");
            added_by_the_audit.push((name.clone(), added));
            continue;
        }
        assert_eq!(answer_now, answered, "{name}");
    }
    // The outputs said otherwise since GAP3_FIX: the first plan's two, never sent; the second plan's two,
    // replaced. The third plan's transaction that arrived, and its transaction never signed, are as said.
    let expected: Vec<(String, usize)> = [("14-after-plan-1", 2), ("15-after-plan-2", 2), ("16-after-plan-3", 0)]
        .map(|(n, c)| (n.to_string(), c))
        .into();
    assert_eq!(said_otherwise, expected, "{GAP3_FIX}");
    // What CHECK_AFTER_FIX adds: the first plan, checked alone, alerts on its transaction 0, never
    // sent, whose two inputs the second plan's transaction spent (BMK-BCAST-05), a plan the first one
    // does not know of; the second and the third plan, whose inputs their own transactions spent,
    // raise none. Each says that the server's history is partial (BMK-BCAST-14).
    let first_plan = json(&matrix("local-api/1-first/plan.json"));
    let never_sent_inputs: Vec<Value> = first_plan["transactions"][0]["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|input| input["outpoint"].clone())
        .collect();
    for (name, added) in &added_by_the_audit {
        let is_first_plan = name == "14-after-plan-1";
        assert_eq!(added["alert"], json!(is_first_plan), "{name}: {CHECK_AFTER_FIX}");
        let spent_elsewhere = added["spent_elsewhere"].as_array().unwrap();
        if is_first_plan {
            assert_eq!(spent_elsewhere.len(), 1, "{name}");
            let mut inputs_named = spent_elsewhere[0]["inputs"].as_array().unwrap().clone();
            let mut inputs_expected = never_sent_inputs.clone();
            inputs_named.sort_by_key(ToString::to_string);
            inputs_expected.sort_by_key(ToString::to_string);
            assert_eq!(inputs_named, inputs_expected, "{name}: the never sent transaction's inputs");
        } else {
            assert!(spent_elsewhere.is_empty(), "{name}: {spent_elsewhere:?}");
        }
        let notes = added["notes"].as_array().unwrap();
        assert!(notes.iter().any(|note| note.as_str().unwrap().contains("partial history")), "{name}: {notes:?}");
    }

    // Its answers are the folder's files: the report, the plan, the PSBTs and the transaction sent of
    // each step, in the order of the calls, then the report after.
    let calls = local_api_calls();
    let answers =
        |method: &str| -> Vec<Value> { calls.iter().filter(|c| c.1 == method).map(|c| c.3.clone()).collect() };
    let (scans, plans, psbts, sent) = (answers("scan"), answers("plan"), answers("psbt"), answers("finalize"));
    assert_eq!((scans.len(), plans.len(), psbts.len(), sent.len()), (4, 3, 3, 3), "the calls of each method");
    for (k, (step, _, _, n)) in LOCAL_API.into_iter().enumerate() {
        let file = |f: &str| read(&matrix(&format!("local-api/{step}/{f}")));
        assert_eq!(scans[k]["report"].as_str(), Some(file("report.json").as_str()), "{step}: the report");
        assert_eq!(plans[k]["plan"].as_str(), Some(file("plan.json").as_str()), "{step}: the plan");
        let written = psbts[k]["psbts"].as_array().unwrap();
        assert_eq!(written.len(), 2, "{step}: one PSBT per transaction of the plan");
        for (i, p) in written.iter().enumerate() {
            let text = format!("{}\n", p["base64"].as_str().unwrap());
            assert_eq!(text, file(&format!("tx-{i}.psbt.txt")), "{step}: the PSBT of transaction {i}");
        }
        assert_eq!(format!("{}\n", sent[k]["hex"].as_str().unwrap()), file(&format!("tx-{n}.hex")), "{step}");
        assert_eq!(sent[k]["txid"].as_str(), Some(txid_of(&format!("local-api/{step}")).as_str()), "{step}");
    }
    let report_after = read(&matrix("local-api/after/report-after.json"));
    assert_eq!(scans[3]["report"].as_str(), Some(report_after.as_str()), "the report after");

    // As they were made, without the plan before them, the second and the third plan each hold a second
    // transaction that moves the first sent one's output again: never signed, and so no check after
    // says the migration complete.
    let first = txid_of("local-api/1-first");
    for step in ["2-rest", "3-raised"] {
        let plan = json(&matrix(&format!("local-api/{step}/plan.json")));
        assert_eq!(plan["transactions"][1]["inputs"][0]["outpoint"], json!(format!("{first}:0")), "{step}");
        assert!(!matrix(&format!("local-api/{step}/tx-1.signed.psbt.txt")).exists(), "{step}: never signed");
    }
    for checked in answers("after") {
        assert_eq!(checked["ok"], json!(false), "the check after of each plan");
    }

    // The command line, from the same files, makes the same.
    let dir = scratch("local-api");
    replay_local_api(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_the_windows_last_migration_is_made_again_and_both_versions_of_its_plan_say_it_complete() {
    let dir = scratch("window-raise");
    replay_window_raise(&dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_the_release_command_line_made_the_files_the_kit_makes_again_and_its_check_after_holds() {
    let dir = scratch("release-cli");
    replay_release_cli(&dir);
    // The plan moves the Taproot output whose key the chain shows, the only output the report finds,
    // and keeps nothing: no output is at UNDETERMINED for `--keep-undetermined` to keep.
    let plan = json(&matrix("release-cli/plan.json"));
    let report = json(&matrix("release-cli/report.json"));
    let levels: Vec<&Value> = report["outputs"].as_array().unwrap().iter().map(|o| &o["level"]).collect();
    assert_eq!(levels, [&json!("EXPOSED_AT_REST")], "the report's outputs");
    assert_eq!(plan["kept"], json!([]), "nothing kept");
    let inputs = plan["transactions"][0]["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 1, "one output moved");
    assert_eq!(inputs[0]["outpoint"], report["outputs"][0]["outpoint"], "the report's output");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_each_hardware_signer_on_its_emulator_and_sparrow_are_made_again_from_their_exports_and_answers() {
    let dir = scratch("signers");
    for signer in signers() {
        replay_signer(&signer, &dir);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn passing_since_0_1_4_the_exports_and_the_plan_0_1_3_refused_are_read_and_made() {
    let dir = scratch("readings");
    // The Keystone's own export (its children paths with a depth, its parts in a fountain), which 0.1.3
    // refused: since ef2481d, the same four descriptors as the ones decoded beside the kit, and the
    // same report but for the input that names the file.
    let at = |f: &str| matrix(&format!("signers/keystone-3-pro/{f}"));
    let destination = nth_line("signers/keystone-3-pro/destination.txt", 1);
    let wallet =
        vec!["--descriptor-file".to_string(), s(&at("export-sparrow.ur.txt")), "--descriptor".into(), destination];
    ok(&scan(&at("facts.json"), &wallet, &dir.join("keystone.json")), "the Keystone's export, since ef2481d");
    let (now, then) = (json(&dir.join("keystone.json")), json(&at("report.json")));
    let checksums = |r: &Value| -> Vec<Value> {
        r["inputs"].as_array().unwrap().iter().map(|i| i["descriptor_checksums"].clone()).collect()
    };
    assert_eq!(checksums(&now), checksums(&then), "the Keystone's export: the descriptors decoded beside the kit");
    assert_eq!((&now["outputs"], &now["summary"]), (&then["outputs"], &then["summary"]), "the same output");

    // SeedSigner's export read once its pure parts had gone by, which 0.1.3 refused: since f057082,
    // rebuilt from its mixed parts, the same two accounts as the export read from its first parts.
    let at = |f: &str| matrix(&format!("signers/seedsigner/{f}"));
    let mut wallet = Vec::new();
    for f in ["late-parts/seedsigner-tr.ur.txt", "late-parts/seedsigner-wpkh.ur.txt"] {
        wallet.extend(["--descriptor-file".to_string(), s(&at(f))]);
    }
    wallet.extend(["--descriptor".to_string(), nth_line("signers/seedsigner/destination.txt", 1)]);
    ok(&scan(&at("facts.json"), &wallet, &dir.join("seedsigner.json")), "SeedSigner's late parts, since f057082");
    let (now, then) = (json(&dir.join("seedsigner.json")), json(&at("report.json")));
    assert_eq!(checksums(&now), checksums(&then), "SeedSigner's late parts: the same accounts");
    assert_eq!((&now["outputs"], &now["summary"]), (&then["outputs"], &then["summary"]), "the same output");

    // The Jade's first reading: its account's receive chain as the destination, not scanned as a
    // descriptor of its own. 0.1.3 refused the plan (the destination must be scanned as a descriptor
    // of its own); since 52be3db, the receive chain of a <0;1> account is the destination's own chain.
    let at = |f: &str| matrix(&format!("signers/jade/{f}"));
    let first = Planned {
        wallet: ["export-tr.ur.txt", "export-wpkh.ur.txt"]
            .iter()
            .flat_map(|f| ["--descriptor-file".to_string(), s(&at(f))])
            .collect(),
        destination: nth_line("signers/jade/destination.txt", 1),
        rate: "1",
        max_fee: "150",
        options: strings(&["--include-small"]),
    };
    let plan = dir.join("jade-first.json");
    let o = first.run(&at("first-reading/report.json"), &at("first-reading/facts.json"), &plan);
    ok(&o, "the Jade's first reading, since 52be3db");
    let made = json(&plan);
    let sent = json(&at("plan.json"));
    assert_eq!(made["context"]["destination"], sent["context"]["destination"], "the same destination");
    assert_eq!(made["transactions"][0]["inputs"], sent["transactions"][0]["inputs"], "the same output moved");
    assert_eq!(made["transactions"][0]["outputs"][0]["index"], 0, "to the destination's index 0, as sent");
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

    // Bitcoin Core's ECDSA signature in its answer to the local API's raise, not finalized: by the
    // command line, then by the local API, which answers an error.
    let at = |f: &str| matrix(&format!("local-api/3-raised/{f}"));
    let mut answer = Psbt::from_str(read(&at("tx-0.signed.psbt.txt")).trim()).unwrap();
    let key = *answer.inputs[0].partial_sigs.keys().next().expect("Bitcoin Core's signature");
    let mut bytes = answer.inputs[0].partial_sigs.remove(&key).unwrap().to_vec();
    flip(&mut bytes);
    answer.inputs[0].partial_sigs.insert(key, bitcoin::ecdsa::Signature::from_slice(&bytes).unwrap());
    let out = dir.join("raise.hex");
    let o = finalize(&at("plan.json"), &at("tx-0.psbt.txt"), &[write("raise.psbt.txt", &answer)], &out, &[]);
    refused(&o, &out, "Bitcoin Core's signature, the local API's raise");
    let params = json!({
        "plan": read(&at("plan.json")),
        "transaction": 0,
        "psbt": read(&at("tx-0.psbt.txt")).trim(),
        "answers": [answer.to_string()],
    });
    let e = bmk_api::call("finalize", &params, &bmk_api::Server::default()).result.expect_err("refused");
    assert_eq!(e.code, -32007, "{}", e.message);
    assert!(e.message.contains("not finalized"), "{}", e.message);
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
        (
            "the local API's first plan",
            local_api("1", "250"),
            "local-api/1-first/report.json",
            "local-api/1-first/facts.json",
        ),
        ("the local API's rest", local_api("0.1", "40"), "local-api/2-rest/report.json", "local-api/2-rest/facts.json"),
        (
            "the local API's raise",
            local_api("1.1", "260"),
            "local-api/3-raised/report.json",
            "local-api/3-raised/facts.json",
        ),
        ("the window once more", window_raise(), "window-raise/report.json", "window-raise/facts.json"),
        ("the release's command line", release_cli(), "release-cli/report.json", "release-cli/facts.json"),
    ]
    .into_iter()
    .chain(signers().into_iter().map(|g| {
        let (report, facts) = (g.file("report.json"), g.file("facts.json"));
        (g.dir, g.planned(), report.leak() as &str, facts.leak() as &str)
    }))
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
        (
            "the local API's raise",
            "local-api/3-raised/plan.json",
            "local-api/3-raised/tx-0.psbt.txt",
            "local-api/3-raised/tx-0.signed.psbt.txt",
        ),
        (
            "the window's raise",
            "window-raise/2-raised/plan.json",
            "window-raise/2-raised/tx-1.psbt.txt",
            "window-raise/2-raised/tx-1.signed.psbt.txt",
        ),
        (
            "the release's command line",
            "release-cli/plan.json",
            "release-cli/tx-0.psbt.txt",
            "release-cli/tx-0.signed.psbt.txt",
        ),
    ]
    .into_iter()
    .chain(signers().into_iter().map(|g| {
        let files = [g.file("plan.json"), g.file("tx-0.psbt.txt"), g.file(g.answer)].map(|f| &*f.leak());
        (g.dir, files[0], files[1], files[2])
    }))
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
    replay_local_api(&dir.join("local-api"));
    replay_window_raise(&dir.join("window-raise"));
    replay_release_cli(&dir.join("release-cli"));
    for signer in signers() {
        replay_signer(&signer, &dir.join("signers"));
    }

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

    // The release's plan made again without `--keep-undetermined` is the same, to the byte: its report has
    // no output at UNDETERMINED for the option to keep.
    let at = |f: &str| matrix(&format!("release-cli/{f}"));
    let mut without = release_cli();
    without.options.retain(|o| o != "--keep-undetermined");
    let plan = dir.join("release-plan-without-keep.json");
    ok(&without.run(&at("report.json"), &at("facts.json"), &plan), "the plan without --keep-undetermined");
    same(&plan, "release-cli/plan.json", "the plan without --keep-undetermined");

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
    for m in migrations() {
        let (dir, txid) = (&m.dir, &m.txid);
        let plan = m.plan();
        let t = &plan["transactions"][m.transaction];
        let tx = m.tx();
        assert_eq!(&tx.compute_txid().to_string(), txid, "{dir}");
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
        assert_eq!(spent - paid, fees[dir], "{dir}: the fee txids.json gives");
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
fn inverse_each_raise_spends_what_it_replaces_spent_pays_the_same_addresses_and_its_own_size_on_top() {
    let fees: BTreeMap<String, u64> = txids()["migrations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["dir"].as_str().unwrap().to_string(), m["fee_sats"].as_u64().unwrap()))
        .collect();
    let sent = migrations();
    let replaced: Vec<usize> = (0..sent.len()).filter(|&n| sent[n].outcome == "replaced").collect();
    assert_eq!(replaced.len(), 3, "the two raises in the window and the local API's");
    for n in replaced {
        // The raise is the next transaction sent, in the same migration, and it confirmed.
        let (old, new) = (&sent[n], &sent[n + 1]);
        let migration = |m: &Sent| m.dir.split('/').next().unwrap().to_string();
        assert_eq!((migration(new), new.outcome.as_str()), (migration(old), "confirmed"), "{}", old.dir);
        let (was, is) = (old.tx(), new.tx());
        let spends =
            |t: &Transaction| -> BTreeSet<String> { t.input.iter().map(|i| i.previous_output.to_string()).collect() };
        let pays =
            |t: &Transaction| -> BTreeSet<ScriptBuf> { t.output.iter().map(|o| o.script_pubkey.clone()).collect() };
        assert_eq!(spends(&is), spends(&was), "{}: the same inputs", new.dir);
        assert_eq!(pays(&is), pays(&was), "{}: the same addresses", new.dir);
        // BIP 125: the replacement pays the replaced fee and its own size at the incremental relay rate
        // (1 sat/vB), and a higher rate than the replaced one's.
        let (fee_was, fee_is) = (fees[&old.dir], fees[&new.dir]);
        let (size_was, size_is) = (u64::try_from(was.vsize()).unwrap(), u64::try_from(is.vsize()).unwrap());
        assert!(fee_is >= fee_was + size_is, "{}: {fee_is} sats, for {fee_was} and {size_is} vB", new.dir);
        assert!(fee_is * size_was > fee_was * size_is, "{}: a higher rate", new.dir);
    }
}

#[test]
fn inverse_the_return_spends_exactly_what_the_migrations_it_names_paid_and_pays_the_proofs_wallet() {
    let ids = txids();
    let tx: Transaction = deserialize_hex(read(&matrix("return/tx.hex")).trim()).unwrap();
    assert_eq!(tx.compute_txid().to_string(), ids["return"]["txid"].as_str().unwrap(), "the return's txid");
    // Every output of each transaction the return took back, each confirmed.
    let took_back: BTreeSet<String> =
        ids["return"]["took_back"].as_array().unwrap().iter().map(|d| d.as_str().unwrap().to_string()).collect();
    let mut paid: BTreeMap<String, u64> = BTreeMap::new();
    let mut found = BTreeSet::new();
    for m in migrations().into_iter().filter(|m| took_back.contains(&m.dir)) {
        assert_eq!(m.outcome, "confirmed", "{}", m.dir);
        let made = m.tx();
        for (n, o) in made.output.iter().enumerate() {
            paid.insert(format!("{}:{n}", made.compute_txid()), o.value.to_sat());
        }
        found.insert(m.dir);
    }
    assert_eq!(found, took_back, "each transaction the return names");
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
fn inverse_the_funding_of_the_windows_last_migration_spends_the_proofs_two_outputs_and_pays_the_one_it_moved() {
    let ids = txids();
    let fundings = ids["fundings"].as_array().unwrap();
    let funding = fundings.iter().find(|f| f["for"] == "window-raise").expect("the funding of window-raise");
    let tx: Transaction = deserialize_hex(read(&matrix(funding["hex"].as_str().unwrap())).trim()).unwrap();
    let txid = tx.compute_txid().to_string();
    assert_eq!(txid, funding["txid"].as_str().unwrap(), "its txid");

    // What it spends, as txids.json names it: the return's only output, and the first funding's change,
    // read from the facts of the migration, which list that transaction.
    let spends: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
    let named: Vec<String> =
        funding["spends"].as_array().unwrap().iter().map(|o| o.as_str().unwrap().to_string()).collect();
    assert_eq!(spends, named, "what it spends");
    let returned: Transaction = deserialize_hex(read(&matrix("return/tx.hex")).trim()).unwrap();
    assert_eq!(spends[0], format!("{}:0", returned.compute_txid()), "the return's output");
    let first_txid = fundings[0]["txid"].as_str().unwrap();
    let facts = json(&matrix("window-raise/facts.json"));
    let listed = facts["transactions"].as_array().unwrap().iter().find(|t| t["txid"] == first_txid).unwrap();
    let first: Transaction = deserialize_hex(listed["hex"].as_str().unwrap()).unwrap();
    let (_, change) = spends[1].split_once(':').unwrap();
    assert_eq!(spends[1], format!("{first_txid}:{change}"), "the first funding's change");
    let spent = [&returned.output[0], &first.output[change.parse::<usize>().unwrap()]];

    // Both the proof wallet's: index 2 of its SegWit receive chain, index 0 of its SegWit change chain.
    let proof = read(&Path::new(ROOT).join("examples/mainnet-proof-2026-12/descriptors.txt"));
    let chain = |line: usize, index: u32| {
        let descriptor = proof.lines().nth(line).unwrap().trim();
        Descriptor::<DescriptorPublicKey>::from_str(descriptor)
            .unwrap()
            .at_derivation_index(index)
            .unwrap()
            .script_pubkey()
    };
    assert_eq!(spent[0].script_pubkey, chain(2, 2), "the proof wallet's receive index 2");
    assert_eq!(spent[1].script_pubkey, chain(3, 0), "the proof wallet's change index 0");

    // What it pays: one output, the Taproot index 21 of the matrix's wallet, the one both versions of the
    // migration's plan spend, and at its fee.
    let window = nth_line("window-raise/wallet-input.txt", 1);
    let taproot =
        Descriptor::<DescriptorPublicKey>::from_str(&window).unwrap().at_derivation_index(21).unwrap().script_pubkey();
    assert_eq!(tx.output.len(), 1, "one output");
    assert_eq!(tx.output[0].script_pubkey, taproot, "the Taproot index 21 of the matrix's wallet");
    let moved = format!("{txid}:0");
    for step in ["1-first", "2-raised"] {
        let plan = json(&matrix(&format!("window-raise/{step}/plan.json")));
        let input = &plan["transactions"][0]["inputs"][0];
        assert_eq!(input["outpoint"].as_str(), Some(moved.as_str()), "{step}: the output it moves");
        assert_eq!(input["value_sats"].as_u64(), Some(tx.output[0].value.to_sat()), "{step}: its amount");
    }
    let fee = spent.iter().map(|o| o.value.to_sat()).sum::<u64>() - tx.output[0].value.to_sat();
    assert_eq!(fee, funding["fee_sats"].as_u64().unwrap(), "its fee");
}

#[test]
fn inverse_the_funding_of_the_releases_migration_spends_what_the_local_api_paid_and_pays_the_one_it_moved() {
    let ids = txids();
    let fundings = ids["fundings"].as_array().unwrap();
    let funding = fundings.iter().find(|f| f["for"] == "release-cli").expect("the funding of release-cli");
    let tx: Transaction = deserialize_hex(read(&matrix(funding["hex"].as_str().unwrap())).trim()).unwrap();
    let txid = tx.compute_txid().to_string();
    assert_eq!(txid, funding["txid"].as_str().unwrap(), "its txid");

    // What it spends, as txids.json names it: every output the local API's confirmed transactions paid,
    // and nothing else.
    let spends: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
    let named: Vec<String> =
        funding["spends"].as_array().unwrap().iter().map(|o| o.as_str().unwrap().to_string()).collect();
    assert_eq!(spends, named, "what it spends");
    let mut paid: BTreeMap<String, u64> = BTreeMap::new();
    for m in migrations().into_iter().filter(|m| m.dir.starts_with("local-api/") && m.outcome == "confirmed") {
        let made = m.tx();
        for (n, o) in made.output.iter().enumerate() {
            paid.insert(format!("{}:{n}", made.compute_txid()), o.value.to_sat());
        }
    }
    let spent: BTreeSet<String> = spends.iter().cloned().collect();
    assert_eq!(spent, paid.keys().cloned().collect::<BTreeSet<_>>(), "what the local API's transactions paid");

    // What it pays: one output, the Taproot index 22 of the matrix's wallet, the one the migration's plan
    // spends, and at its fee.
    let window = nth_line("release-cli/wallet-input.txt", 1);
    let taproot =
        Descriptor::<DescriptorPublicKey>::from_str(&window).unwrap().at_derivation_index(22).unwrap().script_pubkey();
    assert_eq!(tx.output.len(), 1, "one output");
    assert_eq!(tx.output[0].script_pubkey, taproot, "the Taproot index 22 of the matrix's wallet");
    let plan = json(&matrix("release-cli/plan.json"));
    let input = &plan["transactions"][0]["inputs"][0];
    assert_eq!(input["outpoint"].as_str(), Some(format!("{txid}:0").as_str()), "the output the migration moves");
    assert_eq!(input["value_sats"].as_u64(), Some(tx.output[0].value.to_sat()), "its amount");
    let fee = paid.values().sum::<u64>() - tx.output[0].value.to_sat();
    assert_eq!(fee, funding["fee_sats"].as_u64().unwrap(), "its fee");
}

#[test]
fn inverse_each_signers_return_spends_its_migrations_output_and_pays_the_proof_wallets_address_it_names() {
    let proof = read(&Path::new(ROOT).join("examples/mainnet-proof-2026-12/descriptors.txt"));
    let receive = Descriptor::<DescriptorPublicKey>::from_str(proof.lines().nth(2).unwrap().trim()).unwrap();
    let ids = txids();
    let returns = ids["signer_returns"].as_array().unwrap();
    assert_eq!(returns.len(), signers().len(), "one return for each signer");
    for r in returns {
        let dir = r["dir"].as_str().unwrap();
        let tx: Transaction = deserialize_hex(read(&matrix(r["hex"].as_str().unwrap())).trim()).unwrap();
        assert_eq!(tx.compute_txid().to_string(), r["txid"].as_str().unwrap(), "{dir}: its txid");
        // It spends exactly the output the migration paid, and nothing else.
        let migration = migrations().into_iter().find(|m| m.dir == dir).unwrap_or_else(|| panic!("{dir}"));
        let made = migration.tx();
        let spends: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
        assert_eq!(spends, [format!("{}:0", made.compute_txid())], "{dir}: the migration's output");
        // It pays one output, the proof wallet's receive address at the index it names.
        let index = u32::try_from(r["proof_receive_index"].as_u64().unwrap()).unwrap();
        let script = receive.at_derivation_index(index).unwrap().script_pubkey();
        assert_eq!(tx.output.len(), 1, "{dir}: one output");
        assert_eq!(tx.output[0].script_pubkey, script, "{dir}: the proof wallet's receive index {index}");
        let fee = made.output[0].value.to_sat() - tx.output[0].value.to_sat();
        assert_eq!(fee, r["fee_sats"].as_u64().unwrap(), "{dir}: its fee");
    }
}

#[test]
fn inverse_each_funding_spends_outputs_the_folders_transactions_paid_and_every_signers_coin_comes_from_one() {
    // Every transaction of the folder, by its txid: the fundings, the exposures, the migrations and
    // the returns whose hex it holds.
    let mut known: BTreeMap<String, Transaction> = BTreeMap::new();
    let mut hexes = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "hex" || e == "txn") {
                out.push(path);
            }
        }
    }
    walk(&matrix(""), &mut hexes);
    for path in hexes {
        let tx: Transaction = deserialize_hex(read(&path).trim()).unwrap();
        known.insert(tx.compute_txid().to_string(), tx);
    }
    let paid = |outpoint: &str| -> bool {
        let (txid, vout) = outpoint.split_once(':').unwrap();
        known.get(txid).is_some_and(|t| t.output.len() > vout.parse::<usize>().unwrap())
    };
    let ids = txids();
    let first = ids["fundings"][0]["txid"].as_str().unwrap();
    for f in ids["fundings"].as_array().unwrap().iter().filter(|f| f["hex"].is_string()) {
        let what = f["for"].as_str().unwrap();
        let tx: Transaction = deserialize_hex(read(&matrix(f["hex"].as_str().unwrap())).trim()).unwrap();
        assert_eq!(tx.compute_txid().to_string(), f["txid"].as_str().unwrap(), "{what}: its txid");
        let spends: Vec<String> = tx.input.iter().map(|i| i.previous_output.to_string()).collect();
        let named: Vec<String> =
            f["spends"].as_array().unwrap().iter().map(|o| o.as_str().unwrap().to_string()).collect();
        assert_eq!(spends, named, "{what}: what it spends");
        // Each output it spends was paid by a transaction of the folder, but the first funding's change,
        // which the facts of the window's last migration list.
        for o in &spends {
            assert!(paid(o) || o.starts_with(first), "{what}: {o} paid by a transaction of the folder");
        }
        let fee = spends.iter().map(|o| {
            let (txid, vout) = o.split_once(':').unwrap();
            known.get(txid).map_or(0, |t| t.output[vout.parse::<usize>().unwrap()].value.to_sat())
        });
        if spends.iter().all(|o| paid(o.as_str())) {
            let spent: u64 = fee.sum();
            let out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(spent - out, f["fee_sats"].as_u64().unwrap(), "{what}: its fee");
        }
    }
    // Every coin a signer's migration moved was paid by a funding or an exposure of the folder.
    let sources: BTreeSet<String> = ids["fundings"]
        .as_array()
        .unwrap()
        .iter()
        .chain(ids["keys_made_visible"].as_array().unwrap())
        .map(|f| f["txid"].as_str().unwrap().to_string())
        .collect();
    for m in migrations().into_iter().filter(|m| m.dir.starts_with("signers/")) {
        for input in m.tx().input {
            let txid = input.previous_output.txid.to_string();
            assert!(sources.contains(&txid) && paid(&input.previous_output.to_string()), "{}: {txid}", m.dir);
        }
    }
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
    for f in ids["fundings"].as_array().unwrap() {
        want.insert(f["txid"].as_str().unwrap().to_string());
    }
    for k in ids["keys_made_visible"].as_array().unwrap() {
        want.insert(k["txid"].as_str().unwrap().to_string());
    }
    let mut replaced = Vec::new();
    for m in migrations() {
        if m.outcome == "confirmed" {
            want.insert(m.txid);
        } else {
            assert_eq!(m.outcome, "replaced", "{}", m.dir);
            replaced.push(m.txid);
        }
    }
    want.insert(ids["return"]["txid"].as_str().unwrap().to_string());
    // The signers' returns: those the chain holds in full, one still waiting by its short form.
    for r in ids["signer_returns"].as_array().unwrap() {
        let txid = r["txid"].as_str().unwrap().to_string();
        if r["outcome"] == "confirmed" {
            want.insert(txid);
        } else {
            assert_eq!(r["outcome"], "waiting", "{txid}");
            replaced.push(txid);
        }
    }
    for page in ["docs/guide/mainnet-matrix.md", "examples/mainnet-matrix-2026-12/README.md"] {
        let text = read(&Path::new(ROOT).join(page));
        assert_eq!(hex64(&text), want, "{page}: the txids it cites in full");
        for t in &want {
            assert!(text.contains(&format!("https://mempool.space/tx/{t}")), "{page}: {t} not linked to mempool.space");
        }
        // A replaced transaction is not on the chain, and its page may be gone: each is named by its short
        // form.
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
        // Since CHECK_AFTER_FIX the export's check after names the planned inputs spent elsewhere
        // (BMK-BCAST-05, none here): without that member, the export is the custodian's to the byte,
        // its digest made again over its content.
        let mut made_as_then = e.json.clone();
        let spent_elsewhere = made_as_then["after_check"].as_object_mut().map(|check| check.remove("spent_elsewhere"));
        let expected_spent_elsewhere = after.map(|_| json!([]));
        assert_eq!(spent_elsewhere.flatten(), expected_spent_elsewhere, "{name}: {CHECK_AFTER_FIX}");
        let content = made_as_then.as_object_mut().unwrap();
        content.remove("digest");
        let digest_then = sha256::Hash::hash(bmk_scan::canonical::canonical_json(&made_as_then).as_bytes());
        made_as_then["digest"] = json!(digest_then.to_string());
        let mut made = serde_json::to_string_pretty(&made_as_then).unwrap();
        made.push('\n');
        assert_eq!(made, read(&at(&format!("custody/{name}.json"))), "{name}.json");
        assert_eq!(e.csv, read(&at(&format!("custody/{name}.csv"))), "{name}.csv");
        let event = json!({ "kind": "exported", "export": published["digest"], "plan": e.json["plan_digest"] });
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
        ("local-api/1-first/report.json", Some("local-api/1-first/facts.json")),
        ("local-api/2-rest/report.json", Some("local-api/2-rest/facts.json")),
        ("local-api/3-raised/report.json", Some("local-api/3-raised/facts.json")),
        ("local-api/after/report-after.json", Some("local-api/after/facts-after.json")),
        ("window-raise/report.json", Some("window-raise/facts.json")),
        ("window-raise/2-raised/report.json", None),
        ("window-raise/after/report-confirming.json", None),
        ("window-raise/after/report-after.json", None),
        ("release-cli/report.json", Some("release-cli/facts.json")),
        ("release-cli/after/report-after.json", Some("release-cli/after/facts-after.json")),
        ("signers/jade/first-reading/report.json", Some("signers/jade/first-reading/facts.json")),
    ];
    let signer_reports: Vec<(String, Option<String>)> = signers()
        .iter()
        .flat_map(|g| {
            [
                (g.file("report.json"), Some(g.file("facts.json"))),
                (g.file("after/report-after.json"), Some(g.file("after/facts-after.json"))),
            ]
        })
        .collect();
    let reports: Vec<(&str, Option<&str>)> =
        reports.into_iter().chain(signer_reports.iter().map(|(r, f)| (r.as_str(), f.as_deref()))).collect();
    for &(report, facts) in &reports {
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
        ("local-api/1-first/plan.json", "local-api/1-first/report.json"),
        ("local-api/2-rest/plan.json", "local-api/2-rest/report.json"),
        ("local-api/3-raised/plan.json", "local-api/3-raised/report.json"),
        ("window-raise/1-first/plan.json", "window-raise/report.json"),
        ("window-raise/2-raised/plan.json", "window-raise/2-raised/report.json"),
        ("release-cli/plan.json", "release-cli/report.json"),
    ]
    .into_iter()
    .map(|(p, r)| (p.to_string(), r.to_string()))
    .chain(signers().iter().map(|g| (g.file("plan.json"), g.file("report.json"))))
    {
        let (plan, report) = (plan.as_str(), report.as_str());
        let p = json(&matrix(plan));
        assert!(bmk_plan::digest_holds(&p), "{plan}: its digest");
        assert_eq!(p["context"]["report_digest"], json(&matrix(report))["digest"], "{plan}: made from {report}");
    }

    // The window's reports, one after the other, each read at a later tip.
    for reports in [
        [
            "small-taproot/report.json",
            "small-taproot/2-second/report.json",
            "small-taproot/3-raised/report.json",
            "small-taproot/after/report-after.json",
        ],
        [
            "window-raise/report.json",
            "window-raise/2-raised/report.json",
            "window-raise/after/report-confirming.json",
            "window-raise/after/report-after.json",
        ],
    ] {
        let tips: Vec<u64> =
            reports.iter().map(|r| json(&matrix(r))["facts"]["tip"]["height"].as_u64().unwrap()).collect();
        assert!(tips.windows(2).all(|w| w[0] < w[1]), "{tips:?}");
    }
    // The local API's, at a tip no lower than the one before: the raise read the chain while what it
    // raised waited, in the same block as the plan of the rest.
    let tips: Vec<u64> = [
        "local-api/1-first/report.json",
        "local-api/2-rest/report.json",
        "local-api/3-raised/report.json",
        "local-api/after/report-after.json",
    ]
    .iter()
    .map(|r| json(&matrix(r))["facts"]["tip"]["height"].as_u64().unwrap())
    .collect();
    assert!(tips.windows(2).all(|w| w[0] <= w[1]), "{tips:?}");
}

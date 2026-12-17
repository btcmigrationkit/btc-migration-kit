//! Audit of 16/12/2026, its cross-crate step: the findings whose fix crossed the crates
//! (BMK-PSBT-21, BMK-PLAN-04 and 19, every BMK-BCAST finding), each proven through the command line,
//! the local API and the custodian's export, in the five test classes. The cases are those of the
//! migration vectors (`vectors/migration/migration-vectors-1.json`), regtest test keys only, their
//! reports changed here and their digests made again where a case needs another chain.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::NetworkKind;
use bmk_plan::after::{check_reports, verify_versions, CheckKind, CheckOptions, ReportsRefused, WhichReport};
use serde_json::{json, Value};

// ---- The cases and the files of a run ------------------------------------------------------------

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("the vectors")).expect("JSON")
}

fn case(id: &str) -> Value {
    vectors()["cases"].as_array().expect("cases").iter().find(|listed| listed["id"] == id).expect(id).clone()
}

fn json_of(text: &str) -> Value {
    serde_json::from_str(text).expect("JSON")
}

/// A folder of its own for `name`, empty.
fn folder(name: &str) -> PathBuf {
    let made = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bmk-audit-final-step-{name}"));
    let _ = std::fs::remove_dir_all(&made);
    std::fs::create_dir_all(&made).expect("a folder");
    made
}

fn text(path: &Path) -> String {
    path.to_str().expect("a path of text").to_string()
}

fn bmk(working_folder: &Path, args: &[String]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).current_dir(working_folder).args(args).output().expect("run bmk")
}

fn code(run: &Output) -> i32 {
    run.status.code().unwrap_or(-1)
}

fn stderr(run: &Output) -> String {
    String::from_utf8_lossy(&run.stderr).into_owned()
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_string()).collect()
}

/// The files of a vector case written in `made`: its facts, report and plan, its facts and report
/// after, each transaction's PSBT (base64), answers and finalized transaction.
struct CaseFiles {
    made: PathBuf,
    case: Value,
}

impl CaseFiles {
    fn of(id: &str, name: &str) -> CaseFiles {
        let made = folder(name);
        let case = case(id);
        let write = |file: &str, content: &str| std::fs::write(made.join(file), content).expect(file);
        write("facts.json", case["facts"].as_str().expect("facts"));
        write("report.json", case["report"].as_str().expect("report"));
        if let Some(plan) = case["plan"]["text"].as_str() {
            write("plan.json", plan);
        }
        if let Some(after) = case["after"].as_object() {
            write("facts-after.json", after["facts"].as_str().expect("facts after"));
            write("report-after.json", after["report"].as_str().expect("report after"));
        }
        for (position, psbt) in case["psbts"].as_array().into_iter().flatten().enumerate() {
            write(&format!("tx-{position}.psbt.txt"), psbt["base64"].as_str().expect("base64"));
        }
        for (position, answers) in case["answers"].as_array().into_iter().flatten().enumerate() {
            for (cosigner, answer) in answers.as_array().expect("answers").iter().enumerate() {
                write(&format!("answer-{position}-{cosigner}.txt"), answer.as_str().expect("answer"));
            }
        }
        for (position, finalized) in case["finalized"].as_array().into_iter().flatten().enumerate() {
            if let Some(hex) = finalized["hex"].as_str() {
                write(&format!("tx-{position}.hex"), &format!("{hex}\n"));
            }
        }
        CaseFiles { made, case }
    }

    fn path(&self, file: &str) -> String {
        text(&self.made.join(file))
    }

    fn descriptors(&self) -> Vec<String> {
        self.case["descriptors"]
            .as_array()
            .expect("descriptors")
            .iter()
            .map(|d| d.as_str().expect("d").to_string())
            .collect()
    }

    fn destination(&self) -> String {
        self.case["destination"].as_str().expect("destination").to_string()
    }

    /// `bmk scan` of `facts` (a file of the folder) with `descriptors`, written to `out`.
    fn scan(&self, facts: &str, network: &str, descriptors: &[String], out: &str) -> Output {
        let mut words = args(&["scan", "--network", network, "--facts"]);
        words.push(self.path(facts));
        for descriptor in descriptors {
            words.extend(["--descriptor".to_string(), descriptor.clone()]);
        }
        words.extend(["--out".to_string(), self.path(out)]);
        bmk(&self.made, &words)
    }

    /// `bmk after` of the case's plan and report before against `after`, with `extra` arguments.
    fn after(&self, after: &str, extra: &[String]) -> Output {
        let mut words = args(&["after", "--plan"]);
        words.extend([self.path("plan.json"), "--before".into(), self.path("report.json"), "--after".into()]);
        words.push(self.path(after));
        words.extend(extra.iter().cloned());
        bmk(&self.made, &words)
    }

    /// `bmk finalize` of transaction `position` with the kit's PSBT `psbt` and the answers `answers`.
    fn finalize(&self, position: usize, psbt: &str, answers: &[&str], out: &str) -> Output {
        let mut words = args(&["finalize", "--plan"]);
        words.extend([self.path("plan.json"), "--transaction".into(), position.to_string(), "--psbt".into()]);
        words.push(self.path(psbt));
        for answer in answers {
            words.extend(["--answer".to_string(), self.path(answer)]);
        }
        words.extend(["--out".to_string(), out.to_string()]);
        bmk(&self.made, &words)
    }

    fn read(&self, file: &str) -> Value {
        json_of(&std::fs::read_to_string(self.made.join(file)).expect(file))
    }

    fn write(&self, file: &str, value: &Value) {
        std::fs::write(self.made.join(file), format!("{}\n", serde_json::to_string_pretty(value).expect("JSON")))
            .expect(file);
    }
}

/// `report` with its digest made again, as `bmk scan` writes it.
fn with_digest(mut report: Value) -> Value {
    report["digest"] = json!(bmk_scan::canonical::report_digest(&report));
    report
}

/// JSON with object keys sorted and no white space: the form a plan's digest is taken of.
fn canonical(value: &Value) -> String {
    match value {
        Value::Object(members) => {
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort();
            let written: Vec<String> = keys
                .iter()
                .map(|key| format!("{}:{}", Value::String((*key).clone()), canonical(&members[*key])))
                .collect();
            format!("{{{}}}", written.join(","))
        }
        Value::Array(items) => format!("[{}]", items.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// `plan` with its digest made again.
fn plan_with_digest(mut plan: Value) -> Value {
    plan.as_object_mut().expect("object").remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&plan).as_bytes()).to_string();
    plan["digest"] = json!(digest);
    plan
}

/// The local API's `after`, on the texts of the files given.
fn api_after(files: &CaseFiles, after: &str, extra: Value) -> Result<Value, bmk_api::RpcError> {
    let mut params = json!({
        "plan": std::fs::read_to_string(files.made.join("plan.json")).expect("plan"),
        "before": std::fs::read_to_string(files.made.join("report.json")).expect("before"),
        "after": std::fs::read_to_string(files.made.join(after)).expect("after"),
    });
    for (name, value) in extra.as_object().into_iter().flatten() {
        params[name] = value.clone();
    }
    bmk_api::local::call("after", &params, None, 0)
}

/// A custodian's policy of the regtest network for the case's destination, and its export of the
/// case with `after`, through the library (`bmk_custody::export`).
fn export_of(files: &CaseFiles, after: Option<(&Value, u64)>) -> Result<bmk_custody::export::Export, String> {
    // An approver of a test key (32 bytes of 0x11): the export reads the policy's approvers only to
    // verify the log, here empty.
    let approver = SecretKey::from_slice(&[0x11; 32]).expect("a key");
    let approver_key = Keypair::from_secret_key(&Secp256k1::new(), &approver).x_only_public_key().0.serialize();
    let policy_json = json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [files.destination()] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": approver_key.to_lower_hex_string() }] },
    });
    let policy_bytes = serde_json::to_vec_pretty(&policy_json).expect("policy");
    let policy = bmk_custody::policy::parse(&policy_bytes).expect("a policy");
    let plan = files.read("plan.json");
    let before = files.read("report.json");
    bmk_custody::export::export(&bmk_custody::export::ExportInput {
        plan: &plan,
        before: &before,
        after,
        policy: &policy,
        log_text: "",
        at: 0,
    })
}

fn lines_with<'a>(said: &'a str, words: &str) -> Vec<&'a str> {
    said.lines().filter(|line| line.contains(words)).collect()
}

// ---- BMK-PSBT-21: the kit's own PSBT made again from the plan -------------------------------------

mod kit_psbt_from_the_plan {
    use super::*;

    #[test]
    fn passing_the_kit_s_psbt_and_its_answer_finalize_the_vector_s_transaction() {
        let files = CaseFiles::of("wpkh-at-rest", "psbt21-passing");
        let run = files.finalize(0, "tx-0.psbt.txt", &["answer-0-0.txt"], "out.hex");
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        let written = std::fs::read_to_string(files.made.join("out.hex")).expect("written");
        assert_eq!(written.trim(), files.case["finalized"][0]["hex"].as_str().expect("hex"));
    }

    #[test]
    fn breaking_a_signed_answer_given_as_the_kit_s_psbt_lends_it_no_signature() {
        // A `-signed.psbt` taken for the kit's own, and the unsigned PSBT given as the answer: the
        // signatures of the file given as the kit's are never read, so nothing is finalized.
        let files = CaseFiles::of("wpkh-at-rest", "psbt21-breaking");
        let run = files.finalize(0, "answer-0-0.txt", &["tx-0.psbt.txt"], "out.hex");
        assert_ne!(code(&run), 0, "{}", stderr(&run));
        assert!(!files.made.join("out.hex").exists(), "nothing written");
    }

    #[test]
    fn neutral_the_kit_s_psbt_given_in_binary_finalizes_the_same_transaction() {
        let files = CaseFiles::of("wpkh-at-rest", "psbt21-neutral");
        let base64 = files.case["psbts"][0]["base64"].as_str().expect("base64");
        let psbt = bitcoin::psbt::Psbt::from_str(base64).expect("a PSBT");
        std::fs::write(files.made.join("tx-0.psbt"), psbt.serialize()).expect("binary");
        let run = files.finalize(0, "tx-0.psbt", &["answer-0-0.txt"], "out.hex");
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        let written = std::fs::read_to_string(files.made.join("out.hex")).expect("written");
        assert_eq!(written.trim(), files.case["finalized"][0]["hex"].as_str().expect("hex"));
    }

    #[test]
    fn inverse_a_kit_s_psbt_of_another_transaction_is_refused_as_before() {
        let files = CaseFiles::of("wpkh-at-rest", "psbt21-inverse");
        let other = case("multisig-2-of-3");
        std::fs::write(files.made.join("other.psbt.txt"), other["psbts"][0]["base64"].as_str().expect("base64"))
            .expect("other");
        let run = files.finalize(0, "other.psbt.txt", &["answer-0-0.txt"], "out.hex");
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert!(stderr(&run).contains("the kit's PSBT is not the plan's transaction"), "{}", stderr(&run));
    }

    #[test]
    fn derived_a_kit_s_psbt_without_its_previous_transactions_is_refused_naming_the_plan() {
        let files = CaseFiles::of("wpkh-at-rest", "psbt21-derived");
        let base64 = files.case["psbts"][0]["base64"].as_str().expect("base64");
        let mut psbt = bitcoin::psbt::Psbt::from_str(base64).expect("a PSBT");
        for input in &mut psbt.inputs {
            input.non_witness_utxo = None;
        }
        std::fs::write(files.made.join("bare.psbt.txt"), psbt.to_string()).expect("bare");
        let run = files.finalize(0, "bare.psbt.txt", &["answer-0-0.txt"], "out.hex");
        // A kit's PSBT that is not the file bmk psbt wrote fails a check before broadcast: exit code 7, like the
        // kit's PSBT of another transaction above (docs/command-line/reference/bmk.md).
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert!(stderr(&run).contains("is not the one bmk psbt wrote"), "{}", stderr(&run));
        assert!(stderr(&run).contains("carries none"), "{}", stderr(&run));
    }
}

// ---- BMK-PLAN-04 and 19: a destination under the other network's coin type, one path rule ---------

mod destination_path {
    use super::*;

    /// A destination of seed 9's account at `path` (`m/84h/1h/0h`), with its origin, on its receive
    /// chain (or `chain`), as a wallet exports it.
    fn account_destination(path: &str, chain: &str) -> String {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(NetworkKind::Test, &[9; 32]).expect("master");
        let account = master.derive_priv(&secp, &DerivationPath::from_str(path).expect("path")).expect("derived");
        let origin = path.trim_start_matches("m/");
        format!("wpkh([{}/{origin}]{}/{chain}/*)", master.fingerprint(&secp), Xpub::from_priv(&secp, &account))
    }

    /// `bmk plan` of wpkh-at-rest to `destination`, scanned with the wallet first.
    fn plan_to(name: &str, destination: &str) -> (CaseFiles, Output) {
        let files = CaseFiles::of("wpkh-at-rest", name);
        let mut scanned = files.descriptors();
        scanned.push(destination.to_string());
        let scan = files.scan("facts.json", "regtest", &scanned, "scanned.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let mut words = args(&["plan", "--report"]);
        words.extend([files.path("scanned.json"), "--facts".into(), files.path("facts.json")]);
        words.extend(args(&["--network", "regtest"]));
        for descriptor in files.descriptors() {
            words.extend(["--descriptor".to_string(), descriptor]);
        }
        words.extend(["--destination".to_string(), destination.to_string()]);
        words.extend(args(&["--fee-rate", "2", "--max-fee", "10000", "--out"]));
        words.push(files.path("made-plan.json"));
        let run = bmk(&files.made, &words);
        (files, run)
    }

    #[test]
    fn breaking_a_test_network_destination_under_the_main_coin_type_is_refused() {
        let (files, run) = plan_to("plan04-breaking", &account_destination("m/84h/0h/0h", "0"));
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        let said = stderr(&run);
        assert!(
            said.contains("the destination is under m/84h/0h, whose coin type is not the one of the network regtest"),
            "{said}"
        );
        assert!(said.contains("Give the destination of an account under coin type 1h"), "{said}");
        assert!(!files.made.join("made-plan.json").exists(), "no plan written");
    }

    #[test]
    fn passing_a_destination_under_its_network_s_coin_type_is_planned() {
        let (_, run) = plan_to("plan04-passing", &account_destination("m/84h/1h/0h", "0"));
        assert_eq!(code(&run), 0, "{}", stderr(&run));
    }

    #[test]
    fn neutral_a_destination_without_an_origin_names_no_path_and_plans_as_the_vector() {
        let files = CaseFiles::of("wpkh-at-rest", "plan04-neutral");
        let (_, run) = plan_to("plan04-neutral-run", &files.destination());
        assert_eq!(code(&run), 0, "{}", stderr(&run));
    }

    #[test]
    fn inverse_a_destination_off_its_account_s_chains_names_the_path_by_the_inputs_rule() {
        // BMK-PLAN-19: the chain rule reads the path by bmk_inputs::account::key_path, as the purpose and
        // coin type rules do: the path refused is the one that rule writes.
        let (_, run) = plan_to("plan19-inverse", &account_destination("m/84h/1h/0h", "5"));
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        let said = stderr(&run);
        assert!(said.contains("the destination's addresses are on the path m/84h/1h/0h/5/*"), "{said}");
        assert!(said.contains("Give the destination on m/84h/1h/0h/0/*"), "{said}");
    }

    #[test]
    fn derived_the_coin_type_is_checked_before_the_chain() {
        let (_, run) = plan_to("plan04-derived", &account_destination("m/84h/0h/0h", "5"));
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        assert!(stderr(&run).contains("whose coin type is not the one of the network regtest"), "{}", stderr(&run));
    }
}

// ---- BMK-BCAST-01 and 02: the report after tied to the wallet and the network of the plan --------

mod reports_held_to_the_plan {
    use super::*;

    #[test]
    fn breaking_a_report_after_that_does_not_scan_the_wallet_scanned_before_is_refused() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast01-breaking");
        let scan = files.scan("facts-after.json", "regtest", &[files.destination()], "destination-only.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let run = files.after("destination-only.json", &[]);
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        let wallet_checksum = json_of(files.case["report"].as_str().expect("report"))["inputs"][0]
            ["descriptor_checksums"][0]
            .as_str()
            .expect("checksum")
            .to_string();
        let said = stderr(&run);
        assert!(
            said.contains(&format!(
                "report after refused: it does not scan the descriptor of checksum {wallet_checksum}"
            )),
            "{said}"
        );
        assert!(lines_with(&said, "ok   ").is_empty(), "no line of the check: {said}");
    }

    #[test]
    fn breaking_a_deposit_on_a_migrated_script_cannot_be_hidden_by_a_narrower_scan() {
        let files = CaseFiles::of("deposit-after-migration", "bcast01-deposit");
        let scan = files.scan("facts-after.json", "regtest", &[files.destination()], "destination-only.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let run = files.after("destination-only.json", &[]);
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        assert_ne!(code(&files.after("report-after.json", &[])), 0, "the full scan still raises its alert");
    }

    #[test]
    fn passing_a_report_after_with_the_same_descriptors_and_more_is_read() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast01-passing");
        let mut scanned = files.descriptors();
        scanned.push(files.destination());
        let master = Xpriv::new_master(NetworkKind::Test, &[9; 32]).expect("master");
        scanned.push(format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &master)));
        let scan = files.scan("facts-after.json", "regtest", &scanned, "wider.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let run = files.after("wider.json", &[]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
    }

    #[test]
    fn neutral_the_published_vectors_still_check_as_their_file_says() {
        for listed in vectors()["cases"].as_array().expect("cases") {
            let Some(expected) = listed["after"].as_object() else { continue };
            let id = listed["id"].as_str().expect("id");
            let files = CaseFiles::of(id, &format!("bcast01-neutral-{id}"));
            let min = expected["min_confirmations"].to_string();
            let run = files.after("report-after.json", &["--min-confirmations".to_string(), min]);
            assert_eq!(i64::from(code(&run)), expected["exit"].as_i64().expect("exit"), "{id}");
            assert_eq!(stderr(&run), expected["stderr"].as_str().expect("stderr"), "{id}");
        }
    }

    #[test]
    fn inverse_the_custodian_export_refuses_the_same_report_after() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast01-inverse");
        let scan = files.scan("facts-after.json", "regtest", &[files.destination()], "destination-only.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let narrow = files.read("destination-only.json");
        let refused = export_of(&files, Some((&narrow, 6))).expect_err("refused");
        assert!(refused.starts_with("report after refused: it does not scan the descriptor of checksum"), "{refused}");
        let full = files.read("report-after.json");
        assert!(export_of(&files, Some((&full, 6))).is_ok(), "the same wallet's report is exported");
    }

    #[test]
    fn derived_the_refusal_is_the_same_through_the_command_line_the_api_and_the_export() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast01-derived");
        let scan = files.scan("facts-after.json", "regtest", &[files.destination()], "destination-only.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let narrow = files.read("destination-only.json");
        let refusal = check_reports(&files.read("plan.json"), &files.read("report.json"), &narrow)
            .expect_err("refused")
            .to_string();
        let command = stderr(&files.after("destination-only.json", &[]));
        let api = api_after(&files, "destination-only.json", json!({})).expect_err("refused");
        let export = export_of(&files, Some((&narrow, 6))).expect_err("refused");
        assert!(command.contains(&refusal), "{command}");
        assert_eq!(api.code, -32003);
        assert_eq!(api.message, refusal);
        assert_eq!(export, refusal);
    }

    #[test]
    fn breaking_a_report_after_of_another_network_than_the_plan_is_refused() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast02-breaking");
        let mut facts = files.read("facts-after.json");
        facts["network"] = json!("testnet");
        files.write("facts-testnet.json", &facts);
        let mut scanned = files.descriptors();
        scanned.push(files.destination());
        let scan = files.scan("facts-testnet.json", "testnet", &scanned, "report-testnet.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let run = files.after("report-testnet.json", &[]);
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        assert!(
            stderr(&run).contains("report after refused: it is of the network testnet, the plan of regtest"),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn inverse_a_report_before_of_another_network_is_refused_by_the_same_rule() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast02-inverse");
        let mut before = files.read("report.json");
        before["network"] = json!("signet");
        let refused = check_reports(&files.read("plan.json"), &before, &files.read("report-after.json"));
        assert_eq!(
            refused,
            Err(ReportsRefused::OtherNetwork {
                report: WhichReport::Before,
                network: "signet".to_string(),
                plan_network: "regtest".to_string()
            })
        );
    }

    #[test]
    fn neutral_the_same_network_reads_as_before() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast02-neutral");
        assert_eq!(
            check_reports(&files.read("plan.json"), &files.read("report.json"), &files.read("report-after.json")),
            Ok(())
        );
        assert_eq!(code(&files.after("report-after.json", &[])), 0);
    }
}

// ---- BMK-BCAST-03: a transaction with a legacy input, found at one txid and its places -----------

mod legacy_arrival {
    use super::*;

    /// The case's report after with the planned outputs moved to `outpoints` (in their order).
    fn moved_to(files: &CaseFiles, outpoints: [&str; 3]) -> Value {
        let mut report = files.read("report-after.json");
        let finalized_txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        for output in report["outputs"].as_array_mut().expect("outputs") {
            let outpoint = output["outpoint"].as_str().expect("outpoint").to_string();
            if let Some((txid, vout)) = outpoint.split_once(':') {
                if txid == finalized_txid {
                    let place: usize = vout.parse().expect("vout");
                    output["outpoint"] = json!(outpoints[place]);
                }
            }
        }
        with_digest(report)
    }

    fn spread(txid_byte: char, vout: u32) -> String {
        format!("{}:{vout}", txid_byte.to_string().repeat(64))
    }

    #[test]
    fn breaking_legacy_outputs_spread_over_several_transactions_do_not_arrive() {
        let files = CaseFiles::of("mixed-script-types", "bcast03-breaking");
        let (first, second, third) = (spread('c', 0), spread('d', 1), spread('e', 2));
        files.write("spread.json", &moved_to(&files, [&first, &second, &third]));
        let run = files.after("spread.json", &[]);
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        let said = stderr(&run);
        let failed = lines_with(&said, "FAIL tx-0: a planned output arrived");
        assert_eq!(failed.len(), 3, "{}", stderr(&run));
        assert!(failed.iter().all(|line| line.contains("no one transaction pays every planned output")), "{failed:?}");
    }

    #[test]
    fn breaking_a_legacy_output_at_another_vout_than_planned_does_not_arrive() {
        let files = CaseFiles::of("mixed-script-types", "bcast03-vout");
        let txid = files.case["finalized"][0]["txid"].as_str().expect("txid");
        let (first, second, third) = (format!("{txid}:1"), format!("{txid}:2"), format!("{txid}:0"));
        files.write("shifted.json", &moved_to(&files, [&first, &second, &third]));
        let run = files.after("shifted.json", &[]);
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert_eq!(lines_with(&stderr(&run), "FAIL tx-0: a planned output arrived").len(), 3, "{}", stderr(&run));
    }

    #[test]
    fn passing_the_finalized_transaction_given_fixes_the_txid_and_its_outputs_arrive_by_outpoint() {
        let files = CaseFiles::of("mixed-script-types", "bcast03-passing");
        let run = files.after("report-after.json", &["--finalized".to_string(), files.path("tx-0.hex")]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        let said = stderr(&run);
        let arrived = lines_with(&said, "ok   tx-0: a planned output arrived");
        assert_eq!(arrived.len(), 3, "{}", stderr(&run));
        assert!(
            arrived.iter().all(|line| line.contains("(the txid of the finalized transaction given)")),
            "{arrived:?}"
        );
    }

    #[test]
    fn inverse_without_the_finalized_transaction_the_match_is_named_by_script_and_amount_at_its_place() {
        let files = CaseFiles::of("mixed-script-types", "bcast03-inverse");
        let run = files.after("report-after.json", &[]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        let said = stderr(&run);
        let arrived = lines_with(&said, "ok   tx-0: a planned output arrived");
        assert!(
            arrived
                .iter()
                .all(|line| line.contains("(found by script and amount at its place: no txid before signing)")),
            "{arrived:?}"
        );
    }

    #[test]
    fn derived_the_txid_bmk_finalize_prints_is_the_one_after_checks() {
        let files = CaseFiles::of("mixed-script-types", "bcast03-derived");
        let printed = files.case["finalized"][0]["txid"].as_str().expect("txid");
        assert!(files.case["finalized"][0]["stderr"].as_str().expect("stderr").contains(printed));
        let run = files.after("report-after.json", &["--finalized".to_string(), files.path("tx-0.hex")]);
        for line in lines_with(&stderr(&run), "a planned output arrived") {
            assert!(line.contains(&format!("{printed}:")), "{line}");
        }
    }
}

// ---- BMK-BCAST-04 and 05: the versions of a plan, and a foreign spend ----------------------------

mod versions_and_foreign_spends {
    use super::*;

    /// wpkh-at-rest as the newest plan (it keeps the 800-sat output `:3`), wpkh-include-small as the
    /// earlier version (it spends `:3`): one report before for both.
    fn versions(name: &str) -> (CaseFiles, String) {
        let files = CaseFiles::of("wpkh-at-rest", name);
        let earlier = case("wpkh-include-small");
        std::fs::write(files.made.join("earlier-plan.json"), earlier["plan"]["text"].as_str().expect("plan"))
            .expect("plan");
        std::fs::write(files.made.join("earlier-after.json"), earlier["after"]["report"].as_str().expect("after"))
            .expect("after");
        (files, String::from("05e0dcde0f9968007500b9922ffe3db57a024e4e51e625b2cc991e48df3c45ae:3"))
    }

    #[test]
    fn breaking_an_output_the_newest_version_keeps_is_not_required_gone_once_it_arrived() {
        let (files, kept_small) = versions("bcast04-breaking");
        let run = files.after("report-after.json", &["--earlier-plan".to_string(), files.path("earlier-plan.json")]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        assert!(
            lines_with(&stderr(&run), &format!("a spent output is gone: {kept_small}")).is_empty(),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn inverse_when_the_earlier_version_arrived_every_input_it_spent_is_gone_and_none_is_alerted() {
        let (files, kept_small) = versions("bcast04-inverse");
        let run = files.after("earlier-after.json", &["--earlier-plan".to_string(), files.path("earlier-plan.json")]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        let said = stderr(&run);
        assert_eq!(
            lines_with(&said, &format!("ok   tx-0 of earlier plan 1: a spent output is gone: {kept_small}")).len(),
            1,
            "{said}"
        );
        assert!(lines_with(&said, "a planned output was replaced").len() == 1, "the newest version, replaced: {said}");
        assert!(!said.contains("ALERT"), "{said}");
    }

    #[test]
    fn neutral_a_plan_given_again_as_its_own_earlier_version_checks_as_alone() {
        let (files, _) = versions("bcast04-neutral");
        let alone = files.after("report-after.json", &[]);
        let twice = files.after("report-after.json", &["--earlier-plan".to_string(), files.path("plan.json")]);
        assert_eq!(code(&alone), code(&twice));
        assert_eq!(
            stderr(&alone).replace("tx-0 of earlier plan 1", "tx-0"),
            stderr(&twice).replace("tx-0 of earlier plan 1", "tx-0")
        );
    }

    #[test]
    fn derived_no_outpoint_is_both_required_gone_and_kept_in_one_check() {
        let cases = vectors();
        let with_plans: Vec<&Value> = cases["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .filter(|c| c["plan"]["text"].is_string() && c["after"].is_object())
            .collect();
        for newest in &with_plans {
            for earlier in &with_plans {
                if newest["report"] != earlier["report"] {
                    continue;
                }
                let newest_plan = json_of(newest["plan"]["text"].as_str().expect("plan"));
                let earlier_plan = json_of(earlier["plan"]["text"].as_str().expect("plan"));
                let before = json_of(newest["report"].as_str().expect("report"));
                for after_text in [&newest["after"]["report"], &earlier["after"]["report"]] {
                    let after = json_of(after_text.as_str().expect("after"));
                    let checked = verify_versions(
                        &newest_plan,
                        &[&earlier_plan],
                        &before,
                        &after,
                        &CheckOptions::confirmations(6),
                    );
                    let gone: Vec<&String> = checked
                        .checks
                        .iter()
                        .filter(|c| c.kind == CheckKind::Gone)
                        .filter_map(|c| c.outpoint.as_ref())
                        .collect();
                    let kept: Vec<&String> = checked
                        .checks
                        .iter()
                        .filter(|c| matches!(c.kind, CheckKind::Kept | CheckKind::KeptShownByThePlan))
                        .filter_map(|c| c.outpoint.as_ref())
                        .collect();
                    assert!(
                        gone.iter().all(|outpoint| !kept.contains(outpoint)),
                        "{} then {}",
                        newest["id"],
                        earlier["id"]
                    );
                }
            }
        }
    }

    /// wpkh-at-rest's report after without the planned output: the planned inputs are gone and
    /// nothing pays the new address.
    fn spent_elsewhere(files: &CaseFiles) -> Value {
        let mut report = files.read("report-after.json");
        let txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        report["outputs"]
            .as_array_mut()
            .expect("outputs")
            .retain(|output| !output["outpoint"].as_str().is_some_and(|outpoint| outpoint.starts_with(&txid)));
        with_digest(report)
    }

    #[test]
    fn breaking_inputs_spent_by_a_transaction_the_plan_did_not_make_raise_an_alert() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast05-breaking");
        files.write("elsewhere.json", &spent_elsewhere(&files));
        let run = files.after("elsewhere.json", &[]);
        assert_eq!(code(&run), 8, "{}", stderr(&run));
        let said = stderr(&run);
        let alerts = lines_with(&said, "ALERT: tx-0: ");
        assert_eq!(alerts.len(), 1, "{}", stderr(&run));
        assert!(alerts[0].contains("left by a transaction no version of the plan made"), "{}", alerts[0]);
        assert!(
            alerts[0].contains("05e0dcde0f9968007500b9922ffe3db57a024e4e51e625b2cc991e48df3c45ae:1"),
            "{}",
            alerts[0]
        );
    }

    #[test]
    fn inverse_inputs_spent_by_an_earlier_version_given_are_said_replaced_not_alerted() {
        let (files, _) = versions("bcast05-inverse");
        let run = files.after("earlier-after.json", &["--earlier-plan".to_string(), files.path("earlier-plan.json")]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        assert!(!stderr(&run).contains("ALERT"), "{}", stderr(&run));
    }

    #[test]
    fn neutral_a_transaction_that_waits_for_a_block_is_said_waiting() {
        let files = CaseFiles::of("after-too-few-confirmations", "bcast05-neutral");
        let min = files.case["after"]["min_confirmations"].to_string();
        let run = files.after("report-after.json", &["--min-confirmations".to_string(), min]);
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert!(!stderr(&run).contains("ALERT"), "{}", stderr(&run));
        assert!(
            stderr(&run).contains("the migration is not complete yet: run the check again later"),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn derived_the_alert_is_also_in_the_api_s_answer() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast05-derived");
        files.write("elsewhere.json", &spent_elsewhere(&files));
        let answered = api_after(&files, "elsewhere.json", json!({})).expect("an answer");
        assert_eq!(answered["ok"], false);
        assert_eq!(answered["alert"], true);
        assert_eq!(answered["spent_elsewhere"][0]["transaction"]["name"], "tx-0");
        assert_eq!(answered["spent_elsewhere"][0]["inputs"].as_array().map(Vec::len), Some(2));
    }
}

// ---- BMK-BCAST-06, 07: exit codes, transaction numbers, JSON, the range of confirmations --------

mod exit_codes_and_confirmations {
    use super::*;

    #[test]
    fn passing_a_check_that_only_waits_for_blocks_exits_with_its_own_code() {
        let files = CaseFiles::of("after-too-few-confirmations", "bcast06-passing");
        let min = files.case["after"]["min_confirmations"].to_string();
        assert_eq!(code(&files.after("report-after.json", &["--min-confirmations".to_string(), min])), 7);
    }

    #[test]
    fn breaking_a_deposit_exits_with_the_alert_code() {
        let files = CaseFiles::of("deposit-after-migration", "bcast06-breaking");
        let run = files.after("report-after.json", &[]);
        assert_eq!(code(&run), 8, "{}", stderr(&run));
        assert!(stderr(&run).contains("ALERT: coins reached a migrated address"), "{}", stderr(&run));
    }

    #[test]
    fn neutral_a_complete_migration_still_exits_0() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast06-neutral");
        assert_eq!(code(&files.after("report-after.json", &[])), 0);
    }

    #[test]
    fn inverse_json_writes_the_object_the_api_answers() {
        let files = CaseFiles::of("wpkh-per-cluster", "bcast06-inverse");
        let run = files.after("report-after.json", &["--json".to_string()]);
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        let written = json_of(&String::from_utf8_lossy(&run.stdout));
        assert_eq!(written, api_after(&files, "report-after.json", json!({})).expect("an answer"));
    }

    #[test]
    fn derived_each_line_names_its_transaction_number() {
        let files = CaseFiles::of("wpkh-per-cluster", "bcast06-derived");
        let said = stderr(&files.after("report-after.json", &[]));
        for line in said
            .lines()
            .filter(|line| line.contains("a spent output is gone") || line.contains("a planned output arrived"))
        {
            assert!(line.starts_with("ok   tx-0: ") || line.starts_with("ok   tx-1: "), "{line}");
        }
        assert_eq!(lines_with(&said, "tx-1: ").len(), 2, "{said}");
    }

    #[test]
    fn breaking_zero_confirmations_is_refused_by_the_command_line_and_the_api() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast07-zero");
        assert_eq!(code(&files.after("report-after.json", &args(&["--min-confirmations", "0"]))), 2);
        let refused = api_after(&files, "report-after.json", json!({ "min_confirmations": 0 })).expect_err("refused");
        assert_eq!(refused.code, bmk_api::INVALID_PARAMS);
    }

    #[test]
    fn breaking_confirmations_above_the_bound_are_refused() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast07-above");
        assert_eq!(code(&files.after("report-after.json", &args(&["--min-confirmations", "10001"]))), 2);
        let refused =
            api_after(&files, "report-after.json", json!({ "min_confirmations": 10_001 })).expect_err("refused");
        assert_eq!(refused.code, bmk_api::INVALID_PARAMS);
        let report = files.read("report-after.json");
        assert!(export_of(&files, Some((&report, 10_001))).is_err(), "the export holds the same range");
    }

    #[test]
    fn passing_one_confirmation_and_the_bound_itself_are_accepted() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast07-passing");
        assert_eq!(code(&files.after("report-after.json", &args(&["--min-confirmations", "1"]))), 0);
        assert_eq!(code(&files.after("report-after.json", &args(&["--min-confirmations", "10000"]))), 7);
    }

    #[test]
    fn derived_the_command_line_the_api_and_the_window_take_the_same_range() {
        assert_eq!(bmk_plan::after::MIN_CONFIRMATIONS, 1..=10_000);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let command = std::fs::read_to_string(root.join("crates/bmk-cli/src/migrate.rs")).expect("source");
        assert!(command.contains("value_parser!(u64).range(1..=10_000)"));
        let window = std::fs::read_to_string(root.join("desktop/ui/personal.js")).expect("window");
        assert!(window.contains("export const MIN_CONFIRMATIONS = { least: 1, most: 10000 };"));
    }
}

// ---- BMK-BCAST-08, 09, 10: the broadcast advice -----------------------------------------------------

mod broadcast_advice {
    use super::*;

    /// `bmk finalize` of the main network's proof (2-raised), its transaction written to `out` in `made`.
    fn finalize_on_the_main_network(made: &Path, out: &str) -> Output {
        let proof = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/mainnet-proof-2026-12/2-raised");
        let mut words = args(&["finalize", "--plan"]);
        words.extend([text(&proof.join("plan.json")), "--psbt".into(), text(&proof.join("tx-1.psbt.txt"))]);
        words.extend(["--answer".to_string(), text(&proof.join("tx-1.signed.psbt.txt")), "--out".into(), out.into()]);
        bmk(made, &words)
    }

    #[test]
    fn passing_the_advice_names_the_file_written() {
        let made = folder("bcast08-passing");
        let run = finalize_on_the_main_network(&made, "tx-1.hex");
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        assert!(
            stderr(&run).contains(r#"curl -sS --data "$(cat tx-1.hex)" https://mempool.space/api/tx"#),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn breaking_a_path_with_a_space_or_a_quote_is_quoted_for_the_shell() {
        let made = folder("bcast08-breaking");
        let run = finalize_on_the_main_network(&made, "my tx's.hex");
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        assert!(stderr(&run).contains(r#""$(cat 'my tx'\''s.hex')""#), "{}", stderr(&run));
        assert!(made.join("my tx's.hex").exists());
    }

    #[test]
    fn neutral_out_tx_hex_still_prints_the_command_the_matrix_ran_with_curl_s_errors_shown() {
        let made = folder("bcast08-neutral");
        let run = finalize_on_the_main_network(&made, "tx.hex");
        assert!(
            stderr(&run).contains(r#"curl -sS --data "$(cat tx.hex)" https://mempool.space/api/tx"#),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn inverse_a_plan_of_two_transactions_names_the_one_written() {
        let files = CaseFiles::of("wpkh-per-cluster", "bcast08-inverse");
        let run = files.finalize(1, "tx-1.psbt.txt", &["answer-1-0.txt"], "tx-1.hex");
        assert_eq!(code(&run), 0, "{}", stderr(&run));
        assert!(
            stderr(&run).contains("next (tx-1 of 2 transactions): regtest has no public server"),
            "{}",
            stderr(&run)
        );
        assert!(stderr(&run).contains(r#"sendrawtransaction "$(cat tx-1.hex)""#), "{}", stderr(&run));
    }

    #[test]
    fn derived_the_advice_says_to_compare_the_answer_with_the_txid_printed() {
        let made = folder("bcast09-derived");
        let said = stderr(&finalize_on_the_main_network(&made, "tx.hex"));
        assert!(
            said.contains("it answers the txid printed above; any other answer, or none, means it was not sent"),
            "{said}"
        );
        let doc = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/MIGRATING.md"))
            .expect("doc");
        assert!(
            doc.contains("must be\nthe txid `bmk finalize` printed")
                || doc.contains("must be the txid `bmk finalize` printed")
        );
    }

    #[test]
    fn breaking_a_plan_without_a_known_network_is_refused_before_finalizing() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast10-breaking");
        let mut plan = files.read("plan.json");
        plan["context"]["network"] = json!("");
        files.write("plan.json", &plan_with_digest(plan));
        let run = files.finalize(0, "tx-0.psbt.txt", &["answer-0-0.txt"], "out.hex");
        assert_eq!(code(&run), 3, "{}", stderr(&run));
        assert!(stderr(&run).contains("plan refused: its context names no network the kit knows"), "{}", stderr(&run));
        assert!(!files.made.join("out.hex").exists());
    }

    #[test]
    fn passing_regtest_still_gets_its_advice() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast10-passing");
        let run = files.finalize(0, "tx-0.psbt.txt", &["answer-0-0.txt"], "tx-0.hex");
        assert!(stderr(&run).contains("next: regtest has no public server"), "{}", stderr(&run));
    }
}

// ---- BMK-BCAST-11, 14: what the server knows ---------------------------------------------------------

mod what_the_server_knows {
    use super::*;

    /// The facts before, read again at a later tip with `mempool_spends` (none when `waiting` is
    /// empty), and their report: the planned transaction has not confirmed.
    fn waiting_after(files: &CaseFiles, waiting: &[(&str, &str)]) {
        let mut facts = files.read("facts.json");
        facts["tip"] = json!({ "height": 310, "hash": format!("{}{}", "00".repeat(30), "0136") });
        let spends: Vec<Value> =
            waiting.iter().map(|(outpoint, txid)| json!({ "outpoint": outpoint, "txid": txid })).collect();
        facts["mempool_spends"] = json!(spends);
        files.write("facts-waiting.json", &facts);
        let mut scanned = files.descriptors();
        scanned.push(files.destination());
        let scan = files.scan("facts-waiting.json", "regtest", &scanned, "report-waiting.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
    }

    const INPUT: &str = "05e0dcde0f9968007500b9922ffe3db57a024e4e51e625b2cc991e48df3c45ae:0";

    #[test]
    fn derived_the_check_after_says_whether_the_server_knows_a_waiting_transaction_for_each_planned_input() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast11-known");
        let txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        waiting_after(&files, &[(INPUT, &txid)]);
        let run = files.after("report-waiting.json", &["--facts-after".to_string(), files.path("facts-waiting.json")]);
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert!(stderr(&run).contains(&format!("note: tx-0: the server of the facts after knows a transaction waiting in its mempool that spends its inputs ({txid})")), "{}", stderr(&run));
    }

    #[test]
    fn breaking_a_server_that_knows_no_waiting_transaction_is_said_so() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast11-unknown");
        waiting_after(&files, &[]);
        let run = files.after("report-waiting.json", &["--facts-after".to_string(), files.path("facts-waiting.json")]);
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert!(
            stderr(&run).contains(
                "note: tx-0: the server of the facts after knows no transaction waiting that spends its inputs"
            ),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn neutral_without_the_facts_after_no_such_note_is_written() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast11-neutral");
        waiting_after(&files, &[]);
        let run = files.after("report-waiting.json", &[]);
        assert!(!stderr(&run).contains("note: tx-0"), "{}", stderr(&run));
    }

    #[test]
    fn inverse_facts_that_are_not_the_report_s_are_refused() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast11-inverse");
        waiting_after(&files, &[]);
        let run = files.after("report-waiting.json", &["--facts-after".to_string(), files.path("facts-after.json")]);
        assert_eq!(code(&run), 4, "{}", stderr(&run));
        assert!(
            stderr(&run).contains("facts after refused: the report after was not computed from them"),
            "{}",
            stderr(&run)
        );
    }

    #[test]
    fn derived_a_partial_report_after_says_the_deposit_watch_is_as_far_as_the_server_knows() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast14-derived");
        let mut facts = files.read("facts-after.json");
        facts["history"] = json!("partial");
        files.write("facts-partial.json", &facts);
        let mut scanned = files.descriptors();
        scanned.push(files.destination());
        let scan = files.scan("facts-partial.json", "regtest", &scanned, "report-partial.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let run = files.after("report-partial.json", &[]);
        assert!(stderr(&run).contains("note: the report after reads a partial history"), "{}", stderr(&run));
    }

    #[test]
    fn neutral_a_complete_report_after_prints_no_such_line() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast14-neutral");
        assert!(!stderr(&files.after("report-after.json", &[])).contains("note:"));
    }
}

// ---- BMK-BCAST-12, 13: one rule for the export and for every reader ---------------------------------

mod one_rule {
    use super::*;

    #[test]
    fn breaking_the_export_names_the_outpoint_the_check_counted() {
        let files = CaseFiles::of("wpkh-at-rest", "bcast12-breaking");
        let mut report = files.read("report-after.json");
        let txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        let planned = report["outputs"]
            .as_array()
            .expect("outputs")
            .iter()
            .find(|output| output["outpoint"] == format!("{txid}:0"))
            .expect("the planned output")
            .clone();
        let mut lookalike = planned.clone();
        lookalike["outpoint"] = json!(format!("{}:5", "00".repeat(32)));
        report["outputs"].as_array_mut().expect("outputs").insert(0, lookalike);
        let report = with_digest(report);
        let exported = export_of(&files, Some((&report, 6))).expect("exported");
        assert_eq!(exported.json["transactions"][0]["moved"][0]["arrived_outpoint"], format!("{txid}:0"));
    }

    #[test]
    fn derived_every_arrival_of_the_export_matches_the_check_after_s_line() {
        for id in ["wpkh-at-rest", "wpkh-per-cluster", "multisig-2-of-3", "mixed-script-types"] {
            let files = CaseFiles::of(id, &format!("bcast12-derived-{id}"));
            let report = files.read("report-after.json");
            let exported = export_of(&files, Some((&report, 6))).expect("exported");
            let said = stderr(&files.after("report-after.json", &[]));
            for transaction in exported.json["transactions"].as_array().expect("transactions") {
                for moved in transaction["moved"].as_array().expect("moved") {
                    let arrived = moved["arrived_outpoint"].as_str().expect("an arrival");
                    assert!(
                        !lines_with(
                            &said,
                            &format!("a planned output arrived, script and amount, confirmed enough: {arrived}")
                        )
                        .is_empty(),
                        "{id}: {arrived}"
                    );
                }
            }
        }
    }

    #[test]
    fn neutral_changing_a_check_s_wording_changes_no_verdict() {
        // Every reader tells the checks apart by their kind, never by their words.
        let files = CaseFiles::of("wpkh-at-rest", "bcast13-neutral");
        let checked = bmk_plan::after::verify_value(
            &files.read("plan.json"),
            &files.read("report.json"),
            &files.read("report-after.json"),
            6,
        );
        for check in &checked.checks {
            let expected = match check.name {
                bmk_plan::after::LATER_TIP => CheckKind::LaterTip,
                bmk_plan::after::GONE => CheckKind::Gone,
                bmk_plan::after::ARRIVED => CheckKind::Arrived,
                bmk_plan::after::REPLACED => CheckKind::Replaced,
                _ => CheckKind::Kept,
            };
            assert_eq!(check.kind, expected, "{}", check.name);
        }
        let answered = api_after(&files, "report-after.json", json!({})).expect("an answer");
        let kinds: Vec<&str> =
            answered["checks"].as_array().expect("checks").iter().map(|c| c["kind"].as_str().expect("kind")).collect();
        assert_eq!(kinds, ["later_tip", "gone", "gone", "arrived", "kept", "kept"]);
    }

    #[test]
    fn passing_the_api_names_each_transaction_across_the_versions_and_the_one_that_counts() {
        let files = CaseFiles::of("wpkh-per-cluster", "bcast13-passing");
        let answered = api_after(&files, "report-after.json", json!({})).expect("an answer");
        let transactions = answered["transactions"].as_array().expect("transactions");
        assert_eq!(transactions.len(), 2);
        assert_eq!(transactions[1]["counted"]["name"], "tx-1");
        assert!(transactions.iter().all(|family| family["arrived"] == true && family["found"] == true));
    }
}

// ---- The sound points of the BCAST report, each with its test -------------------------------------

mod sound_points {
    use super::*;

    #[test]
    fn passing_a_planned_output_arrives_only_at_its_fixed_outpoint() {
        let files = CaseFiles::of("wpkh-at-rest", "sound-fixed-outpoint");
        let mut report = files.read("report-after.json");
        let txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        for output in report["outputs"].as_array_mut().expect("outputs") {
            if output["outpoint"] == format!("{txid}:0") {
                output["outpoint"] = json!(format!("{}:0", "ab".repeat(32)));
            }
        }
        files.write("moved.json", &with_digest(report));
        let run = files.after("moved.json", &[]);
        assert_ne!(code(&run), 0, "{}", stderr(&run));
        assert_eq!(lines_with(&stderr(&run), "FAIL tx-0: a planned output arrived").len(), 1, "{}", stderr(&run));
    }

    #[test]
    fn neutral_a_second_run_of_the_check_after_prints_the_same_bytes() {
        let files = CaseFiles::of("wpkh-per-cluster", "sound-twice");
        let first = files.after("report-after.json", &[]);
        let second = files.after("report-after.json", &[]);
        assert_eq!(first.stderr, second.stderr);
        assert_eq!(code(&first), code(&second));
    }

    #[test]
    fn derived_confirmations_never_overflow_for_any_height_and_tip() {
        let files = CaseFiles::of("wpkh-at-rest", "sound-overflow");
        let txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        for (height, tip) in [(0_u64, 0_u64), (u64::MAX, 1), (1, u64::MAX), (u64::MAX, u64::MAX), (5, 4)] {
            let mut report = files.read("report-after.json");
            report["facts"]["tip"]["height"] = json!(tip);
            for output in report["outputs"].as_array_mut().expect("outputs") {
                if output["outpoint"] == format!("{txid}:0") {
                    output["height"] = json!(height);
                }
            }
            let checked =
                bmk_plan::after::verify_value(&files.read("plan.json"), &files.read("report.json"), &report, 6);
            let arrived = checked.checks.iter().find(|c| c.kind == CheckKind::Arrived).expect("arrived");
            let expected_ok = height != 0 && height <= tip && tip - height + 1 >= 6;
            assert_eq!(arrived.ok, expected_ok, "height {height}, tip {tip}: {}", arrived.detail);
        }
    }

    #[test]
    fn inverse_a_block_undone_after_the_check_brings_the_inputs_back_and_the_check_fails_again() {
        let files = CaseFiles::of("wpkh-at-rest", "sound-reorg");
        assert_eq!(code(&files.after("report-after.json", &[])), 0);
        // The block undone: the facts before, read again at a later tip, the planned output gone.
        let mut facts = files.read("facts.json");
        facts["tip"] = json!({ "height": 311, "hash": format!("{}{}", "00".repeat(30), "0137") });
        files.write("facts-undone.json", &facts);
        let mut scanned = files.descriptors();
        scanned.push(files.destination());
        let scan = files.scan("facts-undone.json", "regtest", &scanned, "report-undone.json");
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let run = files.after("report-undone.json", &[]);
        assert_eq!(code(&run), 7, "{}", stderr(&run));
        assert!(!lines_with(&stderr(&run), "FAIL tx-0: a spent output is gone").is_empty(), "{}", stderr(&run));
    }
}

// ---- BMK-SURF-11, BMK-CUST-15, BMK-SURF-16, BMK-CUST-14, SRC: one rule each, every program ---------

mod one_implementation_each {
    use super::*;

    fn source(file: &str) -> String {
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(file)).expect(file)
    }

    /// The programs that read the clock or write a file a person named.
    const PROGRAMS: [&str; 5] = [
        "crates/bmk-cli/src/migrate.rs",
        "crates/bmk-api/src/bin/bmk-api.rs",
        "crates/bmk-custody/src/bin/bmk-custody.rs",
        "crates/bmk-sources/src/bin/bmk-facts.rs",
        "desktop/src-tauri/src/lib.rs",
    ];

    #[test]
    fn passing_every_program_that_reads_the_clock_reads_the_kit_s_one_clock() {
        for file in [
            "crates/bmk-cli/src/migrate.rs",
            "crates/bmk-custody/src/bin/bmk-custody.rs",
            "desktop/src-tauri/src/lib.rs",
        ] {
            assert!(source(file).contains("bmk_custody::unix_time_now"), "{file}");
        }
    }

    #[test]
    fn breaking_no_program_reads_a_clock_before_1970_as_time_0() {
        for file in PROGRAMS {
            let text = source(file);
            assert!(!text.contains("map_or(0, |since| since.as_secs())"), "{file}");
        }
    }

    #[test]
    fn neutral_the_one_clock_still_reads_this_machine_s_time() {
        let now = bmk_custody::unix_time_now().expect("a clock after 1970");
        let reference = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_secs();
        assert!(now.abs_diff(reference) <= 1, "{now} and {reference}");
    }

    #[test]
    fn inverse_no_program_keeps_its_own_copy_of_the_whole_write() {
        for file in PROGRAMS.iter().chain(&["crates/bmk-cli/src/files.rs"]) {
            let text = source(file);
            for copy in
                ["fn open_beside", "fn new_file_beside", "fn create_beside", "fn write_new", "fn followed_target"]
            {
                assert!(!text.contains(copy), "{file} keeps {copy}");
            }
        }
        assert!(!Path::new(env!("CARGO_MANIFEST_DIR")).join("../../desktop/src-tauri/src/saving.rs").exists());
        let shared = source("crates/bmk-inputs/src/files.rs");
        assert_eq!(shared.matches("pub fn write_whole(").count(), 1);
    }

    #[test]
    fn derived_the_log_and_a_server_s_words_are_read_by_one_rule_each() {
        let held = source("crates/bmk-cli/src/files.rs");
        assert!(
            held.contains("bmk_custody::log::read_text_up_to(&file, bmk_custody::log::MAX_LOG_BYTES)"),
            "BMK-CUST-14"
        );
        let window = source("desktop/src-tauri/src/personal.rs");
        assert!(
            window.contains("bmk_sources::server_text(text, SHORT_MAX_BYTES)"),
            "SRC: one rule for a server's words"
        );
    }
}

// ---- A migration that arrived, its outputs spent since: the facts after show it confirmed ------
//
// Found while the pictures of 0.2.0 were taken again on the main network's migration M6: its new
// output was spent after the migration, so the report after no longer held it, and the check said
// the planned output would not arrive and alerted that the old output was spent by a transaction no
// version of the plan made, while the plan's own replacement had spent it. The facts after list the
// wallet's confirmed transactions (`transactions[]`): the planned transaction found there arrived.

mod spent_since {
    use super::*;

    /// The height the migration vectors confirm the migration at, and the tip of their facts after.
    const MIGRATION_HEIGHT: u64 = 305;
    /// The value taken off the planned output to make another transaction of the same inputs.
    const OTHER_TRANSACTION_SATS_LESS: u64 = 1_000;

    /// The hex of wpkh-at-rest's finalized migration.
    fn migration_hex(files: &CaseFiles) -> String {
        files.case["finalized"][0]["hex"].as_str().expect("the finalized migration").to_string()
    }

    /// The migration with its first output paying less: the same inputs, another transaction.
    fn other_transaction_hex(files: &CaseFiles) -> String {
        let mut transaction: bitcoin::Transaction =
            bitcoin::consensus::encode::deserialize_hex(&migration_hex(files)).expect("a transaction");
        transaction.output[0].value -= bitcoin::Amount::from_sat(OTHER_TRANSACTION_SATS_LESS);
        bitcoin::consensus::encode::serialize_hex(&transaction)
    }

    /// The facts after of wpkh-at-rest where `spender_hex` spent the planned inputs at block 305 and
    /// the outputs of the migration were spent since: they are no longer unspent, and `spender_hex`
    /// is listed among the confirmed transactions. Writes them and their report.
    fn spent_since_after(files: &CaseFiles, spender_hex: &str, name: &str) {
        let migration_txid = files.case["finalized"][0]["txid"].as_str().expect("txid").to_string();
        let mut facts = files.read("facts-after.json");
        facts["utxos"]
            .as_array_mut()
            .expect("utxos")
            .retain(|utxo| !utxo["outpoint"].as_str().is_some_and(|outpoint| outpoint.starts_with(&migration_txid)));
        let spender: bitcoin::Transaction =
            bitcoin::consensus::encode::deserialize_hex(spender_hex).expect("a transaction");
        let plan = files.read("plan.json");
        let prevout_scripts: Vec<Value> = plan["transactions"][0]["inputs"]
            .as_array()
            .expect("inputs")
            .iter()
            .map(|input| input["script_pubkey"].clone())
            .collect();
        let listed = json!({
            "txid": spender.compute_txid().to_string(),
            "height": MIGRATION_HEIGHT,
            "hex": spender_hex,
            "prevout_scripts": prevout_scripts,
        });
        match facts["transactions"].as_array_mut() {
            Some(transactions) => transactions.push(listed),
            None => facts["transactions"] = json!([listed]),
        }
        files.write(&format!("facts-{name}.json"), &facts);
        let mut scanned = files.descriptors();
        scanned.push(files.destination());
        let scan = files.scan(&format!("facts-{name}.json"), "regtest", &scanned, &format!("report-{name}.json"));
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
    }

    fn facts_after_argument(files: &CaseFiles, name: &str) -> Vec<String> {
        vec!["--facts-after".to_string(), files.path(&format!("facts-{name}.json"))]
    }

    #[test]
    fn passing_a_migration_whose_outputs_were_spent_since_is_complete_with_the_facts_after() {
        let files = CaseFiles::of("wpkh-at-rest", "spent-since-passing");
        spent_since_after(&files, &migration_hex(&files), "spent");
        let run = files.after("report-spent.json", &facts_after_argument(&files, "spent"));
        let said = stderr(&run);
        assert_eq!(code(&run), 0, "{said}");
        assert!(!said.contains("ALERT"), "{said}");
        assert!(said.contains("arrived at block 305, 6 confirmation(s), 6 asked; spent since"), "{said}");
    }

    #[test]
    fn breaking_inputs_spent_by_another_confirmed_transaction_still_raise_the_alert() {
        let files = CaseFiles::of("wpkh-at-rest", "spent-since-breaking");
        spent_since_after(&files, &other_transaction_hex(&files), "other");
        let run = files.after("report-other.json", &facts_after_argument(&files, "other"));
        let said = stderr(&run);
        assert_eq!(code(&run), 8, "{said}");
        assert_eq!(lines_with(&said, "ALERT: tx-0: ").len(), 1, "{said}");
        assert!(!said.contains("spent since"), "{said}");
    }

    #[test]
    fn neutral_a_migration_whose_outputs_are_unspent_gives_the_same_checks_with_and_without_the_facts_after() {
        let files = CaseFiles::of("wpkh-at-rest", "spent-since-neutral");
        let without = files.after("report-after.json", &[]);
        let with = files.after("report-after.json", &["--facts-after".to_string(), files.path("facts-after.json")]);
        assert_eq!(code(&without), 0, "{}", stderr(&without));
        assert_eq!(code(&with), 0, "{}", stderr(&with));
        assert_eq!(stderr(&without), stderr(&with));
    }

    #[test]
    fn inverse_the_local_api_given_the_facts_after_answers_complete_without_an_alert() {
        let files = CaseFiles::of("wpkh-at-rest", "spent-since-inverse");
        spent_since_after(&files, &migration_hex(&files), "spent");
        let facts_text = std::fs::read_to_string(files.made.join("facts-spent.json")).expect("facts");
        let answered = api_after(&files, "report-spent.json", json!({ "facts_after": facts_text })).expect("an answer");
        assert_eq!(answered["ok"], true, "{answered}");
        assert_eq!(answered["alert"], false, "{answered}");
        assert_eq!(answered["spent_elsewhere"], json!([]), "{answered}");
        // The window reads where the output arrived and how deep from the answer, the report after
        // no longer holding it.
        let migration_txid = files.case["finalized"][0]["txid"].as_str().expect("txid");
        let arrival = &answered["transactions"][0]["arrivals"][0];
        assert_eq!(arrival["outpoint"], format!("{migration_txid}:0"), "{answered}");
        assert_eq!(arrival["confirmations"], 6, "{answered}");
    }

    #[test]
    fn derived_the_confirmations_of_a_spent_migration_count_from_the_block_of_its_transaction() {
        let files = CaseFiles::of("wpkh-at-rest", "spent-since-derived");
        spent_since_after(&files, &migration_hex(&files), "spent");
        let mut arguments = facts_after_argument(&files, "spent");
        arguments.extend(["--min-confirmations".to_string(), "7".to_string()]);
        let run = files.after("report-spent.json", &arguments);
        let said = stderr(&run);
        assert_eq!(code(&run), 7, "{said}");
        assert!(!said.contains("ALERT"), "{said}");
        assert!(said.contains("arrived at block 305, 6 confirmation(s), 7 asked; spent since"), "{said}");
    }
}

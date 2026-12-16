//! Audit of 2026-12-13: the sentences of the public documents that state a number, a list or a
//! behaviour, each held to the code or to the files it names. Five test classes.
//!
//! Each claim quotes the document (white space normalised, since Markdown wraps its lines): a
//! document that changes its sentence fails here until the claim is checked again. docs.rs holds the
//! command lines of the documents to the tools; this file holds what the sentences say.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn json(path: &str) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The text with every run of white space made one space.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Panics unless the document `path` says `sentence` (white space normalised).
fn says(path: &str, sentence: &str) {
    assert!(flat(&read(path)).contains(&flat(sentence)), "{path} no longer says: {sentence}\ncheck the claim again");
}

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("run bmk")
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

fn tmp(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bmk-audit-claims");
    std::fs::create_dir_all(&dir).expect("dir");
    dir.join(name)
}

#[test]
fn passing_the_vector_counts_the_documents_state_are_the_files_counts() {
    says("docs/developers/what-it-does.md", "Thirteen end-to-end vectors are replayed byte for byte by the tests");
    says("docs/MIGRATING.md", "hold thirteen complete migrations on synthetic facts");
    assert_eq!(json("vectors/migration/migration-vectors-1.json")["cases"].as_array().expect("cases").len(), 13);

    says("docs/developers/verification.md", "14 script, 20 history, 75 classification and 36 extraction vectors");
    says("docs/developers/verification.md", "145 of 145 reference vectors");
    let r = json("vectors/reference/test_vectors.json");
    let n = |k: &str| r[k].as_array().unwrap_or_else(|| panic!("{k}")).len();
    assert_eq!(
        (n("script_vectors"), n("history_vectors"), n("classification_vectors"), n("extraction_vectors")),
        (14, 20, 75, 36)
    );
    assert_eq!(14 + 20 + 75 + 36, 145);

    says("docs/developers/verification.md", "11 script vectors and 13 history conditions");
    says("docs/developers/verification.md", "4 of 4 Appendix A rows of the BIP text");
    let t = json("vectors/bip362-0.8.1-text.json");
    assert_eq!(
        (t["script_vectors"].as_array().map(Vec::len), t["history_vectors"].as_array().map(Vec::len)),
        (Some(11), Some(13))
    );
    assert_eq!(t["appendix_a"].as_array().map(Vec::len), Some(4));
}

#[test]
fn passing_the_limits_the_threat_model_states_are_the_code_s() {
    let tm = "THREAT-MODEL.md";
    says(tm, "file sizes capped (facts 256 MiB, lists 64 MiB, messages 1 MiB)");
    let main = include_str!("../src/main.rs");
    for line in [
        "const MAX_FACTS_BYTES: u64 = 256 << 20;",
        "const MAX_LIST_BYTES: u64 = 64 << 20;",
        "const MAX_MESSAGE_BYTES: u64 = 1 << 20;",
    ] {
        assert!(main.contains(line), "bmk: {line}");
    }
    says(
        tm,
        "One request per connection, headers of 16 KiB and bodies of 300 MiB at most, 60 seconds to send the whole request however slowly it comes.",
    );
    says(
        tm,
        "up to 64 KiB is read and dropped, so that the client reads its 401, and a larger one is not read at all.",
    );
    let api = include_str!("../../bmk-api/src/bin/bmk-api.rs");
    for line in [
        "const MAX_BODY_BYTES: usize = 300 << 20;",
        "const MAX_HEADER_BYTES: usize = 16 << 10;",
        "const READ_TIMEOUT: Duration = Duration::from_secs(60);",
        "const MAX_REFUSED_BODY_BYTES: usize = 64 << 10;",
    ] {
        assert!(api.contains(line), "bmk-api: {line}");
    }
    says(
        tm,
        "is asked again four times, waiting 1, 2, 4 and 8 seconds, or the wait its `Retry-After` asks when that is a \
         minute or less; then the reading fails and nothing is written. A `Retry-After` of more than a minute ends the \
         reading at once",
    );
    says(
        tm,
        "After such a refusal the reading spaces its next requests to that server by a second at least, until 30 \
         answers in a row come without a refusal; the next refusal spaces them again.",
    );
    let esplora = include_str!("../../bmk-sources/src/esplora.rs");
    for line in [
        "pub const MAX_RETRIES: u32 = 4;",
        "const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(1);",
        "retry_delay: DEFAULT_RETRY_DELAY,",
        "wait *= 2;",
        "pub const MAX_RETRY_AFTER: u64 = 60;",
        "pub const CALM_ANSWERS: u32 = 30;",
    ] {
        assert!(esplora.contains(line), "esplora: {line}");
    }
    says(
        tm,
        "A reply longer than 64 MiB (Electrum line, REST, RPC or Esplora answer) is refused; a script with more than \
         100,000 transactions in its history is not read whole by an Esplora reading: at the tip the server's counts \
         of it and its unspent outputs, each proven, are taken, and the facts say so; at a past block the reading \
         fails (full mode reads it).",
    );
    for (file, line) in [
        (include_str!("../../bmk-sources/src/electrum.rs"), "pub const MAX_LINE: u64 = 64 << 20;"),
        (include_str!("../../bmk-sources/src/rest.rs"), "pub const MAX_RESPONSE: u64 = 64 << 20;"),
        (include_str!("../../bmk-sources/src/rpc.rs"), "pub const MAX_RESPONSE: u64 = 64 << 20;"),
        (esplora, "pub const MAX_RESPONSE: u64 = 64 << 20;"),
        (esplora, "pub const MAX_HISTORY: usize = 100_000;"),
        (esplora, "history_limit: MAX_HISTORY,"),
        (esplora, "fn counted_history(&mut self, script_hash: &str, tip_height: u32) -> Result<History, String> {"),
    ] {
        assert!(file.contains(line), "{line}");
    }
}

#[test]
fn breaking_limits_the_documents_state_refuse_what_passes_them() {
    // docs/developers/scanning.md: "--gap-limit (default 20, at most 100,000)".
    says("docs/developers/scanning.md", "`--gap-limit` (default 20, at most 100,000)");
    let facts = root().join("examples/regtest-facts.json");
    let addresses = root().join("examples/regtest-addresses.txt");
    let scan = |gap: &str| {
        bmk(&[
            "scan",
            "--network",
            "regtest",
            "--facts",
            facts.to_str().expect("path"),
            "--addresses",
            addresses.to_str().expect("path"),
            "--gap-limit",
            gap,
            "--out",
            tmp("gap.json").to_str().expect("path"),
        ])
    };
    assert_eq!(code(&scan("100001")), 2, "one above the cap is a usage error");
    assert_eq!(code(&scan("100000")), 0, "the cap itself is accepted");
    let help = String::from_utf8_lossy(&bmk(&["scan", "--help"]).stdout).to_string();
    assert!(help.contains("[default: 20]"), "{help}");

    // docs/FACTS-FORMAT.md: "source ... (at most 4096 bytes)".
    says("docs/FACTS-FORMAT.md", "Free text on how the facts were produced (at most 4096 bytes).");
    let mut v = json("examples/regtest-facts.json");
    for (len, ok) in [(4096usize, true), (4097, false)] {
        v["source"] = Value::String("a".repeat(len));
        let r = bmk_core::facts_json::parse_facts(&v.to_string());
        assert_eq!(r.is_ok(), ok, "a source of {len} bytes");
    }
    assert_eq!(bmk_core::facts_json::MAX_SOURCE_LEN, 4096);

    // docs/developers/migration.md and MIGRATING: outputs of 10,000 sats or less (ord's default postage) stay; a wallet
    // too large for one transaction gets several, each within the weight a node relays.
    says("docs/developers/migration.md", "small ones (10,000 sats or less, which may carry an inscription)");
    says("docs/MIGRATING.md", "outputs of 10,000 sats or less");
    assert_eq!(bmk_plan::SMALL_OUTPUT_SATS, 10_000);
    says("docs/MIGRATING.md", "more than the 400,000 weight units a node relays");
    assert_eq!(bmk_plan::MAX_STANDARD_WEIGHT.to_wu(), 400_000);
}

#[test]
fn neutral_the_lists_the_documents_name_are_the_code_s_lists() {
    // The local API's methods, as docs/developers/migration.md lists them, are the schema's.
    says(
        "docs/developers/migration.md",
        "Its methods are the command line's (`scan`, `plan`, `psbt`, `finalize`, `after`, `custody_policy`, `custody_check`, `log_verify`, `custody_export`, and `getinfo`)",
    );
    let mut listed = vec![
        "scan",
        "plan",
        "psbt",
        "finalize",
        "after",
        "custody_policy",
        "custody_check",
        "log_verify",
        "custody_export",
        "getinfo",
    ];
    let schema = json("schema/bmk-api-1.json");
    let mut served: Vec<&str> =
        schema["methods"].as_array().expect("methods").iter().filter_map(|m| m["name"].as_str()).collect();
    listed.sort();
    served.sort();
    assert_eq!(listed, served);

    // The servers docs/developers/site.md names are those the page offers on the main network.
    says(
        "docs/developers/site.md",
        "one of the public Esplora servers the page lists (mempool.space, blockstream.info, btcscan.org, mempool.bitaroo.net, mempool.ninja)",
    );
    let model = read("web/model.js");
    let main_net = model.split("bitcoin: [").nth(1).expect("bitcoin servers").split(']').next().expect("list");
    let names: Vec<&str> = main_net.split("name: '").skip(1).filter_map(|s| s.split('\'').next()).collect();
    assert_eq!(names, ["mempool.space", "blockstream.info", "btcscan.org", "mempool.bitaroo.net", "mempool.ninja"]);

    // MIGRATING's table of signers is the kit's list, each with the transport it gets.
    says("docs/MIGRATING.md", "| `coldcard-q`, `krux` | BBQr parts (`tx-N.bbqr.txt`) |");
    says(
        "docs/MIGRATING.md",
        "| `keystone-3-pro`, `passport`, `jade`, `seedsigner`, `sparrow`, `locker-vault` | UR `crypto-psbt` parts (`tx-N.ur.txt`) |",
    );
    says(
        "docs/MIGRATING.md",
        "| `ngrave-zero` | UR `sign-request` parts (`tx-N.ur.txt`), the PSBT in NGRAVE's signing request |",
    );
    says("docs/MIGRATING.md", "| `coldcard-mk4`, `bitcoin-core` | the file |");
    says("docs/MIGRATING.md", "Every PSBT is version 0");
    use bmk_psbt::{PsbtVersion, QrPreference, Signer};
    let by = |q: QrPreference| -> Vec<&str> { Signer::ALL.iter().filter(|s| s.qr() == q).map(|s| s.name()).collect() };
    assert_eq!(by(QrPreference::Bbqr), ["coldcard-q", "krux"]);
    assert_eq!(
        by(QrPreference::UrCryptoPsbt),
        ["keystone-3-pro", "passport", "jade", "seedsigner", "sparrow", "locker-vault"]
    );
    assert_eq!(by(QrPreference::UrSignRequest), ["ngrave-zero"]);
    assert_eq!(by(QrPreference::FileOnly), ["coldcard-mk4", "bitcoin-core"]);
    assert!(Signer::ALL.iter().all(|s| s.psbt_version() == PsbtVersion::V0));
    // docs/developers/what-it-does.md: "the PSBTs shown as animated QR codes for eleven signers".
    says("docs/developers/what-it-does.md", "the PSBTs shown as animated QR codes for eleven signers");
    assert_eq!(Signer::ALL.len(), 11);
}

#[test]
fn inverse_the_counts_of_the_site_and_of_the_lock_file_are_what_the_documents_say() {
    says("docs/developers/what-it-does.md", "16 [articles](https://btcmigrationkit.com/learn/) on public keys");
    says("docs/developers/site.md", "The page exists in 16 languages");
    let langs = std::fs::read_dir(root().join("web/i18n"))
        .expect("i18n")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".json"))
        .count();
    assert_eq!(langs, 16);
    let learn = json("web/i18n/learn/en.json");
    assert_eq!(learn.as_object().expect("articles").len(), 16);
    for lang in std::fs::read_dir(root().join("web/i18n/learn")).expect("learn") {
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(lang.expect("entry").path()).expect("read")).expect("json");
        assert_eq!(v.as_object().expect("articles").len(), 16);
    }
    says("THREAT-MODEL.md", "`Cargo.lock` pins the workspace's 103 packages");
    assert_eq!(read("Cargo.lock").matches("\n[[package]]\n").count(), 103);
    says("README.md", "Rust 1.92 or later.");
    assert!(read("Cargo.toml").contains("rust-version = \"1.92\""));
}

/// The facts format page said that facts files were written by hand, while `bmk-facts` writes them
/// from seven sources in this very release: it now names the tool.
#[test]
fn derived_the_facts_format_page_names_the_tool_that_writes_facts_files() {
    assert!(root().join("crates/bmk-sources/src/bin/bmk-facts.rs").exists(), "bmk-facts is part of the kit");
    says("docs/developers/what-it-does.md", "**Chain facts** (`bmk-facts`), from a source the person chooses");
    let page = flat(&read("docs/FACTS-FORMAT.md"));
    assert!(
        !page.contains("Later versions will write such files from a local Bitcoin Core node or Electrum server; today they are written by hand or by other tools."),
        "docs/FACTS-FORMAT.md says facts files are written by hand today; bmk-facts writes them"
    );
    assert!(page.contains("bmk-facts"), "docs/FACTS-FORMAT.md never names bmk-facts");
}

/// `bmk psbt`, `bmk finalize` and `bmk after` exit with 7 when a check fails, which the API's
/// reference gives as -32007. Was RED on 0.1.0: the README's list of exit codes stopped at 6.
/// The list is now in docs/developers/scanning.md.
#[test]
fn derived_every_exit_code_of_bmk_is_in_the_documented_list() {
    says("docs/API.md", "| -32007 | a check before or after the broadcast failed");
    assert_eq!(bmk_ops::EXIT_CHECKS, 7);
    let page = flat(&read("docs/developers/scanning.md"));
    let list = page.split("Exit codes:").nth(1).expect("the list").split("## ").next().expect("list");
    for code in 0..=7 {
        assert!(
            list.contains(&format!(" {code} ")) || list.contains(&format!(" {code};")),
            "exit code {code} is not in the documented list: {list}"
        );
    }
}

/// fuzz/ holds six libFuzzer targets, and the documents report a run of each. Was RED on 0.1.0:
/// they reported runs of three (facts, inputs, classifier), none of the QR decoders (transport) and
/// of the PSBT reader; their runs of 2026-12-13 found a panic in the QR decoders, now fixed. The
/// sixth, `answer`, reads a signer's answer (a PSBT or the transaction it finalized) and holds it to
/// the plans of the migration vectors.
#[test]
fn derived_every_fuzz_target_is_named_where_the_documents_report_the_fuzzing() {
    let targets: Vec<String> = std::fs::read_dir(root().join("fuzz/fuzz_targets"))
        .expect("targets")
        .filter_map(|e| e.ok()?.file_name().into_string().ok()?.strip_suffix(".rs").map(str::to_string))
        .collect();
    assert_eq!(targets.len(), 6, "{targets:?}");
    let reported = format!("{} {}", read("docs/developers/verification.md"), read("THREAT-MODEL.md"));
    for t in &targets {
        let named = match t.as_str() {
            "facts_json" => reported.contains("facts_json") || reported.contains("the facts parser"),
            "inputs" => reported.contains("the input parsers"),
            "classify" => reported.contains("the classifier"),
            "psbt" => reported.contains("fuzz run psbt") || reported.contains("the PSBT reader ran"),
            "transport" => reported.contains("fuzz run transport") || reported.contains("the QR decoders ran"),
            "answer" => reported.contains("fuzz run answer"),
            _ => false,
        };
        assert!(named, "fuzz target {t}: no document reports a run of it");
    }
}

/// The owner's rule of 2026-12-13: no one is asked to run a node; a public server is the normal path,
/// one's own node an option. docs/MIGRATING.md reads the facts, the previous transactions and the
/// broadcast through the public server, its node an option, and the help of `bmk-facts` names both.
/// Was RED on 0.1.0: the README's migration sent the transaction "on your own node".
#[test]
fn breaking_the_migration_documents_ask_for_no_node_at_any_step() {
    let node_only = [
        ("docs/MIGRATING.md", "with a **complete** history (`bmk-facts full`): a destination can be proven fresh only from the whole chain"),
        ("docs/MIGRATING.md", "from your node (`bitcoin-cli getrawtransaction TXID`)"),
        ("docs/MIGRATING.md", "## 5. Broadcast from your own node"),
        ("README.md", "# bitcoin-cli testmempoolaccept, then sendrawtransaction, on your own node"),
        ("docs/developers/migration.md", "# bitcoin-cli testmempoolaccept, then sendrawtransaction, on your own node"),
        ("crates/bmk-sources/src/bin/help.txt", "writes the chain facts that `bmk scan` reads, from a source you run."),
    ];
    let still: Vec<String> = node_only
        .iter()
        .filter(|(file, sentence)| flat(&read(file)).contains(&flat(sentence)))
        .map(|(file, sentence)| format!("{file}: {sentence}"))
        .collect();
    assert!(still.is_empty(), "a node is still a requirement:\n{}", still.join("\n"));
    assert!(
        read("docs/MIGRATING.md").contains("bmk-facts esplora"),
        "the migration guide never names a server's facts"
    );
}

/// The help of `bmk`, asked for the command and for each subcommand, exits 0 and names each
/// subcommand and each of its options (the audit's check of every command's help; bmk-custody's and
/// bmk-api's are in their crates' audit files).
#[test]
fn passing_bmk_help_exits_0_and_names_every_subcommand_and_option() {
    let o = bmk(&["--help"]);
    assert_eq!(code(&o), 0);
    let help = String::from_utf8_lossy(&o.stdout).to_string();
    let subs: Vec<String> = help
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .filter(|s| s != "help")
        .collect();
    assert_eq!(subs, ["scan", "vectors", "report-pdf", "plan", "psbt", "finalize", "after"]);
    for s in &subs {
        let o = bmk(&[s, "--help"]);
        assert_eq!(code(&o), 0, "{s}");
        let text = String::from_utf8_lossy(&o.stdout).to_string();
        let options: Vec<&str> = text.lines().map(str::trim_start).filter(|l| l.starts_with("--")).collect();
        assert!(!options.is_empty() || s == "vectors", "{s}: no option described");
        // Every option line carries its description, on the line or the next.
        for line in text.lines().filter(|l| l.trim_start().starts_with("--") && !l.contains("--help")) {
            let described = line.split_whitespace().count() > 2
                || text.lines().skip_while(|l| *l != line).nth(1).is_some_and(|n| n.starts_with("          "));
            assert!(described, "{s}: {line}");
        }
    }
}

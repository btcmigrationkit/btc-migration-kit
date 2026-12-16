//! `bmk finalize --answer` given the transaction a signer finalized, as the file a Coldcard writes
//! (`-final.txn`: lower-case hex and a CRLF) or binary, on the published migration vectors. Five
//! classes.
//!
//!   PASSING   a Coldcard's `-final.txn` finalizes to the plan's transaction, written to `--out`;
//!   BREAKING  a `.txn` of another transaction is refused, nothing written; a `.txn` given as
//!             `--psbt`, in place of the kit's own PSBT, is refused;
//!   NEUTRAL   the published PSBT answer gives the same file as before;
//!   INVERSE   the file `--out` writes, given back as `--answer`, gives the same file again, binary too;
//!   DERIVED   the line `bmk finalize` prints is the same for the transaction as for the PSBT it was
//!             finalized from, the finalization named for each input, and `--help` names the form.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::hex::FromHex as _;
use serde_json::Value;

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-finalized-answers-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn case(id: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("json");
    v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect("case").clone()
}

/// The plan, the kit's PSBT, the signers' answers and the finalized transaction of transaction 0 of
/// `id`, written to `d`.
struct Files {
    d: PathBuf,
    plan: String,
    psbt: String,
    hex: String,
    answers: Vec<String>,
}

fn files(name: &str, id: &str) -> Files {
    let c = case(id);
    let d = dir(name);
    let write = |file: &str, text: &str| {
        let p = d.join(file);
        std::fs::write(&p, text).expect("write");
        p.display().to_string()
    };
    Files {
        plan: write("plan.json", c["plan"]["text"].as_str().expect("plan")),
        psbt: write("tx-0.psbt.txt", c["psbts"][0]["base64"].as_str().expect("psbt")),
        answers: c["answers"][0]
            .as_array()
            .expect("answers")
            .iter()
            .enumerate()
            .map(|(i, a)| write(&format!("signed-{i}.psbt.txt"), a.as_str().expect("answer")))
            .collect(),
        hex: c["finalized"][0]["hex"].as_str().expect("hex").to_string(),
        d,
    }
}

fn finalize_all(f: &Files, psbt: &str, answers: &[String], out: &str) -> Output {
    let out = f.d.join(out).display().to_string();
    let mut args = vec!["finalize", "--plan", &f.plan, "--psbt", psbt, "--out", &out];
    for a in answers {
        args.extend(["--answer", a.as_str()]);
    }
    bmk(&args)
}

fn finalize(f: &Files, psbt: &str, answer: &str, out: &str) -> Output {
    finalize_all(f, psbt, &[answer.to_string()], out)
}

#[test]
fn passing_a_coldcard_s_final_txn_finalizes_to_the_plan_s_transaction() {
    for id in ["wpkh-at-rest", "mixed-script-types", "multisig-2-of-3"] {
        let f = files(&format!("passing-{id}"), id);
        let txn = f.d.join("tx-0-final.txn");
        std::fs::write(&txn, format!("{}\r\n", f.hex)).expect("write");
        let o = finalize(&f, &f.psbt, &txn.display().to_string(), "tx.hex");
        assert!(o.status.success(), "{id}: {}", stderr(&o));
        assert_eq!(std::fs::read_to_string(f.d.join("tx.hex")).expect("out"), format!("{}\n", f.hex), "{id}");
    }
}

#[test]
fn breaking_another_transaction_or_a_transaction_in_place_of_the_kit_s_psbt_is_refused() {
    let f = files("breaking", "wpkh-at-rest");
    let other = case("mixed-script-types")["finalized"][0]["hex"].as_str().expect("hex").to_string();
    let txn = f.d.join("other-final.txn");
    std::fs::write(&txn, format!("{other}\r\n")).expect("write");
    let o = finalize(&f, &f.psbt, &txn.display().to_string(), "tx.hex");
    assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
    assert_eq!(
        stderr(&o),
        "error: not finalized: answer 0 is not the plan's transaction: the signer returned another transaction\n"
    );
    assert!(!f.d.join("tx.hex").exists(), "nothing written");
    let mine = f.d.join("tx-0-final.txn");
    std::fs::write(&mine, format!("{}\r\n", f.hex)).expect("write");
    let o = finalize(&f, &mine.display().to_string(), &f.answers[0], "tx.hex");
    assert_eq!(o.status.code(), Some(7), "{}", stderr(&o));
    assert!(stderr(&o).contains("the kit's PSBT carries the plan's previous output (input 0)"), "{}", stderr(&o));
    // Refused as the wrong file, never sent to an option `bmk finalize` does not take.
    assert!(stderr(&o).contains("give the PSBT file bmk psbt wrote"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("--"), "{}", stderr(&o));
    assert!(!f.d.join("tx.hex").exists(), "nothing written");
}

#[test]
fn neutral_the_published_psbt_answer_gives_the_same_file_as_before() {
    let f = files("neutral", "wpkh-at-rest");
    // The vectors record the file at `<dir>/tx-0.hex`: the line that says how to send it names it.
    let o = finalize_all(&f, &f.psbt, &f.answers, "tx-0.hex");
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(std::fs::read_to_string(f.d.join("tx-0.hex")).expect("out"), format!("{}\n", f.hex));
    let said = stderr(&o).replace(&f.d.display().to_string(), "<dir>");
    assert_eq!(said, case("wpkh-at-rest")["finalized"][0]["stderr"].as_str().expect("stderr"));
}

#[test]
fn inverse_the_file_finalize_writes_given_back_as_the_answer_gives_the_same_file() {
    let f = files("inverse", "multisig-2-of-3");
    let o = finalize_all(&f, &f.psbt, &f.answers, "first.hex");
    assert!(o.status.success(), "{}", stderr(&o));
    let first = f.d.join("first.hex");
    let o = finalize(&f, &f.psbt, &first.display().to_string(), "second.hex");
    assert!(o.status.success(), "{}", stderr(&o));
    let text = std::fs::read_to_string(&first).expect("first");
    assert_eq!(std::fs::read_to_string(f.d.join("second.hex")).expect("second"), text);
    let binary = f.d.join("first.txn");
    std::fs::write(&binary, Vec::<u8>::from_hex(text.trim()).expect("hex")).expect("write");
    let o = finalize(&f, &f.psbt, &binary.display().to_string(), "third.hex");
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(std::fs::read_to_string(f.d.join("third.hex")).expect("third"), text);
}

#[test]
fn derived_the_line_printed_is_the_same_for_the_transaction_and_the_help_names_the_form() {
    let f = files("derived", "mixed-script-types");
    let from_psbt = finalize_all(&f, &f.psbt, &f.answers, "a.hex");
    let txn = f.d.join("tx-0-final.txn");
    std::fs::write(&txn, format!("{}\r\n", f.hex)).expect("write");
    let from_txn = finalize(&f, &f.psbt, &txn.display().to_string(), "b.hex");
    assert!(from_psbt.status.success() && from_txn.status.success(), "{}", stderr(&from_txn));
    let (psbt_lines, txn_lines) = (stderr(&from_psbt), stderr(&from_txn));
    let first = |t: &str| t.lines().next().unwrap_or_default().to_string();
    assert_eq!(first(&txn_lines), first(&psbt_lines), "the same txid, checks held and signatures kept");
    // And the finalization named, once for each of its three inputs.
    let ignored: Vec<&str> = txn_lines.lines().filter(|l| l.starts_with("ignored: ")).collect();
    assert_eq!(ignored.len(), 3, "{txn_lines}");
    for (i, line) in ignored.iter().enumerate() {
        assert!(line.starts_with(&format!("ignored: answer 0, input {i}: finalized by the signer")), "{line}");
    }
    let help = String::from_utf8_lossy(&bmk(&["finalize", "--help"]).stdout).into_owned();
    assert!(help.contains("the transaction the signer finalized in hex or binary (a Coldcard's -final.txn)"), "{help}");
}

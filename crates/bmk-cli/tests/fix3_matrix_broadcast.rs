//! Found by the matrix on the main network (2026-12-14), 0.1.3: `bmk finalize` advised "POST it to
//! https://mempool.space/api/tx", and the file it writes ends with a line break, which mempool.space's
//! decoder refuses ("TX decode failed"): a person who posted the file as it is sent nothing. The advice
//! now names the command that posts the hex alone, the one docs/MIGRATING.md gives.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BMK: &str = env!("CARGO_BIN_EXE_bmk");

fn repo(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(file)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bmk-fix3-matrix-broadcast-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

/// `bmk finalize` on the proof on the main network's raised transaction (network bitcoin), run in
/// `dir` with `--out tx.hex`, as the matrix ran it: the advice names the file as it was given
/// (BMK-BCAST-08).
fn finalize_proof(dir: &Path) -> Output {
    let p = repo("examples/mainnet-proof-2026-12/2-raised");
    Command::new(BMK)
        .current_dir(dir)
        .arg("finalize")
        .arg("--plan")
        .arg(p.join("plan.json"))
        .arg("--psbt")
        .arg(p.join("tx-1.psbt.txt"))
        .arg("--answer")
        .arg(p.join("tx-1.signed.psbt.txt"))
        .arg("--out")
        .arg("tx.hex")
        .output()
        .expect("run bmk")
}

/// `bmk finalize` on the first case of the migration vectors (network regtest).
fn finalize_regtest(dir: &Path) -> Output {
    let v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo("vectors/migration/migration-vectors-1.json")).expect("vectors"),
    )
    .expect("json");
    let case = &v["cases"][0];
    assert_eq!(case["network"], "regtest");
    std::fs::write(dir.join("plan.json"), case["plan"]["text"].as_str().expect("plan")).expect("plan");
    std::fs::write(dir.join("tx-0.psbt.txt"), case["psbts"][0]["base64"].as_str().expect("psbt")).expect("psbt");
    std::fs::write(dir.join("answer.txt"), case["answers"][0][0].as_str().expect("answer")).expect("answer");
    Command::new(BMK)
        .arg("finalize")
        .arg("--plan")
        .arg(dir.join("plan.json"))
        .arg("--psbt")
        .arg(dir.join("tx-0.psbt.txt"))
        .arg("--answer")
        .arg(dir.join("answer.txt"))
        .arg("--out")
        .arg(dir.join("tx.hex"))
        .output()
        .expect("run bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

// Since the external audit's cross-crate step: `-sS` shows curl's own error (BMK-BCAST-09), and the
// file named is the one --out wrote (BMK-BCAST-08), here `tx.hex`.
const COMMAND: &str = r#"curl -sS --data "$(cat tx.hex)" https://mempool.space/api/tx"#;

#[test]
fn passing_on_the_main_network_the_advice_names_the_command_that_posts_the_hex_alone() {
    let dir = scratch("passing");
    let o = finalize_proof(&dir);
    assert!(o.status.success(), "{}", stderr(&o));
    let e = stderr(&o);
    assert!(e.contains(COMMAND), "{e}");
    assert!(e.contains("paste the hex on https://mempool.space/tx/push"), "{e}");
}

#[test]
fn breaking_the_advice_never_sends_the_file_as_it_is() {
    let dir = scratch("breaking");
    let e = stderr(&finalize_proof(&dir));
    assert!(!e.contains("--data-binary"), "{e}");
    assert!(!e.contains("@tx.hex"), "{e}");
    assert!(!e.contains("POST it to"), "the old advice, which led to the file as it is: {e}");
}

#[test]
fn neutral_the_file_finalize_writes_is_still_one_line_of_hex_and_its_line_break() {
    let dir = scratch("neutral");
    assert!(finalize_proof(&dir).status.success());
    let written = std::fs::read_to_string(dir.join("tx.hex")).expect("written");
    let line = written.strip_suffix('\n').expect("one final line break");
    assert!(!line.is_empty() && line.chars().all(|c| c.is_ascii_hexdigit()), "{written}");
    let proof = std::fs::read_to_string(repo("examples/mainnet-proof-2026-12/2-raised/tx-1.hex")).expect("proof");
    assert_eq!(line, proof.trim(), "the transaction of block 980,038");
}

#[test]
fn inverse_on_regtest_there_is_no_public_server_and_the_node_is_named() {
    let dir = scratch("inverse");
    let o = finalize_regtest(&dir);
    assert!(o.status.success(), "{}", stderr(&o));
    let e = stderr(&o);
    assert!(e.contains("regtest has no public server"), "{e}");
    assert!(!e.contains("curl"), "{e}");
    assert!(e.contains("it answers the txid printed above"), "the answer to compare (BMK-BCAST-09): {e}");
}

#[test]
fn derived_docs_migrating_gives_the_same_command_as_the_advice() {
    let doc = std::fs::read_to_string(repo("docs/MIGRATING.md")).expect("MIGRATING.md");
    assert!(doc.contains(COMMAND), "docs/MIGRATING.md, section Broadcast");
}

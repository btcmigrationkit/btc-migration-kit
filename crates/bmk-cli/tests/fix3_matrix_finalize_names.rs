//! Found by the matrix on the main network (2026-12-14), 0.1.3: `bmk finalize` named the PSBT that
//! `--psbt` gives "the answer" when it could not open or read it, as it names a signer's answer
//! (`--answer`). Each file is named by what it is, and by its option and rank, never by its text.
//!
//! The files are the proof on the main network's (examples/mainnet-proof-2026-12/2-raised): its plan,
//! the PSBT `bmk psbt` wrote and the answer of the Bitcoin Core that signed it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BMK: &str = env!("CARGO_BIN_EXE_bmk");

fn proof(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/mainnet-proof-2026-12/2-raised").join(file)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bmk-fix3-matrix-names-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn finalize(psbt: &Path, answer: &Path, out: &Path) -> Output {
    let plan = proof("plan.json");
    Command::new(BMK)
        .args(["finalize", "--plan"])
        .arg(&plan)
        .arg("--psbt")
        .arg(psbt)
        .arg("--answer")
        .arg(answer)
        .arg("--out")
        .arg(out)
        .output()
        .expect("run bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn passing_the_proof_s_plan_psbt_and_answer_still_finalize_to_its_transaction() {
    let dir = scratch("passing");
    let out = dir.join("tx.hex");
    let o = finalize(&proof("tx-1.psbt.txt"), &proof("tx-1.signed.psbt.txt"), &out);
    assert!(o.status.success(), "{}", stderr(&o));
    let made = std::fs::read_to_string(&out).expect("written");
    let published = std::fs::read_to_string(proof("tx-1.hex")).expect("the proof's transaction");
    assert_eq!(made.trim(), published.trim(), "the transaction of block 980,038");
}

#[test]
fn breaking_a_psbt_that_cannot_be_opened_is_named_the_psbt_not_the_answer() {
    let dir = scratch("breaking");
    let o = finalize(&dir.join("no-such.psbt.txt"), &proof("tx-1.signed.psbt.txt"), &dir.join("tx.hex"));
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    let e = stderr(&o);
    assert!(e.contains("cannot open the PSBT (path of --psbt no. 1)"), "{e}");
    assert!(!e.contains("the answer"), "{e}");
    assert!(!dir.join("tx.hex").exists(), "nothing written");
}

#[test]
fn inverse_an_answer_that_cannot_be_opened_is_still_named_the_answer() {
    let dir = scratch("inverse");
    let o = finalize(&proof("tx-1.psbt.txt"), &dir.join("no-such.answer.txt"), &dir.join("tx.hex"));
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    let e = stderr(&o);
    assert!(e.contains("cannot open the answer (path of --answer no. 1)"), "{e}");
    assert!(!e.contains("the PSBT"), "{e}");
}

#[test]
fn neutral_a_psbt_file_that_is_no_psbt_is_refused_as_the_psbt_and_an_answer_that_is_none_as_the_answer() {
    let dir = scratch("neutral");
    let junk = dir.join("junk.txt");
    std::fs::write(&junk, "not a PSBT\n").expect("junk");
    let o = finalize(&junk, &proof("tx-1.signed.psbt.txt"), &dir.join("tx.hex"));
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("PSBT (path of --psbt no. 1) refused"), "{}", stderr(&o));
    let o = finalize(&proof("tx-1.psbt.txt"), &junk, &dir.join("tx.hex"));
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    assert!(stderr(&o).contains("answer (path of --answer no. 1) refused"), "{}", stderr(&o));
}

#[test]
fn derived_no_refusal_repeats_the_path_it_was_given() {
    let dir = scratch("derived");
    let named = dir.join("abandon-ability-able-about.psbt.txt");
    let o = finalize(&named, &proof("tx-1.signed.psbt.txt"), &dir.join("tx.hex"));
    assert_eq!(o.status.code(), Some(3), "{}", stderr(&o));
    let e = stderr(&o);
    assert!(!e.contains("abandon-ability"), "the path's text is never repeated: {e}");
    assert!(!e.contains(&*dir.to_string_lossy()), "{e}");
}

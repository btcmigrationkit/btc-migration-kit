//! Audit of completeness, 2026-12-13: the signer's answer in the forms signers give it. Five test
//! classes. The three cases that failed on main (64b0213) pass since the kit reads a finalized
//! transaction as an answer (`bmk_transport::read_answer`, `BbqrDecoder::for_answers`,
//! `bmk_finalize::answer_from_transaction`).
//!
//! A Coldcard that completes the signatures of a PSBT finalizes it: read by QR, a Coldcard Q shows
//! the finalized transaction (a plain hex QR when it fits, else a BBQr of type `T`), never the signed
//! PSBT; from a microSD card it writes `-final.txn` beside `-signed.psbt` (only `<txid>.txn` when
//! its setting deletes the PSBTs). Source: Coldcard's firmware, `shared/auth.py`, `done_signing` and
//! `_save_to_disk`, read on 2026-12-13. Coldcard Q is the window's default signer. Sparrow, too,
//! saves a finalized transaction once complete.
//!
//!   PASSING   the same signatures in a signed PSBT are read and finalized, the plan's txid;
//!   BREAKING  the finalized transaction, as hex (Coldcard Q's QR, Coldcard's `-final.txn`) and as
//!             binary, is read, and so is a BBQr of type `T` (both refused as "not a PSBT" on main);
//!   NEUTRAL   a transaction that is not the plan's stays refused, whatever its form;
//!   INVERSE   a PSBT given in hex, the other text form, is read;
//!   DERIVED   the finalized transaction the kit itself writes for the same answer is the hex a
//!             Coldcard gives back, and an answer the kit reads (refused on main).
//!
//! The correction: a transaction (hex, binary, BBQr `T`, `ur:bytes`) is checked against the plan's
//! unsigned transaction once its scriptSigs and witnesses are set aside, and its signatures are taken
//! out as `bmk-finalize` already does for an answer its signer finalized (each one verified, the
//! final fields never copied). Vectors: unchanged.

use bitcoin::consensus::encode::{deserialize_hex, serialize};
use bitcoin::hex::DisplayHex as _;
use bitcoin::Transaction;
use bmk_ops::migrate::{answer, finalize, read_plan, PlanFile};
use serde_json::Value;

fn vectors() -> Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("json")
}

/// The case `wpkh-at-rest`: its plan, its PSBT, the signer's answer and the finalized transaction.
struct Case {
    plan: PlanFile,
    psbt: String,
    answer: String,
    finalized_hex: String,
    txid: String,
}

fn case(id: &str) -> Case {
    let v = vectors();
    let c = v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect("case").clone();
    let plan = read_plan(serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("json")).expect("plan");
    Case {
        plan,
        psbt: c["psbts"][0]["base64"].as_str().expect("psbt").to_string(),
        answer: c["answers"][0][0].as_str().expect("answer").to_string(),
        finalized_hex: c["finalized"][0]["hex"].as_str().expect("hex").to_string(),
        txid: c["finalized"][0]["txid"].as_str().expect("txid").to_string(),
    }
}

/// Reads `given` as the signer's answer and finalizes transaction 0 of the plan with it: the txid.
fn finalized_with(c: &Case, given: &[u8]) -> Result<String, String> {
    let ours = answer(c.psbt.as_bytes()).expect("the kit's own PSBT");
    let a = answer(given)?;
    finalize(&c.plan, 0, &ours, &[a]).map(|f| f.tx.compute_txid().to_string()).map_err(|f| f.message)
}

#[test]
fn passing_the_signatures_in_a_signed_psbt_are_read_and_finalized() {
    let c = case("wpkh-at-rest");
    assert_eq!(finalized_with(&c, c.answer.as_bytes()).as_deref(), Ok(c.txid.as_str()));
}

#[test]
fn breaking_a_finalized_transaction_given_back_by_the_signer_is_read() {
    let c = case("wpkh-at-rest");
    let hex = format!("{}\n", c.finalized_hex);
    let tx: Transaction = deserialize_hex(&c.finalized_hex).expect("tx");
    let mut refused = Vec::new();
    for (form, bytes) in [("hex (Coldcard Q's QR, -final.txn)", hex.into_bytes()), ("binary", serialize(&tx))] {
        if let Err(e) = finalized_with(&c, &bytes) {
            refused.push(format!("{form}: {e}"));
        }
    }
    assert!(
        refused.is_empty(),
        "the transaction the signer finalized, which carries every signature the plan needs, is refused: {}",
        refused.join("; ")
    );
}

#[test]
fn breaking_a_bbqr_of_type_t_is_read() {
    let c = case("wpkh-at-rest");
    // BBQr: `B$`, encoding H (hex), file type T (a transaction), one part (01) of index 00.
    let part = format!("B$HT0100{}\n", c.finalized_hex.to_uppercase());
    assert_eq!(
        finalized_with(&c, part.as_bytes()).as_deref(),
        Ok(c.txid.as_str()),
        "Coldcard Q shows a complete transaction above 920 bytes as a BBQr of type T"
    );
}

#[test]
fn neutral_a_transaction_that_is_not_the_plan_s_stays_refused_whatever_its_form() {
    let c = case("wpkh-at-rest");
    let other = case("mixed-script-types");
    for given in [format!("{}\n", other.finalized_hex), other.answer.clone()] {
        assert!(finalized_with(&c, given.as_bytes()).is_err(), "another plan's transaction is never finalized");
    }
}

#[test]
fn inverse_a_psbt_given_in_hex_is_read() {
    let c = case("wpkh-at-rest");
    let bytes = bitcoin::base64::Engine::decode(&bitcoin::base64::engine::general_purpose::STANDARD, &c.answer)
        .expect("base64");
    let hex = format!("{}\n", bytes.to_lower_hex_string());
    assert_eq!(finalized_with(&c, hex.as_bytes()).as_deref(), Ok(c.txid.as_str()));
}

#[test]
fn derived_the_kit_reads_as_an_answer_the_transaction_it_writes_itself() {
    let c = case("wpkh-at-rest");
    let ours = answer(c.psbt.as_bytes()).expect("psbt");
    let a = answer(c.answer.as_bytes()).expect("answer");
    let done = finalize(&c.plan, 0, &ours, &[a]).expect("finalized");
    let written = bitcoin::consensus::encode::serialize_hex(&done.tx);
    assert_eq!(written, c.finalized_hex, "what bmk finalize writes is the vectors' transaction");
    assert!(
        answer(written.as_bytes()).is_ok(),
        "the kit's own finalized transaction, the form a Coldcard gives back, is an answer it reads"
    );
}

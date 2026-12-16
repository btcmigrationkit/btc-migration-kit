//! A signer's answer given as the transaction it finalized, read by the kit's operations
//! (`bmk_ops::migrate::answer`, then `finalize`) on every case of the published migration vectors.
//! Five classes.
//!
//! Coldcard (Q and Mk4) gives back the finalized transaction once its signatures are complete;
//! Passport writes it on microSD; Sparrow shows it as `ur:bytes`, a BBQr of type `T` or hex, and
//! saves it in hex (docs/MIGRATING.md, "What each signer gives back", with the sources).
//!
//!   PASSING   the forms of the signers that give one back are finalized to the plan's transaction:
//!             Coldcard's `-final.txn`, Sparrow's `ur:bytes` in one part or many, a BBQr of type `T`
//!             in several parts;
//!   BREAKING  a transaction that is not the plan's, a transaction given in place of the kit's own
//!             PSBT, a BBQr or UR of another type and a text that is neither are refused, each saying
//!             why;
//!   NEUTRAL   the published answers, PSBTs, give the published results, transactions and refusals;
//!             and the PSBT forms of the other signers read as before: cut down to its signatures
//!             (SeedSigner, Krux), or a Coldcard Q's single QR code of upper-case hex;
//!   INVERSE   plan, PSBT, transaction and back: the transaction the kit finalizes, given back as the
//!             answer, finalizes to itself, in every case;
//!   DERIVED   in a multisig, the last cosigner's transaction alone carries every signature, and
//!             beside the first cosigner's PSBT each signature counts once; the answer read from a
//!             transaction is a PSBT of the plan's unsigned transaction.

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::Transaction;
use bmk_ops::migrate::{answer, finalize, read_plan, PlanFile};
use serde_json::Value;

fn vectors() -> Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("json")
}

/// One transaction of a case: its plan, the kit's PSBT, the signers' answers and what `bmk finalize`
/// gave (a hex transaction, or the refusal on stderr).
struct Tx {
    id: String,
    plan: PlanFile,
    n: usize,
    psbt: String,
    answers: Vec<String>,
    finalized: Value,
}

/// Every transaction of every case of the vectors that has answers.
fn transactions() -> Vec<Tx> {
    let v = vectors();
    let mut out = Vec::new();
    for c in v["cases"].as_array().expect("cases") {
        let Some(psbts) = c["psbts"].as_array() else { continue };
        let plan_value: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("json");
        for (n, p) in psbts.iter().enumerate() {
            out.push(Tx {
                id: c["id"].as_str().expect("id").to_string(),
                plan: read_plan(plan_value.clone()).expect("plan"),
                n,
                psbt: p["base64"].as_str().expect("psbt").to_string(),
                answers: c["answers"][n]
                    .as_array()
                    .expect("answers")
                    .iter()
                    .map(|a| a.as_str().expect("a").to_string())
                    .collect(),
                finalized: c["finalized"][n].clone(),
            });
        }
    }
    out
}

fn one(id: &str) -> Tx {
    transactions().into_iter().find(|t| t.id == id).expect("case")
}

/// Finalizes transaction `t.n` of `t.plan` with the answers `given`, each read by `answer`.
fn finalized_with(t: &Tx, given: &[&[u8]]) -> Result<Transaction, String> {
    let ours = answer(t.psbt.as_bytes()).expect("the kit's own PSBT");
    let answers = given.iter().map(|g| answer(g)).collect::<Result<Vec<_>, _>>()?;
    finalize(&t.plan, t.n, &ours, &answers).map(|f| f.tx).map_err(|f| f.message)
}

fn hex_of(t: &Tx) -> String {
    t.finalized["hex"].as_str().expect("a finalized transaction").to_string()
}

fn cbor_bytes(payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out =
        if n < 0x100 { vec![0x58, n as u8] } else { [vec![0x59], (n as u16).to_be_bytes().to_vec()].concat() };
    out.extend_from_slice(payload);
    out
}

#[test]
fn passing_the_forms_of_the_signers_that_give_back_a_transaction_are_finalized_to_the_plan_s() {
    let t = one("mixed-script-types");
    let hex = hex_of(&t);
    let tx = Vec::<u8>::from_hex(&hex).expect("hex");
    // Coldcard's and Passport's -final.txn (lower-case hex, CRLF); Coldcard Q's single QR code.
    for given in [format!("{hex}\r\n"), hex.to_uppercase()] {
        assert_eq!(finalized_with(&t, &[given.as_bytes()]).map(|f| serialize_hex(&f)), Ok(hex.clone()));
    }
    // Sparrow's ur:bytes, one part, then many in reverse order.
    let single = ur::ur::encode(&cbor_bytes(&tx), &ur::Type::Bytes);
    assert_eq!(finalized_with(&t, &[single.as_bytes()]).map(|f| serialize_hex(&f)), Ok(hex.clone()));
    let mut e = ur::Encoder::new(&cbor_bytes(&tx), 80, "bytes").expect("encoder");
    let mut frames: Vec<String> =
        (0..e.fragment_count()).map(|_| e.next_part().expect("part").to_ascii_uppercase()).collect();
    assert!(frames.len() > 2);
    frames.reverse();
    let text = frames.join("\n");
    assert_eq!(finalized_with(&t, &[text.as_bytes()]).map(|f| serialize_hex(&f)), Ok(hex.clone()));
    // A BBQr of type T in three parts of hex: `B$`, encoding H, type T, 03 parts, index 00 to 02.
    let upper = hex.to_uppercase();
    let third = upper.len().div_ceil(3).next_multiple_of(2);
    let parts: Vec<String> = upper
        .as_bytes()
        .chunks(third)
        .enumerate()
        .map(|(i, c)| format!("B$HT03{i:02}{}", String::from_utf8_lossy(c)))
        .collect();
    assert_eq!(parts.len(), 3);
    let text = parts.join("\n");
    assert_eq!(finalized_with(&t, &[text.as_bytes()]).map(|f| serialize_hex(&f)), Ok(hex));
}

#[test]
fn breaking_another_transaction_a_transaction_for_the_kit_s_psbt_and_other_types_are_refused_saying_why() {
    let t = one("wpkh-at-rest");
    let hex = hex_of(&t);
    // The plan's transaction with its output lowered: another transaction, whatever its signatures.
    let mut tx: Transaction = deserialize_hex(&hex).expect("tx");
    tx.output[0].value -= bitcoin::Amount::from_sat(1_000);
    assert_eq!(
        finalized_with(&t, &[serialize_hex(&tx).as_bytes()]),
        Err("not finalized: answer 0 is not the plan's transaction: the signer returned another transaction"
            .to_string())
    );
    // The signed transaction given in place of the kit's own PSBT: it carries no previous output.
    let ours = answer(format!("{hex}\n").as_bytes()).expect("read");
    let signed = answer(t.answers[0].as_bytes()).expect("answer");
    let refused = finalize(&t.plan, 0, &ours, &[signed]).expect_err("refused");
    assert_eq!(refused.code, bmk_ops::EXIT_CHECKS, "{}", refused.message);
    assert!(
        refused.message.contains("the kit's PSBT carries the plan's previous output (input 0)"),
        "{}",
        refused.message
    );
    // Another BBQr file type, another UR type, a text that is neither.
    assert_eq!(
        answer(b"B$HJ01007B7D\n").map(|_| ()),
        Err("BBQr file type 'J' is neither a PSBT nor a transaction (P or T expected)".to_string())
    );
    let seed = ur::ur::encode(&cbor_bytes(&[7; 32]), &ur::Type::Custom("crypto-seed"));
    assert_eq!(
        answer(seed.as_bytes()).map(|_| ()),
        Err("UR type \"crypto-seed\" is neither a PSBT nor a transaction (psbt, crypto-psbt, bytes or sign-response expected)"
            .to_string())
    );
    assert_eq!(
        answer(&hex.as_bytes()[..64]).map(|_| ()),
        Err("neither a PSBT (binary, base64 or hex) nor a transaction the signer finalized (binary or hex)".to_string())
    );
}

#[test]
fn neutral_the_published_answers_give_the_published_results() {
    let all = transactions();
    assert!(all.len() >= 10, "{} transactions", all.len());
    for t in &all {
        let given: Vec<&[u8]> = t.answers.iter().map(|a| a.as_bytes()).collect();
        let got = finalized_with(t, &given);
        match t.finalized["hex"].as_str() {
            Some(hex) => assert_eq!(got.map(|f| serialize_hex(&f)).as_deref(), Ok(hex), "{} {}", t.id, t.n),
            None => {
                let stderr = t.finalized["stderr"].as_str().expect("stderr");
                assert_eq!(
                    got.map(|f| serialize_hex(&f)),
                    Err(stderr.trim_start_matches("error: ").trim_end().to_string()),
                    "{}",
                    t.id
                );
            }
        }
    }
}

#[test]
fn neutral_a_psbt_cut_down_to_its_signatures_or_in_upper_case_hex_finalizes_the_same() {
    for id in ["wpkh-at-rest", "mixed-script-types", "multisig-2-of-3"] {
        let t = one(id);
        let hex = hex_of(&t);
        // SeedSigner gives back the unsigned transaction and the partial signatures, nothing else; a
        // Taproot key-path signature as the input's final witness (its `trim`, embit's signer).
        let trimmed: Vec<String> = t
            .answers
            .iter()
            .map(|a| {
                let full = answer(a.as_bytes()).expect("answer");
                let mut cut = bitcoin::psbt::Psbt::from_unsigned_tx(full.unsigned_tx.clone()).expect("unsigned");
                for (to, from) in cut.inputs.iter_mut().zip(&full.inputs) {
                    to.partial_sigs = from.partial_sigs.clone();
                    if let Some(sig) = from.tap_key_sig {
                        to.final_script_witness = Some(bitcoin::Witness::from_slice(&[sig.to_vec()]));
                    }
                }
                bmk_transport::to_base64(&cut.serialize())
            })
            .collect();
        let given: Vec<&[u8]> = trimmed.iter().map(|a| a.as_bytes()).collect();
        assert_eq!(finalized_with(&t, &given).map(|f| serialize_hex(&f)), Ok(hex.clone()), "{id}: cut down");
        // A Coldcard Q shows a PSBT of 920 bytes or less as one QR code of upper-case hex.
        let upper: Vec<String> = t
            .answers
            .iter()
            .map(|a| answer(a.as_bytes()).expect("answer").serialize().to_lower_hex_string().to_uppercase())
            .collect();
        let given: Vec<&[u8]> = upper.iter().map(|a| a.as_bytes()).collect();
        assert_eq!(finalized_with(&t, &given).map(|f| serialize_hex(&f)), Ok(hex), "{id}: upper-case hex");
    }
}

#[test]
fn inverse_the_transaction_the_kit_finalizes_given_back_as_the_answer_finalizes_to_itself() {
    let mut seen = 0;
    for t in transactions() {
        let Some(hex) = t.finalized["hex"].as_str() else { continue };
        let tx = Vec::<u8>::from_hex(hex).expect("hex");
        for given in [format!("{hex}\r\n").into_bytes(), tx] {
            assert_eq!(
                finalized_with(&t, &[&given]).map(|f| serialize_hex(&f)).as_deref(),
                Ok(hex),
                "{} {}",
                t.id,
                t.n
            );
        }
        seen += 1;
    }
    assert!(seen >= 8, "{seen} transactions");
}

#[test]
fn derived_the_last_cosigner_s_transaction_carries_every_signature_and_counts_each_once() {
    let t = one("multisig-2-of-3");
    assert_eq!(t.answers.len(), 2, "two cosigners");
    let hex = hex_of(&t);
    let ours = answer(t.psbt.as_bytes()).expect("psbt");
    let last = answer(hex.as_bytes()).expect("the last cosigner's transaction");
    // The answer read from a transaction: the plan's unsigned transaction, its final fields set.
    assert_eq!(last.unsigned_tx, t.plan.txs[0].unsigned);
    assert!(last.inputs.iter().all(|i| i.final_script_witness.is_some() && i.partial_sigs.is_empty()));
    let alone = finalize(&t.plan, 0, &ours, std::slice::from_ref(&last)).expect("alone");
    assert_eq!(serialize_hex(&alone.tx), hex);
    assert_eq!(alone.signed.len(), 2);
    let first = answer(t.answers[0].as_bytes()).expect("the first cosigner's PSBT");
    let both = finalize(&t.plan, 0, &ours, &[first, last]).expect("both");
    assert_eq!(serialize_hex(&both.tx), hex);
    assert_eq!(both.signed.len(), 2, "each signature once, whatever the form it came in");
}

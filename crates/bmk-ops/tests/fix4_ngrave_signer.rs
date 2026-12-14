//! For 0.1.4, lot "ngrave": the NGRAVE ZERO among the kit's signers (`--signer ngrave-zero`). `bmk
//! psbt` writes it the PSBT in NGRAVE's `sign-request` (NBCR-2023-003), and `bmk finalize` reads its
//! `sign-response`, held to the plan as every answer is. Not tried on the device: no emulator of it
//! is published. Five families, on the migration vector `wpkh-at-rest` (its plan, its previous
//! transaction, the answer its signer gave and the transaction finalized).

use std::str::FromStr;

use bitcoin::consensus::encode::serialize_hex;
use bmk_ops::migrate::{answer, finalize, psbts, read_plan, PlanFile};
use bmk_psbt::{PsbtVersion, QrPreference, Signer, SignerSource};
use serde_json::Value;

struct Case {
    plan: PlanFile,
    prev_txs: String,
    psbt: String,
    answer: Vec<u8>,
    finalized: String,
}

fn case(id: &str) -> Case {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vectors")).expect("json");
    let c = v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect("case").clone();
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("json");
    let signed = c["answers"][0][0].as_str().expect("answer");
    Case {
        plan: read_plan(plan).expect("plan"),
        prev_txs: c["prev_txs"]
            .as_array()
            .expect("prev")
            .iter()
            .map(|t| t.as_str().expect("hex"))
            .collect::<Vec<_>>()
            .join("\n"),
        psbt: c["psbts"][0]["base64"].as_str().expect("psbt").to_string(),
        answer: bitcoin::psbt::Psbt::from_str(signed).expect("signed").serialize(),
        finalized: c["finalized"][0]["hex"].as_str().expect("hex").to_string(),
    }
}

/// A `sign-response` of `signature`, as NGRAVE's library writes it: `{1: 37(id), 2: signature, 3: origin}`,
/// in an animated UR of fragments of at most `max` bytes.
fn sign_response(signature: &[u8], max: usize) -> String {
    let mut cbor = vec![0xa3, 0x01, 0xd8, 0x25, 0x50];
    cbor.extend([0x3b; 16]);
    cbor.push(0x02);
    cbor.extend(if signature.len() < 0x100 {
        vec![0x58, signature.len() as u8]
    } else {
        [vec![0x59], (signature.len() as u16).to_be_bytes().to_vec()].concat()
    });
    cbor.extend(signature);
    cbor.extend([0x03, 0x6b]);
    cbor.extend(b"NGRAVE ZERO");
    let mut encoder = ur::Encoder::new(&cbor, max, "sign-response").expect("encoder");
    (0..encoder.fragment_count() + 1)
        .map(|_| encoder.next_part().expect("part").to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `sign-request` the parts carry, rebuilt by the `ur` crate, and its sign-data.
fn request_of(parts: &[String]) -> Vec<u8> {
    let mut d = ur::Decoder::default();
    for p in parts {
        d.receive(&p.to_ascii_lowercase()).expect("part");
    }
    d.message().expect("message").expect("complete")
}

#[test]
fn passing_bmk_psbt_writes_the_zero_its_psbt_in_a_sign_request_of_a_test_network() {
    assert_eq!(bmk_ops::migrate::signer("ngrave-zero").expect("named"), Signer::NgraveZero);
    let c = case("wpkh-at-rest");
    let written = psbts(&c.plan, Some(&c.prev_txs), Signer::NgraveZero).expect("written");
    let (kind, parts) = written[0].qr.clone().expect("a code");
    assert_eq!(kind, "ur");
    assert!(parts.iter().all(|p| p.starts_with("UR:SIGN-REQUEST/")), "{}", parts[0]);
    let cbor = request_of(&parts);
    assert_eq!(cbor, bmk_transport::sign_request_cbor(&written[0].bytes, 1), "regtest: SLIP-44 type 1");
    assert!(cbor.windows(written[0].bytes.len()).any(|w| w == written[0].bytes.as_slice()));
}

#[test]
fn breaking_a_sign_response_of_another_plan_or_without_a_psbt_is_refused() {
    let c = case("wpkh-at-rest");
    let e = answer(sign_response(&[0x00, 0x01, 0x02], 60).as_bytes()).expect_err("no answer");
    assert_eq!(e, bmk_transport::TransportError::NotAnAnswer.to_string());
    // The answer of another case, in NGRAVE's response: read, then refused by the plan.
    let other = case("wpkh-include-small");
    let theirs = answer(sign_response(&other.answer, 80).as_bytes()).expect("read");
    let ours = answer(c.psbt.as_bytes()).expect("ours");
    let f = finalize(&c.plan, 0, &ours, &[theirs]).expect_err("another plan's");
    assert!(f.message.starts_with("not finalized"), "{}", f.message);
}

#[test]
fn neutral_the_other_signers_keep_their_codes() {
    let c = case("wpkh-at-rest");
    for signer in Signer::ALL.into_iter().filter(|s| *s != Signer::NgraveZero) {
        let written = psbts(&c.plan, Some(&c.prev_txs), signer).expect("written");
        match signer.qr() {
            QrPreference::UrCryptoPsbt => {
                assert!(written[0].qr.as_ref().expect("ur").1[0].starts_with("UR:CRYPTO-PSBT/"), "{}", signer.name())
            }
            QrPreference::Bbqr => assert_eq!(written[0].qr.as_ref().expect("bbqr").0, "bbqr", "{}", signer.name()),
            QrPreference::FileOnly => assert!(written[0].qr.is_none(), "{}", signer.name()),
            QrPreference::UrSignRequest => panic!("{} writes a sign-request", signer.name()),
        }
    }
    // The PSBT itself is the one every signer gets.
    let zero = psbts(&c.plan, Some(&c.prev_txs), Signer::NgraveZero).expect("zero");
    let jade = psbts(&c.plan, Some(&c.prev_txs), Signer::Jade).expect("jade");
    assert_eq!(zero[0].bytes, jade[0].bytes);
}

#[test]
fn inverse_the_zeros_sign_response_is_finalized_into_the_vectors_transaction() {
    let c = case("wpkh-at-rest");
    for max in [60, 200, 2_000] {
        let theirs = answer(sign_response(&c.answer, max).as_bytes()).expect("read");
        let ours = answer(c.psbt.as_bytes()).expect("ours");
        let done = finalize(&c.plan, 0, &ours, &[theirs]).expect("finalized");
        assert_eq!(serialize_hex(&done.tx), c.finalized, "fragments of {max} bytes");
    }
}

#[test]
fn derived_the_zero_is_one_of_eleven_signers_read_from_ngraves_published_protocol() {
    assert_eq!(Signer::ALL.len(), 11);
    assert_eq!(Signer::NgraveZero.name(), "ngrave-zero");
    assert_eq!(Signer::from_name("ngrave-zero"), Some(Signer::NgraveZero));
    assert_eq!(Signer::NgraveZero.qr(), QrPreference::UrSignRequest);
    assert_eq!(Signer::NgraveZero.psbt_version(), PsbtVersion::V0);
    assert_eq!(Signer::NgraveZero.source(), SignerSource::Page);
    let after_krux = Signer::ALL.iter().position(|s| *s == Signer::Krux).expect("krux") + 1;
    assert_eq!(Signer::ALL[after_krux], Signer::NgraveZero);
    assert_eq!(Signer::ALL.last(), Some(&Signer::LockerVault));
    assert_eq!(Signer::ALL.iter().filter(|s| s.qr() == QrPreference::UrSignRequest).count(), 1);
    let usage = bmk_ops::migrate::signer("ngrave").expect_err("not a name").message;
    assert!(usage.contains("krux, ngrave-zero, sparrow"), "{usage}");
}

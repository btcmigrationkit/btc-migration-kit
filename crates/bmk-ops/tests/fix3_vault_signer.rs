//! The third audit's correction (0.1.3), Locker Vault among the signers: the kit prepares its PSBT
//! for it (`--signer locker-vault`), the PSBT carries what Locker Vault reads, and Locker Vault's
//! answer goes through `bmk finalize`.
//!
//! What Locker Vault reads and gives back, read in its code on 2026-12-14 (not published): a version 0
//! PSBT (its parser requires the global unsigned transaction) in a `ur:crypto-psbt` code only; the
//! accounts m/84'/0'/0' and m/86'/0'/0' of its phrase, on the main network (it reads every script as a
//! `bc` address); the first address of each signed by its address, any other address of their chains
//! 0 and 1 below index 1,000 only when exactly one derivation of the script's kind (BIP 174's for
//! P2WPKH, BIP 371's without leaf hash for P2TR) names its master fingerprint and derives the
//! script; every amount of a Taproot spend (witness_utxo); an output whose derivation it can verify
//! is its change, one that claims its fingerprint and does not derive is refused. It answers with the
//! whole PSBT, its signatures added, as `ur:crypto-psbt` parts of 200 bytes shown in a loop.
//!
//! tests/fix3_vault/answer.json is Locker Vault's answer to the PSBT the kit wrote for the case of
//! tests/fix3_vault/case.rs, made once by Locker Vault's own code (its camera's bound and decoder, its
//! review and its signer) for the public test phrase of BIP 84 and BIP 86. Should the kit's PSBT for
//! that case change, the derived test says so, and the answer must be made again by Locker Vault (the
//! correction's report gives the procedure).

#[path = "fix3_vault/case.rs"]
mod case;

use std::str::FromStr as _;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use bitcoin::hex::FromHex as _;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::ScriptBuf;
use bmk_ops::migrate::{answer, finalize, PlanFile};
use bmk_ops::scan::{run, ScanRequest};
use bmk_psbt::{PsbtVersion, QrPreference, Signer, SignerSource};
use serde_json::Value;

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fix3_vault/answer.json");
const VAULT_ACCOUNT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../bmk-inputs/tests/fix3_vault/");

fn fixture() -> Value {
    serde_json::from_str(&std::fs::read_to_string(FIXTURE).expect("fixture")).expect("json")
}

/// The parts of Locker Vault's answer, one per line, as a QR reader gives them.
fn vault_answer_text() -> String {
    let parts: Vec<String> = fixture()["frames"]
        .as_array()
        .expect("frames")
        .iter()
        .map(|f| f.as_str().expect("frame").to_string())
        .collect();
    parts.join("\n")
}

fn kit_psbt(plan: &PlanFile) -> Psbt {
    Psbt::deserialize(&case::written(plan, Signer::LockerVault).bytes).expect("the kit's PSBT")
}

fn fingerprint() -> Fingerprint {
    Fingerprint::from_str(case::FINGERPRINT).expect("fingerprint")
}

/// A path as Locker Vault writes its entries' paths: `m/84'/0'/0'/0/4`.
fn written(path: &DerivationPath) -> String {
    let steps: Vec<String> = path
        .as_ref()
        .iter()
        .map(|step| match step {
            ChildNumber::Hardened { index } => format!("{index}'"),
            ChildNumber::Normal { index } => index.to_string(),
        })
        .collect();
    format!("m/{}", steps.join("/"))
}

/// The chain and index a path names under the account of `purpose`, held to what Locker Vault
/// verifies: purpose'/0'/0'/chain/index, chain 0 or 1, index below 1,000.
fn step(path: &DerivationPath, purpose: u32) -> (u32, u32) {
    let hardened = |i| ChildNumber::from_hardened_idx(i).expect("hardened");
    let steps = path.as_ref();
    assert_eq!(steps.len(), 5, "{}", written(path));
    assert_eq!(&steps[..3], &[hardened(purpose), hardened(0), hardened(0)], "{}", written(path));
    let (ChildNumber::Normal { index: chain }, ChildNumber::Normal { index }) = (steps[3], steps[4]) else {
        panic!("{}", written(path))
    };
    assert!(chain <= 1 && index < 1_000, "{}", written(path));
    (chain, index)
}

// ---- PASSING --------------------------------------------------------------------------------------

#[test]
fn passing_locker_vault_is_a_signer_of_the_kit_that_reads_crypto_psbt_version_0() {
    assert_eq!(Signer::from_name("locker-vault"), Some(Signer::LockerVault));
    assert_eq!(Signer::LockerVault.name(), "locker-vault");
    assert_eq!(Signer::LockerVault.qr(), QrPreference::UrCryptoPsbt);
    assert_eq!(Signer::LockerVault.psbt_version(), PsbtVersion::V0);
    assert_eq!(Signer::LockerVault.source(), SignerSource::Source);
    assert_eq!(Signer::ALL.last(), Some(&Signer::LockerVault));
    assert_eq!(bmk_ops::migrate::signer("locker-vault").expect("named"), Signer::LockerVault);
}

#[test]
fn passing_the_kit_psbt_carries_every_field_locker_vault_reads_to_sign_each_input() {
    let plan = case::plan();
    let ours = kit_psbt(&plan);
    let secp = Secp256k1::verification_only();
    assert_eq!(ours.version, 0, "version 0");
    assert_eq!(ours.inputs.len(), 3);
    for (i, input) in ours.inputs.iter().enumerate() {
        let (outpoint, prevout, _) = &plan.txs[0].inputs[i];
        assert_eq!(input.witness_utxo.as_ref(), Some(prevout), "input {i}: its amount and script");
        let previous = input.non_witness_utxo.as_ref().expect("the previous transaction");
        assert_eq!(previous.compute_txid(), outpoint.txid, "input {i}: the previous transaction is the one spent");
        assert_eq!(input.sighash_type, None, "input {i}: SIGHASH_ALL, or SIGHASH_DEFAULT for Taproot");
        if prevout.script_pubkey.is_p2wpkh() {
            assert!(input.tap_key_origins.is_empty(), "input {i}");
            assert_eq!(input.bip32_derivation.len(), 1, "input {i}: one derivation of its kind");
            let (key, (fp, path)) = input.bip32_derivation.iter().next().expect("derivation");
            assert_eq!(*fp, fingerprint());
            let (chain, index) = step(path, 84);
            assert_eq!(
                ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(*key).wpubkey_hash()),
                prevout.script_pubkey
            );
            assert_eq!(key.serialize(), case::payment_key(chain, index), "input {i}");
        } else {
            assert!(prevout.script_pubkey.is_p2tr(), "input {i}");
            assert!(input.bip32_derivation.is_empty(), "input {i}");
            assert_eq!(input.tap_key_origins.len(), 1, "input {i}: one derivation of its kind");
            let (key, (leaves, (fp, path))) = input.tap_key_origins.iter().next().expect("derivation");
            assert!(leaves.is_empty(), "input {i}: its key path, no leaf");
            assert_eq!(*fp, fingerprint());
            step(path, 86);
            assert_eq!(input.tap_internal_key, Some(*key), "input {i}");
            assert_eq!(ScriptBuf::new_p2tr(&secp, *key, None), prevout.script_pubkey, "input {i}: BIP 86, no script");
        }
    }
    // The destination's derivations: Locker Vault verifies them and calls those outputs its change.
    for (o, output) in ours.outputs.iter().enumerate() {
        assert_eq!(output.bip32_derivation.len(), 1, "output {o}");
        let (_, (fp, path)) = output.bip32_derivation.iter().next().expect("derivation");
        assert_eq!(*fp, fingerprint());
        assert_eq!(step(path, 84), (0, plan.txs[0].output_indexes[o]), "output {o}");
    }
}

#[test]
fn passing_the_parts_shown_to_locker_vault_carry_the_psbt_and_its_answer_finalizes_against_the_plan() {
    let plan = case::plan();
    let written = case::written(&plan, Signer::LockerVault);
    let (kind, parts) = written.qr.as_ref().expect("a code");
    assert_eq!(*kind, "ur");
    assert!(parts.iter().all(|p| p.starts_with("UR:CRYPTO-PSBT/")), "{parts:?}");
    let mut decoder = bmk_transport::UrDecoder::new();
    for part in parts {
        decoder.receive(part).expect("part");
    }
    assert_eq!(decoder.message().expect("message"), Some(written.bytes.clone()));
    let theirs = answer(vault_answer_text().as_bytes()).expect("Locker Vault's answer reads");
    let ours = Psbt::deserialize(&written.bytes).expect("psbt");
    let done = finalize(&plan, 0, &ours, &[theirs]).unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(done.tx.compute_txid().to_string(), fixture()["txid"].as_str().expect("txid"));
    assert_eq!(done.signed.len(), 3, "a signature for each input");
}

// ---- BREAKING -------------------------------------------------------------------------------------

#[test]
fn breaking_an_answer_with_a_part_missing_a_signature_changed_or_for_another_plan_is_refused() {
    let plan = case::plan();
    let ours = kit_psbt(&plan);
    let text = vault_answer_text();
    let lines: Vec<&str> = text.lines().collect();
    let e = answer(lines[..lines.len() - 1].join("\n").as_bytes()).expect_err("a part missing");
    assert!(e.contains("incomplete"), "{e}");
    // A Taproot signature changed by one bit.
    let mut changed = answer(text.as_bytes()).expect("answer");
    let input = changed.inputs.iter_mut().find(|i| i.tap_key_sig.is_some()).expect("a Taproot input");
    let signature = input.tap_key_sig.expect("signature");
    let mut bytes = signature.signature.serialize();
    bytes[10] ^= 0x01;
    input.tap_key_sig = Some(bitcoin::taproot::Signature {
        signature: bitcoin::secp256k1::schnorr::Signature::from_slice(&bytes).expect("64 bytes"),
        sighash_type: signature.sighash_type,
    });
    let f = finalize(&plan, 0, &ours, &[changed]).expect_err("a changed signature finalizes nothing");
    assert!(f.message.starts_with("not finalized"), "{}", f.message);
    // The same answer held to the plan made at another fee rate: another transaction.
    let other = case::plan_at(case::FEE_RATE_SAT_KWU * 2);
    let theirs = answer(text.as_bytes()).expect("answer");
    let f = finalize(&other, 0, &kit_psbt(&other), &[theirs]).expect_err("signed for another plan");
    assert!(f.message.starts_with("not finalized"), "{}", f.message);
}

// ---- NEUTRAL --------------------------------------------------------------------------------------

#[test]
fn neutral_the_other_signers_are_as_they_were_and_locker_vault_gets_what_jade_gets() {
    let names: Vec<&str> = Signer::ALL.iter().map(|s| s.name()).collect();
    assert_eq!(
        names,
        [
            "coldcard-q",
            "coldcard-mk4",
            "keystone-3-pro",
            "passport",
            "jade",
            "seedsigner",
            "krux",
            "ngrave-zero",
            "sparrow",
            "bitcoin-core",
            "locker-vault"
        ]
    );
    let plan = case::plan();
    let jade = case::written(&plan, Signer::Jade);
    let vault = case::written(&plan, Signer::LockerVault);
    assert_eq!(vault.bytes, jade.bytes, "the same PSBT");
    assert_eq!(vault.qr, jade.qr, "the same UR parts");
}

// ---- INVERSE --------------------------------------------------------------------------------------

#[test]
fn inverse_locker_vaults_answer_is_the_kit_psbt_with_its_signatures_added() {
    let plan = case::plan();
    let ours = kit_psbt(&plan);
    let theirs = answer(vault_answer_text().as_bytes()).expect("answer");
    assert_eq!(theirs.unsigned_tx, ours.unsigned_tx);
    for (i, (a, b)) in theirs.inputs.iter().zip(&ours.inputs).enumerate() {
        assert_eq!(
            (&a.witness_utxo, &a.non_witness_utxo, &a.bip32_derivation, &a.tap_key_origins, &a.tap_internal_key),
            (&b.witness_utxo, &b.non_witness_utxo, &b.bip32_derivation, &b.tap_key_origins, &b.tap_internal_key),
            "input {i}: every field kept"
        );
        if b.tap_internal_key.is_some() {
            let signature = a.tap_key_sig.expect("a Taproot key-path signature");
            assert_eq!(signature.sighash_type, bitcoin::TapSighashType::Default, "input {i}: 64 bytes");
            assert!(a.partial_sigs.is_empty(), "input {i}");
        } else {
            let key = b.bip32_derivation.keys().next().expect("key");
            assert_eq!(a.partial_sigs.keys().map(|k| k.inner).collect::<Vec<_>>(), [*key], "input {i}: its own key");
            assert_eq!(a.partial_sigs.values().next().expect("signature").sighash_type, bitcoin::EcdsaSighashType::All);
        }
    }
    for (a, b) in theirs.outputs.iter().zip(&ours.outputs) {
        assert_eq!(a.bip32_derivation, b.bip32_derivation);
    }
}

#[test]
fn inverse_the_account_code_locker_vault_shows_scans_as_its_descriptors_do() {
    let facts = case::facts();
    let report = |descriptors: Vec<String>, files: Vec<String>| {
        let value = run(&ScanRequest {
            network: "bitcoin".to_string(),
            descriptors,
            descriptor_files: files,
            gap_limit: 20,
            facts: facts.as_bytes().to_vec(),
            ..Default::default()
        })
        .unwrap_or_else(|f| panic!("scan: {f}"))
        .to_value();
        // Each output with its level and evidence; which input named its script (`source`) is set aside:
        // four descriptors of one chain each, or two of both chains, name the same scripts.
        let mut outputs = value["outputs"].clone();
        for output in outputs.as_array_mut().expect("outputs") {
            output.as_object_mut().expect("output").remove("source");
        }
        (outputs, value["summary"].clone())
    };
    let by_descriptors = report(case::descriptors(), Vec::new());
    assert_eq!(by_descriptors.0.as_array().expect("outputs").len(), 3);
    // The parts Locker Vault's screen draws, and the same account encoded by the `ur` crate: in one
    // part, and in parts of 60 bytes followed by three mixed parts of its fountain code.
    let vault_parts = std::fs::read_to_string(format!("{VAULT_ACCOUNT}vault-account.ur.txt")).expect("parts");
    let account: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{VAULT_ACCOUNT}vault-account.json")).expect("account"))
            .expect("json");
    let cbor = Vec::<u8>::from_hex(account["cbor"].as_str().expect("cbor")).expect("hex");
    let one = ur::encode(&cbor, &ur::Type::Custom("crypto-account"));
    let mut encoder = ur::Encoder::new(&cbor, 60, "crypto-account").expect("encoder");
    let fountain: Vec<String> = (0..encoder.fragment_count() + 3).map(|_| encoder.next_part().expect("part")).collect();
    for text in [vault_parts, one, fountain.join("\n")] {
        assert_eq!(report(Vec::new(), vec![text]), by_descriptors);
    }
}

// ---- DERIVED --------------------------------------------------------------------------------------

#[test]
fn derived_the_psbt_locker_vault_signed_is_the_one_the_kit_writes_today() {
    let plan = case::plan();
    let ours = kit_psbt(&plan);
    assert_eq!(
        ours.to_string(),
        fixture()["kit_psbt"].as_str().expect("psbt"),
        "the kit's PSBT for Locker Vault changed: Locker Vault must sign it again (see the correction's report)"
    );
}

#[test]
fn derived_what_locker_vault_recognised_is_what_the_kit_wrote_and_the_transaction_holds_the_plan() {
    let plan = case::plan();
    let ours = kit_psbt(&plan);
    let fixture = fixture();
    let listed = |name: &str| -> Vec<String> {
        fixture[name].as_array().expect("paths").iter().map(|p| p.as_str().expect("path").to_string()).collect()
    };
    // The paths Locker Vault signed with and called its change, in the order of the transaction.
    let inputs: Vec<String> = ours
        .inputs
        .iter()
        .map(|i| match i.tap_key_origins.values().next() {
            Some((_, (_, path))) => written(path),
            None => written(&i.bip32_derivation.values().next().expect("derivation").1),
        })
        .collect();
    let mut signed = listed("vault_signed_paths");
    let mut expected = inputs.clone();
    signed.sort();
    expected.sort();
    assert_eq!(signed, expected, "every input, by the path the kit wrote");
    let outputs: Vec<String> =
        ours.outputs.iter().map(|o| written(&o.bip32_derivation.values().next().expect("derivation").1)).collect();
    assert_eq!(listed("vault_change_paths"), outputs, "every output its change");
    // The transaction: the plan's, its lock time the facts' tip, replaceable, one witness per input.
    let done = finalize(&plan, 0, &ours, &[answer(vault_answer_text().as_bytes()).expect("answer")])
        .unwrap_or_else(|f| panic!("{f}"));
    assert_eq!(u64::from(done.tx.lock_time.to_consensus_u32()), case::TIP);
    assert!(done.tx.input.iter().all(|i| i.sequence.is_rbf()));
    assert_eq!(done.tx.output, plan.txs[0].unsigned.output);
    let widths: Vec<Vec<usize>> = done.tx.input.iter().map(|i| i.witness.iter().map(<[u8]>::len).collect()).collect();
    for (i, width) in widths.iter().enumerate() {
        if ours.inputs[i].tap_internal_key.is_some() {
            assert_eq!(width, &[64], "input {i}: a key-path signature, SIGHASH_DEFAULT");
        } else {
            assert_eq!(width.len(), 2, "input {i}: a signature and its key");
            assert_eq!(width[1], 33, "input {i}");
        }
    }
    assert_eq!(fixture["fee_sats"].as_u64(), Some(plan.txs[0].fee.to_sat()));
}

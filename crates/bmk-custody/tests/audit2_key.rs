//! Security audit of 2026-12-13 (second): an approver's secret key in the memory of `bmk-custody`.
//! Five test classes.
//!
//! On 0.1.1 the command read the key file into a `String`, decoded it into an array and kept the key
//! as a `SecretKey`, a plain array with no destructor; each signature made a key pair, another copy.
//! None of them was overwritten: the key stayed in the memory the process left. Was RED on 0.1.1
//! (bmk-custody), fixed: [`ApproverKey`] wipes the key when dropped, the key pairs are wiped after
//! each signature, and the file's bytes are read into a buffer wiped on drop.
//!
//! Whether freed memory still holds a key cannot be read from safe Rust (the workspace forbids
//! unsafe code): the tests hold what can be observed, the erasure itself, the types that carry it,
//! and the sources that must go through them.

use std::process::Command;

use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::key::ApproverKey;
use bmk_custody::log::checkpoint_event;

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn hex_of(i: u8) -> String {
    [i; 32].to_lower_hex_string()
}

fn xonly(sk: &SecretKey) -> bitcoin::secp256k1::XOnlyPublicKey {
    Keypair::from_secret_key(&Secp256k1::new(), sk).x_only_public_key().0
}

#[test]
fn passing_an_approver_key_read_from_its_file_signs_what_the_secret_key_signed() {
    let key = ApproverKey::from_hex(format!("  {}\r\n", hex_of(11)).as_bytes()).expect("a key");
    assert_eq!(key.public_key(), xonly(&secret(11)));
    for subject in [Subject::Policy([3; 32]), Subject::Plan([4; 32])] {
        assert_eq!(key.approve(subject), Approval::sign(subject, &secret(11)));
        assert!(key.approve(subject).holds());
    }
    assert_eq!(key.checkpoint(&[5; 32]), checkpoint_event(&[5; 32], &secret(11)));
    // Upper case hex reads too.
    let upper = ApproverKey::from_hex(hex_of(0xab).to_uppercase().as_bytes()).expect("a key");
    assert_eq!(upper.public_key(), xonly(&secret(0xab)));
}

#[test]
fn breaking_a_text_that_is_not_one_key_is_refused_and_never_repeated() {
    let order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::NetworkKind::Test, &[7; 32]).expect("master").to_string();
    for text in [
        hex_of(11)[..63].to_string(),
        format!("{}0", hex_of(11)),
        format!("{}zz", &hex_of(11)[..62]),
        "0".repeat(64),
        order.to_string(),
        phrase.to_string(),
        xprv.clone(),
        format!("{} {}", &hex_of(11)[..32], &hex_of(11)[32..]),
    ] {
        let e = ApproverKey::from_hex(text.as_bytes()).expect_err(&text);
        assert!(e == "not 32 bytes of hex" || e == "not a valid secret key", "{e}");
        assert!(!e.contains(&text[..16]), "the refusal repeats the text: {e}");
    }
}

#[test]
fn derived_an_erased_key_is_no_longer_the_approver_s() {
    let mut key = ApproverKey::from_hex(hex_of(11).as_bytes()).expect("a key");
    assert_eq!(key.public_key(), xonly(&secret(11)));
    key.erase();
    // What the secp256k1 library writes over an erased key: 32 bytes of 1.
    assert_eq!(key.public_key(), xonly(&secret(1)));
    assert_ne!(key.public_key(), xonly(&secret(11)));
    // The key carries a destructor that erases it; a bare SecretKey has none.
    assert!(std::mem::needs_drop::<ApproverKey>());
    assert!(!std::mem::needs_drop::<SecretKey>());
    assert_eq!(format!("{key:?}"), "ApproverKey(..)");
}

/// The sources that hold an approver's key go through the wiped types. RED on 0.1.1: the command
/// read the file into a `String` and kept a `SecretKey`, and no key pair was erased.
#[test]
fn breaking_the_command_and_the_signatures_keep_no_copy_of_the_key_unwiped() {
    let command = include_str!("../src/bin/bmk-custody.rs");
    assert!(!command.contains("SecretKey"), "the command holds a bare SecretKey");
    assert!(command.contains("fn secret_key(path: &str) -> Result<ApproverKey, Failure>"));
    assert!(command.contains("Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1))"));
    assert!(!command.contains("text(path, \"secret key file\")"), "the key file is read as a String");
    for (file, source) in
        [("approval.rs", include_str!("../src/approval.rs")), ("log.rs", include_str!("../src/log.rs"))]
    {
        let made = source.matches("Keypair::from_secret_key(").count();
        let erased = source.matches("keypair.non_secure_erase()").count();
        assert!(made > 0 && made == erased, "{file}: {made} key pairs made, {erased} erased");
    }
}

fn run(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-custody")).args(args).output().expect("run");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).to_string(),
        String::from_utf8_lossy(&o.stderr).to_string(),
    )
}

fn key_file(dir: &std::path::Path, name: &str, text: &str, mode: u32) -> String {
    let p = dir.join(name);
    std::fs::write(&p, text).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }
    #[cfg(not(unix))]
    let _ = mode;
    p.display().to_string()
}

fn temp(name: &str) -> std::path::PathBuf {
    let d =
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("audit2-key-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

#[test]
fn neutral_the_command_prints_the_same_key_and_the_same_approval_as_before() {
    let d = temp("neutral");
    let file = key_file(&d, "key", &format!("{}\n", hex_of(11)), 0o600);
    let (code, out, err) = run(&["pubkey", "--secret-key-file", &file]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), xonly(&secret(11)).serialize().to_lower_hex_string());
    let plan_path = d.join("plan.json");
    let vectors = include_str!("../../../vectors/migration/migration-vectors-1.json");
    let v: serde_json::Value = serde_json::from_str(vectors).expect("vectors");
    let case = v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
    let text = case["plan"]["text"].as_str().expect("plan");
    std::fs::write(&plan_path, text).expect("write");
    let plan_value: serde_json::Value = serde_json::from_str(text).expect("plan");
    let d32 = bmk_custody::engine::plan_digest(&plan_value).expect("digest");
    let (code, out, err) = run(&["approve", "--plan", &plan_path.display().to_string(), "--secret-key-file", &file]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.trim(), Approval::sign(Subject::Plan(d32), &secret(11)).to_line(), "byte for byte");
}

#[test]
fn inverse_a_key_file_open_to_others_or_too_large_to_be_a_key_is_refused_unread() {
    let d = temp("inverse");
    #[cfg(unix)]
    {
        let open = key_file(&d, "open", &hex_of(11), 0o644);
        let (code, out, err) = run(&["pubkey", "--secret-key-file", &open]);
        assert_eq!(code, 3);
        assert!(out.is_empty() && err.contains("chmod 600"), "{err}");
    }
    // A wallet file given by mistake: larger than any key file, refused without being read whole,
    // nothing of it repeated.
    let large = format!("{}\n{}", hex_of(11), "wallet data ".repeat(200));
    let big = key_file(&d, "big", &large, 0o600);
    let (code, out, err) = run(&["pubkey", "--secret-key-file", &big]);
    assert_eq!(code, 3, "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains("larger than 1024 bytes") && !err.contains("wallet data") && !err.contains(&hex_of(11)),
        "{err}"
    );
}

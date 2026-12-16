//! Security audit of 2026-12-13 (second): the publisher's key of a filter manifest
//! (`bmk-facts filter-manifest --secret-key-file`), the other secret key the kit reads. Found while
//! fixing the approver's key: the same pattern, the file read into a `String`, the key kept as a bare
//! `SecretKey`, the key pair of each signature left as it was. Was RED on 0.1.1 (bmk-sources), fixed.
//! Freed memory cannot be read from safe Rust: the tests hold the sources and what can be observed.

use std::path::PathBuf;

use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_sources::manifest;

fn key_file(name: &str, text: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("audit2-manifest-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    let p = d.join("key");
    std::fs::write(&p, text).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    p
}

#[test]
fn passing_the_key_read_from_its_file_signs_as_before() {
    let p = key_file("passing", &format!("{}\n", [3u8; 32].to_lower_hex_string()));
    let read = manifest::read_secret_key(&p).expect("a key");
    let sk = SecretKey::from_slice(&[3; 32]).expect("key");
    assert_eq!(manifest::sign(b"manifest", &read), manifest::sign(b"manifest", &sk));
    assert_eq!(manifest::public_key(&read), Keypair::from_secret_key(&Secp256k1::new(), &sk).x_only_public_key().0);
    let signature = manifest::sign(b"manifest", &read);
    assert!(manifest::verify(b"manifest", &signature, &manifest::public_key(&sk)).is_ok());
}

/// RED on 0.1.1: `read_secret_key` read the file with `read_to_string`, `sign` and `public_key` left
/// their key pairs, and `bmk-facts` kept the key, unerased, from its first step to its exit.
#[test]
fn breaking_the_publisher_s_key_and_its_copies_are_wiped_once_used() {
    let source = include_str!("../src/manifest.rs");
    let reader =
        source.split("pub fn read_secret_key(").nth(1).expect("read_secret_key").split("\n}\n").next().expect("body");
    assert!(!reader.contains("read_to_string"), "the key file is read into a String");
    assert!(reader.contains("zeroize::Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE + 1))"));
    let made = source.matches("Keypair::from_secret_key(").count();
    let erased = source.matches("keypair.non_secure_erase()").count();
    assert!(made > 0 && made == erased, "{made} key pairs made, {erased} erased");
    let command = include_str!("../src/bin/bmk-facts.rs");
    let at = command.find("manifest::read_secret_key(").expect("the key is read");
    let signed = command[at..].find("manifest::sign(").expect("then it signs") + at;
    let wiped = command[signed..].find("secret.non_secure_erase()").expect("then the key is wiped") + signed;
    assert!(command[..at].contains("document.to_bytes()"), "the key is read once the manifest is made");
    assert!(!command[wiped..].contains("&secret"), "the key is used after it is wiped");
}

#[test]
fn inverse_a_file_too_large_to_be_a_key_is_refused_unrepeated() {
    let p = key_file("large", &format!("{}\n{}", [3u8; 32].to_lower_hex_string(), "wallet data ".repeat(200)));
    let e = manifest::read_secret_key(&p).expect_err("too large");
    assert!(
        e.contains("larger than 1024 bytes")
            && !e.contains("wallet data")
            && !e.contains(&[3u8; 32].to_lower_hex_string()),
        "{e}"
    );
}

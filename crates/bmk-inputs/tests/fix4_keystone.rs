//! Correction for 0.1.4, lot "keystone": the export a Keystone 3 Pro shows for Sparrow ("Connect
//! Software Wallet", firmware v4.0.2 BTC-only, its simulator on Bitcoin's main network, 14/12/2026),
//! read as the account it carries. Two holes the simulator showed: the children path of each key
//! carries its depth (`3: 0`, a field BCR-2020-007 has), and after its three pure parts the device
//! shows only mixed parts of the fountain code, from which a reader must rebuild the message
//! (BCR-2020-005). Five families, on the real parts.
//!
//! Data: `fix4_keystone/export-sparrow.ur.txt`, the 94 parts read off the simulator's screen (pure
//! parts 1 to 3, then mixed parts 4 to 94; public keys only), and `fix4_keystone/descriptors.txt`,
//! the four descriptors of the account, decoded outside the kit.

use bitcoin::Network;
use bmk_inputs::descriptors::parse_descriptor_file_noting;
use bmk_inputs::ur_account::{crypto_account_descriptors, is_crypto_account};

const PARTS: &str = include_str!("fix4_keystone/export-sparrow.ur.txt");
const DESCRIPTORS: &str = include_str!("fix4_keystone/descriptors.txt");
const FINGERPRINT: &str = "225f6be8";

/// The 256 bytewords in their minimal form (BCR-2020-012), the word of byte 0x00 first.
const MINIMAL: &[u8; 512] = b"aeadaoaxaaahamatayasbkbdbnbtbabsbebybgbwbbbzcmchcscfcycwcecackctcxclcpcndkdadsdidedtdrdndwdpdmdldyeheyeoeeecenemetesftfrfnfsfmfhfzfpfwfxfyfefgflfdgagegrgsgtglgwgdgygmgughgohfhghdhkhthphhhlhyhehnhsidiaieihiyioisinimjejzjnjtjljojsjpjkjykpkoktkskkknkgkekikblblalylflslrlplnltloldlelulklgmnmymhmemomumwmdmtmsmknlnyndnsntnnnenboyoeotoxonolospdptpkpypspmplpepfpaprqdqzrerprlrorhrdrkrfryrnrsrtsesasrssskswstspsosgsbsfsntotktitttdtetytltbtstptatnuyuoutueurvtvyvovlvevwvavdvswlwdwmwpwewywswtwnwzwfwkykynylyaytzszoztzczezm";

/// The children path each key of the export carries: `304({1: [0, false, [], false], 3: 0})`.
const CHILDREN_WITH_DEPTH: &[u8] = &[0xd9, 0x01, 0x30, 0xa2, 0x01, 0x84, 0x00, 0xf4, 0x80, 0xf4, 0x03, 0x00];

fn parts() -> Vec<&'static str> {
    PARTS.lines().map(str::trim).filter(|l| !l.is_empty()).collect()
}

fn expected() -> Vec<String> {
    DESCRIPTORS.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// A part's number, as its header writes it (`UR:CRYPTO-ACCOUNT/7-3/...` is 7).
fn number(part: &str) -> usize {
    part.split('/').nth(1).and_then(|n| n.split('-').next()).and_then(|n| n.parse().ok()).expect("a numbered part")
}

/// The parts numbered within `range`, in the order the screen showed them.
fn numbered(range: std::ops::RangeInclusive<usize>) -> Vec<&'static str> {
    parts().into_iter().filter(|p| range.contains(&number(p))).collect()
}

fn read(parts: &[&str]) -> Result<Vec<String>, String> {
    crypto_account_descriptors(&parts.join("\n"), Network::Bitcoin, "pasted text").map_err(|e| e.to_string())
}

/// Whether `said` repeats twelve characters in a row of any of `parts`.
fn repeats_a_part(said: &str, parts: &[&str]) -> bool {
    let said = said.to_ascii_lowercase();
    parts.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        let body = p.rsplit('/').next().unwrap_or_default();
        (0..body.len().saturating_sub(12)).step_by(6).any(|i| said.contains(&body[i..i + 12]))
    })
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Minimal bytewords of `payload` and its CRC-32.
fn words(payload: &[u8]) -> String {
    let mut bytes = payload.to_vec();
    bytes.extend(crc32(payload).to_be_bytes());
    bytes
        .iter()
        .map(|&b| std::str::from_utf8(&MINIMAL[2 * usize::from(b)..2 * usize::from(b) + 2]).expect("ascii"))
        .collect()
}

/// The payload of a part's minimal bytewords, its CRC-32 checked and taken off.
fn unwords(part: &str) -> Vec<u8> {
    let body = part.rsplit('/').next().expect("body").to_ascii_lowercase();
    let mut bytes: Vec<u8> = body
        .as_bytes()
        .chunks_exact(2)
        .map(|w| MINIMAL.chunks_exact(2).position(|m| m == w).expect("a byteword") as u8)
        .collect();
    let sum = bytes.split_off(bytes.len() - 4);
    assert_eq!(crc32(&bytes).to_be_bytes().to_vec(), sum, "the part's checksum");
    bytes
}

/// An unsigned integer or a byte string's length, read from a CBOR head of major type `major`.
fn head(b: &mut &[u8], major: u8) -> usize {
    let first = b[0];
    assert_eq!(first >> 5, major);
    let (value, used) = match first & 0x1f {
        n @ 0..=23 => (usize::from(n), 1),
        24 => (usize::from(b[1]), 2),
        25 => (usize::from(u16::from_be_bytes([b[1], b[2]])), 3),
        26 => (u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize, 5),
        other => panic!("head {other}"),
    };
    *b = &b[used..];
    value
}

/// The account's message, from the three pure parts: their fragments in order, cut to its length.
fn message() -> Vec<u8> {
    let mut fragments = vec![Vec::new(); 3];
    let mut length = 0;
    for part in numbered(1..=3) {
        let payload = unwords(part);
        let mut b = &payload[1..];
        let n = head(&mut b, 0);
        assert_eq!(head(&mut b, 0), 3);
        length = head(&mut b, 0);
        let _checksum = head(&mut b, 0);
        let data_len = head(&mut b, 2);
        fragments[n - 1] = b[..data_len].to_vec();
    }
    let mut message = fragments.concat();
    message.truncate(length);
    message
}

/// The account in one part, its message changed by `change`.
fn single_with(change: impl Fn(Vec<u8>) -> Vec<u8>) -> String {
    format!("ur:crypto-account/{}", words(&change(message())))
}

/// `bytes` with every `from` replaced by `to`.
fn replaced(bytes: Vec<u8>, from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut found = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
            found += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    assert_eq!(found, 4, "the children path of each of the four keys");
    out
}

// ---- PASSING --------------------------------------------------------------------------------------

#[test]
fn passing_the_keystone_export_reads_as_its_four_descriptors_with_or_without_its_pure_parts() {
    let all = parts();
    assert_eq!(all.len(), 94);
    assert!(is_crypto_account(PARTS));
    assert_eq!(read(&all), Ok(expected()), "the 94 parts");
    // As a QR reader catches the code once the pure parts went by: part 3 and the mixed parts.
    assert_eq!(read(&numbered(3..=94)), Ok(expected()), "without parts 1 and 2");
    // The mixed parts only.
    assert_eq!(read(&numbered(4..=94)), Ok(expected()), "mixed parts only");
    // Through the door of a descriptor file: the four descriptors, each with its origin.
    let file = parse_descriptor_file_noting(&numbered(4..=94).join("\n"), Network::Bitcoin, "descriptor file 1")
        .expect("read as a descriptor file");
    assert_eq!(file.descriptors.len(), 4);
    for d in &file.descriptors {
        assert_eq!(d.fingerprints, [FINGERPRINT.to_string()]);
    }
}

// ---- BREAKING -------------------------------------------------------------------------------------

#[test]
fn breaking_parts_that_cannot_rebuild_the_message_are_refused_with_what_to_give_and_never_repeated() {
    // Two parts carry at most two of the three fragments: never the message.
    let window = numbered(3..=12);
    for (i, a) in window.iter().enumerate() {
        for b in &window[i + 1..] {
            let e = read(&[a, b]).expect_err("two parts of three fragments");
            assert!(
                e.contains("of the code's 3 fragments, not the whole message: let the animated code run and give more of its parts")
                    || e.contains("part 1, 2 of 3 missing"),
                "{e}"
            );
            assert!(!repeats_a_part(&e, &[a, b]), "{e}");
        }
    }
    // One mixed part alone.
    let e = read(&numbered(40..=40)).expect_err("one part");
    assert!(e.starts_with("pasted text: the parts given rebuild "), "{e}");
    // The pure part 3 alone: the parts missing are named, as before.
    let e = read(&numbered(3..=3)).expect_err("one pure part");
    assert_eq!(e, "pasted text: part 1, 2 of 3 missing: give every part the code shows, one per line");
}

#[test]
fn breaking_a_children_path_other_than_the_norms_is_still_refused_and_the_bounds_hold_for_mixed_parts() {
    let other_children = "its key names other children than the receive chain (0/*): give the wallet's descriptor";
    // A depth that is no uint8 (256, then a text), a source fingerprint, another chain than 0/*.
    for to in [
        vec![0xd9, 0x01, 0x30, 0xa2, 0x01, 0x84, 0x00, 0xf4, 0x80, 0xf4, 0x03, 0x19, 0x01, 0x00],
        vec![0xd9, 0x01, 0x30, 0xa2, 0x01, 0x84, 0x00, 0xf4, 0x80, 0xf4, 0x03, 0x61, 0x30],
        vec![0xd9, 0x01, 0x30, 0xa2, 0x01, 0x84, 0x00, 0xf4, 0x80, 0xf4, 0x02, 0x1a, 0x22, 0x5f, 0x6b, 0xe8],
        vec![0xd9, 0x01, 0x30, 0xa2, 0x01, 0x84, 0x01, 0xf4, 0x80, 0xf4, 0x03, 0x00],
    ] {
        let code = single_with(|m| replaced(m, CHILDREN_WITH_DEPTH, &to));
        let e = crypto_account_descriptors(&code, Network::Bitcoin, "pasted text").expect_err("refused");
        assert!(e.to_string().ends_with(other_children), "{e}");
    }
    // A mixed part that announces more than 1,000 fragments is refused before anything of it is kept.
    let message = message();
    let mut payload = vec![0x85, 0x18, 0x63, 0x19, 0x03, 0xe9];
    payload.extend([0x19, 0x02, 0x14, 0x1a]);
    payload.extend(crc32(&message).to_be_bytes());
    payload.extend([0x41, 0x00]);
    let lying = format!("ur:crypto-account/99-1001/{}", words(&payload));
    let mut given = numbered(4..=94);
    given.push(&lying);
    let e = read(&given).expect_err("refused");
    assert!(e.contains("a code that announces more than 1,000 parts"), "{e}");
}

// ---- NEUTRAL --------------------------------------------------------------------------------------

#[test]
fn neutral_the_pure_parts_order_duplicates_and_the_depth_change_nothing() {
    let all = parts();
    assert_eq!(read(&numbered(1..=3)), Ok(expected()), "the pure parts alone, as before");
    let mut reversed = all.clone();
    reversed.reverse();
    assert_eq!(read(&reversed), Ok(expected()), "in reverse order");
    let mut twice = numbered(4..=94);
    twice.extend(numbered(4..=94));
    assert_eq!(read(&twice), Ok(expected()), "every mixed part twice");
    // The same account in one part, with the depth of the children path and without it (the form
    // Locker Vault writes): the same four descriptors.
    let with_depth = single_with(|m| m);
    let without_depth = single_with(|m| {
        replaced(m, CHILDREN_WITH_DEPTH, &[0xd9, 0x01, 0x30, 0xa1, 0x01, 0x84, 0x00, 0xf4, 0x80, 0xf4])
    });
    for code in [with_depth, without_depth] {
        assert_eq!(crypto_account_descriptors(&code, Network::Bitcoin, "pasted text").expect("read"), expected());
    }
}

// ---- INVERSE --------------------------------------------------------------------------------------

#[test]
fn inverse_the_code_and_the_descriptors_decoded_beside_it_are_the_same_wallet_through_the_files_door() {
    let from_code = parse_descriptor_file_noting(&numbered(3..=94).join("\n"), Network::Bitcoin, "descriptor file 1")
        .expect("code");
    let from_text = parse_descriptor_file_noting(DESCRIPTORS, Network::Bitcoin, "descriptor file 1").expect("text");
    assert_eq!(from_code.descriptors, from_text.descriptors);
    // Any depth the norm allows (a uint8) reads the same.
    for depth in [vec![0x03], vec![0x18, 0xff]] {
        let mut to = vec![0xd9, 0x01, 0x30, 0xa2, 0x01, 0x84, 0x00, 0xf4, 0x80, 0xf4, 0x03];
        to.extend(depth);
        let code = single_with(|m| replaced(m, CHILDREN_WITH_DEPTH, &to));
        assert_eq!(crypto_account_descriptors(&code, Network::Bitcoin, "pasted text").expect("read"), expected());
    }
    // On a test network, the account is named as one of the main network's.
    let e = crypto_account_descriptors(&numbered(4..=94).join("\n"), Network::Testnet4, "pasted text")
        .expect_err("another network");
    assert!(e.to_string().contains("choose Bitcoin"), "{e}");
}

// ---- DERIVED --------------------------------------------------------------------------------------

#[test]
fn derived_a_camera_that_starts_anywhere_reads_the_account_or_asks_for_more_never_another_account() {
    let mixed = numbered(4..=94);
    let mut rebuilt = 0;
    for start in 0..mixed.len() {
        let mut before = false;
        for end in start + 1..=mixed.len().min(start + 24) {
            match read(&mixed[start..end]) {
                Ok(descriptors) => {
                    assert_eq!(descriptors, expected(), "parts {start}..{end}");
                    before = true;
                    rebuilt += 1;
                }
                Err(e) => {
                    // Once a window rebuilds the message, a longer one does too.
                    assert!(!before, "parts {start}..{end} after a shorter window rebuilt: {e}");
                    assert!(
                        e.contains("the parts given rebuild ") || e.contains("missing"),
                        "parts {start}..{end}: {e}"
                    );
                    assert!(!repeats_a_part(&e, &mixed[start..end]), "{e}");
                }
            }
        }
    }
    assert!(rebuilt > 0, "some window of at most 24 mixed parts rebuilds the account");
    // The reading is deterministic: the same parts, the same answer.
    assert_eq!(read(&mixed), read(&mixed));
}

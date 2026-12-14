//! Correction for 0.1.4, lot "keystone": the reader of `ur:crypto-account` codes (bmk-inputs,
//! `ur_account`) rebuilds a code from mixed parts of its fountain code as the `ur` crate does
//! (BCR-2020-005), checked against that crate's encoder and decoder (a dev-dependency here) on the
//! account a Keystone 3 Pro's simulator exported for Sparrow on 14/12/2026. Five families.
//!
//! Data: `crates/bmk-inputs/tests/fix4_keystone/`, the 94 parts read off the simulator's screen and
//! the account's four descriptors.

use bitcoin::Network;
use bmk_inputs::ur_account::crypto_account_descriptors;

const PARTS: &str = include_str!("../../bmk-inputs/tests/fix4_keystone/export-sparrow.ur.txt");
const DESCRIPTORS: &str = include_str!("../../bmk-inputs/tests/fix4_keystone/descriptors.txt");

fn parts() -> Vec<String> {
    PARTS.lines().map(|l| l.trim().to_ascii_lowercase()).filter(|l| !l.is_empty()).collect()
}

fn expected() -> Vec<String> {
    DESCRIPTORS.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

fn number(part: &str) -> usize {
    part.split('/').nth(1).and_then(|n| n.split('-').next()).and_then(|n| n.parse().ok()).expect("a numbered part")
}

/// What the `ur` crate's decoder rebuilds from `parts`, if they suffice.
fn ur_message(parts: &[String]) -> Option<Vec<u8>> {
    let mut decoder = ur::Decoder::default();
    for p in parts {
        decoder.receive(p).expect("a part the ur crate reads");
        if decoder.complete() {
            break;
        }
    }
    decoder.message().expect("a message")
}

/// The account's message, as the `ur` crate rebuilds it from the Keystone's parts 3 to 94 (its
/// decoder completes that file: TROUS.md of the simulator's run).
fn message() -> Vec<u8> {
    let given: Vec<String> = parts().into_iter().filter(|p| number(p) >= 3).collect();
    ur_message(&given).expect("the ur crate rebuilds the Keystone's code")
}

/// The parts the `ur` crate writes for the message in fragments of at most `max` bytes: its pure
/// parts, and the `mixed` mixed parts that follow them.
fn encoded(message: &[u8], max: usize, mixed: usize) -> (Vec<String>, Vec<String>) {
    let mut encoder = ur::Encoder::new(message, max, "crypto-account").expect("encoder");
    let count = encoder.fragment_count();
    let pure = (0..count).map(|_| encoder.next_part().expect("part")).collect();
    let rest = (0..mixed).map(|_| encoder.next_part().expect("part")).collect();
    (pure, rest)
}

fn read(parts: &[String]) -> Result<Vec<String>, String> {
    crypto_account_descriptors(&parts.join("\n"), Network::Bitcoin, "pasted text").map_err(|e| e.to_string())
}

#[test]
fn passing_whatever_the_fragment_length_the_mixed_parts_the_ur_crate_rebuilds_are_read_as_the_account() {
    let message = message();
    let mut both = 0;
    for max in [178, 100, 50, 20, 8] {
        let (pure, _) = encoded(&message, max, 0);
        let count = pure.len();
        let (_, mixed) = encoded(&message, max, 3 * count + 10);
        // The mixed parts only, as a camera that came after the pure ones reads them.
        if ur_message(&mixed).is_some() {
            assert_eq!(read(&mixed), Ok(expected()), "fragments of at most {max} bytes, {count} of them");
            both += 1;
        }
    }
    assert!(both >= 3, "the ur crate rebuilt the code {both} times of 5");
}

#[test]
fn breaking_a_mixed_part_of_another_code_or_a_stream_past_the_bound_is_refused() {
    let message = message();
    let (_, mut mixed) = encoded(&message, 50, 40);
    // A part of another account's code (one byte changed in the message: another checksum).
    let mut other = message.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    let (_, foreign) = encoded(&other, 50, 1);
    mixed.insert(5, foreign[0].clone());
    let e = read(&mixed).expect_err("another code");
    assert!(e.contains("a part of another code than the parts before it"), "{e}");
    // Fragments of one byte: 532 of them, and 1,001 mixed parts: past the 1,000 parts read.
    let (_, many) = encoded(&message, 1, 1_001);
    let e = read(&many).expect_err("too many parts");
    assert!(e.contains("more than 1,000 parts"), "{e}");
}

#[test]
fn neutral_the_ur_crates_pure_parts_are_the_keystones_and_read_the_same() {
    let message = message();
    let (pure, _) = encoded(&message, 178, 0);
    let keystone: Vec<String> = parts().into_iter().filter(|p| number(p) <= 3).collect();
    assert_eq!(pure, keystone, "the three pure parts, byte for byte");
    assert_eq!(read(&pure), Ok(expected()));
}

#[test]
fn inverse_the_ur_crate_reads_the_keystones_mixed_parts_into_the_message_the_kit_reads() {
    let given: Vec<String> = parts().into_iter().filter(|p| number(p) >= 3).collect();
    let rebuilt = ur_message(&given).expect("rebuilt");
    let (pure, _) = encoded(&rebuilt, 178, 0);
    // The kit reads the ur crate's message, and the Keystone's parts, as the same account.
    assert_eq!(read(&pure), read(&given));
    assert_eq!(read(&given), Ok(expected()));
}

#[test]
fn derived_every_stream_is_decided_the_account_or_a_refusal_that_says_what_to_give() {
    let message = message();
    for max in [178, 50, 20] {
        let (_, mixed) = encoded(&message, max, 60);
        for end in 1..=mixed.len() {
            match read(&mixed[..end]) {
                Ok(descriptors) => assert_eq!(descriptors, expected(), "{max}: {end} parts"),
                Err(e) => assert!(
                    e.contains("the parts given rebuild ") && e.ends_with("give more of its parts, one per line"),
                    "{max}: {end} parts: {e}"
                ),
            }
        }
    }
}

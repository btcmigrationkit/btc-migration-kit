//! A pasted PSBT text whose tenth byte falls inside a character: found by the fuzzing of the QR
//! decoders on 2026-12-13 (`fuzz/fuzz_targets/transport.rs`), which made `read_psbt` panic on
//! `text[..10]` instead of refusing the text. The five classes.

use bmk_transport::{read_psbt, to_base64, TransportError, PSBT_MAGIC};

/// The input the fuzzer wrote (base64 `AAAAAAAAAAAA2LA=`): nine NUL bytes, then the two bytes of
/// the Arabic letter thal, which spans bytes 9 and 10.
const FOUND: [u8; 11] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0xd8, 0xb0];

/// The smallest text `read_psbt` takes as a PSBT: the magic and an empty global map, in hex.
fn hex_psbt() -> String {
    let mut bytes = PSBT_MAGIC.to_vec();
    bytes.push(0x00);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn passing_a_hex_psbt_is_read_whatever_the_case_of_its_magic() {
    let lower = hex_psbt();
    let upper = lower.to_uppercase();
    let mut want = PSBT_MAGIC.to_vec();
    want.push(0x00);
    assert_eq!(read_psbt(lower.as_bytes()), Ok(want.clone()));
    assert_eq!(read_psbt(upper.as_bytes()), Ok(want));
}

#[test]
fn breaking_a_text_whose_tenth_byte_is_inside_a_character_is_refused_not_a_panic() {
    assert_eq!(std::str::from_utf8(&FOUND).map(|t| t.is_char_boundary(10)), Ok(false));
    assert_eq!(read_psbt(&FOUND), Err(TransportError::UnknownText));
    // The same shape with a character of three and of four bytes across byte 10.
    for tail in ["€".as_bytes(), "𝄞".as_bytes()] {
        let mut input = vec![b'7'; 9];
        input.extend_from_slice(tail);
        assert_eq!(read_psbt(&input), Err(TransportError::UnknownText), "{input:?}");
    }
}

#[test]
fn neutral_texts_that_are_not_psbts_keep_the_refusals_they_had() {
    assert_eq!(read_psbt(b"hello"), Err(TransportError::UnknownText));
    assert_eq!(read_psbt("70736274".as_bytes()), Err(TransportError::UnknownText));
    assert_eq!(read_psbt("ذذذذذذذذذذ".as_bytes()), Err(TransportError::UnknownText));
    assert_eq!(read_psbt(b"cHNidP8!!!!"), Err(TransportError::InvalidBase64));
}

#[test]
fn inverse_a_character_after_the_hex_magic_is_a_hex_error_not_a_panic() {
    // The magic is whole and ASCII, the character comes after it: the text is hex that does not
    // decode, as before.
    let input = format!("{}ذ", hex_psbt());
    assert_eq!(read_psbt(input.as_bytes()), Err(TransportError::InvalidHex));
}

#[test]
fn derived_a_psbt_read_from_hex_and_from_base64_is_the_same_bytes() {
    let mut bytes = PSBT_MAGIC.to_vec();
    bytes.push(0x00);
    let from_hex = read_psbt(hex_psbt().as_bytes()).expect("hex");
    let from_base64 = read_psbt(to_base64(&bytes).as_bytes()).expect("base64");
    assert_eq!(from_hex, from_base64);
    assert_eq!(from_hex, bytes);
}

//! External audit of 2026-12-16 (BMK-PSBT-08 to 17): the transport's decoders held to the message
//! they have read, bounded before they decode, and written as a reader can follow.
//!
//!   PASSING   the same UR frame, or the same BBQr code, read twice gives its PSBT (08, 09);
//!   BREAKING  a single UR frame of another message, and a BBQr part of another code once one is
//!             complete, are refused (08, 09); a frame longer than any accepted PSBT is refused
//!             before it is decoded (11); a `sign-response` whose origin announces more than 4 GiB
//!             is refused (12); arbitrary frames of every type never panic a decoder (14);
//!   NEUTRAL   a refused first frame fixes no type (10);
//!   INVERSE   every length form of the CBOR head the encoder writes reads back (12); the answer's
//!             decoder refuses a single `ur:bytes` frame of another message like a PSBT's (08);
//!   DERIVED   a frame of the largest accepted PSBT is under the frame bound (11); the `sign-request`
//!             CBOR is unchanged byte for byte (13); the new errors name their cause (15); a refused
//!             frame or part is not counted as received (17).

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bmk_transport::{
    bbqr_encode, sign_request_cbor, ur_encode, Answer, BbqrDecoder, BbqrEncoding, Progress, TransportError, UrDecoder,
    UrType, MAX_PSBT_BYTES,
};

/// The CBOR of `sign-request` the kit wrote at a76ab6f, before its encoders were merged.
const SIGN_REQUEST_VECTORS: &str = include_str!("audit_psbt/sign_request_a76ab6f.txt");

/// The PSBT magic, `psbt` then 0xff (BIP 174).
const PSBT_MAGIC: &[u8] = b"psbt\xff";

/// A PSBT of `length` bytes in all: the magic, then `filler` (the transport checks only the magic
/// and the size).
fn psbt(length: usize, filler: u8) -> Vec<u8> {
    let mut bytes = PSBT_MAGIC.to_vec();
    bytes.resize(length, filler);
    bytes
}

/// The CBOR major type of a byte string, in the head's three high bits (RFC 8949, section 3.1).
const BYTE_STRING_HEAD: u8 = 0x40;

/// A CBOR byte string holding `payload`, its head written by hand (RFC 8949, section 3): the test's
/// own writer, apart from the crate's.
fn cbor_byte_string(payload: &[u8]) -> Vec<u8> {
    let length = payload.len();
    let mut byte_string = match length {
        0..=23 => vec![BYTE_STRING_HEAD | u8::try_from(length).expect("under 24")],
        24..=0xff => vec![BYTE_STRING_HEAD | 24, u8::try_from(length).expect("one byte")],
        0x100..=0xffff => {
            let mut head = vec![BYTE_STRING_HEAD | 25];
            head.extend(u16::try_from(length).expect("two bytes").to_be_bytes());
            head
        }
        _ => {
            let mut head = vec![BYTE_STRING_HEAD | 26];
            head.extend(u32::try_from(length).expect("four bytes").to_be_bytes());
            head
        }
    };
    byte_string.extend_from_slice(payload);
    byte_string
}

/// The single frame of type `type_name` carrying `cbor`, as the `ur` crate writes it.
fn single_frame(cbor: &[u8], type_name: &str) -> String {
    ur::encode(cbor, &ur::Type::Custom(type_name))
}

/// The single `ur:crypto-psbt` frame of `psbt`.
fn single_psbt_frame(psbt: &[u8]) -> String {
    single_frame(&cbor_byte_string(psbt), UrType::CryptoPsbt.as_str())
}

// ---- BMK-PSBT-08: a complete single-part message is not replaced ------------------------------------

#[test]
fn breaking_a_single_part_frame_of_another_message_is_refused() {
    let psbt_a = psbt(60, 0x41);
    let psbt_b = psbt(60, 0x42);
    let mut decoder = UrDecoder::new();
    assert_eq!(decoder.receive(&single_psbt_frame(&psbt_a)), Ok(Progress::Complete));
    assert_eq!(decoder.receive(&single_psbt_frame(&psbt_b)), Err(TransportError::UrMixedFrames));
    assert_eq!(decoder.message(), Ok(Some(psbt_a)));
}

#[test]
fn passing_the_same_single_part_frame_read_twice_gives_its_psbt() {
    let psbt_a = psbt(60, 0x41);
    let frame = single_psbt_frame(&psbt_a);
    let mut decoder = UrDecoder::new();
    assert_eq!(decoder.receive(&frame), Ok(Progress::Complete));
    assert_eq!(decoder.receive(&frame), Ok(Progress::Complete));
    assert_eq!(decoder.message(), Ok(Some(psbt_a)));
}

#[test]
fn inverse_a_single_ur_bytes_frame_of_another_answer_is_refused_too() {
    let psbt_a = psbt(60, 0x41);
    let psbt_b = psbt(60, 0x42);
    let mut decoder = UrDecoder::for_answers();
    let frame_a = single_frame(&cbor_byte_string(&psbt_a), "bytes");
    let frame_b = single_frame(&cbor_byte_string(&psbt_b), "bytes");
    assert_eq!(decoder.receive(&frame_a), Ok(Progress::Complete));
    assert_eq!(decoder.receive(&frame_b), Err(TransportError::UrMixedFrames));
    assert_eq!(decoder.answer(), Ok(Some(Answer::Psbt(psbt_a))));
}

// ---- BMK-PSBT-09: a complete BBQr code takes no part of another ------------------------------------

/// The parts of the BBQr code of `psbt`, in hex for QR codes of version 5: several parts.
fn bbqr_parts(psbt: &[u8]) -> Vec<String> {
    let parts = bbqr_encode(psbt, BbqrEncoding::Hex, 5).expect("a PSBT the transport carries");
    assert!(parts.len() > 2, "several parts: {}", parts.len());
    parts
}

#[test]
fn breaking_a_bbqr_code_of_another_message_after_a_complete_one_is_refused() {
    let psbt_a = psbt(300, 0x41);
    let psbt_b = psbt(300, 0x42);
    let mut decoder = BbqrDecoder::new();
    let mut last_progress = None;
    for part in bbqr_parts(&psbt_a) {
        last_progress = Some(decoder.receive(&part));
    }
    assert_eq!(last_progress, Some(Ok(Progress::Complete)));
    for part in bbqr_parts(&psbt_b) {
        assert_eq!(decoder.receive(&part), Err(TransportError::BbqrMixedParts), "{part}");
    }
    assert_eq!(decoder.message(), Some(psbt_a.as_slice()));
}

#[test]
fn passing_a_complete_bbqr_code_read_twice_gives_its_psbt() {
    let psbt_a = psbt(300, 0x41);
    let parts = bbqr_parts(&psbt_a);
    let mut decoder = BbqrDecoder::new();
    for part in &parts {
        decoder.receive(part).expect("a part of the code");
    }
    for part in &parts {
        assert_eq!(decoder.receive(part), Ok(Progress::Complete), "{part}");
    }
    assert_eq!(decoder.message(), Some(psbt_a.as_slice()));
}

// ---- BMK-PSBT-10: a refused first frame fixes nothing ----------------------------------------------

#[test]
fn neutral_a_refused_first_frame_fixes_no_type() {
    let psbt_a = psbt(60, 0x41);
    let mut decoder = UrDecoder::new();
    assert!(matches!(decoder.receive("ur:psbt/not-bytewords"), Err(TransportError::Ur(_))));
    assert_eq!(decoder.ur_type(), None);
    assert_eq!(decoder.receive(&single_psbt_frame(&psbt_a)), Ok(Progress::Complete));
    assert_eq!(decoder.ur_type(), Some(UrType::CryptoPsbt));
    assert_eq!(decoder.message(), Ok(Some(psbt_a)));
}

// ---- BMK-PSBT-11: a frame is bounded before it is decoded ------------------------------------------

/// Bytes past the largest PSBT the over-long frame stands for.
const BYTES_PAST_THE_LIMIT: usize = 4_096;

#[test]
fn breaking_a_frame_longer_than_any_accepted_psbt_is_refused_before_it_is_decoded() {
    // "ae" is the byteword of 0x00: the frame would decode, were it not refused first.
    let frame = format!("ur:psbt/{}", "ae".repeat(MAX_PSBT_BYTES + BYTES_PAST_THE_LIMIT));
    let refused = UrDecoder::new().receive(&frame);
    assert!(
        matches!(refused, Err(TransportError::UrFrameTooLong { length, .. }) if length == frame.len()),
        "{refused:?}"
    );
}

#[test]
fn derived_a_frame_of_the_largest_accepted_psbt_is_under_the_frame_bound() {
    let largest = psbt(MAX_PSBT_BYTES, 0x5a);
    let mut decoder = UrDecoder::new();
    assert_eq!(decoder.receive(&single_psbt_frame(&largest)), Ok(Progress::Complete));
    let message = decoder.message().expect("a PSBT").expect("complete");
    assert_eq!(sha256::Hash::hash(&message), sha256::Hash::hash(&largest));
}

// ---- BMK-PSBT-12: one CBOR head reader, lengths converted before they are compared ---------------------

/// PSBT lengths at which the head of their byte string changes form (RFC 8949, section 3), and the
/// shortest PSBT, the magic and one byte.
const PSBT_LENGTHS_AT_EACH_HEAD_FORM: [usize; 7] = [6, 23, 24, 255, 256, 65_535, 65_536];

/// The longest fragments the encoder accepts, in bytes.
const LONGEST_FRAGMENT: usize = 2_000;

#[test]
fn inverse_every_cbor_length_form_the_encoder_writes_reads_back() {
    for length in PSBT_LENGTHS_AT_EACH_HEAD_FORM {
        let original = psbt(length, 0x5a);
        let frames = ur_encode(&original, UrType::Psbt, LONGEST_FRAGMENT, 0).expect("encodes");
        let mut decoder = UrDecoder::new();
        for frame in &frames {
            decoder.receive(frame).expect("a frame of the code");
        }
        assert_eq!(decoder.message(), Ok(Some(original)), "{length}");
    }
}

/// The CBOR head of a text string whose length takes the next eight bytes (RFC 8949, section 3).
const TEXT_STRING_OF_64_BIT_LENGTH: u8 = 0x7b;

/// A length past 4 GiB that a cast to 32 bits would cut down to 5.
const LENGTH_PAST_4_GIB: u64 = (1 << 32) + 5;

#[test]
fn breaking_a_sign_response_origin_announcing_more_than_4_gib_is_refused() {
    let signed = psbt(60, 0x41);
    // {2: signature, 3: origin}, the origin announcing 2^32 + 5 bytes and carrying 5.
    let mut response = vec![0xa2, 0x02];
    response.extend(cbor_byte_string(&signed));
    response.extend([0x03, TEXT_STRING_OF_64_BIT_LENGTH]);
    response.extend(LENGTH_PAST_4_GIB.to_be_bytes());
    response.extend(b"abcde");
    let mut decoder = UrDecoder::for_answers();
    assert_eq!(decoder.receive(&single_frame(&response, "sign-response")), Ok(Progress::Complete));
    let refused = decoder.answer();
    assert!(matches!(&refused, Err(TransportError::Cbor(reason)) if reason.contains("origin")), "{refused:?}");
}

// ---- BMK-PSBT-13: one encoder, the sign-request unchanged -------------------------------------------

#[test]
fn derived_the_sign_request_cbor_is_unchanged_byte_for_byte() {
    let cases: Vec<&str> = SIGN_REQUEST_VECTORS.lines().filter(|line| !line.starts_with('#')).collect();
    assert_eq!(cases.len(), 4, "two PSBTs, coin types 0 and 1");
    for case in cases {
        let fields: Vec<&str> = case.split(' ').collect();
        let [length, filler, coin_type, expected_cbor] = fields.as_slice() else {
            panic!("a case of four fields: {case}");
        };
        let length: usize = length.parse().expect("a length");
        let filler = Vec::<u8>::from_hex(filler).expect("a filler byte in hex");
        let coin_type: u32 = coin_type.parse().expect("a coin type");
        let request = sign_request_cbor(&psbt(length, filler[0]), coin_type);
        assert_eq!(request.to_lower_hex_string(), *expected_cbor, "{length} bytes, coin type {coin_type}");
    }
}

// ---- BMK-PSBT-15: the new errors name their cause ----------------------------------------------------

#[test]
fn derived_the_new_errors_name_their_cause() {
    let texts = [
        (
            TransportError::UrFrameTooLong { length: 12, limit: 10 },
            "UR frame of 12 characters refused before it is decoded: the limit is 10 characters",
        ),
        (TransportError::BbqrMixedParts, "BBQr part of another code than the complete one already read"),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
}

// ---- BMK-PSBT-17: a refused frame is not counted ---------------------------------------------------

/// A PSBT whose UR code at 40-byte fragments has three fragments: 102 bytes of CBOR in three of 34.
const THREE_FRAGMENT_PSBT_BYTES: usize = 100;

/// The fragment length that splits it in three.
const THREE_FRAGMENT_LENGTH: usize = 40;

#[test]
fn derived_a_refused_frame_is_not_counted_as_received() {
    let frames =
        ur_encode(&psbt(THREE_FRAGMENT_PSBT_BYTES, 0x41), UrType::Psbt, THREE_FRAGMENT_LENGTH, 0).expect("encodes");
    assert_eq!(frames.len(), 3, "{frames:?}");
    // "ZZ" is no byteword: the frame does not decode.
    let refused_frame = format!("{}ZZ", frames[1]);
    let mut decoder = UrDecoder::new();
    assert_eq!(decoder.receive(&frames[0]), Ok(Progress::InProgress { received: 1, expected: 3 }));
    assert!(matches!(decoder.receive(&refused_frame), Err(TransportError::Ur(_))));
    assert_eq!(decoder.receive(&frames[1]), Ok(Progress::InProgress { received: 2, expected: 3 }));
}

/// The characters of a BBQr part's header that hold its part count (`B$` + encoding + file type +
/// count on two base-36 digits + index on two).
const BBQR_PART_COUNT_CHARACTERS: core::ops::Range<usize> = 4..6;

#[test]
fn derived_a_refused_bbqr_part_is_not_counted_as_received() {
    let parts = bbqr_parts(&psbt(300, 0x41));
    // Another part count in the header: the joiner refuses a part of another header.
    let mut refused_part = parts[1].clone();
    refused_part.replace_range(BBQR_PART_COUNT_CHARACTERS, "ZZ");
    let mut decoder = BbqrDecoder::new();
    decoder.receive(&parts[0]).expect("the first part");
    assert!(matches!(decoder.receive(&refused_part), Err(TransportError::Bbqr(_))));
    let progress = decoder.receive(&parts[1]).expect("the second part");
    assert!(matches!(progress, Progress::InProgress { received: 2, .. }), "{progress:?}");
}

// ---- BMK-PSBT-14: no panic on any frame ------------------------------------------------------------

mod properties {
    use proptest::prelude::*;

    use super::*;

    /// The UR types the decoders read, the answers' included.
    const TYPE_NAMES: [&str; 4] = ["sign-response", "bytes", "psbt", "crypto-psbt"];

    /// What arbitrary CBOR may start with: nothing, a response's map of one or two fields, the
    /// response's tag then its map, a byte string announcing more than follows.
    fn prefixes() -> [Vec<u8>; 5] {
        [vec![], vec![0xa1, 0x02], vec![0xa2, 0x03], vec![0xd9, 0xa1, 0xc4, 0xa1], vec![0x5a, 0xff, 0xff, 0xff, 0xff]]
    }

    /// Every frame `cbor` makes under `type_name`: one single frame, the frames of an animated code,
    /// and the bytes themselves taken for a fountain part.
    fn frames_of(cbor: &[u8], type_name: &str, fragment_length: usize) -> Vec<String> {
        let mut frames = vec![single_frame(cbor, type_name)];
        if let Ok(mut encoder) = ur::Encoder::new(cbor, fragment_length, type_name) {
            for _ in 0..encoder.fragment_count() + 2 {
                if let Ok(frame) = encoder.next_part() {
                    frames.push(frame);
                }
            }
        }
        let as_fountain_part = ur::bytewords::encode(cbor, ur::bytewords::Style::Minimal);
        frames.push(format!("ur:{type_name}/1-3/{as_fountain_part}"));
        frames
    }

    proptest! {
        #[test]
        fn breaking_arbitrary_frames_never_panic(
            body in proptest::collection::vec(any::<u8>(), 0..512),
            prefix_index in 0usize..5,
            type_index in 0usize..4,
            fragment_length in 10usize..64,
        ) {
            let mut cbor = prefixes()[prefix_index].clone();
            cbor.extend(body);
            let type_name = TYPE_NAMES[type_index];
            let frames = frames_of(&cbor, type_name, fragment_length);
            let mut answers_together = UrDecoder::for_answers();
            for frame in &frames {
                let mut answers_alone = UrDecoder::for_answers();
                let _ = answers_alone.receive(frame);
                let _ = answers_alone.answer();
                let mut psbt_alone = UrDecoder::new();
                let _ = psbt_alone.receive(frame);
                let _ = psbt_alone.message();
                let _ = answers_together.receive(frame);
            }
            let _ = answers_together.answer();
        }
    }
}

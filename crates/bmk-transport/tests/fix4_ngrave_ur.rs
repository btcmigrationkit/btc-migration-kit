//! For 0.1.4, lot "ngrave": NGRAVE's signing protocol (NBCR-2023-003, github.com/ngraveio/Research;
//! NGRAVE's libraries, github.com/ngraveio/ur-registry, MIT). The kit's PSBT travels in a
//! `sign-request`, and the signer's answer comes back in a `sign-response`, whose signature is the
//! signed PSBT or the finalized transaction. Five families.
//!
//! Data: `fix4_ngrave/nbcr-2023-003-btc.txt`, the Bitcoin example of NBCR-2023-003, section III-1
//! (its request and its response, as URs and as CBOR), copied from the specification.

use bitcoin::hex::{DisplayHex, FromHex};
use bmk_transport::{
    sign_request_cbor, sign_request_encode, sign_request_id, ur_encode, Answer, TransportError, UrDecoder, UrType,
    SIGN_REQUEST_ORIGIN,
};
const EXAMPLE: &str = include_str!("fix4_ngrave/nbcr-2023-003-btc.txt");

fn example(key: &str) -> String {
    EXAMPLE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.split_once(' ').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()))
        .expect("a field of the example")
}

fn hex(s: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(s).expect("hex")
}

/// A PSBT of `n` bytes in all: the magic and filler (the transport checks the magic and the size).
fn psbt(n: usize, fill: u8) -> Vec<u8> {
    let mut p = b"psbt\xff".to_vec();
    p.resize(n, fill);
    p
}

/// The frames of an animated UR of `ur_type` carrying `cbor`, as the `ur` crate writes them.
fn frames(cbor: &[u8], ur_type: &str, max: usize, extra: usize) -> Vec<String> {
    let mut encoder = ur::Encoder::new(cbor, max, ur_type).expect("encoder");
    (0..encoder.fragment_count() + extra).map(|_| encoder.next_part().expect("part")).collect()
}

fn answer_of(frames: &[String]) -> Result<Option<Answer>, TransportError> {
    let mut d = UrDecoder::for_answers();
    for f in frames {
        d.receive(f)?;
    }
    d.answer()
}

/// A `sign-response`: `{1: 37(request-id), 2: signature, 3: origin}`, the fields given.
fn response(id: Option<&[u8]>, signature: Option<&[u8]>, origin: Option<&str>) -> Vec<u8> {
    let mut fields: Vec<Vec<u8>> = Vec::new();
    if let Some(id) = id {
        fields.push([vec![0x01, 0xd8, 0x25, 0x40 | id.len() as u8], id.to_vec()].concat());
    }
    if let Some(s) = signature {
        let mut f = vec![0x02, 0x5a];
        f.extend((s.len() as u32).to_be_bytes());
        f.extend(s);
        fields.push(f);
    }
    if let Some(o) = origin {
        let mut f = vec![0x03, 0x79];
        f.extend((o.len() as u16).to_be_bytes());
        f.extend(o.as_bytes());
        fields.push(f);
    }
    [vec![0xa0 | fields.len() as u8], fields.concat()].concat()
}

// ---- PASSING --------------------------------------------------------------------------------------

#[test]
fn passing_the_kits_psbt_travels_in_a_sign_request_and_a_signed_psbt_comes_back_in_a_sign_response() {
    let p = psbt(1_500, 0x42);
    let parts = sign_request_encode(&p, 0, 120, 0).expect("encoded");
    assert!(parts.len() > 1 && parts.iter().all(|f| f.starts_with("UR:SIGN-REQUEST/")), "{}", parts[0]);
    // The `ur` crate rebuilds the request: the kit's CBOR, its sign-data the PSBT.
    let mut decoder = ur::Decoder::default();
    for f in &parts {
        decoder.receive(&f.to_ascii_lowercase()).expect("part");
    }
    let cbor = decoder.message().expect("message").expect("complete");
    assert_eq!(cbor, sign_request_cbor(&p, 0));
    assert!(cbor.windows(p.len()).any(|w| w == p.as_slice()), "the PSBT is the sign-data");
    // The signed PSBT, back in a sign-response of several parts.
    let signed = psbt(1_600, 0x43);
    let back =
        frames(&response(Some(&sign_request_id(&p)), Some(&signed), Some("NGRAVE ZERO")), "sign-response", 100, 2);
    assert_eq!(answer_of(&back).expect("read"), Some(Answer::Psbt(signed)));
}

// ---- BREAKING -------------------------------------------------------------------------------------

#[test]
fn breaking_a_sign_response_of_another_shape_is_refused_and_a_sign_request_is_no_answer() {
    let signed = psbt(300, 7);
    let id = [9u8; 16];
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (response(Some(&id), None, Some("NGRAVE ZERO")), "sign-response: no signature"),
        (response(Some(&id[..15]), Some(&signed), None), "sign-response: its request-id is not a UUID"),
        (
            response(None, Some(&signed), Some(&"x".repeat(300))),
            "sign-response: its origin is not a text of at most 256 bytes",
        ),
        ([response(None, Some(&signed), None), vec![0x00]].concat(), "sign-response: bytes after the response"),
        (vec![0xa2, 0x02, 0x41, 0x00, 0x02, 0x41, 0x00], "sign-response: a field given twice"),
        (vec![0xa1, 0x04, 0x41, 0x00], "sign-response: a field a sign-response does not have"),
        (vec![0x82, 0x01, 0x02], "sign-response: not the map of a response"),
    ];
    for (cbor, refusal) in cases {
        let e = answer_of(&frames(&cbor, "sign-response", 100, 0)).expect_err(refusal);
        assert_eq!(e.to_string(), format!("UR payload: {refusal}"));
    }
    // A signature that is neither a PSBT nor a transaction.
    let e =
        answer_of(&frames(&response(None, Some(&[1, 2, 3]), None), "sign-response", 100, 0)).expect_err("no answer");
    assert!(matches!(e, TransportError::NotAnAnswer), "{e}");
    // The request, given back as if it were the answer.
    let e = answer_of(&sign_request_encode(&signed, 0, 120, 0).expect("request")).expect_err("a request");
    assert!(e.to_string().contains("\"sign-request\" is neither a PSBT nor a transaction"), "{e}");
}

// ---- NEUTRAL --------------------------------------------------------------------------------------

#[test]
fn neutral_the_other_answers_and_the_psbt_codes_read_as_before_and_a_request_is_the_same_for_the_same_psbt() {
    let p = psbt(800, 5);
    let crypto = ur_encode(&p, UrType::CryptoPsbt, 120, 0).expect("crypto-psbt");
    assert!(crypto[0].starts_with("UR:CRYPTO-PSBT/"));
    assert_eq!(answer_of(&crypto).expect("read"), Some(Answer::Psbt(p.clone())));
    let mut psbt_decoder = UrDecoder::new();
    for f in &crypto {
        psbt_decoder.receive(f).expect("frame");
    }
    assert_eq!(psbt_decoder.message().expect("message"), Some(p.clone()));
    // A PSBT reader takes no sign-response.
    assert!(UrDecoder::new().receive(&frames(&response(None, Some(&p), None), "sign-response", 100, 0)[0]).is_err());
    // One PSBT, one request; another PSBT, another request.
    assert_eq!(sign_request_encode(&p, 0, 120, 3).expect("a"), sign_request_encode(&p, 0, 120, 3).expect("b"));
    assert_ne!(sign_request_id(&p), sign_request_id(&psbt(800, 6)));
}

// ---- INVERSE --------------------------------------------------------------------------------------

#[test]
fn inverse_ngraves_own_example_is_read_and_the_kits_request_is_written_as_ngrave_writes_one() {
    // NGRAVE's response: its signature, in this example, the finalized transaction.
    let response_cbor = hex(&example("response_cbor"));
    let tx = match answer_of(&frames(&response_cbor, "sign-response", 100, 0)).expect("read") {
        Some(Answer::Transaction(tx)) => tx,
        other => panic!("{other:?}"),
    };
    assert!(response_cbor.windows(tx.len()).any(|w| w == tx.as_slice()));
    // The kit's request for NGRAVE's PSBT writes its coin identity and its sign-data byte for byte as
    // NGRAVE's request does; its request-id, path and origin are the kit's own.
    let theirs = hex(&example("request_cbor"));
    let p = hex(&example("psbt"));
    let ours = sign_request_cbor(&p, 0);
    for common in
        [vec![0x02, 0xd9, 0xa1, 0xb9, 0xa2, 0x01, 0x08, 0x02, 0x00], [vec![0x04, 0x58, 0xa7], p.clone()].concat()]
    {
        assert!(
            theirs.windows(common.len()).any(|w| w == common.as_slice()),
            "theirs: {}",
            common.to_lower_hex_string()
        );
        assert!(ours.windows(common.len()).any(|w| w == common.as_slice()), "ours: {}", common.to_lower_hex_string());
    }
    let origin = [vec![0x05, 0x60 | SIGN_REQUEST_ORIGIN.len() as u8], SIGN_REQUEST_ORIGIN.as_bytes().to_vec()].concat();
    assert!(ours.ends_with(&origin));
}

// ---- DERIVED --------------------------------------------------------------------------------------

#[test]
fn derived_ngraves_urs_are_their_cbor_and_the_kits_request_id_is_a_uuid_of_version_8() {
    // The specification's URs carry the CBOR it lists beside them.
    for (ur_key, cbor_key) in [("request_ur", "request_cbor"), ("response_ur", "response_cbor")] {
        let (_, payload) = ur::decode(&example(ur_key)).expect("a UR the ur crate reads");
        assert_eq!(payload.to_lower_hex_string(), example(cbor_key), "{ur_key}");
    }
    // Read whole, as one frame, the response is the same answer.
    let one = answer_of(&[example("response_ur")]).expect("read");
    let many = answer_of(&frames(&hex(&example("response_cbor")), "sign-response", 60, 1)).expect("read");
    assert_eq!(one, many);
    // The request-id: RFC 9562 version 8, its variant 10, the rest the PSBT's SHA-256.
    for n in [10, 200, 5_000] {
        let id = sign_request_id(&psbt(n, n as u8));
        assert_eq!(id[6] >> 4, 8);
        assert_eq!(id[8] >> 6, 0b10);
        let cbor = sign_request_cbor(&psbt(n, n as u8), 1);
        assert_eq!(&cbor[..4], [0xa4, 0x01, 0xd8, 0x25]);
        assert_eq!(&cbor[4], &0x50);
        assert_eq!(&cbor[5..21], id);
        assert_eq!(
            &cbor[21..30],
            [0x02, 0xd9, 0xa1, 0xb9, 0xa2, 0x01, 0x08, 0x02, 0x01],
            "a test network: SLIP-44 type 1"
        );
    }
}

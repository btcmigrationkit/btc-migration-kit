//! The signer's answer as a transport carries it back: a PSBT, or the transaction the signer
//! finalized once its signatures were complete. Five classes.
//!
//! What each signer gives back, from its own code (read on 2026-12-13): Coldcard Q shows a complete
//! transaction as one QR code of upper-case hex up to 920 bytes, else as a BBQr code of type `T`
//! in base32 (`shared/auth.py`, `done_signing`; `shared/ux_q1.py`, `show_bbqr_codes`); Coldcard and
//! Passport write `-final.txn` on microSD, lower-case hex and a CRLF (`HexWriter`, `shared/utils.py`;
//! Passport's `sign_psbt_microsd_flow.py`); Sparrow shows it as `ur:bytes` by default, or as a BBQr
//! code of type `T` (zlib), or as hex, and saves `.txn` as hex with no line end
//! (`HeadersController.java`, `showTransaction` and `saveFinalTransaction`).
//!
//!   PASSING   a finalized transaction is read in each of these forms;
//!   BREAKING  what is neither a PSBT nor a whole transaction is refused, by its cause: hex or binary
//!             that does not decode as one transaction (cut, or with bytes after it), a BBQr of type
//!             `T` that holds no transaction, another BBQr file type, another UR type, `ur:bytes`
//!             holding neither, a transaction above the bound;
//!   NEUTRAL   the decoders made by `new` still read a PSBT only, and every form of a PSBT reads as
//!             it did, `read_psbt` refusing a transaction as before;
//!   INVERSE   `ur:bytes` holding a PSBT, the other content of the same type, reads as a PSBT; a PSBT
//!             read by an answer's decoder gives the same bytes as by a PSBT's;
//!   DERIVED   every form gives the same bytes, those of the transaction, whose txid is the one the
//!             vectors give; the bound is a block's weight; the errors name their cause; arbitrary
//!             input never panics an answer's decoder.

use bbqr::encode::Encoding;
use bbqr::file_type::FileType;
use bbqr::qr::Version;
use bbqr::split::{Split, SplitOptions};
use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::Transaction;
use bmk_transport::{
    read_answer, read_psbt, to_base64, Answer, BbqrDecoder, Progress, TransportError, UrDecoder, MAX_TX_BYTES,
};

/// The finalized transactions of the migration vectors, bytes and txid, in the order of the file:
/// read without a JSON crate, which the transport does not depend on, the hex being plain text.
fn finalized() -> Vec<(Vec<u8>, String)> {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let text = std::fs::read_to_string(path).expect("vectors");
    text.split("\"finalized\": [")
        .skip(1)
        .filter_map(|s| {
            let entry = s.split(']').next()?;
            let hex = entry.split("\"hex\": \"").nth(1)?.split('"').next()?;
            let txid = entry.split("\"txid\": \"").nth(1)?.split('"').next()?;
            Some((Vec::from_hex(hex).expect("hex"), txid.to_string()))
        })
        .collect()
}

/// A signed transaction of the vectors (wpkh-at-rest, two inputs), its bytes and txid.
fn small() -> (Vec<u8>, String) {
    finalized().remove(0)
}

/// The largest signed transaction of the vectors, for codes of several parts.
fn large() -> Vec<u8> {
    finalized().into_iter().map(|(tx, _)| tx).max_by_key(Vec::len).expect("transactions")
}

/// The smallest bytes the transport takes for a PSBT: the magic, then the end of an empty global
/// map. The transport reads no further.
fn psbt_bytes() -> Vec<u8> {
    let mut p = b"psbt\xff".to_vec();
    p.push(0x00);
    p
}

fn cbor_bytes(payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = match n {
        0..=23 => vec![0x40 | n as u8],
        24..=0xff => vec![0x58, n as u8],
        _ => {
            let mut v = vec![0x59];
            v.extend_from_slice(&(n as u16).to_be_bytes());
            v
        }
    };
    out.extend_from_slice(payload);
    out
}

/// What Sparrow shows for a finalized transaction by default: `ur:bytes`, one part or many.
fn ur_bytes(payload: &[u8], fragment: Option<usize>) -> Vec<String> {
    let cbor = cbor_bytes(payload);
    match fragment {
        None => vec![ur::ur::encode(&cbor, &ur::Type::Bytes)],
        Some(len) => {
            let mut e = ur::Encoder::new(&cbor, len, "bytes").expect("encoder");
            (0..e.fragment_count()).map(|_| e.next_part().expect("part").to_ascii_uppercase()).collect()
        }
    }
}

/// The parts of a BBQr code of `file_type` holding `data`.
fn bbqr(data: &[u8], file_type: FileType, encoding: Encoding, max_version: u8) -> Vec<String> {
    let options = SplitOptions {
        encoding,
        max_version: Version::try_from(max_version).expect("version"),
        ..SplitOptions::default()
    };
    Split::try_from_data(data, file_type, options).expect("split").parts
}

fn ur_answer(frames: &[String]) -> Result<Answer, TransportError> {
    let mut d = UrDecoder::for_answers();
    for f in frames {
        d.receive(f)?;
    }
    Ok(d.answer()?.expect("complete"))
}

fn bbqr_answer(parts: &[String]) -> Result<Answer, TransportError> {
    let mut d = BbqrDecoder::for_answers();
    let mut last = Progress::InProgress { received: 0, expected: 0 };
    for p in parts {
        last = d.receive(p)?;
    }
    assert_eq!(last, Progress::Complete);
    Ok(d.answer().expect("complete").clone())
}

#[test]
fn passing_a_finalized_transaction_is_read_in_each_form_its_signer_gives() {
    let (tx, _) = small();
    let hex = tx.to_lower_hex_string();
    let forms: Vec<(&str, Vec<u8>)> = vec![
        ("Coldcard's and Passport's -final.txn: lower-case hex, CRLF", format!("{hex}\r\n").into_bytes()),
        ("Coldcard Q's single QR code: upper-case hex", hex.to_uppercase().into_bytes()),
        ("Sparrow's .txn: hex, no line end", hex.clone().into_bytes()),
        (
            "a hex paste wrapped on several lines",
            hex.as_bytes().chunks(64).flat_map(|c| [c, b"\n"]).flatten().copied().collect(),
        ),
        ("binary", tx.clone()),
    ];
    for (form, bytes) in forms {
        assert_eq!(read_answer(&bytes), Ok(Answer::Transaction(tx.clone())), "{form}");
    }
    let large = large();
    // A BBQr code of type T: Coldcard Q's base32 above 920 bytes, Sparrow's zlib, and hex.
    for encoding in [Encoding::Base32, Encoding::Zlib, Encoding::Hex] {
        for version in [3, 10, 40] {
            let parts = bbqr(&large, FileType::Transaction, encoding, version);
            assert_eq!(bbqr_answer(&parts), Ok(Answer::Transaction(large.clone())), "{encoding:?} V{version}");
        }
    }
    // Sparrow's `ur:bytes`, one part, or many in any order.
    assert_eq!(ur_answer(&ur_bytes(&tx, None)), Ok(Answer::Transaction(tx.clone())));
    let mut frames = ur_bytes(&large, Some(60));
    assert!(frames.len() > 3);
    frames.reverse();
    assert_eq!(ur_answer(&frames), Ok(Answer::Transaction(large)));
}

#[test]
fn breaking_what_is_neither_a_psbt_nor_a_whole_transaction_is_refused_by_its_cause() {
    let (tx, _) = small();
    let hex = tx.to_lower_hex_string();
    // Hex or binary that does not decode as one transaction: cut, or with a byte after it.
    let cut = &tx[..tx.len() - 1];
    let mut longer = tx.clone();
    longer.push(0);
    for bytes in [cut.to_vec(), longer.clone()] {
        assert_eq!(read_answer(&bytes), Err(TransportError::NotAnAnswer));
        assert_eq!(read_answer(bytes.to_lower_hex_string().as_bytes()), Err(TransportError::NotAnAnswer));
    }
    // A txid pasted instead of the transaction, odd hex, plain words, nothing.
    for text in [&hex[..64], &hex[..hex.len() - 1], "hello", "", "  \n"] {
        assert_eq!(read_answer(text.as_bytes()), Err(TransportError::NotAnAnswer), "{text:?}");
    }
    // A text that announces a PSBT keeps the PSBT's error: it is not read as a transaction.
    assert_eq!(read_answer(b"70736274ffzz"), Err(TransportError::InvalidHex));
    assert_eq!(read_answer(b"cHNidP8!!!!"), Err(TransportError::InvalidBase64));
    // Above the bound, by its size alone, as text and as binary.
    let text = vec![b'0'; MAX_TX_BYTES * 2 + 1026];
    assert_eq!(
        read_answer(&text),
        Err(TransportError::TooLarge { len: text.len(), limit: bmk_transport::MAX_PSBT_BYTES })
    );
    let binary = vec![0x02; MAX_TX_BYTES + 1];
    assert_eq!(
        read_answer(&binary),
        Err(TransportError::TransactionTooLarge { len: MAX_TX_BYTES + 1, limit: MAX_TX_BYTES })
    );
    // A BBQr of type T that holds no transaction; a BBQr of another file type.
    let parts = bbqr(&longer, FileType::Transaction, Encoding::Hex, 40);
    assert_eq!(bbqr_answer(&parts), Err(TransportError::NotATransaction));
    let json = bbqr(b"{\"a\":1}", FileType::Json, Encoding::Hex, 40);
    assert_eq!(BbqrDecoder::for_answers().receive(&json[0]), Err(TransportError::BbqrAnswerFileType('J')));
    // Another UR type; `ur:bytes` that holds neither a PSBT nor a transaction.
    let seed = ur::ur::encode(&cbor_bytes(&[7; 16]), &ur::Type::Custom("crypto-seed"));
    assert_eq!(UrDecoder::for_answers().receive(&seed), Err(TransportError::UrAnswerType("crypto-seed".to_string())));
    assert_eq!(ur_answer(&ur_bytes(&longer, None)), Err(TransportError::NotAnAnswer));
}

#[test]
fn neutral_the_decoders_made_by_new_still_read_a_psbt_only_and_a_psbt_reads_as_before() {
    let (tx, _) = small();
    let p = psbt_bytes();
    // A transaction is not a PSBT for `read_psbt`, `UrDecoder::new` or `BbqrDecoder::new`.
    assert_eq!(read_psbt(&tx), Err(TransportError::UnknownText));
    assert_eq!(read_psbt(tx.to_lower_hex_string().as_bytes()), Err(TransportError::UnknownText));
    let t = bbqr(&tx, FileType::Transaction, Encoding::Base32, 40);
    assert_eq!(BbqrDecoder::new().receive(&t[0]), Err(TransportError::BbqrFileType('T')));
    let bytes = ur_bytes(&tx, None);
    assert_eq!(UrDecoder::new().receive(&bytes[0]), Err(TransportError::UrType("bytes".to_string())));
    // Every form of a PSBT reads by `read_answer` as by `read_psbt`.
    for form in [p.clone(), to_base64(&p).into_bytes(), p.to_lower_hex_string().into_bytes()] {
        assert_eq!(read_answer(&form), Ok(Answer::Psbt(read_psbt(&form).expect("psbt"))));
    }
}

#[test]
fn inverse_ur_bytes_holding_a_psbt_reads_as_a_psbt_and_a_psbt_reads_the_same_by_either_decoder() {
    let p = psbt_bytes();
    let frames = ur_bytes(&p, None);
    assert_eq!(ur_answer(&frames), Ok(Answer::Psbt(p.clone())));
    // `message`, the PSBT a decoder holds, is the same by an answer's decoder; none for a
    // transaction.
    let mut d = UrDecoder::for_answers();
    d.receive(&frames[0]).expect("frame");
    assert_eq!(d.message(), Ok(Some(p.clone())));
    let parts = bbqr(&p, FileType::Psbt, Encoding::Zlib, 40);
    let (mut new, mut answers) = (BbqrDecoder::new(), BbqrDecoder::for_answers());
    new.receive(&parts[0]).expect("part");
    answers.receive(&parts[0]).expect("part");
    assert_eq!(new.message(), answers.message());
    assert_eq!(answers.answer(), Some(&Answer::Psbt(p)));
    let (tx, _) = small();
    let mut t = BbqrDecoder::for_answers();
    t.receive(&bbqr(&tx, FileType::Transaction, Encoding::Hex, 40)[0]).expect("part");
    assert_eq!(t.message(), None, "a transaction is no PSBT");
    assert_eq!(t.answer(), Some(&Answer::Transaction(tx)));
}

#[test]
fn derived_every_form_gives_the_transaction_s_bytes_its_txid_the_vectors_and_errors_name_their_cause() {
    let (tx, txid) = small();
    let hex = tx.to_lower_hex_string();
    let read = [
        read_answer(format!("{hex}\r\n").as_bytes()),
        read_answer(&tx),
        bbqr_answer(&bbqr(&tx, FileType::Transaction, Encoding::Base32, 40)),
        ur_answer(&ur_bytes(&tx, None)),
    ];
    for answer in read {
        let Ok(Answer::Transaction(bytes)) = answer else { panic!("{answer:?}") };
        let decoded: Transaction = deserialize(&bytes).expect("a transaction");
        assert_eq!(decoded.compute_txid().to_string(), txid);
    }
    // The bound is a block's: 4,000,000 weight units, a byte weighing at least one.
    assert_eq!(MAX_TX_BYTES, 4_000_000);
    assert_eq!(MAX_TX_BYTES as u64, bitcoin::Weight::MAX_BLOCK.to_wu());
    let texts = [
        (
            TransportError::NotAnAnswer,
            "neither a PSBT (binary, base64 or hex) nor a transaction the signer finalized (binary or hex)",
        ),
        (TransportError::NotATransaction, "not a transaction: the bytes do not decode as one whole transaction"),
        (
            TransportError::TransactionTooLarge { len: 9, limit: 8 },
            "transaction of 9 bytes refused: the limit is 8 bytes",
        ),
        (
            TransportError::UrAnswerType("x".to_string()),
            "UR type \"x\" is neither a PSBT nor a transaction (psbt, crypto-psbt, bytes or sign-response expected)",
        ),
        (
            TransportError::BbqrAnswerFileType('J'),
            "BBQr file type 'J' is neither a PSBT nor a transaction (P or T expected)",
        ),
    ];
    for (error, text) in texts {
        assert_eq!(error.to_string(), text);
    }
}

mod properties {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        // The stable twin of the answer's part of the `transport` fuzz target.
        #[test]
        fn breaking_arbitrary_input_never_panics_an_answer_s_decoder(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = read_answer(&data);
            let text = String::from_utf8_lossy(&data);
            let mut ur = UrDecoder::for_answers();
            let mut bbqr = BbqrDecoder::for_answers();
            for frame in text.lines() {
                let _ = ur.receive(frame);
                let _ = bbqr.receive(frame);
            }
            let _ = ur.answer();
        }

        #[test]
        fn derived_any_cut_of_a_transaction_is_refused_never_taken_for_another(cut in 1usize..200) {
            let (tx, _) = small();
            let cut = cut.min(tx.len() - 1);
            prop_assert_eq!(read_answer(&tx[..cut]), Err(TransportError::NotAnAnswer));
            prop_assert_eq!(read_answer(tx[..cut].to_lower_hex_string().as_bytes()), Err(TransportError::NotAnAnswer));
        }
    }
}

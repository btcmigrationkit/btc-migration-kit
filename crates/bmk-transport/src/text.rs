//! A PSBT as bytes or as text: the binary form (BIP 174), its base64 form (what most software
//! copies and pastes), or hex. A signer's answer as well: a PSBT, or the transaction the signer
//! finalized, in hex or binary.

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hex::FromHex as _;

use crate::{Answer, TransportError, MAX_PSBT_BYTES, MAX_TX_BYTES};

/// The first five bytes of every PSBT, version 0 or 2: `psbt` then `0xff`.
pub const PSBT_MAGIC: [u8; 5] = *b"psbt\xff";

/// The most characters a single QR code holds in byte mode at version 40 with error correction L.
pub const SINGLE_QR_MAX_CHARS: usize = 2953;

/// The PSBT magic as base64 begins.
const BASE64_MAGIC: &str = "cHNidP8";

/// The PSBT magic in hex.
const HEX_MAGIC: &str = "70736274ff";

/// Hex writes each byte as two characters; base64, at 4/3, writes fewer.
const HEX_CHARS_PER_BYTE: usize = 2;

/// The white space a text may carry around and inside its encoding (line breaks of a file or a
/// paste), in characters.
const TEXT_WHITE_SPACE_ALLOWANCE: usize = 1024;

/// The longest text that can decode to at most `limit_bytes`: refused above it before decoding.
const fn longest_text_for(limit_bytes: usize) -> usize {
    limit_bytes * HEX_CHARS_PER_BYTE + TEXT_WHITE_SPACE_ALLOWANCE
}

/// A transaction that does not decode, read as a signer's answer, is neither a PSBT nor a
/// transaction; any other refusal keeps its cause.
fn as_answer_error(error: TransportError) -> TransportError {
    match error {
        TransportError::NotATransaction => TransportError::NotAnAnswer,
        other => other,
    }
}

/// Checks the magic and the size of a PSBT read from any transport.
pub(crate) fn checked(bytes: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    if bytes.len() > MAX_PSBT_BYTES {
        return Err(TransportError::TooLarge { len: bytes.len(), limit: MAX_PSBT_BYTES });
    }
    if !bytes.starts_with(&PSBT_MAGIC) {
        return Err(TransportError::NotAPsbt);
    }
    Ok(bytes)
}

/// Checks the size of a transaction read from any transport, and that its bytes are one whole
/// transaction in the consensus encoding, nothing after it. The size is held to [`MAX_TX_BYTES`]
/// first; rust-bitcoin's decoder then caps what a count the bytes announce makes it allocate ahead
/// of reading them (`MAX_VEC_SIZE`, 4,000,000 bytes).
pub(crate) fn checked_transaction(bytes: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    if bytes.len() > MAX_TX_BYTES {
        return Err(TransportError::TransactionTooLarge { len: bytes.len(), limit: MAX_TX_BYTES });
    }
    bitcoin::consensus::deserialize::<bitcoin::Transaction>(&bytes).map_err(|_| TransportError::NotATransaction)?;
    Ok(bytes)
}

/// The bytes of a signer's answer whose type the transport does not name (`ur:bytes`): a PSBT by
/// its magic, else a transaction.
pub(crate) fn checked_answer(bytes: Vec<u8>) -> Result<Answer, TransportError> {
    if bytes.starts_with(&PSBT_MAGIC) {
        return checked(bytes).map(Answer::Psbt);
    }
    checked_transaction(bytes).map(Answer::Transaction).map_err(as_answer_error)
}

/// Reads a PSBT from the content of a file or of a paste: binary, base64 or hex, surrounding
/// white space ignored. The size is checked before decoding.
///
/// # Errors
///
/// [`TransportError::TooLarge`] for a PSBT or a text past the limit; [`TransportError::UnknownText`]
/// for neither binary, nor base64, nor hex; [`TransportError::InvalidBase64`] and
/// [`TransportError::InvalidHex`] for a text that does not decode; [`TransportError::NotAPsbt`] for
/// bytes without the PSBT magic.
pub fn read_psbt(input: &[u8]) -> Result<Vec<u8>, TransportError> {
    if input.starts_with(&PSBT_MAGIC) {
        return checked(input.to_vec());
    }
    if input.len() > longest_text_for(MAX_PSBT_BYTES) {
        return Err(TransportError::TooLarge { len: input.len(), limit: MAX_PSBT_BYTES });
    }
    let text = core::str::from_utf8(input).map_err(|_| TransportError::UnknownText)?;
    let text: String = text.split_whitespace().collect();
    if text.starts_with(BASE64_MAGIC) {
        let bytes = STANDARD.decode(text.as_bytes()).map_err(|_| TransportError::InvalidBase64)?;
        return checked(bytes);
    }
    // Compared as bytes: a text whose tenth byte falls inside a character is not hex, and slicing
    // it as a string would panic (found by the fuzzing of 2026-12-13).
    let starts_with_hex_magic =
        text.as_bytes().get(..HEX_MAGIC.len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case(HEX_MAGIC.as_bytes()));
    if starts_with_hex_magic {
        let bytes = Vec::<u8>::from_hex(&text).map_err(|_| TransportError::InvalidHex)?;
        return checked(bytes);
    }
    Err(TransportError::UnknownText)
}

/// Reads a signer's answer from the content of a file or of a paste: a PSBT as [`read_psbt`] reads
/// it, or the transaction the signer finalized once its signatures were complete, in hex (either
/// case, white space ignored: Coldcard's and Passport's `-final.txn`, Sparrow's `.txn`, the single
/// QR code of a Coldcard Q) or binary. The size is checked before decoding.
///
/// # Errors
///
/// Those of [`read_psbt`] for a PSBT; for anything else, [`TransportError::TransactionTooLarge`]
/// past the limit and [`TransportError::NotAnAnswer`] for bytes that are not one whole transaction.
pub fn read_answer(input: &[u8]) -> Result<Answer, TransportError> {
    match read_psbt(input) {
        Ok(psbt) => Ok(Answer::Psbt(psbt)),
        Err(TransportError::UnknownText) => read_transaction(input).map(Answer::Transaction),
        Err(refusal) => Err(refusal),
    }
}

/// A transaction in hex or binary; anything else is neither a PSBT nor a transaction.
fn read_transaction(input: &[u8]) -> Result<Vec<u8>, TransportError> {
    if input.len() > longest_text_for(MAX_TX_BYTES) {
        return Err(TransportError::TransactionTooLarge { len: input.len(), limit: MAX_TX_BYTES });
    }
    if let Ok(text) = core::str::from_utf8(input) {
        let text: String = text.split_whitespace().collect();
        // A binary transaction starts with its version (1 or 2, little-endian), never with a hex
        // digit: hex text and binary cannot be taken for each other.
        let is_hex = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit());
        if is_hex {
            let bytes = Vec::<u8>::from_hex(&text).map_err(|_| TransportError::NotAnAnswer)?;
            return checked_transaction(bytes).map_err(as_answer_error);
        }
    }
    checked_transaction(input.to_vec()).map_err(as_answer_error)
}

/// The base64 form of a PSBT.
#[must_use]
pub fn to_base64(psbt: &[u8]) -> String {
    STANDARD.encode(psbt)
}

/// The base64 text of a PSBT short enough for a single QR code, or `None`.
#[must_use]
pub fn single_qr_text(psbt: &[u8]) -> Option<String> {
    let text = to_base64(psbt);
    if text.len() > SINGLE_QR_MAX_CHARS {
        return None;
    }
    Some(text)
}

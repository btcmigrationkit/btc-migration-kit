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

const BASE64_MAGIC: &str = "cHNidP8";
const HEX_MAGIC: &str = "70736274ff";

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
    checked_transaction(bytes).map(Answer::Transaction).map_err(|e| match e {
        TransportError::NotATransaction => TransportError::NotAnAnswer,
        other => other,
    })
}

/// Reads a PSBT from the content of a file or of a paste: binary, base64 or hex, surrounding
/// white space ignored. The size is checked before decoding.
pub fn read_psbt(input: &[u8]) -> Result<Vec<u8>, TransportError> {
    if input.starts_with(&PSBT_MAGIC) {
        return checked(input.to_vec());
    }
    // Base64 is 4/3 and hex twice the size of the bytes: refuse a text that cannot decode within
    // the limit before decoding it.
    if input.len() > MAX_PSBT_BYTES * 2 + 1024 {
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
    if text.as_bytes().get(..HEX_MAGIC.len()).is_some_and(|p| p.eq_ignore_ascii_case(HEX_MAGIC.as_bytes())) {
        let bytes = Vec::<u8>::from_hex(&text).map_err(|_| TransportError::InvalidHex)?;
        return checked(bytes);
    }
    Err(TransportError::UnknownText)
}

/// Reads a signer's answer from the content of a file or of a paste: a PSBT as [`read_psbt`] reads
/// it, or the transaction the signer finalized once its signatures were complete, in hex (either
/// case, white space ignored: Coldcard's and Passport's `-final.txn`, Sparrow's `.txn`, the single
/// QR code of a Coldcard Q) or binary. The size is checked before decoding.
pub fn read_answer(input: &[u8]) -> Result<Answer, TransportError> {
    match read_psbt(input) {
        Ok(psbt) => Ok(Answer::Psbt(psbt)),
        Err(TransportError::UnknownText) => read_transaction(input).map(Answer::Transaction),
        Err(e) => Err(e),
    }
}

/// A transaction in hex or binary; anything else is neither a PSBT nor a transaction.
fn read_transaction(input: &[u8]) -> Result<Vec<u8>, TransportError> {
    if input.len() > MAX_TX_BYTES * 2 + 1024 {
        return Err(TransportError::TransactionTooLarge { len: input.len(), limit: MAX_TX_BYTES });
    }
    let neither = |e| match e {
        TransportError::NotATransaction => TransportError::NotAnAnswer,
        other => other,
    };
    if let Ok(text) = core::str::from_utf8(input) {
        let text: String = text.split_whitespace().collect();
        // A binary transaction starts with its version (1 or 2, little-endian), never with a hex
        // digit: hex text and binary cannot be taken for each other.
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            let bytes = Vec::<u8>::from_hex(&text).map_err(|_| TransportError::NotAnAnswer)?;
            return checked_transaction(bytes).map_err(neither);
        }
    }
    checked_transaction(input.to_vec()).map_err(neither)
}

/// The base64 form of a PSBT.
pub fn to_base64(psbt: &[u8]) -> String {
    STANDARD.encode(psbt)
}

/// The base64 text of a PSBT short enough for a single QR code, or `None`.
pub fn single_qr_text(psbt: &[u8]) -> Option<String> {
    let text = to_base64(psbt);
    (text.len() <= SINGLE_QR_MAX_CHARS).then_some(text)
}

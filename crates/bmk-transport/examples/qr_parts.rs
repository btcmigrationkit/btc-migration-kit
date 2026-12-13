//! A PSBT carried by animated QR codes, both ways: the frames a wallet shows to a signer without a
//! cable (UR `crypto-psbt` or BBQr), and the signer's frames read back, in any order, into the same
//! bytes. The transport checks the PSBT's magic and size only; reading it is the job of `bmk-psbt`.
//!
//! ```text
//! cargo run -p bmk-transport --example qr_parts
//! ```

use bmk_transport::{bbqr_encode, read_psbt, ur_encode, BbqrDecoder, BbqrEncoding, Progress, UrDecoder, UrType};

/// The unsigned PSBT of the migration vector `wpkh-at-rest` (`vectors/migration/` in the
/// repository), as base64 text: test keys, regtest.
const PSBT_BASE64: &str = concat!(
    "cHNidP8BAHsCAAAAAq5FPN9IHpnMsiXmUU5OAnq1Pf4vkrkAdQBomQ/e3OAFAQAAAAD9////rkU830gemcyyJeZRTk4CerU9",
    "/i+SuQB1AGiZD97c4AUAAAAAAP3///8B7cEAAAAAAAAWABTyIVqiUugERjiWGDGFj11jsPkv+SwBAAAAAQCvAgAAAAFVVVVV",
    "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVQAAAAAA/////wQwdQAAAAAAABYAFJws6tk6Blg8ElJvsTnEvM7EWSsTIE4A",
    "AAAAAAAWABScLOrZOgZYPBJSb7E5xLzOxFkrE1DDAAAAAAAAFgAUei304+2gq2W0cT2rR9yZUEYe05EgAwAAAAAAABYAFM3n",
    "MHxUShvYtoD5OIjQmxLQLfU6AAAAAAEBHyBOAAAAAAAAFgAUnCzq2ToGWDwSUm+xOcS8zsRZKxMiBgIMv9j+wX4eYDO+3LEk",
    "MzgF9w6kF5EpzL/qfxo+vVDthgxLpDYDAAAAAAAAAAAAAQCvAgAAAAFVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV",
    "VQAAAAAA/////wQwdQAAAAAAABYAFJws6tk6Blg8ElJvsTnEvM7EWSsTIE4AAAAAAAAWABScLOrZOgZYPBJSb7E5xLzOxFkr",
    "E1DDAAAAAAAAFgAUei304+2gq2W0cT2rR9yZUEYe05EgAwAAAAAAABYAFM3nMHxUShvYtoD5OIjQmxLQLfU6AAAAAAEBHzB1",
    "AAAAAAAAFgAUnCzq2ToGWDwSUm+xOcS8zsRZKxMiBgIMv9j+wX4eYDO+3LEkMzgF9w6kF5EpzL/qfxo+vVDthgxLpDYDAAAA",
    "AAAAAAAAIgICyADlRec48EtYOAPEuaiRytvWQ7TEE6BZ8rfTzCQ5jn0MjfybNAAAAAABAAAAAA==",
);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let psbt = read_psbt(PSBT_BASE64.as_bytes())?;

    // To a signer that reads UR codes: fragments of at most 120 bytes, then 2 more frames mixed by
    // the fountain code, for a camera that misses one.
    let ur_frames = ur_encode(&psbt, UrType::CryptoPsbt, 120, 2)?;
    // To a signer that reads BBQr (a Coldcard Q): zlib, then base32, each part fitting a QR code of
    // version 12 at most.
    let bbqr_parts = bbqr_encode(&psbt, BbqrEncoding::Zlib, 12)?;
    println!("{} bytes: {} UR frames, {} BBQr parts", psbt.len(), ur_frames.len(), bbqr_parts.len());

    // The signer's frames come back in any order; each decoder says when it holds the whole PSBT.
    let mut ur = UrDecoder::new();
    for frame in ur_frames.iter().rev() {
        if ur.receive(frame)? == Progress::Complete {
            break;
        }
    }
    let from_ur = ur.message()?.ok_or("the UR frames are incomplete")?;
    let mut bbqr = BbqrDecoder::new();
    for part in bbqr_parts.iter().rev() {
        bbqr.receive(part)?;
    }
    let from_bbqr = bbqr.message().ok_or("the BBQr parts are incomplete")?;

    assert_eq!(from_ur, psbt);
    assert_eq!(from_bbqr, &psbt[..]);
    println!("read back from both: the same {} bytes", from_ur.len());
    Ok(())
}

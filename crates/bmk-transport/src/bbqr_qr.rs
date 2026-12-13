//! Animated BBQr QR codes (Coinkite, public domain): a short header, then the data in base32 or
//! hex, optionally compressed with zlib. Coldcard Q and Krux display and read it, SeedSigner
//! reads it, and so do Sparrow and a dozen other wallets. A PSBT travels as file type `P`; a
//! signed transaction as `T`, the type a Coldcard Q shows a finalized transaction above 920 bytes
//! in, and one of the forms Sparrow shows it in.

use bbqr::continuous_join::{ContinuousJoinResult, ContinuousJoiner};
use bbqr::encode::Encoding;
use bbqr::file_type::FileType;
use bbqr::qr::Version;
use bbqr::split::{Split, SplitOptions};

use crate::text::{checked, checked_transaction};
use crate::{Answer, Progress, TransportError};

/// How a BBQr code carries its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbqrEncoding {
    /// zlib, then base32: the shortest, and what Coldcard writes.
    Zlib,
    /// base32 without compression.
    Base32,
    /// hex.
    Hex,
}

impl BbqrEncoding {
    fn inner(self) -> Encoding {
        match self {
            Self::Zlib => Encoding::Zlib,
            Self::Base32 => Encoding::Base32,
            Self::Hex => Encoding::Hex,
        }
    }
}

/// The parts of a BBQr code carrying `psbt`, each sized for a QR code of version at most
/// `max_version` (1 to 40; smaller codes are easier for a camera).
pub fn bbqr_encode(psbt: &[u8], encoding: BbqrEncoding, max_version: u8) -> Result<Vec<String>, TransportError> {
    let max_version =
        Version::try_from(max_version).map_err(|_| TransportError::Parameter("a QR version of 1 to 40"))?;
    let psbt = checked(psbt.to_vec())?;
    let options = SplitOptions { encoding: encoding.inner(), max_version, ..SplitOptions::default() };
    let split =
        Split::try_from_data(&psbt, FileType::Psbt, options).map_err(|e| TransportError::Bbqr(e.to_string()))?;
    Ok(split.parts)
}

/// Reads the parts of a BBQr code in any order and gives back the PSBT; made by
/// [`BbqrDecoder::for_answers`], the PSBT or the transaction of a signer's answer.
#[derive(Default)]
pub struct BbqrDecoder {
    joiner: ContinuousJoiner,
    received: usize,
    transactions: bool,
    data: Option<Answer>,
}

impl BbqrDecoder {
    /// A decoder that has read nothing, and reads a PSBT only (file type `P`).
    pub fn new() -> Self {
        Self::default()
    }

    /// A decoder of a signer's answer, that has read nothing: a PSBT (file type `P`) or the
    /// transaction the signer finalized (file type `T`), read by [`Self::answer`].
    pub fn for_answers() -> Self {
        Self { transactions: true, ..Self::default() }
    }

    fn file_type_error(&self, byte: u8) -> TransportError {
        if self.transactions {
            TransportError::BbqrAnswerFileType(char::from(byte))
        } else {
            TransportError::BbqrFileType(char::from(byte))
        }
    }

    /// Reads one part, as a QR reader gives it (surrounding white space ignored).
    pub fn receive(&mut self, part: &str) -> Result<Progress, TransportError> {
        let part = part.trim();
        // The file type is the fourth character of the header `B$` + encoding + type.
        match part.as_bytes().get(3) {
            Some(b'P') | None => {}
            Some(b'T') if self.transactions => {}
            Some(&other) => return Err(self.file_type_error(other)),
        }
        self.received += 1;
        match self.joiner.add_part(part.to_string()).map_err(|e| TransportError::Bbqr(e.to_string()))? {
            ContinuousJoinResult::Complete(joined) => {
                self.data = Some(match joined.file_type {
                    FileType::Psbt => Answer::Psbt(checked(joined.data)?),
                    FileType::Transaction if self.transactions => {
                        Answer::Transaction(checked_transaction(joined.data)?)
                    }
                    other => return Err(self.file_type_error(other.as_byte())),
                });
                Ok(Progress::Complete)
            }
            ContinuousJoinResult::InProgress { parts_left } => {
                Ok(Progress::InProgress { received: self.received, expected: self.received + parts_left })
            }
            ContinuousJoinResult::NotStarted => Ok(Progress::InProgress { received: self.received, expected: 0 }),
        }
    }

    /// The PSBT, once every part is read; `None` before, and for a transaction.
    pub fn message(&self) -> Option<&[u8]> {
        match &self.data {
            Some(Answer::Psbt(psbt)) => Some(psbt),
            _ => None,
        }
    }

    /// The signer's answer, PSBT or transaction, once every part is read; `None` before.
    pub fn answer(&self) -> Option<&Answer> {
        self.data.as_ref()
    }
}

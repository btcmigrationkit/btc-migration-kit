//! Animated BBQr QR codes (Coinkite, public domain): a short header, then the data in base32 or
//! hex, optionally compressed with zlib. Coldcard Q and Krux display and read it, SeedSigner
//! reads it, and so do Sparrow and a dozen other wallets. A PSBT travels as file type `P`; a
//! signed transaction as `T`, the type a Coldcard Q shows a finalized transaction above 920 bytes
//! in, and one of the forms Sparrow shows it in.

use std::collections::BTreeSet;

use bbqr::continuous_join::{ContinuousJoinResult, ContinuousJoiner};
use bbqr::encode::Encoding;
use bbqr::file_type::FileType;
use bbqr::join::Joined;
use bbqr::qr::Version;
use bbqr::split::{Split, SplitOptions};
use bitcoin::hashes::{sha256, Hash as _};

use crate::text::{checked, checked_transaction};
use crate::{Answer, Progress, Reading, TransportError};

/// The position of the file type in a part's header `B$` + encoding + file type (BBQr).
const FILE_TYPE_POSITION: usize = 3;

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
///
/// # Errors
///
/// [`TransportError::Parameter`] for a version outside 1 to 40; those of the PSBT's check
/// ([`TransportError::NotAPsbt`], [`TransportError::TooLarge`]); [`TransportError::Bbqr`] when the
/// PSBT does not fit the parts a BBQr code can have.
pub fn bbqr_encode(psbt: &[u8], encoding: BbqrEncoding, max_version: u8) -> Result<Vec<String>, TransportError> {
    let max_version =
        Version::try_from(max_version).map_err(|_| TransportError::Parameter("a QR version of 1 to 40"))?;
    let psbt = checked(psbt.to_vec())?;
    let options = SplitOptions { encoding: encoding.inner(), max_version, ..SplitOptions::default() };
    let split = Split::try_from_data(&psbt, FileType::Psbt, options)
        .map_err(|error| TransportError::Bbqr(error.to_string()))?;
    Ok(split.parts)
}

/// Reads the parts of a BBQr code in any order and gives back the PSBT; made by
/// [`BbqrDecoder::for_answers`], the PSBT or the transaction of a signer's answer. A part refused
/// does not count as received; once the code is complete, a part of another code is refused.
#[derive(Default)]
pub struct BbqrDecoder {
    joiner: ContinuousJoiner,
    reading: Reading,
    received: usize,
    /// The SHA-256 of each part accepted. The joiner refuses a part of another header, and another
    /// content at an index already read, so that these are the parts of one code, at most 1,295:
    /// once it is complete, a part is told from a part of another code without keeping its text.
    parts_read: BTreeSet<sha256::Hash>,
    data: Option<Answer>,
}

impl BbqrDecoder {
    /// A decoder that has read nothing, and reads a PSBT only (file type `P`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A decoder of a signer's answer, that has read nothing: a PSBT (file type `P`) or the
    /// transaction the signer finalized (file type `T`), read by [`Self::answer`].
    #[must_use]
    pub fn for_answers() -> Self {
        Self { reading: Reading::SignerAnswer, ..Self::default() }
    }

    fn file_type_error(&self, byte: u8) -> TransportError {
        match self.reading {
            Reading::SignerAnswer => TransportError::BbqrAnswerFileType(char::from(byte)),
            Reading::Psbt => TransportError::BbqrFileType(char::from(byte)),
        }
    }

    /// Refuses a part whose header names a file type the decoder does not read.
    fn check_file_type(&self, part: &str) -> Result<(), TransportError> {
        match (part.as_bytes().get(FILE_TYPE_POSITION), self.reading) {
            (Some(b'P') | None, _) | (Some(b'T'), Reading::SignerAnswer) => Ok(()),
            (Some(&other), _) => Err(self.file_type_error(other)),
        }
    }

    /// Reads one part, as a QR reader gives it (surrounding white space ignored).
    ///
    /// # Errors
    ///
    /// [`TransportError::BbqrFileType`] or [`TransportError::BbqrAnswerFileType`] for a file type
    /// the decoder does not read; [`TransportError::Bbqr`] for a part the BBQr decoder refuses;
    /// [`TransportError::BbqrMixedParts`] for a part of another code once the code is complete;
    /// those of the PSBT's or the transaction's check once the code is complete.
    pub fn receive(&mut self, part: &str) -> Result<Progress, TransportError> {
        let part = part.trim();
        self.check_file_type(part)?;
        if self.data.is_some() {
            return self.receive_after_complete(part);
        }
        let joined = self.joiner.add_part(part.to_string()).map_err(|error| TransportError::Bbqr(error.to_string()))?;
        // The joiner takes an empty part for no part at all.
        if !part.is_empty() {
            self.received += 1;
            self.parts_read.insert(sha256::Hash::hash(part.as_bytes()));
        }
        match joined {
            ContinuousJoinResult::Complete(joined) => {
                self.data = Some(self.answer_of(joined)?);
                Ok(Progress::Complete)
            }
            ContinuousJoinResult::InProgress { parts_left } => {
                Ok(Progress::InProgress { received: self.received, expected: self.received + parts_left })
            }
            ContinuousJoinResult::NotStarted => Ok(Progress::InProgress { received: self.received, expected: 0 }),
        }
    }

    /// Once the code is complete, a part already read changes nothing and any other is refused.
    fn receive_after_complete(&self, part: &str) -> Result<Progress, TransportError> {
        let is_part_read = part.is_empty() || self.parts_read.contains(&sha256::Hash::hash(part.as_bytes()));
        if !is_part_read {
            return Err(TransportError::BbqrMixedParts);
        }
        Ok(Progress::Complete)
    }

    /// The PSBT or the transaction the parts joined carry, checked.
    fn answer_of(&self, joined: Joined) -> Result<Answer, TransportError> {
        match (joined.file_type, self.reading) {
            (FileType::Psbt, _) => checked(joined.data).map(Answer::Psbt),
            (FileType::Transaction, Reading::SignerAnswer) => checked_transaction(joined.data).map(Answer::Transaction),
            (other, _) => Err(self.file_type_error(other.as_byte())),
        }
    }

    /// The PSBT, once every part is read; `None` before, and for a transaction.
    #[must_use]
    pub fn message(&self) -> Option<&[u8]> {
        match &self.data {
            Some(Answer::Psbt(psbt)) => Some(psbt),
            _ => None,
        }
    }

    /// The signer's answer, PSBT or transaction, once every part is read; `None` before.
    #[must_use]
    pub fn answer(&self) -> Option<&Answer> {
        self.data.as_ref()
    }
}

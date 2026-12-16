//! Moving a PSBT between the kit and a signer: a file or a pasted text (binary, base64 or hex),
//! an animated UR QR code (`ur:psbt`, and the deprecated `ur:crypto-psbt` many signers still use)
//! or an animated BBQr QR code. A single short PSBT can also travel as one QR code of base64 text.
//!
//! The signer's answer comes back the same ways, as a PSBT or, from a signer that completed the
//! signatures, as the transaction it finalized: Coldcard shows it as one QR code of hex or as a BBQr
//! code of type `T` and writes it to `-final.txn` in hex, Passport writes the same file, Sparrow
//! shows it as `ur:bytes` or a BBQr code of type `T` and saves it in hex ([`read_answer`],
//! [`UrDecoder::for_answers`], [`BbqrDecoder::for_answers`]).
//!
//! The transport only carries bytes: it checks the PSBT magic and the size, never the content; a
//! transaction, which has no magic, is held to [`MAX_TX_BYTES`] and must decode as one whole
//! transaction. Reading and checking a PSBT is the job of the PSBT crate, and holding an answer to
//! the plan the job of the finalization.
//!
//! Every decoder is bounded before it allocates. A text is held to twice the limit before it is
//! decoded, and a UR frame to the length of the largest message in bytewords. A UR frame announces
//! how many fragments the message has, and the fountain decoder sizes its tables by that number: a
//! single frame that announces millions of fragments made a JavaScript decoder allocate 144 MB.
//! Each frame is read here first, and refused above [`UR_MAX_PARTS`]; its fountain part is held to
//! a message within [`MAX_PSBT_BYTES`] and to fragments that split that message as an encoder does,
//! before anything of it is kept; the mixed frames kept weigh at most four times the message they
//! announce (4 MiB at least), each combining at most 1,024 fragments not yet known (a frame past a
//! bound is set aside as a lost one); and the message is assembled once, in time linear in its
//! size. BBQr numbers its parts on two base-36 digits (at most 1,295) and caps its decompression at
//! 16 MiB; the result is then held to [`MAX_PSBT_BYTES`] like any other.
//!
//! A decoder changes nothing for a frame it refuses, and refuses a frame of another message than
//! the one it has read, once that one is complete as well as before.

mod bbqr_qr;
mod cbor;
mod error;
mod text;
mod ur_qr;

pub use bbqr_qr::{bbqr_encode, BbqrDecoder, BbqrEncoding};
pub use error::TransportError;
pub use text::{read_answer, read_psbt, single_qr_text, to_base64, PSBT_MAGIC, SINGLE_QR_MAX_CHARS};
pub use ur_qr::{
    sign_request_cbor, sign_request_encode, sign_request_id, ur_encode, UrDecoder, UrType, SIGN_REQUEST_ORIGIN,
    UR_MAX_PARTS,
};

/// The largest PSBT the kit accepts from any transport: 4 MB. A PSBT of a migration carries, for
/// every input, the full previous transaction (so that a signer can check the amount of a
/// segwit v0 input); a standard transaction weighs at most 400,000 weight units, so this leaves
/// room for about ten of the largest ones, and far more of the usual ones.
pub const MAX_PSBT_BYTES: usize = 4_000_000;

/// The largest transaction the kit accepts as a signer's answer: 4,000,000 bytes, more than any
/// transaction can be. A block weighs at most 4,000,000 weight units, and each byte of a
/// transaction weighs at least one.
pub const MAX_TX_BYTES: usize = 4_000_000;

/// A signer's answer, as a transport carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A PSBT, signed, finalized or not: its bytes, the magic and the size checked.
    Psbt(Vec<u8>),
    /// The transaction a signer finalized once its signatures were complete: its bytes, one whole
    /// transaction in the consensus encoding, the size checked. Nothing of it is trusted yet:
    /// holding it to the plan is the finalization's job.
    Transaction(Vec<u8>),
}

/// What a decoder reads: a PSBT only, or a signer's answer, a PSBT or the transaction the signer
/// finalized.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Reading {
    /// A PSBT only.
    #[default]
    Psbt,
    /// A signer's answer.
    SignerAnswer,
}

/// Where a decoder stands after a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// More frames are needed.
    InProgress {
        /// Frames accepted so far, duplicates included; a frame refused is not counted.
        received: usize,
        /// Fragments (UR) or parts (BBQr) the message has.
        expected: usize,
    },
    /// The message is complete.
    Complete,
}

use core::fmt;

/// Why a PSBT, or a signer's answer, could not be carried.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportError {
    /// The bytes do not start with the PSBT magic `psbt\xff`.
    NotAPsbt,
    /// More bytes than the kit accepts.
    TooLarge {
        /// The size received, or announced.
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// The text is neither a binary PSBT, nor base64, nor hex.
    UnknownText,
    /// Base64 that does not decode.
    InvalidBase64,
    /// Hex that does not decode.
    InvalidHex,
    /// A UR frame that is not `ur:psbt` or `ur:crypto-psbt`.
    UrType(String),
    /// A UR frame that announces more fragments than [`crate::UR_MAX_PARTS`].
    UrTooManyParts {
        /// The fragment count the frame announces.
        announced: usize,
        /// The limit.
        limit: usize,
    },
    /// A frame of another UR type, or of another message, than the frames already received.
    UrMixedFrames,
    /// A UR frame or message the UR decoder refuses.
    Ur(String),
    /// A UR payload that is not one CBOR byte string.
    Cbor(String),
    /// A BBQr part the BBQr decoder refuses.
    Bbqr(String),
    /// A BBQr part of another file type than a PSBT.
    BbqrFileType(char),
    /// An encoding parameter out of range.
    Parameter(&'static str),
    /// A signer's answer that is neither a PSBT (binary, base64 or hex) nor a transaction (binary
    /// or hex).
    NotAnAnswer,
    /// Bytes carried as a transaction (a BBQr code of type `T`) that do not decode as one whole
    /// transaction.
    NotATransaction,
    /// A transaction larger than [`crate::MAX_TX_BYTES`].
    TransactionTooLarge {
        /// The size received.
        len: usize,
        /// The limit.
        limit: usize,
    },
    /// A UR frame of a signer's answer that is not `ur:psbt`, `ur:crypto-psbt` or `ur:bytes`.
    UrAnswerType(String),
    /// A BBQr part of a signer's answer of another file type than a PSBT or a transaction.
    BbqrAnswerFileType(char),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAPsbt => write!(f, "not a PSBT: the bytes do not start with the PSBT magic"),
            Self::TooLarge { len, limit } => {
                write!(f, "PSBT of {len} bytes refused: the limit is {limit} bytes")
            }
            Self::UnknownText => write!(f, "neither a binary PSBT, nor base64, nor hex"),
            Self::InvalidBase64 => write!(f, "base64 that does not decode"),
            Self::InvalidHex => write!(f, "hex that does not decode"),
            Self::UrType(t) => write!(f, "UR type {t:?} is not a PSBT (psbt or crypto-psbt expected)"),
            Self::UrTooManyParts { announced, limit } => {
                write!(f, "UR frame announcing {announced} fragments refused: the limit is {limit}")
            }
            Self::UrMixedFrames => write!(f, "UR frame of another message than the frames already read"),
            Self::Ur(e) => write!(f, "UR: {e}"),
            Self::Cbor(e) => write!(f, "UR payload: {e}"),
            Self::Bbqr(e) => write!(f, "BBQr: {e}"),
            Self::BbqrFileType(c) => write!(f, "BBQr file type {c:?} is not a PSBT (P expected)"),
            Self::Parameter(p) => write!(f, "parameter out of range: {p}"),
            Self::NotAnAnswer => write!(
                f,
                "neither a PSBT (binary, base64 or hex) nor a transaction the signer finalized (binary or hex)"
            ),
            Self::NotATransaction => write!(f, "not a transaction: the bytes do not decode as one whole transaction"),
            Self::TransactionTooLarge { len, limit } => {
                write!(f, "transaction of {len} bytes refused: the limit is {limit} bytes")
            }
            Self::UrAnswerType(t) => {
                write!(f, "UR type {t:?} is neither a PSBT nor a transaction (psbt, crypto-psbt, bytes or sign-response expected)")
            }
            Self::BbqrAnswerFileType(c) => {
                write!(f, "BBQr file type {c:?} is neither a PSBT nor a transaction (P or T expected)")
            }
        }
    }
}

impl std::error::Error for TransportError {}

//! PSBT versions for the btc-migration-kit.
//!
//! Bitcoin Core 32 creates PSBT version 2 (BIP 370) by default, while a part of the signers in
//! service read only version 0 (BIP 174): the libraries of `SeedSigner`, Krux and Specter DIY had
//! no version 2 at the time of writing. The kit therefore **writes version 0 by default**, reads
//! both, converts for the signer in use, and keeps the fields it does not know (BIP 174 requires
//! it).
//!
//! Version 0 cannot hold everything version 2 can: per-input lock time requirements collapse into
//! one lock time, and the modifiable flags of a PSBT still under construction are dropped. A
//! conversion to version 0 says what it loses ([`Written::degraded`]), and [`write()`] refuses to
//! lose anything unless asked.

mod signer;

pub use psbt_v2::{Degraded, Psbt};
pub use signer::{QrPreference, Signer, SignerSource};

use core::fmt;
use core::ops::RangeInclusive;

use bitcoin::psbt::raw;

/// A PSBT version this crate reads and writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsbtVersion {
    /// BIP 174, with a global unsigned transaction.
    V0,
    /// BIP 370, with per-input and per-output transaction fields.
    V2,
}

/// A PSBT read from bytes, and the version it was written in.
#[derive(Debug)]
pub struct ReadPsbt {
    /// The PSBT, in the version-independent model of `psbt-v2`.
    pub psbt: Psbt,
    /// The version of the bytes it came from.
    pub version: PsbtVersion,
}

/// A PSBT written in a version, and what the version could not hold.
#[derive(Debug)]
pub struct Written {
    /// The serialized PSBT.
    pub bytes: Vec<u8>,
    /// What a version 0 encoding lost; empty for version 2.
    pub degraded: Option<Degraded>,
}

/// Why a PSBT could not be read or written.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PsbtError {
    /// The bytes are a PSBT of neither version 0 nor version 2; both decoders' reasons.
    Unreadable {
        /// Why the version 0 decoder refused.
        as_v0: String,
        /// Why the version 2 decoder refused.
        as_v2: String,
    },
    /// The per-input lock time requirements conflict: no single lock time satisfies them.
    LockTime(String),
    /// Writing version 0 would lose information, and that was not allowed.
    WouldDegrade(String),
    /// A version 0 PSBT carrying a field BIP 370 defines for version 2 only, which version 0 excludes.
    /// rust-bitcoin, which predates BIP 370, reads such a key as an unknown one; this crate refuses
    /// it and names it, so that the two parsers of the kit disagree by a written rule (Trail of Bits
    /// TK3-19).
    Version2FieldInVersion0 {
        /// The map the key is in.
        map: PsbtMap,
        /// The key type, one of those BIP 370 defines for that map.
        key_type: u8,
    },
}

/// A map of a PSBT (BIP 174): the global map, or the map of one input or one output, by position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsbtMap {
    /// The global map.
    Global,
    /// The map of the input at this position.
    Input(usize),
    /// The map of the output at this position.
    Output(usize),
}

impl fmt::Display for PsbtMap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => write!(formatter, "the global map"),
            Self::Input(position) => write!(formatter, "the map of input {position}"),
            Self::Output(position) => write!(formatter, "the map of output {position}"),
        }
    }
}

/// The global key types BIP 370 defines, excluded from version 0: `PSBT_GLOBAL_TX_VERSION` (0x02),
/// `PSBT_GLOBAL_FALLBACK_LOCKTIME` (0x03), `PSBT_GLOBAL_INPUT_COUNT` (0x04),
/// `PSBT_GLOBAL_OUTPUT_COUNT` (0x05) and `PSBT_GLOBAL_TX_MODIFIABLE` (0x06).
const BIP_370_GLOBAL_KEY_TYPES: RangeInclusive<u8> = 0x02..=0x06;

/// The input key types BIP 370 defines, excluded from version 0: `PSBT_IN_PREVIOUS_TXID` (0x0e),
/// `PSBT_IN_OUTPUT_INDEX` (0x0f), `PSBT_IN_SEQUENCE` (0x10), `PSBT_IN_REQUIRED_TIME_LOCKTIME` (0x11)
/// and `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` (0x12).
const BIP_370_INPUT_KEY_TYPES: RangeInclusive<u8> = 0x0e..=0x12;

/// The output key types BIP 370 defines, excluded from version 0: `PSBT_OUT_AMOUNT` (0x03) and
/// `PSBT_OUT_SCRIPT` (0x04).
const BIP_370_OUTPUT_KEY_TYPES: RangeInclusive<u8> = 0x03..=0x04;

impl fmt::Display for PsbtError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable { as_v0, as_v2 } => {
                write!(formatter, "not a readable PSBT: as version 0, {as_v0}; as version 2, {as_v2}")
            }
            Self::LockTime(reason) => write!(formatter, "conflicting lock time requirements: {reason}"),
            Self::WouldDegrade(what) => write!(formatter, "writing version 0 would lose {what}"),
            Self::Version2FieldInVersion0 { map, key_type } => write!(
                formatter,
                "not a readable PSBT: a version 0 PSBT carrying in {map} the key type 0x{key_type:02x}, \
                 which BIP 370 defines for version 2 only"
            ),
        }
    }
}

impl std::error::Error for PsbtError {}

/// Reads a PSBT of version 0 or 2. A version 0 PSBT carries its version implicitly (no version
/// field, or 0) and a global unsigned transaction; a version 2 PSBT carries version 2 and none.
/// Any other version, a key given twice, a version 0 PSBT carrying a field of version 2, or bytes
/// after the PSBT are refused.
///
/// # Errors
///
/// [`PsbtError::Version2FieldInVersion0`] when the bytes are a version 0 PSBT that carries a key
/// type BIP 370 defines for version 2 only; else [`PsbtError::Unreadable`], with the reasons of both
/// decoders, when the bytes are a PSBT of neither version.
pub fn read(bytes: &[u8]) -> Result<ReadPsbt, PsbtError> {
    let as_v0 = match psbt_v2::PsbtV0::deserialize(bytes) {
        Ok(version_0) => return Ok(ReadPsbt { psbt: version_0.into_psbt(), version: PsbtVersion::V0 }),
        Err(reason) => reason.to_string(),
    };
    match Psbt::deserialize_unresolved(bytes) {
        Ok(psbt) => Ok(ReadPsbt { psbt, version: PsbtVersion::V2 }),
        Err(reason) => Err(refusal_of(bytes, as_v0, reason.to_string())),
    }
}

/// Why neither version reads `bytes`. The kit reads a signer's answer with this crate, then with
/// rust-bitcoin; rust-bitcoin, written before BIP 370, takes a version 2 field in a version 0 PSBT
/// for an unknown key and keeps it. When it reads the bytes and such a field is there, the refusal
/// names it; otherwise it gives both decoders' reasons.
fn refusal_of(bytes: &[u8], as_v0: String, as_v2: String) -> PsbtError {
    match version_2_field_read_as_unknown(bytes) {
        Some((map, key_type)) => PsbtError::Version2FieldInVersion0 { map, key_type },
        None => PsbtError::Unreadable { as_v0, as_v2 },
    }
}

/// The first key of a type BIP 370 defines that rust-bitcoin, reading `bytes` as version 0, keeps
/// among its unknown keys: in the global map, then in the inputs, then in the outputs.
fn version_2_field_read_as_unknown(bytes: &[u8]) -> Option<(PsbtMap, u8)> {
    let version_0 = bitcoin::psbt::Psbt::deserialize(bytes).ok()?;
    if let Some(key_type) = first_key_type_among(&version_0.unknown, &BIP_370_GLOBAL_KEY_TYPES) {
        return Some((PsbtMap::Global, key_type));
    }
    for (position, input) in version_0.inputs.iter().enumerate() {
        if let Some(key_type) = first_key_type_among(&input.unknown, &BIP_370_INPUT_KEY_TYPES) {
            return Some((PsbtMap::Input(position), key_type));
        }
    }
    for (position, output) in version_0.outputs.iter().enumerate() {
        if let Some(key_type) = first_key_type_among(&output.unknown, &BIP_370_OUTPUT_KEY_TYPES) {
            return Some((PsbtMap::Output(position), key_type));
        }
    }
    None
}

/// The first type of `unknown_keys` within `key_types`.
fn first_key_type_among<Value>(
    unknown_keys: &std::collections::BTreeMap<raw::Key, Value>,
    key_types: &RangeInclusive<u8>,
) -> Option<u8> {
    unknown_keys.keys().map(|key| key.type_value).find(|key_type| key_types.contains(key_type))
}

/// What a version 0 encoding may do with information it cannot hold (a version 2 lock time per
/// input, a field version 0 has no place for).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Degradation {
    /// Refuse to write: nothing is dropped. What the kit itself does with every PSBT it writes or
    /// reads.
    Refuse,
    /// Drop it, and report the loss in [`Written::degraded`].
    Allow,
}

/// Writes `psbt` in `version`. For version 0, `degradation` says whether information version 0
/// cannot hold may be dropped; the loss is reported either way.
///
/// # Errors
///
/// For version 0: [`PsbtError::LockTime`] when no single lock time satisfies the inputs, and
/// [`PsbtError::WouldDegrade`] when information would be lost under [`Degradation::Refuse`].
pub fn write(psbt: Psbt, version: PsbtVersion, degradation: Degradation) -> Result<Written, PsbtError> {
    match version {
        PsbtVersion::V2 => Ok(Written { bytes: psbt.serialize(), degraded: None }),
        PsbtVersion::V0 => {
            let version_0 =
                psbt_v2::PsbtV0::from_psbt(psbt).map_err(|reason| PsbtError::LockTime(reason.to_string()))?;
            let degraded = version_0.degraded();
            if !degraded.is_empty() && degradation == Degradation::Refuse {
                return Err(PsbtError::WouldDegrade(describe_loss(&degraded)));
            }
            Ok(Written { bytes: version_0.serialize(), degraded: Some(degraded) })
        }
    }
}

/// Reads a PSBT of either version and writes it in `version`.
///
/// # Errors
///
/// Those of [`read`], then those of [`write()`].
pub fn convert(bytes: &[u8], version: PsbtVersion, degradation: Degradation) -> Result<Written, PsbtError> {
    write(read(bytes)?.psbt, version, degradation)
}

/// Writes a PSBT in the version `signer` reads.
///
/// # Errors
///
/// Those of [`convert`].
pub fn for_signer(bytes: &[u8], signer: Signer, degradation: Degradation) -> Result<Written, PsbtError> {
    convert(bytes, signer.psbt_version(), degradation)
}

/// What a version 0 encoding loses, in words.
fn describe_loss(degraded: &Degraded) -> String {
    let mut parts = Vec::new();
    if degraded.lock_time_inputs > 0 {
        parts.push(format!("the lock time requirements of {} input(s)", degraded.lock_time_inputs));
    }
    if degraded.tx_modifiable_flags.is_some() {
        parts.push("the modifiable flags".to_string());
    }
    if parts.is_empty() {
        parts.push("version 2 metadata".to_string());
    }
    parts.join(" and ")
}

//! Animated UR QR codes (BCR-2020-005 fountain codes) carrying a PSBT as one CBOR byte string.
//!
//! The Blockchain Commons registry names the type `psbt` (tag 40310) and deprecates
//! `crypto-psbt` (tag 310), which it recommends reading but no longer writing. Many signers in
//! service still write and read only `crypto-psbt`: both are read here, and the writer chooses.
//!
//! A signer's answer may also come as `ur:bytes` (BCR-2020-006, one CBOR byte string): Sparrow
//! shows a finalized transaction that way by default. [`UrDecoder::for_answers`] reads it, a PSBT
//! by its magic, else a transaction.
//!
//! An NGRAVE ZERO signs by NGRAVE's signing protocol (NBCR-2023-003): the PSBT travels in a
//! `sign-request` ([`sign_request_encode`]) and comes back in a `sign-response`, whose signature,
//! a PSBT or the transaction finalized, [`UrDecoder::for_answers`] reads too.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::hashes::{sha256, Hash as _};

use crate::cbor::{
    self, Head, MAJOR_ARRAY, MAJOR_BYTE_STRING, MAJOR_MAP, MAJOR_TAG, MAJOR_TEXT_STRING, MAJOR_UNSIGNED_INTEGER,
    TAG_UUID,
};
use crate::text::{checked, checked_answer};
use crate::{Answer, Progress, Reading, TransportError, MAX_PSBT_BYTES};

/// The most fragments a UR frame may announce. At the default 120-byte fragments that is a
/// message of 1.2 MB, far more than a camera reads in practice.
pub const UR_MAX_PARTS: usize = 10_000;

/// The shortest fragments the encoders write, in bytes: shorter ones would make a code of many
/// frames for nothing.
const UR_MIN_FRAGMENT_BYTES: usize = 10;

/// The longest fragments the encoders write, in bytes: a frame of more no longer fits a QR code a
/// camera reads.
const UR_MAX_FRAGMENT_BYTES: usize = 2_000;

/// The scheme every UR starts with (BCR-2020-005).
const UR_SCHEME: &str = "ur:";

/// The UR type of a signer's answer carried as one CBOR byte string (BCR-2020-006).
const BYTES_TYPE: &str = "bytes";

/// The UR type of NGRAVE's request (NBCR-2023-003).
const SIGN_REQUEST_TYPE: &str = "sign-request";

/// The UR type of NGRAVE's response (NBCR-2023-003).
const SIGN_RESPONSE_TYPE: &str = "sign-response";

/// The UR type a PSBT travels under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrType {
    /// `ur:psbt`, the current name in the registry.
    Psbt,
    /// `ur:crypto-psbt`, deprecated by the registry and still the one many signers use.
    CryptoPsbt,
}

impl UrType {
    /// The type as it appears after `ur:`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Psbt => "psbt",
            Self::CryptoPsbt => "crypto-psbt",
        }
    }

    fn parse(type_name: &str) -> Result<Self, TransportError> {
        match type_name {
            "psbt" => Ok(Self::Psbt),
            "crypto-psbt" => Ok(Self::CryptoPsbt),
            other => Err(TransportError::UrType(other.to_string())),
        }
    }
}

/// The error of the `ur` crate, as the transport reports it.
fn ur_refusal(error: &ur::ur::Error) -> TransportError {
    TransportError::Ur(error.to_string())
}

// ---- Encoding --------------------------------------------------------------------------------------

/// The frames of an animated UR of `type_name` carrying the payload `payload_of` makes of `psbt`:
/// the pure fragments of at most `max_fragment_len` bytes, then `extra` mixed fountain frames, so
/// that a camera that misses frames still completes the message. Upper case, which the QR
/// alphanumeric mode packs tighter. The one encoder of [`ur_encode`] and [`sign_request_encode`].
fn encode_frames(
    psbt: &[u8],
    type_name: &str,
    max_fragment_len: usize,
    extra: usize,
    payload_of: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<Vec<String>, TransportError> {
    if !(UR_MIN_FRAGMENT_BYTES..=UR_MAX_FRAGMENT_BYTES).contains(&max_fragment_len) {
        return Err(TransportError::Parameter("UR fragments of 10 to 2,000 bytes"));
    }
    let psbt = checked(psbt.to_vec())?;
    let payload = payload_of(&psbt);
    let mut encoder = ur::Encoder::new(&payload, max_fragment_len, type_name).map_err(|error| ur_refusal(&error))?;
    let fragment_count = encoder.fragment_count();
    if fragment_count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: fragment_count, limit: UR_MAX_PARTS });
    }
    let frame_count =
        fragment_count.checked_add(extra).ok_or(TransportError::Parameter("a number of extra frames that adds up"))?;
    let mut frames = Vec::new();
    for _ in 0..frame_count {
        let frame = encoder.next_part().map_err(|error| ur_refusal(&error))?;
        frames.push(frame.to_ascii_uppercase());
    }
    Ok(frames)
}

/// The frames of an animated UR QR code carrying `psbt`: the pure fragments of at most
/// `max_fragment_len` bytes, then `extra` mixed fountain frames, so that a camera that misses
/// frames still completes the message. Upper case, which the QR alphanumeric mode packs tighter.
///
/// # Errors
///
/// [`TransportError::Parameter`] for fragments outside 10 to 2,000 bytes; those of the PSBT's
/// check ([`TransportError::NotAPsbt`], [`TransportError::TooLarge`]);
/// [`TransportError::UrTooManyParts`] for a message of more than [`UR_MAX_PARTS`] fragments.
pub fn ur_encode(
    psbt: &[u8],
    ur_type: UrType,
    max_fragment_len: usize,
    extra: usize,
) -> Result<Vec<String>, TransportError> {
    encode_frames(psbt, ur_type.as_str(), max_fragment_len, extra, cbor::write_byte_string)
}

// ---- NGRAVE's signing protocol (NBCR-2023-003) --------------------------------------------------------

/// The origin a `sign-request` names the kit by.
pub const SIGN_REQUEST_ORIGIN: &str = "BTC Migration Kit";

/// The members of the kit's `sign-request` map: request-id, coin identity, sign data and origin.
const SIGN_REQUEST_MEMBERS: usize = 4;

/// The key of the request-id in a `sign-request` (NBCR-2023-003, section III-1).
const SIGN_REQUEST_KEY_REQUEST_ID: u64 = 1;

/// The key of the coin identity in a `sign-request` (NBCR-2023-003, section III-1).
const SIGN_REQUEST_KEY_COIN_IDENTITY: u64 = 2;

/// The key of the sign data, the PSBT, in a `sign-request` (NBCR-2023-003, section III-1).
const SIGN_REQUEST_KEY_SIGN_DATA: u64 = 4;

/// The key of the origin in a `sign-request` (NBCR-2023-003, section III-1).
const SIGN_REQUEST_KEY_ORIGIN: u64 = 5;

/// The tag of a coin identity (NBCR-2023-003, tag 41401).
const TAG_COIN_IDENTITY: u64 = 41_401;

/// The members of a coin identity: its curve and its coin type.
const COIN_IDENTITY_MEMBERS: usize = 2;

/// The key of the curve in a coin identity (NBCR-2023-003).
const COIN_IDENTITY_KEY_CURVE: u64 = 1;

/// The key of the SLIP-44 coin type in a coin identity (NBCR-2023-003).
const COIN_IDENTITY_KEY_COIN_TYPE: u64 = 2;

/// The curve secp256k1 in a coin identity (NBCR-2023-003, curve 8).
const CURVE_SECP256K1: u64 = 8;

/// The bytes of a UUID (RFC 9562).
const UUID_BYTES: usize = 16;

/// The byte of a UUID whose four high bits are its version (RFC 9562, section 4.2).
const UUID_VERSION_BYTE: usize = 6;

/// What the version byte keeps of the hash: its four low bits.
const UUID_VERSION_KEPT_BITS: u8 = 0x0f;

/// Version 8, the UUID made by its writer's own rule (RFC 9562, section 5.8), in the high bits.
const UUID_VERSION_8: u8 = 0x80;

/// The byte of a UUID whose two high bits are its variant (RFC 9562, section 4.1).
const UUID_VARIANT_BYTE: usize = 8;

/// What the variant byte keeps of the hash: its six low bits.
const UUID_VARIANT_KEPT_BITS: u8 = 0x3f;

/// The variant of RFC 9562, `10` in the two high bits.
const UUID_VARIANT_RFC_9562: u8 = 0x80;

/// The request-id of the `sign-request` of `psbt`: a UUID of version 8 (RFC 9562, made by its
/// writer's own rule) of the first 16 bytes of the PSBT's SHA-256, so that the same PSBT is always
/// the same request.
#[must_use]
pub fn sign_request_id(psbt: &[u8]) -> [u8; 16] {
    let digest = sha256::Hash::hash(psbt).to_byte_array();
    let (first_bytes, _rest) = digest.split_at(UUID_BYTES);
    let mut id = [0u8; UUID_BYTES];
    id.copy_from_slice(first_bytes);
    id[UUID_VERSION_BYTE] = (id[UUID_VERSION_BYTE] & UUID_VERSION_KEPT_BITS) | UUID_VERSION_8;
    id[UUID_VARIANT_BYTE] = (id[UUID_VARIANT_BYTE] & UUID_VARIANT_KEPT_BITS) | UUID_VARIANT_RFC_9562;
    id
}

/// The CBOR of NGRAVE's `sign-request` for a Bitcoin PSBT (NBCR-2023-003, section III-1; tag 41411,
/// untagged in its UR): `{1: 37(request-id), 2: 41401({1: 8, 2: coin type}), 4: PSBT, 5: origin}`.
/// The coin identity is the curve secp256k1 and the SLIP-44 coin type, 0 on Bitcoin's main network
/// and 1 on the test networks. No derivation path: the PSBT carries each input's, which a request of
/// one path could not. The transaction type is left to its default, 1, a PSBT.
#[must_use]
pub fn sign_request_cbor(psbt: &[u8], coin_type: u32) -> Vec<u8> {
    let mut request = cbor::write_length_head(MAJOR_MAP, SIGN_REQUEST_MEMBERS);

    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, SIGN_REQUEST_KEY_REQUEST_ID));
    request.extend(cbor::write_head(MAJOR_TAG, TAG_UUID));
    request.extend(cbor::write_byte_string(&sign_request_id(psbt)));

    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, SIGN_REQUEST_KEY_COIN_IDENTITY));
    request.extend(cbor::write_head(MAJOR_TAG, TAG_COIN_IDENTITY));
    request.extend(cbor::write_length_head(MAJOR_MAP, COIN_IDENTITY_MEMBERS));
    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, COIN_IDENTITY_KEY_CURVE));
    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, CURVE_SECP256K1));
    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, COIN_IDENTITY_KEY_COIN_TYPE));
    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, u64::from(coin_type)));

    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, SIGN_REQUEST_KEY_SIGN_DATA));
    request.extend(cbor::write_byte_string(psbt));

    request.extend(cbor::write_head(MAJOR_UNSIGNED_INTEGER, SIGN_REQUEST_KEY_ORIGIN));
    request.extend(cbor::write_length_head(MAJOR_TEXT_STRING, SIGN_REQUEST_ORIGIN.len()));
    request.extend(SIGN_REQUEST_ORIGIN.as_bytes());
    request
}

/// The frames of an animated UR QR code of type `sign-request` carrying `psbt`, for a signer that
/// reads NGRAVE's signing protocol: as [`ur_encode`] writes them, the pure fragments of at most
/// `max_fragment_len` bytes then `extra` mixed frames, in upper case.
///
/// # Errors
///
/// Those of [`ur_encode`].
pub fn sign_request_encode(
    psbt: &[u8],
    coin_type: u32,
    max_fragment_len: usize,
    extra: usize,
) -> Result<Vec<String>, TransportError> {
    encode_frames(psbt, SIGN_REQUEST_TYPE, max_fragment_len, extra, |psbt| sign_request_cbor(psbt, coin_type))
}

/// The tag of a `sign-response` (NBCR-2023-003, tag 41412), which may come before its map.
const TAG_SIGN_RESPONSE: u64 = 41_412;

/// The fewest and the most fields a `sign-response` has: its signature, and at most its
/// request-id and its origin beside it.
const SIGN_RESPONSE_FIELDS: core::ops::RangeInclusive<u64> = 1..=3;

/// The longest origin a `sign-response` may name its signer by.
const SIGN_ORIGIN_MAX: usize = 256;

/// The key of the request-id in a `sign-response` (NBCR-2023-003).
const SIGN_RESPONSE_KEY_REQUEST_ID: u64 = 1;

/// The key of the signature in a `sign-response` (NBCR-2023-003).
const SIGN_RESPONSE_KEY_SIGNATURE: u64 = 2;

/// The key of the origin in a `sign-response` (NBCR-2023-003).
const SIGN_RESPONSE_KEY_ORIGIN: u64 = 3;

/// A field of a `sign-response`, by its key (NBCR-2023-003).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SignResponseField {
    /// The request-id, `37(bytes .size 16)`.
    RequestId,
    /// The signature, the signed PSBT or the transaction finalized.
    Signature,
    /// The origin, a text.
    Origin,
}

impl SignResponseField {
    fn of_key(key: u64) -> Option<Self> {
        match key {
            SIGN_RESPONSE_KEY_REQUEST_ID => Some(Self::RequestId),
            SIGN_RESPONSE_KEY_SIGNATURE => Some(Self::Signature),
            SIGN_RESPONSE_KEY_ORIGIN => Some(Self::Origin),
            _ => None,
        }
    }
}

/// A request-id, `37(bytes .size 16)`, moved past; `None` for anything else.
fn read_request_id(cursor: &mut &[u8]) -> Option<()> {
    if cbor::read_head(cursor)? != (Head { major: MAJOR_TAG, argument: TAG_UUID }) {
        return None;
    }
    let head = cbor::read_head(cursor)?;
    if head.major != MAJOR_BYTE_STRING || cbor::length_of(head)? != UUID_BYTES {
        return None;
    }
    cbor::read_bytes(cursor, UUID_BYTES).map(|_id| ())
}

/// A byte string, moved past; `None` for anything else.
fn read_byte_string<'bytes>(cursor: &mut &'bytes [u8]) -> Option<&'bytes [u8]> {
    let head = cbor::read_head(cursor)?;
    if head.major != MAJOR_BYTE_STRING {
        return None;
    }
    cbor::read_bytes(cursor, cbor::length_of(head)?)
}

/// A text of at most [`SIGN_ORIGIN_MAX`] bytes, moved past; `None` for anything else. The length is
/// converted before it is compared, so that a length past 4 GiB is never cut down on a 32-bit target.
fn read_origin(cursor: &mut &[u8]) -> Option<()> {
    let head = cbor::read_head(cursor)?;
    if head.major != MAJOR_TEXT_STRING {
        return None;
    }
    let length = cbor::length_of(head)?;
    if length > SIGN_ORIGIN_MAX {
        return None;
    }
    let text = cbor::read_bytes(cursor, length)?;
    core::str::from_utf8(text).ok().map(|_origin| ())
}

/// The signature of an NGRAVE `sign-response` (NBCR-2023-003; tag 41412, untagged in its UR, or
/// behind it): `{? 1: 37(request-id), 2: signature, ? 3: origin}`, each field once, nothing else, the
/// request-id 16 bytes, the origin a text of at most [`SIGN_ORIGIN_MAX`] bytes. The signature is the
/// signed PSBT or the transaction finalized, which the caller reads as an answer.
fn sign_response_signature(cbor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let refusal = |reason: &str| TransportError::Cbor(format!("sign-response: {reason}"));
    let mut cursor = cbor;
    cbor::skip_tag(&mut cursor, TAG_SIGN_RESPONSE);
    let field_count = match cbor::read_head(&mut cursor) {
        Some(Head { major: MAJOR_MAP, argument }) if SIGN_RESPONSE_FIELDS.contains(&argument) => argument,
        _ => return Err(refusal("not the map of a response")),
    };
    let mut fields_read = BTreeSet::new();
    let mut signature = None;
    for _ in 0..field_count {
        let field = match cbor::read_head(&mut cursor) {
            Some(Head { major: MAJOR_UNSIGNED_INTEGER, argument }) => SignResponseField::of_key(argument),
            _ => None,
        };
        let field = field.ok_or_else(|| refusal("a field a sign-response does not have"))?;
        if !fields_read.insert(field) {
            return Err(refusal("a field given twice"));
        }
        match field {
            SignResponseField::RequestId => {
                read_request_id(&mut cursor).ok_or_else(|| refusal("its request-id is not a UUID"))?;
            }
            SignResponseField::Signature => {
                let bytes =
                    read_byte_string(&mut cursor).ok_or_else(|| refusal("its signature is not a byte string"))?;
                signature = Some(bytes.to_vec());
            }
            SignResponseField::Origin => {
                read_origin(&mut cursor)
                    .ok_or_else(|| refusal(&format!("its origin is not a text of at most {SIGN_ORIGIN_MAX} bytes")))?;
            }
        }
    }
    if !cursor.is_empty() {
        return Err(refusal("bytes after the response"));
    }
    signature.ok_or_else(|| refusal("no signature"))
}

// ---- Frames ----------------------------------------------------------------------------------------

/// What a frame carries: a PSBT, or for a signer's answer `bytes` or a `sign-response`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Psbt(UrType),
    Bytes,
    SignResponse,
}

/// Where a frame stands: alone, or one part of an animated code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FramePosition {
    /// A frame that carries the whole message.
    Single,
    /// A part of an animated code: its sequence number and the fragment count it announces.
    Part { sequence: usize, fragment_count: usize },
}

/// What every frame of one code shares: its kind, and for an animated code its fragment count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CodeIdentity {
    kind: Kind,
    fragment_count: Option<usize>,
}

/// The header of a frame: its kind and its position.
struct FrameHeader {
    kind: Kind,
    position: FramePosition,
}

impl FrameHeader {
    fn identity(&self) -> CodeIdentity {
        let fragment_count = match self.position {
            FramePosition::Single => None,
            FramePosition::Part { fragment_count, .. } => Some(fragment_count),
        };
        CodeIdentity { kind: self.kind, fragment_count }
    }
}

/// The kind of a frame of `type_name`; `bytes` and `sign-response` are kinds only for a signer's
/// answer.
fn kind_of(type_name: &str, reading: Reading) -> Result<Kind, TransportError> {
    match (reading, type_name) {
        (Reading::Psbt, _) => UrType::parse(type_name).map(Kind::Psbt),
        (Reading::SignerAnswer, BYTES_TYPE) => Ok(Kind::Bytes),
        (Reading::SignerAnswer, SIGN_RESPONSE_TYPE) => Ok(Kind::SignResponse),
        (Reading::SignerAnswer, _) => {
            UrType::parse(type_name).map(Kind::Psbt).map_err(|_| TransportError::UrAnswerType(type_name.to_string()))
        }
    }
}

/// The position `<sequence>-<fragment count>` of a part, its count checked against [`UR_MAX_PARTS`].
fn part_position(sequence_field: &str) -> Result<FramePosition, TransportError> {
    let bad_sequence = || TransportError::Ur("bad sequence".to_string());
    let (sequence, fragment_count) = sequence_field.split_once('-').ok_or_else(bad_sequence)?;
    let sequence: usize = sequence.parse().map_err(|_| bad_sequence())?;
    let fragment_count: usize = fragment_count.parse().map_err(|_| bad_sequence())?;
    if fragment_count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: fragment_count, limit: UR_MAX_PARTS });
    }
    Ok(FramePosition::Part { sequence, fragment_count })
}

/// The header of a frame, `ur:<type>/<payload>` or `ur:<type>/<sequence>-<count>/<payload>`.
fn frame_header(frame: &str, reading: Reading) -> Result<FrameHeader, TransportError> {
    let after_scheme = frame.strip_prefix(UR_SCHEME).ok_or_else(|| TransportError::Ur("not a UR".to_string()))?;
    let mut fields = after_scheme.splitn(3, '/');
    let type_name = fields.next().unwrap_or_default();
    let kind = kind_of(type_name, reading)?;
    let second_field = fields.next().ok_or_else(|| TransportError::Ur("no payload".to_string()))?;
    if fields.next().is_none() {
        return Ok(FrameHeader { kind, position: FramePosition::Single });
    }
    Ok(FrameHeader { kind, position: part_position(second_field)? })
}

/// The largest message a UR code may carry: a PSBT of [`MAX_PSBT_BYTES`] in a CBOR byte string
/// (five bytes of header) behind a tag (three bytes). A signer's transaction in `ur:bytes` is held
/// to [`crate::MAX_TX_BYTES`], which is no larger.
const UR_MAX_MESSAGE: usize = MAX_PSBT_BYTES + 8;

/// What a `sign-response` may carry beside its signature: its request-id (20 bytes) and its origin
/// (a text of at most [`SIGN_ORIGIN_MAX`] bytes), with their keys and heads.
const SIGN_ENVELOPE: usize = 512;

const _: () = assert!(crate::MAX_TX_BYTES <= MAX_PSBT_BYTES);

/// Bytewords, the text of a UR, writes each byte as two letters in its minimal style (BCR-2020-012).
const BYTEWORDS_CHARS_PER_BYTE: usize = 2;

/// What a frame holds beside its message, in characters, with room to spare: `ur:`, the longest
/// type (`sign-response`, 13), the position `<sequence>-<count>/` (two numbers of at most 20
/// digits), and in bytewords the head of a fountain part (at most 26 bytes) and the CRC-32 (4).
/// That is at most 118 characters.
const UR_FRAME_OVERHEAD_CHARS: usize = 256;

/// The most characters a frame may have: the largest message, in a `sign-response`, in bytewords,
/// and what a frame holds beside it. A frame is held to it before it is decoded, so that the
/// decoder never allocates for a frame it would refuse.
const UR_MAX_FRAME_CHARS: usize = (UR_MAX_MESSAGE + SIGN_ENVELOPE) * BYTEWORDS_CHARS_PER_BYTE + UR_FRAME_OVERHEAD_CHARS;

/// The frame without its surrounding white space, held to [`UR_MAX_FRAME_CHARS`].
fn bounded_frame(frame: &str) -> Result<&str, TransportError> {
    let trimmed = frame.trim();
    if trimmed.len() > UR_MAX_FRAME_CHARS {
        return Err(TransportError::UrFrameTooLong { length: trimmed.len(), limit: UR_MAX_FRAME_CHARS });
    }
    Ok(trimmed)
}

// ---- Fountain parts --------------------------------------------------------------------------------

/// The members of a fountain part: `[seq, seqLen, messageLen, checksum, data]` (BCR-2020-005).
const FOUNTAIN_PART_MEMBERS: u64 = 5;

/// What every part of one message announces: how many fragments, of how many bytes, make up a
/// message of how many bytes, and its CRC-32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MessageShape {
    fragment_count: usize,
    message_length: usize,
    checksum: u32,
    fragment_length: usize,
}

/// One fountain part (BCR-2020-005): `[seq, seqLen, messageLen, checksum, data]` in CBOR.
struct FountainPart {
    sequence: usize,
    shape: MessageShape,
    data: Vec<u8>,
    /// The same part as the `ur` crate reads it, which gives the fragments it combines: computed
    /// only when the decoder still needs them ([`Fountain::receive`]).
    read: ur::fountain::Part,
}

/// One unsigned integer of at most 32 bits, moved past.
fn read_u32(cursor: &mut &[u8]) -> Option<u32> {
    let head = cbor::read_head(cursor)?;
    if head.major != MAJOR_UNSIGNED_INTEGER {
        return None;
    }
    u32::try_from(head.argument).ok()
}

/// One unsigned integer of at most 32 bits that counts something, moved past.
fn read_count(cursor: &mut &[u8]) -> Option<usize> {
    usize::try_from(read_u32(cursor)?).ok()
}

/// The four integers a fountain part starts with: sequence, fragment count, message length and
/// checksum, moved past.
fn read_part_integers(cursor: &mut &[u8]) -> Option<(usize, usize, usize, u32)> {
    let sequence = read_count(cursor)?;
    let fragment_count = read_count(cursor)?;
    let message_length = read_count(cursor)?;
    let checksum = read_u32(cursor)?;
    Some((sequence, fragment_count, message_length, checksum))
}

/// Reads a fountain part and holds it to what an encoder writes, before anything is kept: a count
/// within [`UR_MAX_PARTS`], a message within the PSBT limit, and fragments that split that message
/// as BCR-2020-005 does (`count` fragments of `ceil(length / count)` bytes, the last one padded),
/// so that the fragments of a frame can never add up to more than the message they announce.
fn fountain_part(cbor: &[u8], max_message: usize) -> Result<FountainPart, TransportError> {
    let refusal = |reason: &str| TransportError::Ur(format!("fountain part: {reason}"));
    let mut cursor = cbor;
    if cbor::read_head(&mut cursor) != Some(Head { major: MAJOR_ARRAY, argument: FOUNTAIN_PART_MEMBERS }) {
        return Err(refusal("not an array of five members"));
    }
    let (sequence, fragment_count, message_length, checksum) =
        read_part_integers(&mut cursor).ok_or_else(|| refusal("a member that is not an integer"))?;
    let data = cbor::read_whole_byte_string(cursor).map_err(|_| refusal("its data is not one CBOR byte string"))?;
    if sequence == 0 || fragment_count == 0 || message_length == 0 || data.is_empty() {
        return Err(refusal("an empty part"));
    }
    if fragment_count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: fragment_count, limit: UR_MAX_PARTS });
    }
    if message_length > max_message {
        return Err(TransportError::TooLarge { len: message_length, limit: MAX_PSBT_BYTES });
    }
    if data.len() != message_length.div_ceil(fragment_count) {
        return Err(refusal("fragments that do not split the message it announces"));
    }
    // The fragments a mixed part combines are chosen by the sequence number and the checksum: the
    // `ur` crate computes them, from the same bytes, when they are needed.
    let read = minicbor::decode::<ur::fountain::Part>(cbor).map_err(|error| refusal(&error.to_string()))?;
    let shape = MessageShape { fragment_count, message_length, checksum, fragment_length: data.len() };
    Ok(FountainPart { sequence, shape, data, read })
}

/// The most fragments not yet known a mixed frame may combine and be kept. A frame of a fountain
/// code combines `d` fragments with a probability that falls as `1 / d` (ur 0.5.2, `choose_degree`),
/// so that most frames combine few; one that combines more than this many unknown fragments is set
/// aside, as a lost frame, and the frames that follow make up for it: once most fragments are known,
/// even a frame of many combines few unknown ones. A message of at most this many fragments loses
/// no frame to this bound.
const UR_MAX_UNKNOWN_PER_FRAME: usize = 1_024;

/// What the mixed frames kept may weigh, as a multiple of the message they announce.
const UR_MIXED_WEIGHT_PER_MESSAGE: usize = 4;

/// What the mixed frames kept may weigh, at least: [`UR_MIXED_WEIGHT_PER_MESSAGE`] times the
/// message they announce, and never less than this. A frame that would weigh past it is set aside,
/// as a lost one.
const UR_MIXED_FLOOR: usize = 4 << 20;

/// What the index of one fragment weighs in a mixed frame kept.
const FRAGMENT_INDEX_BYTES: usize = core::mem::size_of::<u16>();

/// What the entry of one mixed frame kept weighs beside its data and indexes, about.
const MIXED_ENTRY_BYTES: usize = 64;

/// What a mixed frame kept weighs: its data, its fragments' indexes, and its entry.
fn kept_weight(unknown_count: usize, data_length: usize) -> usize {
    data_length + FRAGMENT_INDEX_BYTES * unknown_count + MIXED_ENTRY_BYTES
}

// The fragments' indexes are kept on 16 bits.
const _: () = assert!(UR_MAX_PARTS <= u16::MAX as usize);

fn xor_into(target: &mut [u8], other: &[u8]) {
    for (target_byte, other_byte) in target.iter_mut().zip(other) {
        *target_byte ^= other_byte;
    }
}

/// The fountain decoder of BCR-2020-005: pure fragments are kept, mixed ones reduced by the
/// fragments known until one fragment is left. The message is assembled once, in one buffer.
///
/// What it keeps of the mixed frames is bounded: they weigh at most four times the message they
/// announce ([`UR_MIXED_FLOOR`] at least), each combining at most [`UR_MAX_UNKNOWN_PER_FRAME`]
/// fragments not yet known, and each set of unknown fragments is kept once. A frame past a bound is
/// set aside as a lost one. A fragment is looked for in the frames kept by a binary search of their
/// sorted indexes, so that the time of a frame grows little with the frames kept before it.
#[derive(Default)]
struct Fountain {
    /// The shape of the message, fixed by the first part accepted.
    shape: Option<MessageShape>,
    fragments: Vec<Option<Vec<u8>>>,
    known: usize,
    /// Mixed parts not yet reduced to one fragment, by the fragments they still combine, sorted. A
    /// frame repeated, or another that combines the same unknown fragments, finds its key here and
    /// is not kept twice.
    mixed: BTreeMap<Vec<u16>, Vec<u8>>,
    /// What the frames of `mixed` weigh ([`kept_weight`]).
    mixed_weight: usize,
}

impl Fountain {
    /// Takes in one part. Nothing of the fountain changes unless the part is accepted.
    fn receive(&mut self, part: FountainPart) -> Result<(), TransportError> {
        if self.shape.is_some_and(|shape| shape != part.shape) {
            return Err(TransportError::UrMixedFrames);
        }
        // Once the message is complete, a frame is read for its header only.
        if self.is_complete() {
            return Ok(());
        }
        let shape = part.shape;
        let (data, unknown) = self.reduce_by_known(part)?;
        if self.shape.is_none() {
            self.shape = Some(shape);
            self.fragments = vec![None; shape.fragment_count];
        }
        self.keep(unknown, data);
        Ok(())
    }

    /// The data of `part` with the fragments already known taken out, and the indexes of those it
    /// still combines.
    fn reduce_by_known(&self, part: FountainPart) -> Result<(Vec<u8>, Vec<u16>), TransportError> {
        let index_refusal = || TransportError::Ur("fountain part: an index past its fragments".to_string());
        let mut data = part.data;
        let mut unknown = Vec::new();
        for index in part.read.indexes() {
            if index >= part.shape.fragment_count {
                return Err(index_refusal());
            }
            match self.fragments.get(index) {
                Some(Some(known_fragment)) => xor_into(&mut data, known_fragment),
                _ => unknown.push(u16::try_from(index).map_err(|_| index_refusal())?),
            }
        }
        Ok((data, unknown))
    }

    /// Keeps what a part still combines: a fragment solved, or a mixed frame within the bounds.
    fn keep(&mut self, mut unknown: Vec<u16>, data: Vec<u8>) {
        unknown.sort_unstable();
        unknown.dedup();
        match unknown.as_slice() {
            [] => {}
            [only_unknown] => self.solve(*only_unknown, data),
            _ => self.keep_mixed(unknown, data),
        }
    }

    /// What the mixed frames kept may weigh in all.
    fn mixed_capacity(&self) -> usize {
        let message_length = self.shape.map_or(0, |shape| shape.message_length);
        message_length.saturating_mul(UR_MIXED_WEIGHT_PER_MESSAGE).max(UR_MIXED_FLOOR)
    }

    /// Keeps a mixed frame, unless it is past a bound or its fragments are already kept: it is then
    /// set aside as a lost one.
    fn keep_mixed(&mut self, mut unknown: Vec<u16>, data: Vec<u8>) {
        let weight = kept_weight(unknown.len(), data.len());
        let room = self.mixed_capacity().saturating_sub(self.mixed_weight);
        let is_within_bounds = unknown.len() <= UR_MAX_UNKNOWN_PER_FRAME && weight <= room;
        if !is_within_bounds || self.mixed.contains_key(&unknown) {
            return;
        }
        unknown.shrink_to_fit();
        self.mixed_weight += weight;
        self.mixed.insert(unknown, data);
    }

    /// Fragment `index` is `data`: so are the fragments it lets the mixed parts give.
    fn solve(&mut self, index: u16, data: Vec<u8>) {
        let mut queue = vec![(index, data)];
        while let Some((solved_index, solved_data)) = queue.pop() {
            let is_still_unknown = matches!(self.fragments.get(usize::from(solved_index)), Some(None));
            if !is_still_unknown {
                continue;
            }
            self.reduce_mixed_by(solved_index, &solved_data, &mut queue);
            if let Some(slot) = self.fragments.get_mut(usize::from(solved_index)) {
                *slot = Some(solved_data);
                self.known += 1;
            }
        }
    }

    /// Takes the fragment `solved_index`, now known, out of every mixed frame that combines it; a
    /// frame left with one fragment joins `queue`.
    fn reduce_mixed_by(&mut self, solved_index: u16, solved_data: &[u8], queue: &mut Vec<(u16, Vec<u8>)>) {
        let reducible: Vec<Vec<u16>> =
            self.mixed.keys().filter(|unknown| unknown.binary_search(&solved_index).is_ok()).cloned().collect();
        for unknown in reducible {
            let Some(mut combined) = self.mixed.remove(&unknown) else {
                continue;
            };
            self.mixed_weight = self.mixed_weight.saturating_sub(kept_weight(unknown.len(), combined.len()));
            xor_into(&mut combined, solved_data);
            let still_unknown: Vec<u16> = unknown.into_iter().filter(|&index| index != solved_index).collect();
            match still_unknown.as_slice() {
                [] => {}
                [only_unknown] => queue.push((*only_unknown, combined)),
                _ if self.mixed.contains_key(&still_unknown) => {}
                _ => {
                    self.mixed_weight += kept_weight(still_unknown.len(), combined.len());
                    self.mixed.insert(still_unknown, combined);
                }
            }
        }
    }

    fn is_complete(&self) -> bool {
        self.shape.is_some_and(|shape| self.known == shape.fragment_count)
    }

    /// The message, once every fragment is known: the fragments in order, in one buffer, the
    /// padding zeros, the checksum the parts announce.
    fn message(&self) -> Result<Option<Vec<u8>>, TransportError> {
        let Some(shape) = self.shape else {
            return Ok(None);
        };
        if !self.is_complete() {
            return Ok(None);
        }
        let mut message = Vec::with_capacity(shape.fragment_count.saturating_mul(shape.fragment_length));
        for fragment in self.fragments.iter().flatten() {
            message.extend_from_slice(fragment);
        }
        let padding = message
            .get(shape.message_length..)
            .ok_or_else(|| TransportError::Ur("fountain: fragments shorter than the message".to_string()))?;
        if padding.iter().any(|&byte| byte != 0) {
            return Err(TransportError::Ur("fountain: invalid padding".to_string()));
        }
        message.truncate(shape.message_length);
        if crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&message) != shape.checksum {
            return Err(TransportError::Ur("fountain: invalid checksum".to_string()));
        }
        Ok(Some(message))
    }
}

// ---- Decoder ---------------------------------------------------------------------------------------

/// Reads the frames of a UR QR code, in any order, duplicates and losses included, and gives back
/// the PSBT. Each frame is held to the longest frame a PSBT of the kit can take before it is
/// decoded, then checked before anything of it is kept: its type, the number of fragments it
/// announces, the size of the message, and fragments that split that message as an encoder does. A
/// frame refused changes nothing: it neither fixes the type of the frames that follow nor counts as
/// received. A frame of another message than the one read is refused, alone or animated. The mixed
/// frames kept are bounded: they weigh at most four times the message they announce (4 MiB at
/// least), each combining at most 1,024 fragments not yet known (a frame past a bound is set aside
/// as a lost one, which the next frames make up for). The message is assembled once, in time linear
/// in its size.
#[derive(Default)]
pub struct UrDecoder {
    reading: Reading,
    /// The code the frames accepted belong to, fixed by the first one.
    code: Option<CodeIdentity>,
    received: usize,
    /// The CBOR of a frame that carries the whole message.
    single: Option<Vec<u8>>,
    fountain: Fountain,
}

impl UrDecoder {
    /// A decoder that has read nothing, and reads a PSBT only (`ur:psbt`, `ur:crypto-psbt`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A decoder of a signer's answer, that has read nothing: a PSBT, `ur:bytes` holding a PSBT or
    /// the transaction the signer finalized, or an NGRAVE `sign-response` holding either, read by
    /// [`Self::answer`].
    #[must_use]
    pub fn for_answers() -> Self {
        Self { reading: Reading::SignerAnswer, ..Self::default() }
    }

    /// Reads one frame, as a QR reader gives it (either case, surrounding white space ignored).
    ///
    /// # Errors
    ///
    /// [`TransportError::UrFrameTooLong`] for a frame longer than any message the kit accepts;
    /// [`TransportError::UrType`] or [`TransportError::UrAnswerType`] for a type the decoder does not
    /// read; [`TransportError::UrTooManyParts`] for a count past [`UR_MAX_PARTS`];
    /// [`TransportError::UrMixedFrames`] for a frame of another code or message than the frames
    /// accepted; [`TransportError::Ur`], [`TransportError::TooLarge`] or [`TransportError::Cbor`]
    /// for a frame that does not decode or announces a message past the limit. The decoder is left
    /// as it was.
    pub fn receive(&mut self, frame: &str) -> Result<Progress, TransportError> {
        let frame = bounded_frame(frame)?.to_ascii_lowercase();
        let header = frame_header(&frame, self.reading)?;
        let identity = header.identity();
        if self.code.is_some_and(|code| code != identity) {
            return Err(TransportError::UrMixedFrames);
        }
        let (_kind, payload) = ur::decode(&frame).map_err(|error| ur_refusal(&error))?;
        match header.position {
            FramePosition::Single => {
                self.receive_single(payload)?;
                self.accept(identity);
                Ok(Progress::Complete)
            }
            FramePosition::Part { sequence, fragment_count } => {
                self.receive_part(header.kind, sequence, fragment_count, &payload)?;
                self.accept(identity);
                if self.fountain.is_complete() {
                    return Ok(Progress::Complete);
                }
                Ok(Progress::InProgress { received: self.received, expected: fragment_count })
            }
        }
    }

    /// The frame is accepted: only now does it fix the code and count as received.
    fn accept(&mut self, identity: CodeIdentity) {
        self.code = Some(identity);
        self.received += 1;
    }

    /// A frame that carries the whole message: the first one, or the same again.
    fn receive_single(&mut self, payload: Vec<u8>) -> Result<(), TransportError> {
        match &self.single {
            Some(message_read) if *message_read != payload => Err(TransportError::UrMixedFrames),
            Some(_same_message) => Ok(()),
            None => {
                self.single = Some(payload);
                Ok(())
            }
        }
    }

    /// A part of an animated code, held to the header of its frame.
    fn receive_part(
        &mut self,
        kind: Kind,
        sequence: usize,
        fragment_count: usize,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        let max_message = match kind {
            Kind::SignResponse => UR_MAX_MESSAGE + SIGN_ENVELOPE,
            Kind::Psbt(_) | Kind::Bytes => UR_MAX_MESSAGE,
        };
        let part = fountain_part(payload, max_message)?;
        if (part.sequence, part.shape.fragment_count) != (sequence, fragment_count) {
            return Err(TransportError::Ur("a frame whose sequence is not its part's".to_string()));
        }
        self.fountain.receive(part)
    }

    /// The kind of the frames accepted, once one is.
    fn kind(&self) -> Option<Kind> {
        self.code.map(|code| code.kind)
    }

    /// The UR type of the frames read, once one is read; `None` for `ur:bytes` and `sign-response`.
    #[must_use]
    pub fn ur_type(&self) -> Option<UrType> {
        match self.kind() {
            Some(Kind::Psbt(ur_type)) => Some(ur_type),
            _ => None,
        }
    }

    /// The CBOR the frames carry, once every fragment is known; `None` before.
    fn cbor(&self) -> Result<Option<Vec<u8>>, TransportError> {
        match &self.single {
            Some(payload) => Ok(Some(payload.clone())),
            None => self.fountain.message(),
        }
    }

    /// The bytes the frames carry, once every fragment is known; `None` before.
    fn payload(&self) -> Result<Option<Vec<u8>>, TransportError> {
        let Some(cbor) = self.cbor()? else {
            return Ok(None);
        };
        cbor::read_psbt_byte_string(&cbor).map(Some)
    }

    /// The PSBT, once every fragment is known; `None` before.
    ///
    /// # Errors
    ///
    /// [`TransportError::Ur`] for a message whose padding or checksum is wrong;
    /// [`TransportError::Cbor`] for a message that is not one byte string; those of the PSBT's check
    /// ([`TransportError::NotAPsbt`], [`TransportError::TooLarge`]).
    pub fn message(&self) -> Result<Option<Vec<u8>>, TransportError> {
        let Some(bytes) = self.payload()? else {
            return Ok(None);
        };
        checked(bytes).map(Some)
    }

    /// The signer's answer, once every fragment is known; `None` before. The bytes of `ur:bytes`
    /// are a PSBT by its magic, else a transaction.
    ///
    /// # Errors
    ///
    /// Those of [`Self::message`]; for `ur:bytes` and a `sign-response`,
    /// [`TransportError::NotAnAnswer`] for bytes that are neither a PSBT nor a transaction and
    /// [`TransportError::TransactionTooLarge`]; for a `sign-response`, [`TransportError::Cbor`] for a
    /// response that does not hold to NBCR-2023-003.
    pub fn answer(&self) -> Result<Option<Answer>, TransportError> {
        if self.kind() == Some(Kind::SignResponse) {
            let Some(cbor) = self.cbor()? else {
                return Ok(None);
            };
            return checked_answer(sign_response_signature(&cbor)?).map(Some);
        }
        let Some(bytes) = self.payload()? else {
            return Ok(None);
        };
        match self.kind() {
            Some(Kind::Bytes) => checked_answer(bytes).map(Some),
            _ => checked(bytes).map(|psbt| Some(Answer::Psbt(psbt))),
        }
    }
}

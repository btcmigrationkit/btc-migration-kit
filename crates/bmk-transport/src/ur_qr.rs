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

use std::collections::BTreeMap;

use crate::text::{checked, checked_answer};
use crate::{Answer, Progress, TransportError, MAX_PSBT_BYTES};

/// The most fragments a UR frame may announce. At the default 120-byte fragments that is a
/// message of 1.2 MB, far more than a camera reads in practice.
pub const UR_MAX_PARTS: usize = 10_000;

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
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Psbt => "psbt",
            Self::CryptoPsbt => "crypto-psbt",
        }
    }

    fn parse(s: &str) -> Result<Self, TransportError> {
        match s {
            "psbt" => Ok(Self::Psbt),
            "crypto-psbt" => Ok(Self::CryptoPsbt),
            other => Err(TransportError::UrType(other.to_string())),
        }
    }
}

/// A CBOR byte string (major type 2) of definite length holding `payload`.
fn cbor_bytes(payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = Vec::with_capacity(n + 5);
    match n {
        0..=23 => out.push(0x40 | n as u8),
        24..=0xff => out.extend_from_slice(&[0x58, n as u8]),
        0x100..=0xffff => {
            out.push(0x59);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            out.push(0x5a);
            out.extend_from_slice(&(n as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// The bytes of one CBOR byte string of definite length, optionally behind the tag 310 or 40310,
/// with nothing after it.
fn cbor_unwrap_bytes(cbor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let err = |m: &str| TransportError::Cbor(m.to_string());
    let mut b = cbor;
    if b.starts_with(&[0xd9, 0x01, 0x36]) || b.starts_with(&[0xd9, 0x9d, 0x76]) {
        b = &b[3..];
    }
    let (&first, rest) = b.split_first().ok_or_else(|| err("empty"))?;
    if first >> 5 != 2 {
        return Err(err("not a CBOR byte string"));
    }
    let (len, body) = match first & 0x1f {
        n @ 0..=23 => (usize::from(n), rest),
        24 => (usize::from(*rest.first().ok_or_else(|| err("truncated"))?), &rest[1..]),
        25 => {
            let n: [u8; 2] = rest.get(..2).ok_or_else(|| err("truncated"))?.try_into().expect("2 bytes");
            (usize::from(u16::from_be_bytes(n)), &rest[2..])
        }
        26 => {
            let n: [u8; 4] = rest.get(..4).ok_or_else(|| err("truncated"))?.try_into().expect("4 bytes");
            (u32::from_be_bytes(n) as usize, &rest[4..])
        }
        _ => return Err(err("a byte string of indefinite or 64-bit length")),
    };
    if body.len() != len {
        return Err(TransportError::Cbor(format!("a byte string announcing {len} bytes, {} present", body.len())));
    }
    Ok(body.to_vec())
}

/// The frames of an animated UR QR code carrying `psbt`: the pure fragments of at most
/// `max_fragment_len` bytes, then `extra` mixed fountain frames, so that a camera that misses
/// frames still completes the message. Upper case, which the QR alphanumeric mode packs tighter.
pub fn ur_encode(
    psbt: &[u8],
    ur_type: UrType,
    max_fragment_len: usize,
    extra: usize,
) -> Result<Vec<String>, TransportError> {
    if !(10..=2000).contains(&max_fragment_len) {
        return Err(TransportError::Parameter("UR fragments of 10 to 2,000 bytes"));
    }
    let psbt = checked(psbt.to_vec())?;
    let payload = cbor_bytes(&psbt);
    let mut encoder = ur::Encoder::new(&payload, max_fragment_len, ur_type.as_str())
        .map_err(|e| TransportError::Ur(e.to_string()))?;
    let count = encoder.fragment_count();
    if count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS });
    }
    (0..count + extra)
        .map(|_| encoder.next_part().map(|p| p.to_ascii_uppercase()).map_err(|e| TransportError::Ur(e.to_string())))
        .collect()
}

// ---- NGRAVE's signing protocol (NBCR-2023-003) --------------------------------------------------------

/// The origin a `sign-request` names the kit by.
pub const SIGN_REQUEST_ORIGIN: &str = "BTC Migration Kit";

/// A CBOR head of `major` type with argument `n`, in its shortest form.
fn cbor_head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [vec![m | 25], (n as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![m | 26], (n as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![m | 27], n.to_be_bytes().to_vec()].concat(),
    }
}

/// The request-id of the `sign-request` of `psbt`: a UUID of version 8 (RFC 9562, made by its
/// writer's own rule) of the first 16 bytes of the PSBT's SHA-256, so that the same PSBT is always
/// the same request.
pub fn sign_request_id(psbt: &[u8]) -> [u8; 16] {
    use bitcoin::hashes::{sha256, Hash};
    let digest = sha256::Hash::hash(psbt).to_byte_array();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id[6] = (id[6] & 0x0f) | 0x80;
    id[8] = (id[8] & 0x3f) | 0x80;
    id
}

/// The CBOR of NGRAVE's `sign-request` for a Bitcoin PSBT (NBCR-2023-003, section III-1; tag 41411,
/// untagged in its UR): `{1: 37(request-id), 2: 41401({1: 8, 2: coin type}), 4: PSBT, 5: origin}`.
/// The coin identity is the curve secp256k1 and the SLIP-44 coin type, 0 on Bitcoin's main network
/// and 1 on the test networks. No derivation path: the PSBT carries each input's, which a request of
/// one path could not. The transaction type is left to its default, 1, a PSBT.
pub fn sign_request_cbor(psbt: &[u8], coin_type: u32) -> Vec<u8> {
    let mut out = vec![0xa4];
    out.extend([0x01, 0xd8, 0x25, 0x50]);
    out.extend(sign_request_id(psbt));
    out.extend([0x02, 0xd9, 0xa1, 0xb9, 0xa2, 0x01, 0x08, 0x02]);
    out.extend(cbor_head(0, u64::from(coin_type)));
    out.push(0x04);
    out.extend(cbor_bytes(psbt));
    out.push(0x05);
    out.extend(cbor_head(3, SIGN_REQUEST_ORIGIN.len() as u64));
    out.extend(SIGN_REQUEST_ORIGIN.as_bytes());
    out
}

/// The frames of an animated UR QR code of type `sign-request` carrying `psbt`, for a signer that
/// reads NGRAVE's signing protocol: as [`ur_encode`] writes them, the pure fragments of at most
/// `max_fragment_len` bytes then `extra` mixed frames, in upper case.
pub fn sign_request_encode(
    psbt: &[u8],
    coin_type: u32,
    max_fragment_len: usize,
    extra: usize,
) -> Result<Vec<String>, TransportError> {
    if !(10..=2000).contains(&max_fragment_len) {
        return Err(TransportError::Parameter("UR fragments of 10 to 2,000 bytes"));
    }
    let psbt = checked(psbt.to_vec())?;
    let payload = sign_request_cbor(&psbt, coin_type);
    let mut encoder =
        ur::Encoder::new(&payload, max_fragment_len, "sign-request").map_err(|e| TransportError::Ur(e.to_string()))?;
    let count = encoder.fragment_count();
    if count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS });
    }
    (0..count + extra)
        .map(|_| encoder.next_part().map(|p| p.to_ascii_uppercase()).map_err(|e| TransportError::Ur(e.to_string())))
        .collect()
}

/// One CBOR head of definite length: its major type and argument, moved past.
fn read_head(b: &mut &[u8]) -> Option<(u8, u64)> {
    let (&first, rest) = b.split_first()?;
    let (major, info) = (first >> 5, first & 0x1f);
    let (n, used) = match info {
        0..=23 => (u64::from(info), 0),
        24 => (u64::from(*rest.first()?), 1),
        25 => (u64::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?)), 2),
        26 => (u64::from(u32::from_be_bytes(rest.get(..4)?.try_into().ok()?)), 4),
        27 => (u64::from_be_bytes(rest.get(..8)?.try_into().ok()?), 8),
        _ => return None,
    };
    *b = &rest[used..];
    Some((major, n))
}

/// `n` bytes, moved past, never more than are left.
fn read_bytes<'a>(b: &mut &'a [u8], n: u64) -> Option<&'a [u8]> {
    let n = usize::try_from(n).ok().filter(|n| *n <= b.len())?;
    let (head, rest) = b.split_at(n);
    *b = rest;
    Some(head)
}

/// The signature of an NGRAVE `sign-response` (NBCR-2023-003; tag 41412, untagged in its UR, or
/// behind it): `{? 1: 37(request-id), 2: signature, ? 3: origin}`, each field once, nothing else, the
/// request-id 16 bytes, the origin a text of at most [`SIGN_ORIGIN_MAX`] bytes. The signature is the
/// signed PSBT or the transaction finalized, which the caller reads as an answer.
fn sign_response_signature(cbor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let bad = |m: &str| TransportError::Cbor(format!("sign-response: {m}"));
    let mut b = cbor;
    if b.starts_with(&[0xd9, 0xa1, 0xc4]) {
        b = &b[3..];
    }
    let fields = match read_head(&mut b) {
        Some((5, n)) if (1..=3).contains(&n) => n,
        _ => return Err(bad("not the map of a response")),
    };
    let (mut seen, mut signature) = ([false; 4], None);
    for _ in 0..fields {
        let key = match read_head(&mut b) {
            Some((0, key @ 1..=3)) => key as usize,
            _ => return Err(bad("a field a sign-response does not have")),
        };
        if std::mem::replace(&mut seen[key], true) {
            return Err(bad("a field given twice"));
        }
        match key {
            1 => {
                let id = match (read_head(&mut b), read_head(&mut b)) {
                    (Some((6, 37)), Some((2, 16))) => read_bytes(&mut b, 16),
                    _ => None,
                };
                id.ok_or_else(|| bad("its request-id is not a UUID"))?;
            }
            2 => {
                let bytes = match read_head(&mut b) {
                    Some((2, n)) => read_bytes(&mut b, n),
                    _ => None,
                };
                signature = Some(bytes.ok_or_else(|| bad("its signature is not a byte string"))?.to_vec());
            }
            _ => {
                let text = match read_head(&mut b) {
                    Some((3, n)) if n as usize <= SIGN_ORIGIN_MAX => read_bytes(&mut b, n),
                    _ => None,
                };
                text.filter(|t| core::str::from_utf8(t).is_ok())
                    .ok_or_else(|| bad("its origin is not a text of at most 256 bytes"))?;
            }
        }
    }
    if !b.is_empty() {
        return Err(bad("bytes after the response"));
    }
    signature.ok_or_else(|| bad("no signature"))
}

/// The type of a frame: a PSBT's, or `bytes` or `sign-response` for a signer's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Psbt(UrType),
    Bytes,
    SignResponse,
}

/// The header of a frame: its type, and for a part of an animated code its sequence number and the
/// fragment count it announces.
struct FrameHeader {
    ur_type: Kind,
    sequence: Option<(usize, usize)>,
}

/// The header of a frame, its announced count checked against [`UR_MAX_PARTS`]; `bytes` is a type
/// only for a signer's answer.
fn frame_header(frame: &str, answers: bool) -> Result<FrameHeader, TransportError> {
    let rest = frame.strip_prefix("ur:").ok_or_else(|| TransportError::Ur("not a UR".to_string()))?;
    let mut fields = rest.splitn(3, '/');
    let ur_type = match (fields.next().unwrap_or_default(), answers) {
        ("bytes", true) => Kind::Bytes,
        ("sign-response", true) => Kind::SignResponse,
        (name, true) => Kind::Psbt(UrType::parse(name).map_err(|_| TransportError::UrAnswerType(name.to_string()))?),
        (name, false) => Kind::Psbt(UrType::parse(name)?),
    };
    let second = fields.next().ok_or_else(|| TransportError::Ur("no payload".to_string()))?;
    if fields.next().is_none() {
        return Ok(FrameHeader { ur_type, sequence: None });
    }
    let bad = || TransportError::Ur("bad sequence".to_string());
    let (seq, count) = second.split_once('-').ok_or_else(bad)?;
    let seq: usize = seq.parse().map_err(|_| bad())?;
    let count: usize = count.parse().map_err(|_| bad())?;
    if count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS });
    }
    Ok(FrameHeader { ur_type, sequence: Some((seq, count)) })
}

/// The largest message a UR code may carry: a PSBT of [`MAX_PSBT_BYTES`] in a CBOR byte string
/// (five bytes of header) behind a tag (three bytes). A signer's transaction in `ur:bytes` is held
/// to [`crate::MAX_TX_BYTES`], which is no larger.
const UR_MAX_MESSAGE: usize = MAX_PSBT_BYTES + 8;

/// What a `sign-response` may carry beside its signature: its request-id (20 bytes) and its origin
/// (a text of at most [`SIGN_ORIGIN_MAX`] bytes), with their keys and heads.
const SIGN_ENVELOPE: usize = 512;

/// The longest origin a `sign-response` may name its signer by.
const SIGN_ORIGIN_MAX: usize = 256;
const _: () = assert!(crate::MAX_TX_BYTES <= MAX_PSBT_BYTES);

/// One fountain part (BCR-2020-005): `[seq, seqLen, messageLen, checksum, data]` in CBOR.
struct FountainPart {
    sequence: usize,
    count: usize,
    message_length: usize,
    checksum: u32,
    data: Vec<u8>,
    /// The same part as the `ur` crate reads it, which gives the fragments it combines: computed
    /// only when the decoder still needs them ([`Fountain::receive`]).
    read: ur::fountain::Part,
}

/// One unsigned integer of at most 32 bits, as CBOR writes it (major type 0).
fn cbor_u32(b: &mut &[u8]) -> Option<u32> {
    let (&first, rest) = b.split_first()?;
    if first >> 5 != 0 {
        return None;
    }
    let (value, used) = match first & 0x1f {
        n @ 0..=23 => (u32::from(n), 0),
        24 => (u32::from(*rest.first()?), 1),
        25 => (u32::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?)), 2),
        26 => (u32::from_be_bytes(rest.get(..4)?.try_into().ok()?), 4),
        _ => return None,
    };
    *b = &rest[used..];
    Some(value)
}

/// Reads a fountain part and holds it to what an encoder writes, before anything is kept: a count
/// within [`UR_MAX_PARTS`], a message within the PSBT limit, and fragments that split that message
/// as BCR-2020-005 does (`count` fragments of `ceil(length / count)` bytes, the last one padded),
/// so that the fragments of a frame can never add up to more than the message they announce.
fn fountain_part(cbor: &[u8], max_message: usize) -> Result<FountainPart, TransportError> {
    let bad = |m: &str| TransportError::Ur(format!("fountain part: {m}"));
    let mut b = cbor;
    if b.first() != Some(&0x85) {
        return Err(bad("not an array of five members"));
    }
    b = &b[1..];
    let mut next = || cbor_u32(&mut b).ok_or_else(|| bad("a member that is not an integer"));
    let (sequence, count, message_length, checksum) = (next()? as usize, next()? as usize, next()? as usize, next()?);
    let data = cbor_unwrap_bytes(b).map_err(|_| bad("its data is not one CBOR byte string"))?;
    if sequence == 0 || count == 0 || message_length == 0 || data.is_empty() {
        return Err(bad("an empty part"));
    }
    if count > UR_MAX_PARTS {
        return Err(TransportError::UrTooManyParts { announced: count, limit: UR_MAX_PARTS });
    }
    if message_length > max_message {
        return Err(TransportError::TooLarge { len: message_length, limit: MAX_PSBT_BYTES });
    }
    if data.len() != message_length.div_ceil(count) {
        return Err(bad("fragments that do not split the message it announces"));
    }
    // The fragments a mixed part combines are chosen by the sequence number and the checksum: the
    // `ur` crate computes them, from the same bytes, when they are needed.
    let read = minicbor::decode::<ur::fountain::Part>(cbor).map_err(|e| bad(&e.to_string()))?;
    Ok(FountainPart { sequence, count, message_length, checksum, data, read })
}

/// The most fragments not yet known a mixed frame may combine and be kept. A frame of a fountain
/// code combines `d` fragments with a probability that falls as `1 / d` (ur 0.5.2, `choose_degree`),
/// so that most frames combine few; one that combines more than this many unknown fragments is set
/// aside, as a lost frame, and the frames that follow make up for it: once most fragments are known,
/// even a frame of many combines few unknown ones. A message of at most this many fragments loses
/// no frame to this bound.
const UR_MAX_UNKNOWN_PER_FRAME: usize = 1_024;

/// What the mixed frames kept may weigh, at least: four times the message they announce, and never
/// less than this. A frame that would weigh past it is set aside, as a lost one.
const UR_MIXED_FLOOR: usize = 4 << 20;

/// What a mixed frame kept weighs: its data, its fragments' indexes (16 bits each), and its entry.
fn kept_weight(unknown: usize, data: usize) -> usize {
    data + 2 * unknown + 64
}

// The fragments' indexes are kept on 16 bits.
const _: () = assert!(UR_MAX_PARTS <= u16::MAX as usize);

fn xor_into(target: &mut [u8], other: &[u8]) {
    for (t, o) in target.iter_mut().zip(other) {
        *t ^= o;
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
    count: usize,
    message_length: usize,
    checksum: u32,
    fragment_length: usize,
    fragments: Vec<Option<Vec<u8>>>,
    known: usize,
    /// Mixed parts not yet reduced to one fragment, by the fragments they still combine, sorted. A
    /// frame repeated, or another that combines the same unknown fragments, finds its key here and
    /// is not kept twice.
    mixed: BTreeMap<Vec<u16>, Vec<u8>>,
    /// What the frames of `mixed` weigh ([`kept_weight`]).
    held: usize,
}

impl Fountain {
    fn receive(&mut self, part: FountainPart) -> Result<(), TransportError> {
        if self.fragments.is_empty() {
            self.count = part.count;
            self.message_length = part.message_length;
            self.checksum = part.checksum;
            self.fragment_length = part.data.len();
            self.fragments = vec![None; part.count];
        } else if (part.count, part.message_length, part.checksum, part.data.len())
            != (self.count, self.message_length, self.checksum, self.fragment_length)
        {
            return Err(TransportError::UrMixedFrames);
        }
        // Once the message is complete, a frame is read for its header only.
        if self.complete() {
            return Ok(());
        }
        let mut data = part.data;
        let mut left = Vec::new();
        for i in part.read.indexes() {
            match self.fragments.get(i).ok_or_else(|| TransportError::Ur("fountain part: an index".to_string()))? {
                Some(known) => xor_into(&mut data, known),
                None => left.push(i as u16),
            }
        }
        left.sort_unstable();
        left.dedup();
        match left.as_slice() {
            [] => {}
            [one] => self.solve(*one, data),
            _ => {
                let weight = kept_weight(left.len(), data.len());
                let room = (4 * self.message_length).max(UR_MIXED_FLOOR).saturating_sub(self.held);
                if left.len() <= UR_MAX_UNKNOWN_PER_FRAME && weight <= room && !self.mixed.contains_key(&left) {
                    left.shrink_to_fit();
                    self.held += weight;
                    self.mixed.insert(left, data);
                }
            }
        }
        Ok(())
    }

    /// Fragment `index` is `data`: so are the fragments it lets the mixed parts give.
    fn solve(&mut self, index: u16, data: Vec<u8>) {
        let mut queue = vec![(index, data)];
        while let Some((i, data)) = queue.pop() {
            if self.fragments[usize::from(i)].is_some() {
                continue;
            }
            let reducible: Vec<Vec<u16>> = self.mixed.keys().filter(|k| k.binary_search(&i).is_ok()).cloned().collect();
            for k in reducible {
                let mut combined = self.mixed.remove(&k).expect("a key just listed");
                self.held = self.held.saturating_sub(kept_weight(k.len(), combined.len()));
                xor_into(&mut combined, &data);
                let rest: Vec<u16> = k.into_iter().filter(|&j| j != i).collect();
                match rest.as_slice() {
                    [] => {}
                    [one] => queue.push((*one, combined)),
                    _ if self.mixed.contains_key(&rest) => {}
                    _ => {
                        self.held += kept_weight(rest.len(), combined.len());
                        self.mixed.insert(rest, combined);
                    }
                }
            }
            self.fragments[usize::from(i)] = Some(data);
            self.known += 1;
        }
    }

    fn complete(&self) -> bool {
        !self.fragments.is_empty() && self.known == self.count
    }

    /// The message, once every fragment is known: the fragments in order, in one buffer, the
    /// padding zeros, the checksum the parts announce.
    fn message(&self) -> Result<Option<Vec<u8>>, TransportError> {
        if !self.complete() {
            return Ok(None);
        }
        let mut message = Vec::with_capacity(self.count * self.fragment_length);
        for f in &self.fragments {
            message.extend_from_slice(f.as_deref().expect("every fragment known"));
        }
        if message[self.message_length..].iter().any(|&b| b != 0) {
            return Err(TransportError::Ur("fountain: invalid padding".to_string()));
        }
        message.truncate(self.message_length);
        if crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC).checksum(&message) != self.checksum {
            return Err(TransportError::Ur("fountain: invalid checksum".to_string()));
        }
        Ok(Some(message))
    }
}

/// Reads the frames of a UR QR code, in any order, duplicates and losses included, and gives back
/// the PSBT. Each frame is checked before anything of it is kept: its type, the number of fragments
/// it announces, the size of the message, and fragments that split that message as an encoder
/// does. The mixed frames kept are bounded: they weigh at most four times the message they announce
/// (4 MiB at least), each combining at most 1,024 fragments not yet known (a frame past a bound is
/// set aside as a lost one, which the next frames make up for). The message is assembled once, in
/// time linear in its size.
#[derive(Default)]
pub struct UrDecoder {
    fountain: Fountain,
    answers: bool,
    first: Option<(Kind, Option<usize>)>,
    received: usize,
    single: Option<Vec<u8>>,
}

impl UrDecoder {
    /// A decoder that has read nothing, and reads a PSBT only (`ur:psbt`, `ur:crypto-psbt`).
    pub fn new() -> Self {
        Self::default()
    }

    /// A decoder of a signer's answer, that has read nothing: a PSBT, `ur:bytes` holding a PSBT or
    /// the transaction the signer finalized, or an NGRAVE `sign-response` holding either, read by
    /// [`Self::answer`].
    pub fn for_answers() -> Self {
        Self { answers: true, ..Self::default() }
    }

    /// Reads one frame, as a QR reader gives it (either case, surrounding white space ignored).
    pub fn receive(&mut self, frame: &str) -> Result<Progress, TransportError> {
        let frame = frame.trim().to_ascii_lowercase();
        let header = frame_header(&frame, self.answers)?;
        let kind = (header.ur_type, header.sequence.map(|(_, count)| count));
        match self.first {
            None => self.first = Some(kind),
            Some(first) if first != kind => return Err(TransportError::UrMixedFrames),
            Some(_) => {}
        }
        self.received += 1;
        let (_, payload) = ur::decode(&frame).map_err(|e| TransportError::Ur(e.to_string()))?;
        match header.sequence {
            None => {
                self.single = Some(payload);
                Ok(Progress::Complete)
            }
            Some((sequence, expected)) => {
                let max_message = match header.ur_type {
                    Kind::SignResponse => UR_MAX_MESSAGE + SIGN_ENVELOPE,
                    _ => UR_MAX_MESSAGE,
                };
                let part = fountain_part(&payload, max_message)?;
                if (part.sequence, part.count) != (sequence, expected) {
                    return Err(TransportError::Ur("a frame whose sequence is not its part's".to_string()));
                }
                self.fountain.receive(part)?;
                if self.fountain.complete() {
                    Ok(Progress::Complete)
                } else {
                    Ok(Progress::InProgress { received: self.received, expected })
                }
            }
        }
    }

    /// The UR type of the frames read, once one is read; `None` for `ur:bytes`.
    pub fn ur_type(&self) -> Option<UrType> {
        match self.first {
            Some((Kind::Psbt(t), _)) => Some(t),
            _ => None,
        }
    }

    /// The CBOR the frames carry, once every fragment is known; `None` before.
    fn cbor(&self) -> Result<Option<Vec<u8>>, TransportError> {
        Ok(match &self.single {
            Some(payload) => Some(payload.clone()),
            None => self.fountain.message()?,
        })
    }

    /// The bytes the frames carry, once every fragment is known; `None` before.
    fn payload(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.cbor()?.map(|cbor| cbor_unwrap_bytes(&cbor)).transpose()
    }

    /// The PSBT, once every fragment is known; `None` before.
    pub fn message(&self) -> Result<Option<Vec<u8>>, TransportError> {
        self.payload()?.map(checked).transpose()
    }

    /// The signer's answer, once every fragment is known; `None` before. The bytes of `ur:bytes`
    /// are a PSBT by its magic, else a transaction.
    pub fn answer(&self) -> Result<Option<Answer>, TransportError> {
        if matches!(self.first, Some((Kind::SignResponse, _))) {
            let Some(cbor) = self.cbor()? else { return Ok(None) };
            return checked_answer(sign_response_signature(&cbor)?).map(Some);
        }
        let Some(bytes) = self.payload()? else { return Ok(None) };
        match self.first {
            Some((Kind::Bytes, _)) => checked_answer(bytes).map(Some),
            _ => checked(bytes).map(|psbt| Some(Answer::Psbt(psbt))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_cbor_bytes_unwrap_to_the_payload_at_each_length_form() {
        for n in [0usize, 23, 24, 255, 256, 65_535, 65_536] {
            let payload = vec![0x5a; n];
            assert_eq!(cbor_unwrap_bytes(&cbor_bytes(&payload)).unwrap(), payload, "{n}");
        }
        let mut tagged = vec![0xd9, 0x01, 0x36];
        tagged.extend(cbor_bytes(b"abc"));
        assert_eq!(cbor_unwrap_bytes(&tagged).unwrap(), b"abc");
        assert!(cbor_unwrap_bytes(&[0x43, 0x01]).is_err());
        assert!(cbor_unwrap_bytes(&[0x5f]).is_err());
        assert!(cbor_unwrap_bytes(&[0x01]).is_err());
    }
}

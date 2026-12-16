//! The little of CBOR (RFC 8949) the UR codes need: the head of a data item, read and written in one
//! place, and the byte strings a PSBT travels in. Every length read is converted with
//! `usize::try_from` before it is compared, so that a length past what the target can address is
//! refused rather than wrapped (the kit also builds for 32-bit WebAssembly).

use crate::TransportError;

/// The CBOR major type of an unsigned integer (RFC 8949, section 3.1).
pub(crate) const MAJOR_UNSIGNED_INTEGER: u8 = 0;

/// The CBOR major type of a byte string (RFC 8949, section 3.1).
pub(crate) const MAJOR_BYTE_STRING: u8 = 2;

/// The CBOR major type of a text string (RFC 8949, section 3.1).
pub(crate) const MAJOR_TEXT_STRING: u8 = 3;

/// The CBOR major type of an array (RFC 8949, section 3.1).
pub(crate) const MAJOR_ARRAY: u8 = 4;

/// The CBOR major type of a map (RFC 8949, section 3.1).
pub(crate) const MAJOR_MAP: u8 = 5;

/// The CBOR major type of a tag (RFC 8949, section 3.1).
pub(crate) const MAJOR_TAG: u8 = 6;

/// The tag of a UUID (IANA CBOR tags registry, tag 37).
pub(crate) const TAG_UUID: u64 = 37;

/// The tag of `crypto-psbt`, deprecated (Blockchain Commons BCR-2020-006, tag 310).
const TAG_CRYPTO_PSBT: u64 = 310;

/// The tag of `psbt` (Blockchain Commons BCR-2020-006, tag 40310).
const TAG_PSBT: u64 = 40_310;

/// The head's first byte keeps the major type in its three high bits (RFC 8949, section 3).
const MAJOR_TYPE_SHIFT: u8 = 5;

/// The head's first byte keeps the additional information in its five low bits.
const ADDITIONAL_INFORMATION_MASK: u8 = 0x1f;

/// The largest argument held in the additional information itself (RFC 8949, section 3).
const LARGEST_IMMEDIATE_ARGUMENT: u8 = 23;

/// The additional information announcing an argument in the next byte.
const ARGUMENT_IN_ONE_BYTE: u8 = 24;

/// The additional information announcing an argument in the next two bytes, big-endian.
const ARGUMENT_IN_TWO_BYTES: u8 = 25;

/// The additional information announcing an argument in the next four bytes, big-endian.
const ARGUMENT_IN_FOUR_BYTES: u8 = 26;

/// The additional information announcing an argument in the next eight bytes, big-endian.
const ARGUMENT_IN_EIGHT_BYTES: u8 = 27;

/// The head of a CBOR data item of definite length: its major type and its argument (a value, a
/// length, a count of members or a tag number, as the major type says).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    /// The major type, 0 to 7.
    pub(crate) major: u8,
    /// The argument.
    pub(crate) argument: u64,
}

/// The head of `major` type with `argument`, in its shortest form.
pub(crate) fn write_head(major: u8, argument: u64) -> Vec<u8> {
    let initial_byte = major << MAJOR_TYPE_SHIFT;
    if let Ok(one_byte) = u8::try_from(argument) {
        if one_byte <= LARGEST_IMMEDIATE_ARGUMENT {
            return vec![initial_byte | one_byte];
        }
        return vec![initial_byte | ARGUMENT_IN_ONE_BYTE, one_byte];
    }
    let mut head = Vec::with_capacity(9);
    if let Ok(two_bytes) = u16::try_from(argument) {
        head.push(initial_byte | ARGUMENT_IN_TWO_BYTES);
        head.extend_from_slice(&two_bytes.to_be_bytes());
    } else if let Ok(four_bytes) = u32::try_from(argument) {
        head.push(initial_byte | ARGUMENT_IN_FOUR_BYTES);
        head.extend_from_slice(&four_bytes.to_be_bytes());
    } else {
        head.push(initial_byte | ARGUMENT_IN_EIGHT_BYTES);
        head.extend_from_slice(&argument.to_be_bytes());
    }
    head
}

/// The head of a byte string, a text string, an array or a map of `length` bytes or members.
pub(crate) fn write_length_head(major: u8, length: usize) -> Vec<u8> {
    // Lossless: a `usize` is at most 64 bits wide on every target Rust supports.
    write_head(major, length as u64)
}

/// A CBOR byte string of definite length holding `payload`.
pub(crate) fn write_byte_string(payload: &[u8]) -> Vec<u8> {
    let mut byte_string = write_length_head(MAJOR_BYTE_STRING, payload.len());
    byte_string.extend_from_slice(payload);
    byte_string
}

/// The `N` bytes at the start of `cursor`, moved past; `None` when fewer are left.
fn take_array<const N: usize>(cursor: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, rest) = cursor.split_first_chunk::<N>()?;
    *cursor = rest;
    Some(*taken)
}

/// One head of definite length, moved past; `None` when the bytes end inside it or announce an
/// indefinite length (or a reserved form), which no UR message of the kit uses.
pub(crate) fn read_head(cursor: &mut &[u8]) -> Option<Head> {
    let [initial_byte] = take_array::<1>(cursor)?;
    let major = initial_byte >> MAJOR_TYPE_SHIFT;
    let additional_information = initial_byte & ADDITIONAL_INFORMATION_MASK;
    let argument = match additional_information {
        0..=LARGEST_IMMEDIATE_ARGUMENT => u64::from(additional_information),
        ARGUMENT_IN_ONE_BYTE => u64::from(u8::from_be_bytes(take_array(cursor)?)),
        ARGUMENT_IN_TWO_BYTES => u64::from(u16::from_be_bytes(take_array(cursor)?)),
        ARGUMENT_IN_FOUR_BYTES => u64::from(u32::from_be_bytes(take_array(cursor)?)),
        ARGUMENT_IN_EIGHT_BYTES => u64::from_be_bytes(take_array(cursor)?),
        _ => return None,
    };
    Some(Head { major, argument })
}

/// The length a head announces, as a `usize`; `None` past what the target can address.
pub(crate) fn length_of(head: Head) -> Option<usize> {
    usize::try_from(head.argument).ok()
}

/// `length` bytes, moved past; `None` when fewer are left.
pub(crate) fn read_bytes<'bytes>(cursor: &mut &'bytes [u8], length: usize) -> Option<&'bytes [u8]> {
    let (taken, rest) = cursor.split_at_checked(length)?;
    *cursor = rest;
    Some(taken)
}

/// Moves past the head of tag `tag` if `cursor` starts with it; says whether it did.
pub(crate) fn skip_tag(cursor: &mut &[u8], tag: u64) -> bool {
    let mut after_head = *cursor;
    let starts_with_tag = read_head(&mut after_head) == Some(Head { major: MAJOR_TAG, argument: tag });
    if starts_with_tag {
        *cursor = after_head;
    }
    starts_with_tag
}

/// The bytes of one CBOR byte string of definite length, with nothing after it.
///
/// # Errors
///
/// [`TransportError::Cbor`] when `cbor` is not one byte string of definite length, or has bytes
/// missing or after it.
pub(crate) fn read_whole_byte_string(cbor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let refusal = |reason: &str| TransportError::Cbor(reason.to_string());
    let mut cursor = cbor;
    let head = read_head(&mut cursor).ok_or_else(|| refusal("not one CBOR data item of definite length"))?;
    if head.major != MAJOR_BYTE_STRING {
        return Err(refusal("not a CBOR byte string"));
    }
    let announced_length = length_of(head).ok_or_else(|| refusal("a byte string longer than this machine holds"))?;
    if cursor.len() != announced_length {
        return Err(TransportError::Cbor(format!(
            "a byte string announcing {announced_length} bytes, {} present",
            cursor.len()
        )));
    }
    Ok(cursor.to_vec())
}

/// The bytes of the byte string a PSBT travels in, behind the tag of `psbt` or `crypto-psbt` or
/// none, with nothing after it.
///
/// # Errors
///
/// Those of [`read_whole_byte_string`].
pub(crate) fn read_psbt_byte_string(cbor: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut cursor = cbor;
    if !skip_tag(&mut cursor, TAG_CRYPTO_PSBT) {
        skip_tag(&mut cursor, TAG_PSBT);
    }
    read_whole_byte_string(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The lengths at which the head of a byte string changes form.
    const LENGTHS_AT_EACH_HEAD_FORM: [usize; 7] = [0, 23, 24, 255, 256, 65_535, 65_536];

    #[test]
    fn inverse_cbor_bytes_unwrap_to_the_payload_at_each_length_form() {
        for length in LENGTHS_AT_EACH_HEAD_FORM {
            let payload = vec![0x5a; length];
            let unwrapped = read_psbt_byte_string(&write_byte_string(&payload));
            assert_eq!(unwrapped, Ok(payload), "{length}");
        }
        let mut tagged = write_head(MAJOR_TAG, TAG_CRYPTO_PSBT);
        tagged.extend(write_byte_string(b"abc"));
        assert_eq!(read_psbt_byte_string(&tagged), Ok(b"abc".to_vec()));
    }

    #[test]
    fn breaking_a_truncated_indefinite_or_other_item_is_not_a_byte_string() {
        let truncated = [0x43, 0x01];
        let indefinite = [0x5f];
        let unsigned_integer = [0x01];
        for refused in [&truncated[..], &indefinite, &unsigned_integer] {
            assert!(read_psbt_byte_string(refused).is_err(), "{refused:02x?}");
        }
    }

    #[test]
    fn derived_every_head_reads_back_to_its_major_type_and_argument() {
        let arguments = [0, 23, 24, 255, 256, 65_535, 65_536, 0xffff_ffff, 0x1_0000_0000, u64::MAX];
        for major in [MAJOR_UNSIGNED_INTEGER, MAJOR_BYTE_STRING, MAJOR_TEXT_STRING, MAJOR_ARRAY, MAJOR_MAP] {
            for argument in arguments {
                let written = write_head(major, argument);
                let mut cursor = written.as_slice();
                assert_eq!(read_head(&mut cursor), Some(Head { major, argument }), "{written:02x?}");
                assert!(cursor.is_empty(), "{written:02x?}");
            }
        }
    }
}

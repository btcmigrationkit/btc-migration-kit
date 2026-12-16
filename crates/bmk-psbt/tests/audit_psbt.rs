//! External audit of 2026-12-16 (BMK-PSBT): the PSBT reader held to BIP 174, 370 and 371, in the
//! five classes.
//!
//!   PASSING   every valid vector of BIP 174 and BIP 371 reads, as version 0, and writes back to
//!             the same PSBT, but the one BIP 370 made invalid (BMK-PSBT-06);
//!   BREAKING  every invalid vector of BIP 174 and BIP 371 is refused; a version field of 1, 3 or
//!             more is refused; a version 0 PSBT that announces version 2, and a version 2 PSBT that
//!             carries a global unsigned transaction, are refused; a key given twice is refused;
//!   NEUTRAL   unknown fields of an input and an output are kept through both versions;
//!   INVERSE   rust-bitcoin, which reads the signers' answers after this crate, accepts exactly the
//!             vectors this crate accepts, but that one, which this crate refuses: the kit refuses
//!             what either parser refuses (Trail of Bits TK3-19);
//!   DERIVED   the version this crate reports is the one the bytes carry.

mod bip_vectors;

use bitcoin::hex::FromHex as _;
use bmk_psbt::{convert, read, PsbtError, PsbtVersion};

/// The bytes of a hex vector.
fn bytes_of(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).expect("a vector in hex")
}

/// The PSBT magic, `psbt` then 0xff (BIP 174).
const MAGIC: &[u8] = b"psbt\xff";

/// The global key type of the PSBT version (BIP 174, `PSBT_GLOBAL_VERSION`).
const GLOBAL_VERSION_TYPE: u8 = 0xfb;

/// The global key type of the unsigned transaction (BIP 174, `PSBT_GLOBAL_UNSIGNED_TX`).
const GLOBAL_UNSIGNED_TX_TYPE: u8 = 0x00;

/// `psbt` with one more global pair inserted right after the magic: a key of one byte, `key_type`,
/// and `value`.
fn with_global_pair(psbt: &[u8], key_type: u8, value: &[u8]) -> Vec<u8> {
    let body = psbt.strip_prefix(MAGIC).expect("a PSBT");
    let value_length = u8::try_from(value.len()).expect("a short value");
    let mut out = MAGIC.to_vec();
    out.extend([1, key_type, value_length]);
    out.extend(value);
    out.extend(body);
    out
}

/// The valid vector of BIP 174 "PSBT with unknown types in the inputs": its input carries a key of
/// type 0x0f with key data, which BIP 370 later made `PSBT_IN_OUTPUT_INDEX`, a field without key
/// data and excluded from version 0. The version 2 decoder this crate uses refuses it.
const UNKNOWN_INPUT_TYPES_VECTOR: usize = 5;

/// The valid vectors this crate reads: every one but [`UNKNOWN_INPUT_TYPES_VECTOR`].
fn readable_valid_vectors() -> Vec<&'static str> {
    let bip_174 = bip_vectors::BIP174_VALID
        .iter()
        .enumerate()
        .filter(|(position, _hex)| *position != UNKNOWN_INPUT_TYPES_VECTOR)
        .map(|(_position, hex)| *hex);
    bip_174.chain(bip_vectors::BIP371_VALID).collect()
}

/// A valid version 0 PSBT of the BIP 174 vectors, with a witness UTXO.
fn version_0_psbt() -> Vec<u8> {
    bytes_of(bip_vectors::BIP174_VALID[1])
}

#[test]
fn passing_every_valid_bip_174_and_bip_371_vector_reads_as_version_0_and_writes_back_unchanged() {
    for hex in readable_valid_vectors() {
        let bytes = bytes_of(hex);
        let read_back = read(&bytes).unwrap_or_else(|error| panic!("{hex}: {error}"));
        assert_eq!(read_back.version, PsbtVersion::V0, "{hex}");
        let written = convert(&bytes, PsbtVersion::V0, false).unwrap_or_else(|error| panic!("{hex}: {error}"));
        let reread = bitcoin::psbt::Psbt::deserialize(&written.bytes).expect("rust-bitcoin reads it back");
        assert_eq!(reread, bitcoin::psbt::Psbt::deserialize(&bytes).expect("a valid vector"), "{hex}");
    }
}

#[test]
fn breaking_every_invalid_bip_174_and_bip_371_vector_is_refused() {
    for hex in bip_vectors::BIP174_INVALID.iter().chain(&bip_vectors::BIP371_INVALID) {
        let refused = read(&bytes_of(hex));
        assert!(matches!(refused, Err(PsbtError::Unreadable { .. })), "{hex}: {refused:?}");
    }
}

#[test]
fn breaking_an_input_key_of_a_bip_370_type_with_key_data_in_a_version_0_psbt_is_refused() {
    let vector = bip_vectors::BIP174_VALID[UNKNOWN_INPUT_TYPES_VECTOR];
    assert!(bitcoin::psbt::Psbt::deserialize(&bytes_of(vector)).is_ok(), "rust-bitcoin reads it");
    match read(&bytes_of(vector)) {
        Err(PsbtError::Unreadable { as_v0, .. }) => assert!(as_v0.contains("input maps"), "{as_v0}"),
        other => panic!("refused expected: {other:?}"),
    }
}

#[test]
fn breaking_a_version_field_of_1_3_or_more_is_refused() {
    for version in [1u32, 3, 0xffff_ffff] {
        let bytes = with_global_pair(&version_0_psbt(), GLOBAL_VERSION_TYPE, &version.to_le_bytes());
        let refused = read(&bytes);
        assert!(matches!(refused, Err(PsbtError::Unreadable { .. })), "version {version}: {refused:?}");
    }
}

#[test]
fn breaking_a_version_0_psbt_announcing_version_2_is_refused() {
    let bytes = with_global_pair(&version_0_psbt(), GLOBAL_VERSION_TYPE, &2u32.to_le_bytes());
    let refused = read(&bytes);
    assert!(matches!(refused, Err(PsbtError::Unreadable { .. })), "{refused:?}");
}

#[test]
fn breaking_a_version_2_psbt_carrying_a_global_unsigned_transaction_is_refused() {
    let version_2 = convert(&version_0_psbt(), PsbtVersion::V2, false).expect("converts").bytes;
    let unsigned_tx = bitcoin::consensus::encode::serialize(
        &bitcoin::psbt::Psbt::deserialize(&version_0_psbt()).expect("a valid vector").unsigned_tx,
    );
    let mut bytes = MAGIC.to_vec();
    bytes.extend([1, GLOBAL_UNSIGNED_TX_TYPE]);
    bytes.extend(bitcoin::consensus::encode::serialize(&bitcoin::VarInt::from(unsigned_tx.len())));
    bytes.extend(&unsigned_tx);
    bytes.extend(version_2.strip_prefix(MAGIC).expect("a PSBT"));
    let refused = read(&bytes);
    assert!(matches!(refused, Err(PsbtError::Unreadable { .. })), "{refused:?}");
}

#[test]
fn breaking_a_global_key_given_twice_is_refused_in_both_versions() {
    let unknown_key_type = 0x70;
    let once = with_global_pair(&version_0_psbt(), unknown_key_type, &[1]);
    assert!(read(&once).is_ok(), "one unknown pair reads");
    let twice = with_global_pair(&once, unknown_key_type, &[2]);
    let refused = read(&twice);
    assert!(matches!(refused, Err(PsbtError::Unreadable { .. })), "version 0: {refused:?}");
    let version_2 = convert(&once, PsbtVersion::V2, false).expect("converts").bytes;
    let twice_in_version_2 = with_global_pair(&version_2, unknown_key_type, &[2]);
    let refused = read(&twice_in_version_2);
    assert!(matches!(refused, Err(PsbtError::Unreadable { .. })), "version 2: {refused:?}");
}

#[test]
fn neutral_unknown_input_and_output_fields_are_kept_through_both_versions() {
    let mut psbt = bitcoin::psbt::Psbt::deserialize(&version_0_psbt()).expect("a valid vector");
    let unknown_key = bitcoin::psbt::raw::Key { type_value: 0x7a, key: vec![1, 2, 3] };
    psbt.inputs[0].unknown.insert(unknown_key.clone(), vec![0xaa]);
    psbt.outputs[0].unknown.insert(unknown_key.clone(), vec![0xbb]);
    let bytes = psbt.serialize();
    let version_2 = convert(&bytes, PsbtVersion::V2, false).expect("converts").bytes;
    let back = convert(&version_2, PsbtVersion::V0, false).expect("converts back").bytes;
    assert_eq!(back, bytes);
}

#[test]
fn inverse_rust_bitcoin_accepts_exactly_the_vectors_this_crate_accepts() {
    let every_vector = bip_vectors::BIP174_VALID
        .iter()
        .chain(&bip_vectors::BIP174_INVALID)
        .chain(&bip_vectors::BIP371_VALID)
        .chain(&bip_vectors::BIP371_INVALID);
    let mut disagreements = Vec::new();
    for (position, hex) in every_vector.enumerate() {
        let bytes = bytes_of(hex);
        let read_here = read(&bytes).map(|_| ()).map_err(|error| error.to_string());
        let read_by_rust_bitcoin = bitcoin::psbt::Psbt::deserialize(&bytes).is_ok();
        let is_known_exception = hex == &bip_vectors::BIP174_VALID[UNKNOWN_INPUT_TYPES_VECTOR];
        if read_here.is_ok() != read_by_rust_bitcoin && !is_known_exception {
            disagreements.push(format!("vector {position}: here {read_here:?}, rust-bitcoin {read_by_rust_bitcoin}"));
        }
    }
    assert!(disagreements.is_empty(), "{disagreements:#?}");
}

#[test]
fn derived_the_version_reported_is_the_one_the_bytes_carry() {
    let version_0 = version_0_psbt();
    assert_eq!(read(&version_0).expect("reads").version, PsbtVersion::V0);
    let explicit_0 = with_global_pair(&version_0, GLOBAL_VERSION_TYPE, &0u32.to_le_bytes());
    assert_eq!(read(&explicit_0).expect("an explicit version 0 reads").version, PsbtVersion::V0);
    let version_2 = convert(&version_0, PsbtVersion::V2, false).expect("converts").bytes;
    assert_eq!(read(&version_2).expect("reads").version, PsbtVersion::V2);
}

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
//!
//! The disagreement of the two parsers, named (BMK-PSBT-07):
//!
//!   PASSING   a version 2 PSBT, where the fields of BIP 370 belong, still reads;
//!   BREAKING  the vector of BIP 174 whose input carries the key type 0x0f is refused by the key it
//!             carries, `Version2FieldInVersion0 { map: Input(0), key_type: 0x0f }`;
//!   NEUTRAL   the same vector with that key type replaced by 0x7a, which no BIP defines, reads, and
//!             the key is kept;
//!   INVERSE   a version 2 field in an output or in the global map is named by its own map;
//!   DERIVED   the refusal's text names the map and the key type.

mod bip_vectors;

use bitcoin::hex::FromHex as _;
use bmk_psbt::{convert, read, Degradation, PsbtError, PsbtMap, PsbtVersion};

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
        let written =
            convert(&bytes, PsbtVersion::V0, Degradation::Refuse).unwrap_or_else(|error| panic!("{hex}: {error}"));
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

/// The input key type BIP 370 names `PSBT_IN_OUTPUT_INDEX`, the one the vector
/// [`UNKNOWN_INPUT_TYPES_VECTOR`] carries.
const INPUT_OUTPUT_INDEX_TYPE: u8 = 0x0f;

/// A key type no BIP defines in any map.
const UNDEFINED_KEY_TYPE: u8 = 0x7a;

/// The output key type BIP 370 names `PSBT_OUT_SCRIPT`.
const OUTPUT_SCRIPT_TYPE: u8 = 0x04;

/// The global key type BIP 370 names `PSBT_GLOBAL_OUTPUT_COUNT`.
const GLOBAL_OUTPUT_COUNT_TYPE: u8 = 0x05;

/// The vector [`UNKNOWN_INPUT_TYPES_VECTOR`] with the type of its input's unknown key replaced by
/// `key_type`, key data and value unchanged, as rust-bitcoin writes it.
fn unknown_input_types_vector_with_key_type(key_type: u8) -> (Vec<u8>, bitcoin::psbt::raw::Key) {
    let vector = bytes_of(bip_vectors::BIP174_VALID[UNKNOWN_INPUT_TYPES_VECTOR]);
    let mut psbt = bitcoin::psbt::Psbt::deserialize(&vector).expect("rust-bitcoin reads the vector");
    let input = psbt.inputs.first_mut().expect("the vector has one input");
    let (original_key, value) = input.unknown.pop_first().expect("the vector's input carries one unknown key");
    assert_eq!(original_key.type_value, INPUT_OUTPUT_INDEX_TYPE, "the vector's key type");
    let replaced_key = bitcoin::psbt::raw::Key { type_value: key_type, key: original_key.key };
    input.unknown.insert(replaced_key.clone(), value);
    (psbt.serialize(), replaced_key)
}

#[test]
fn passing_a_version_2_psbt_where_the_bip_370_fields_belong_still_reads() {
    let version_2 = convert(&version_0_psbt(), PsbtVersion::V2, Degradation::Refuse).expect("converts").bytes;
    let read_back = read(&version_2).expect("a version 2 PSBT reads");
    assert_eq!(read_back.version, PsbtVersion::V2);
}

#[test]
fn breaking_a_version_0_psbt_with_a_bip_370_input_key_names_the_key() {
    let vector = bytes_of(bip_vectors::BIP174_VALID[UNKNOWN_INPUT_TYPES_VECTOR]);
    assert!(bitcoin::psbt::Psbt::deserialize(&vector).is_ok(), "rust-bitcoin reads it");
    let refused = read(&vector).map(|read_back| read_back.version);
    assert_eq!(
        refused,
        Err(PsbtError::Version2FieldInVersion0 { map: PsbtMap::Input(0), key_type: INPUT_OUTPUT_INDEX_TYPE })
    );
}

#[test]
fn neutral_a_version_0_psbt_with_an_unknown_key_of_another_type_still_reads() {
    let (bytes, replaced_key) = unknown_input_types_vector_with_key_type(UNDEFINED_KEY_TYPE);
    let read_back = read(&bytes).expect("an unknown key of a type no BIP defines reads");
    assert_eq!(read_back.version, PsbtVersion::V0);
    let written = convert(&bytes, PsbtVersion::V0, Degradation::Refuse).expect("writes back").bytes;
    let reread = bitcoin::psbt::Psbt::deserialize(&written).expect("rust-bitcoin reads it back");
    let input = reread.inputs.first().expect("one input");
    assert!(input.unknown.contains_key(&replaced_key), "the unknown key is kept: {:?}", input.unknown);
}

#[test]
fn inverse_a_bip_370_field_in_an_output_or_the_global_map_is_named_by_its_map() {
    let empty_key = |type_value: u8| bitcoin::psbt::raw::Key { type_value, key: Vec::new() };

    let mut with_output_field = bitcoin::psbt::Psbt::deserialize(&version_0_psbt()).expect("a valid vector");
    let output = with_output_field.outputs.first_mut().expect("the vector has an output");
    output.unknown.insert(empty_key(OUTPUT_SCRIPT_TYPE), vec![0x51]);
    assert_eq!(
        read(&with_output_field.serialize()).map(|read_back| read_back.version),
        Err(PsbtError::Version2FieldInVersion0 { map: PsbtMap::Output(0), key_type: OUTPUT_SCRIPT_TYPE })
    );

    let mut with_global_field = bitcoin::psbt::Psbt::deserialize(&version_0_psbt()).expect("a valid vector");
    with_global_field.unknown.insert(empty_key(GLOBAL_OUTPUT_COUNT_TYPE), vec![0x01]);
    assert_eq!(
        read(&with_global_field.serialize()).map(|read_back| read_back.version),
        Err(PsbtError::Version2FieldInVersion0 { map: PsbtMap::Global, key_type: GLOBAL_OUTPUT_COUNT_TYPE })
    );
}

#[test]
fn derived_the_refusal_of_a_version_2_field_names_its_map_and_key_type() {
    let refusal = PsbtError::Version2FieldInVersion0 { map: PsbtMap::Input(0), key_type: INPUT_OUTPUT_INDEX_TYPE };
    assert_eq!(
        refusal.to_string(),
        "not a readable PSBT: a version 0 PSBT carrying in the map of input 0 the key type 0x0f, which BIP 370 \
         defines for version 2 only"
    );
    assert_eq!(PsbtMap::Output(3).to_string(), "the map of output 3");
    assert_eq!(PsbtMap::Global.to_string(), "the global map");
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
    let version_2 = convert(&version_0_psbt(), PsbtVersion::V2, Degradation::Refuse).expect("converts").bytes;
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
    let version_2 = convert(&once, PsbtVersion::V2, Degradation::Refuse).expect("converts").bytes;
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
    let version_2 = convert(&bytes, PsbtVersion::V2, Degradation::Refuse).expect("converts").bytes;
    let back = convert(&version_2, PsbtVersion::V0, Degradation::Refuse).expect("converts back").bytes;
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
        let is_known_exception = hex == &bip_vectors::BIP174_VALID[UNKNOWN_INPUT_TYPES_VECTOR]
            && read(&bytes).is_err_and(|error| matches!(error, PsbtError::Version2FieldInVersion0 { .. }));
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
    let version_2 = convert(&version_0, PsbtVersion::V2, Degradation::Refuse).expect("converts").bytes;
    assert_eq!(read(&version_2).expect("reads").version, PsbtVersion::V2);
}

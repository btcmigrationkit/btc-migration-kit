//! The third audit's correction (0.1.3), Locker Vault among the signers: the kit reads the public
//! data Locker Vault gives, its watch-only export of an account as a `ur:crypto-account` code
//! (bmk_inputs::ur_account), into the account's descriptors with their origin.
//!
//! The data of tests/fix3_vault/ were made once on 2026-12-14 by Locker Vault's own code and libraries
//! (its watch-only export and the parts its screen draws), for the public test phrase of BIP 84 and
//! BIP 86 (vault-account.json says what each file holds); bcr-2020-015.ur.txt is the test vector of
//! the format's specification, BCR-2020-015 ("As a UR"),
//! https://github.com/BlockchainCommons/Research/blob/master/papers/bcr-2020-015-account.md, read on
//! 2026-12-14. The codes of the refusals are built here, by an encoder of the test's own.

use std::str::FromStr as _;

use bitcoin::bip32::Xpub;
use bitcoin::Network;
use bmk_inputs::descriptors::parse_descriptor_file_noting;
use bmk_inputs::secrets::Secret;
use bmk_inputs::ur_account::{crypto_account_descriptors, is_crypto_account, parse_crypto_account};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::Value;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fix3_vault/");

fn data(name: &str) -> String {
    std::fs::read_to_string(format!("{DATA}{name}")).expect("test data")
}

/// The two parts of the code Locker Vault's screen draws, one per line.
fn vault_parts() -> String {
    data("vault-account.ur.txt")
}

fn vault() -> Value {
    serde_json::from_str(&data("vault-account.json")).expect("json")
}

const FINGERPRINT: &str = "73c5da0a";
const PAYMENT_XPUB: &str =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
const ORDINALS_XPUB: &str =
    "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";

/// The descriptors the kit gives for Locker Vault's account: its two account keys, each with its
/// origin, on their receive and change chains.
fn expected() -> Vec<String> {
    vec![
        format!("wpkh([{FINGERPRINT}/84h/0h/0h]{PAYMENT_XPUB}/<0;1>/*)"),
        format!("tr([{FINGERPRINT}/86h/0h/0h]{ORDINALS_XPUB}/<0;1>/*)"),
    ]
}

/// The address of `descriptor` (multipath) on `chain` at `index`.
fn address(descriptor: &str, chain: usize, index: u32) -> String {
    let d = Descriptor::<DescriptorPublicKey>::from_str(descriptor).expect("descriptor");
    let singles = d.into_single_descriptors().expect("singles");
    singles[chain].at_derivation_index(index).expect("index").address(Network::Bitcoin).expect("address").to_string()
}

// ---- An encoder of the test's own (BCR-2020-005, -007, -012, -015), for the codes of the refusals ---

const MINIMAL: &str = "aeadaoaxaaahamatayasbkbdbnbtbabsbebybgbwbbbzcmchcscfcycwcecackctcxclcpcndkdadsdidedtdrdndwdpdmdldyeheyeoeeecenemetesftfrfnfsfmfhfzfpfwfxfyfefgflfdgagegrgsgtglgwgdgygmgughgohfhghdhkhthphhhlhyhehnhsidiaieihiyioisinimjejzjnjtjljojsjpjkjykpkoktkskkknkgkekikblblalylflslrlplnltloldlelulklgmnmymhmemomumwmdmtmsmknlnyndnsntnnnenboyoeotoxonolospdptpkpypspmplpepfpaprqdqzrerprlrorhrdrkrfryrnrsrtsesasrssskswstspsosgsbsfsntotktitttdtetytltbtstptatnuyuoutueurvtvyvovlvevwvavdvswlwdwmwpwewywswtwnwzwfwkykynylyaytzszoztzczezm";

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn words(payload: &[u8]) -> String {
    let mut bytes = payload.to_vec();
    bytes.extend(crc32(payload).to_be_bytes());
    bytes.iter().map(|&b| &MINIMAL[2 * usize::from(b)..2 * usize::from(b) + 2]).collect()
}

/// A code of one part.
fn single(cbor: &[u8]) -> String {
    format!("ur:crypto-account/{}", words(cbor))
}

/// The `count` pure parts of an animated code, one per line.
fn animated(cbor: &[u8], count: usize) -> String {
    let fragment = cbor.len().div_ceil(count);
    let mut padded = cbor.to_vec();
    padded.resize(fragment * count, 0);
    (1..=count)
        .map(|n| {
            let part = part(n, count, cbor.len(), crc32(cbor), &padded[(n - 1) * fragment..n * fragment]);
            format!("ur:crypto-account/{n}-{count}/{}", words(&part))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn part(n: usize, count: usize, length: usize, checksum: u32, data: &[u8]) -> Vec<u8> {
    let mut part = vec![0x85];
    for v in [n as u64, count as u64, length as u64, u64::from(checksum)] {
        part.extend(uint(v));
    }
    part.extend(bytes(data));
    part
}

fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [vec![m | 25], (n as u16).to_be_bytes().to_vec()].concat(),
        0x1_0000..=0xffff_ffff => [vec![m | 26], (n as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![m | 27], n.to_be_bytes().to_vec()].concat(),
    }
}
fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}
fn bytes(b: &[u8]) -> Vec<u8> {
    [head(2, b.len() as u64), b.to_vec()].concat()
}
fn text(s: &str) -> Vec<u8> {
    [head(3, s.len() as u64), s.as_bytes().to_vec()].concat()
}
fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}
fn map(pairs: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, pairs.len() as u64);
    for (k, v) in pairs {
        out.extend(uint(*k));
        out.extend(v);
    }
    out
}
fn tag(t: u64, item: Vec<u8>) -> Vec<u8> {
    [head(6, t), item].concat()
}
const TRUE: u8 = 0xf5;
const FALSE: u8 = 0xf4;

/// The fields of an account key as Locker Vault writes them (keystone-sync's btcAccountKey with its
/// children `0/*`), from an xpub, its purpose and its master fingerprint.
fn key_fields(xpub: &str, purpose: u64, master: u32, name: &str) -> Vec<(u64, Vec<u8>)> {
    let x = Xpub::from_str(xpub).expect("xpub");
    let origin = tag(
        304,
        map(&[
            (1, array(&[uint(purpose), vec![TRUE], uint(0), vec![TRUE], uint(0), vec![TRUE]])),
            (2, uint(u64::from(master))),
            (3, uint(3)),
        ]),
    );
    let children = tag(304, map(&[(1, array(&[uint(0), vec![FALSE], array(&[]), vec![FALSE]]))]));
    vec![
        (3, bytes(&x.public_key.serialize())),
        (4, bytes(x.chain_code.as_bytes())),
        (6, origin),
        (7, children),
        (8, uint(u64::from(u32::from_be_bytes(x.parent_fingerprint.to_bytes())))),
        (9, text(name)),
    ]
}

/// One output of an account: its script tags, then the key's fields.
type AccountOutput<'a> = (&'a [u64], Vec<(u64, Vec<u8>)>);

/// An account of `outputs` (each its script tags, then the key's fields).
fn account(master: u32, outputs: &[AccountOutput]) -> Vec<u8> {
    let outputs: Vec<Vec<u8>> = outputs
        .iter()
        .map(|(scripts, fields)| scripts.iter().rev().fold(tag(303, map(fields)), |item, t| tag(*t, item)))
        .collect();
    map(&[(1, uint(u64::from(master))), (2, array(&outputs))])
}

const MASTER: u32 = 0x73c5_da0a;

/// Locker Vault's account, built here: payment (wpkh, 404) and ordinals (tr, 409).
fn vault_account_with(change: impl Fn(&mut Vec<(u64, Vec<u8>)>)) -> Vec<u8> {
    let mut payment = key_fields(PAYMENT_XPUB, 84, MASTER, "BTC-P2WPKH");
    change(&mut payment);
    account(MASTER, &[(&[404], payment), (&[409], key_fields(ORDINALS_XPUB, 86, MASTER, "BTC-P2TR"))])
}

fn set(fields: &mut Vec<(u64, Vec<u8>)>, key: u64, value: Option<Vec<u8>>) {
    fields.retain(|(k, _)| *k != key);
    if let Some(value) = value {
        fields.push((key, value));
        fields.sort_by_key(|(k, _)| *k);
    }
}

/// The refusal of `text` on the main network.
fn refusal(text: &str) -> String {
    crypto_account_descriptors(text, Network::Bitcoin, "pasted text").expect_err("refused").to_string()
}

// ---- PASSING --------------------------------------------------------------------------------------

#[test]
fn passing_the_two_parts_locker_vault_shows_give_its_two_account_keys_with_their_origin() {
    assert_eq!(crypto_account_descriptors(&vault_parts(), Network::Bitcoin, "pasted text").expect("read"), expected());
    // The keys are the ones of the descriptors Locker Vault shows beside its code.
    let shown = vault();
    for (descriptor, key) in [("payment", PAYMENT_XPUB), ("ordinals", ORDINALS_XPUB)] {
        let text = shown["descriptors"][descriptor].as_str().expect("descriptor");
        assert!(text.contains(&format!("[{FINGERPRINT}/")) && text.contains(key), "{text}");
    }
}

#[test]
fn passing_the_files_reader_and_the_window_read_the_code_as_the_account_descriptors() {
    assert!(is_crypto_account(&vault_parts()));
    let file = parse_descriptor_file_noting(&vault_parts(), Network::Bitcoin, "file 1").expect("read");
    assert_eq!(file.descriptors.len(), 2);
    assert!(file.descriptors.iter().all(|d| d.fingerprints == [FINGERPRINT.to_string()]));
    // Each one a receive chain and a change chain.
    assert!(file.descriptors.iter().all(|d| d.singles.len() == 2), "{:?}", file.descriptors);
    assert_eq!(parse_crypto_account(&vault_parts(), Network::Bitcoin, "file 1").expect("read"), file.descriptors);
}

#[test]
fn passing_the_specification_vector_gives_its_four_single_key_accounts() {
    let read = crypto_account_descriptors(&data("bcr-2020-015.ur.txt"), Network::Bitcoin, "file 1").expect("read");
    // BCR-2020-015, "Example/Test Vector": the four single-key outputs, with the specification's keys.
    assert_eq!(
        read,
        [
            "pkh([37b5eed4/44h/0h/0h]xpub6CnQkivUEH9bSbWVWfDLCtigKKgnSWGaVSRyCbN2QNBJzuvHT1vUQpgSpY1NiVvoeNEuVwk748Cn9G3NtbQB1aGGsEL7aYEnjVWgjj9tefu/<0;1>/*)",
            "sh(wpkh([37b5eed4/49h/0h/0h]xpub6CtR1iF4dZPkEyXDwVf3HE74tSwXNMcHtBzX4gwz2UnPhJ54Jz5unHx2syYCCDkvVUmsmoYTmcaHXe1wJppvct4GMMaN5XAbRk7yGScRSte/<0;1>/*))",
            "wpkh([37b5eed4/84h/0h/0h]xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23/<0;1>/*)",
            "tr([37b5eed4/86h/0h/0h]xpub6DAvL2L5bgGSpDygSQUDpjwE47saoMk2rSRtYhN7Dma7HvnFLTXNrcSC1AmEN8G2SCD958bUwgc6Bew4sAFa2kqYynF8Rmu6P5jMt2FDPtm/<0;1>/*)",
        ]
    );
}

// ---- BREAKING -------------------------------------------------------------------------------------

#[test]
fn breaking_a_private_key_in_the_code_is_refused_as_a_secret() {
    let flagged = vault_account_with(|f| set(f, 2, Some(vec![TRUE])));
    let leading_zero = vault_account_with(|f| {
        let mut key = vec![0u8];
        key.extend([0x11; 32]);
        set(f, 3, Some(bytes(&key)));
    });
    for cbor in [flagged, leading_zero] {
        let e = refusal(&single(&cbor));
        assert!(e.ends_with(Secret::PrivateKey.refusal()), "{e}");
    }
}

#[test]
fn breaking_a_damaged_or_missing_part_is_refused_by_its_line_and_never_repeated() {
    let parts = vault_parts();
    let lines: Vec<&str> = parts.lines().collect();
    // One letter changed in the second part: its checksum no longer holds.
    let mut damaged = lines[1].to_string();
    let at = damaged.len() - 10;
    let letter = if damaged.as_bytes()[at] == b'a' { "e" } else { "a" };
    damaged.replace_range(at..=at, letter);
    let e = refusal(&format!("{}\n{damaged}", lines[0]));
    assert!(e.starts_with("pasted text, line 2: a part whose words or checksum do not read"), "{e}");
    let e = refusal(lines[1]);
    assert!(e.contains("part 1 of 2 missing"), "{e}");
    // A part of another code (another message) among the parts.
    let other = animated(&vault_account_with(|f| set(f, 9, Some(text("OTHER")))), 2);
    let e = refusal(&format!("{}\n{}", lines[0], other.lines().nth(1).expect("part")));
    assert!(e.contains("a part of another code than the parts before it"), "{e}");
}

#[test]
fn breaking_an_account_of_another_network_names_the_network_to_choose() {
    let e = crypto_account_descriptors(&vault_parts(), Network::Testnet4, "pasted text").expect_err("main network");
    assert!(e.to_string().contains("the account is of Bitcoin, the real network: choose Bitcoin"), "{e}");
    let test = vault_account_with(|f| set(f, 5, Some(tag(305, map(&[(1, uint(0)), (2, uint(1))])))));
    assert!(refusal(&single(&test)).contains("choose Testnet4, Testnet3, Signet or Regtest"));
    let other_coin = vault_account_with(|f| set(f, 5, Some(tag(305, map(&[(1, uint(60))])))));
    assert!(refusal(&single(&other_coin)).contains("of another coin than Bitcoin"));
}

#[test]
fn breaking_what_the_kit_cannot_sign_from_is_refused_with_what_to_give() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (vault_account_with(|f| set(f, 6, None)), "its key has no origin"),
        (vault_account_with(|f| set(f, 4, None)), "carries no chain code"),
        (
            vault_account_with(|f| {
                set(f, 7, Some(tag(304, map(&[(1, array(&[uint(1), vec![FALSE], array(&[]), vec![FALSE]]))]))))
            }),
            "other children than the receive chain (0/*)",
        ),
        (vault_account_with(|f| set(f, 1, Some(vec![TRUE]))), "a master key, not an account's"),
        (vault_account_with(|f| set(f, 11, Some(uint(1)))), "a field this version of the kit does not read"),
        (
            account(
                0,
                &[(&[404], {
                    let mut f = key_fields(PAYMENT_XPUB, 84, MASTER, "BTC-P2WPKH");
                    set(
                        &mut f,
                        6,
                        Some(tag(
                            304,
                            map(&[(1, array(&[uint(84), vec![TRUE], uint(0), vec![TRUE], uint(0), vec![TRUE]]))]),
                        )),
                    );
                    f
                })],
            ),
            "master fingerprint is zero",
        ),
        // A multisig wallet's script, and a key alone (crypto-eckey), are no account the kit reads.
        (account(MASTER, &[(&[401, 406], key_fields(PAYMENT_XPUB, 84, MASTER, "M"))]), "another kind than wpkh, tr"),
        (
            map(&[(1, uint(u64::from(MASTER))), (2, array(&[tag(404, tag(306, map(&[(3, bytes(&[2; 33]))])))]))]),
            "not an extended public key",
        ),
        // An account whose outputs are all multisig cosigners' keys.
        (account(MASTER, &[(&[401, 410], key_fields(PAYMENT_XPUB, 84, MASTER, "C"))]), "multisig cosigner keys only"),
    ];
    for (cbor, why) in cases {
        let e = refusal(&single(&cbor));
        assert!(e.contains(why), "{why}: {e}");
    }
}

#[test]
fn breaking_a_code_that_is_not_deterministic_cbor_or_announces_too_much_is_refused_before_it_is_kept() {
    let good = vault_account_with(|_| {});
    // A number not in its shortest form (the master fingerprint's map key 1 as 0x18 0x01).
    let mut long_form = good.clone();
    assert_eq!(long_form[1], 0x01);
    long_form.splice(1..2, [0x18, 0x01]);
    // Bytes after the account.
    let mut trailing = good.clone();
    trailing.push(0x00);
    for cbor in [long_form, trailing] {
        assert!(refusal(&single(&cbor)).contains("not the CBOR of an account"));
    }
    // A part that announces 1,001 parts, or a message of more than 65,536 bytes.
    let many = format!("ur:crypto-account/1-1001/{}", words(&part(1, 1001, 1001, 0, &[0])));
    assert!(refusal(&many).contains("more than 1,000 parts"));
    let large = format!("ur:crypto-account/1-1/{}", words(&part(1, 1, 70_000, 0, &[0])));
    assert!(refusal(&large).contains("larger than an account's"));
    // A fragment that does not split the message it announces.
    let split = format!("ur:crypto-account/1-2/{}", words(&part(1, 2, 10, 0, &[0; 4])));
    assert!(refusal(&split).contains("does not split the message"));
    // A part whose number is not the one its content gives.
    let first = animated(&good, 2).lines().next().expect("part").replace("/1-2/", "/2-2/");
    assert!(refusal(&first).contains("not the one its content gives"));
    // A code of one part given twice.
    let one = single(&good);
    assert!(refusal(&format!("{one}\n{one}")).contains("a code of one part given with other parts"));
}

// ---- NEUTRAL --------------------------------------------------------------------------------------

#[test]
fn neutral_other_texts_are_not_taken_for_the_code_and_read_as_before() {
    let descriptor = expected()[0].clone();
    for text in [
        descriptor.as_str(),
        "{\"descriptors\": []}",
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        "# ur:crypto-account/oeadcyjksktn",
        "UR:CRYPTO-PSBT/1-11/LPADBDCFAHCLCYAABZAO",
        "ur:crypto-accounts/oead",
        "",
    ] {
        assert!(!is_crypto_account(text), "{text}");
    }
    let file = parse_descriptor_file_noting(&format!("# my wallet\n{descriptor}\n"), Network::Bitcoin, "file 1")
        .expect("read");
    assert_eq!(file.descriptors.len(), 1);
    assert_eq!(file.descriptors[0].fingerprints, [FINGERPRINT.to_string()]);
}

#[test]
fn neutral_case_order_blank_lines_comments_repeats_and_a_mixed_part_change_nothing() {
    let parts = vault_parts();
    let lines: Vec<&str> = parts.lines().collect();
    let shuffled = format!(
        "\u{feff}# Locker Vault, Bitcoin watch-only\n\n  {}  \n{}\n{}\n",
        lines[1].to_ascii_uppercase(),
        lines[0],
        lines[1]
    );
    assert_eq!(crypto_account_descriptors(&shuffled, Network::Bitcoin, "pasted text").expect("read"), expected());
    // A mixed part of the same code (a number above the count) is passed over once the pure parts are there.
    let good = vault_account_with(|_| {});
    let fragment = good.len().div_ceil(2);
    let mixed =
        format!("ur:crypto-account/3-2/{}", words(&part(3, 2, good.len(), crc32(&good), &vec![0x5a; fragment])));
    let with_mixed = format!("{}\n{mixed}", animated(&good, 2));
    assert_eq!(crypto_account_descriptors(&with_mixed, Network::Bitcoin, "pasted text").expect("read"), expected());
}

// ---- INVERSE --------------------------------------------------------------------------------------

#[test]
fn inverse_the_account_built_from_its_keys_is_locker_vaults_code_byte_for_byte_and_reads_back() {
    let built = vault_account_with(|_| {});
    let cbor = vault()["cbor"].as_str().expect("cbor").to_string();
    assert_eq!(built.iter().map(|b| format!("{b:02x}")).collect::<String>(), cbor, "the CBOR Locker Vault writes");
    // One part or two, from Locker Vault or from this encoder: the same account.
    for text in [single(&built), animated(&built, 2), animated(&built, 3), data("vault-account-single.ur.txt")] {
        assert_eq!(crypto_account_descriptors(&text, Network::Bitcoin, "pasted text").expect("read"), expected());
    }
}

#[test]
fn inverse_the_code_and_the_descriptors_shown_beside_it_name_the_same_addresses() {
    // Locker Vault shows its descriptors on the receive chain only (`/0/*`): the code gives the
    // account, receive and change.
    let shown = vault();
    for (i, name) in ["payment", "ordinals"].into_iter().enumerate() {
        let text = shown["descriptors"][name].as_str().expect("descriptor");
        let account = text.replace("/0/*)", "/<0;1>/*)");
        for chain in 0..2 {
            for index in [0, 1, 19] {
                assert_eq!(
                    address(&expected()[i], chain, index),
                    address(&account, chain, index),
                    "{name} {chain}/{index}"
                );
            }
        }
    }
}

#[test]
fn inverse_an_account_of_a_test_network_reads_on_a_test_network_as_tpub_keys() {
    let test_key = |xpub: &str, purpose: u64, name: &str| {
        let mut fields = key_fields(xpub, purpose, MASTER, name);
        set(&mut fields, 5, Some(tag(305, map(&[(2, uint(1))]))));
        fields
    };
    let test =
        account(MASTER, &[(&[404], test_key(PAYMENT_XPUB, 84, "P")), (&[409], test_key(ORDINALS_XPUB, 86, "O"))]);
    let read = crypto_account_descriptors(&single(&test), Network::Testnet4, "pasted text").expect("read");
    assert!(read[0].starts_with(&format!("wpkh([{FINGERPRINT}/84h/0h/0h]tpub")), "{}", read[0]);
    assert!(read[1].starts_with(&format!("tr([{FINGERPRINT}/86h/0h/0h]tpub")), "{}", read[1]);
    // The same account on the main network: refused at its first output, with the networks to choose.
    let e = refusal(&single(&test));
    assert!(e.contains("output 1") && e.contains("choose Testnet4"), "{e}");
}

// ---- DERIVED --------------------------------------------------------------------------------------

#[test]
fn derived_the_first_addresses_are_the_two_locker_vault_stores_and_signs_by_their_address() {
    let stored: Vec<String> = vault()["stored"]
        .as_array()
        .expect("stored")
        .iter()
        .map(|a| a.as_str().expect("address").to_string())
        .collect();
    let read = crypto_account_descriptors(&vault_parts(), Network::Bitcoin, "pasted text").expect("read");
    assert_eq!(vec![address(&read[0], 0, 0), address(&read[1], 0, 0)], stored);
    assert_eq!(
        stored,
        [
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
        ]
    );
}

#[test]
fn derived_no_refusal_repeats_any_of_the_code_and_the_reading_is_deterministic() {
    let parts = vault_parts();
    let lines: Vec<&str> = parts.lines().collect();
    let texts = [
        lines[1].to_string(),
        format!("{}\n{}x", lines[0], lines[1]),
        single(&vault_account_with(|f| set(f, 2, Some(vec![TRUE])))),
        single(&vault_account_with(|f| set(f, 6, None))),
    ];
    for text in &texts {
        let e = refusal(text);
        let body = text.rsplit('/').next().expect("body");
        for window in body.as_bytes().windows(12) {
            assert!(!e.contains(std::str::from_utf8(window).expect("ascii")), "{e}");
        }
    }
    let once = parse_crypto_account(&parts, Network::Bitcoin, "file 1").expect("read");
    assert_eq!(once, parse_crypto_account(&parts, Network::Bitcoin, "file 1").expect("read"));
    assert!(once.iter().all(|d| d.checksum.len() == 8));
}

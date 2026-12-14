//! For 0.1.4, lot "ngrave": the accounts an NGRAVE ZERO shows, NGRAVE's codes `ur:detailed-account`
//! and `ur:portfolio` (NBCR-2023-002, github.com/ngraveio/Research; their CBOR as NGRAVE's libraries
//! write it, github.com/ngraveio/ur-registry, MIT), read as the descriptors of their Bitcoin
//! accounts, under the bounds of the other account codes. Five families.
//!
//! The keys are the public test vectors of BIP 84 and BIP 86 (the "abandon ... about" phrase, master
//! fingerprint 73c5da0a); the Solana account is NGRAVE's own example (ur-registry, multi-layer-sync).

use std::str::FromStr;

use bitcoin::bip32::Xpub;
use bitcoin::Network;
use bmk_inputs::descriptors::parse_descriptor_file_noting;
use bmk_inputs::secrets::Secret;
use bmk_inputs::ur_account::{
    account_code_descriptors, crypto_account_descriptors, is_account_code, is_crypto_account, parse_account_code,
};
use bmk_inputs::xpub::parse_xpub;

const MASTER: u32 = 0x73c5_da0a;
const BIP84_XPUB: &str =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
const BIP86_XPUB: &str =
    "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
/// NGRAVE's example of a detailed account (ur-registry, multi-layer-sync README): a Solana key,
/// m/44'/501'/0'/0', no chain code.
const SOLANA_EXAMPLE: &str = "ur:detailed-account/oyadtantjlotadwkaxhdclaowdverokopdinhseeroisyalksaykctjshedprnuyjyfgrovawewftyghceglrpkgamtantjooyadlocsdwykcfadykykaeykaeykionnimfd";

const MINIMAL: &[u8; 512] = b"aeadaoaxaaahamatayasbkbdbnbtbabsbebybgbwbbbzcmchcscfcycwcecackctcxclcpcndkdadsdidedtdrdndwdpdmdldyeheyeoeeecenemetesftfrfnfsfmfhfzfpfwfxfyfefgflfdgagegrgsgtglgwgdgygmgughgohfhghdhkhthphhhlhyhehnhsidiaieihiyioisinimjejzjnjtjljojsjpjkjykpkoktkskkknkgkekikblblalylflslrlplnltloldlelulklgmnmymhmemomumwmdmtmsmknlnyndnsntnnnenboyoeotoxonolospdptpkpypspmplpepfpaprqdqzrerprlrorhrdrkrfryrnrsrtsesasrssskswstspsosgsbsfsntotktitttdtetytltbtstptatnuyuoutueurvtvyvovlvevwvavdvswlwdwmwpwewywswtwnwzwfwkykynylyaytzszoztzczezm";
const TRUE: u8 = 0xf5;

fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [vec![m | 25], (n as u16).to_be_bytes().to_vec()].concat(),
        _ => [vec![m | 26], (n as u32).to_be_bytes().to_vec()].concat(),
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
    let mut all = payload.to_vec();
    all.extend(crc32(payload).to_be_bytes());
    all.iter()
        .map(|&b| std::str::from_utf8(&MINIMAL[2 * usize::from(b)..2 * usize::from(b) + 2]).expect("ascii"))
        .collect()
}

/// A code of one part of type `ur_type`.
fn single(ur_type: &str, cbor: &[u8]) -> String {
    format!("ur:{ur_type}/{}", words(cbor))
}

/// The `count` pure parts of an animated code of type `ur_type`, one per line.
fn animated(ur_type: &str, cbor: &[u8], count: usize) -> String {
    let fragment = cbor.len().div_ceil(count);
    let mut padded = cbor.to_vec();
    padded.resize(fragment * count, 0);
    (0..count)
        .map(|i| {
            let part = [
                vec![0x85],
                uint(i as u64 + 1),
                uint(count as u64),
                uint(cbor.len() as u64),
                uint(u64::from(crc32(cbor))),
                bytes(&padded[i * fragment..(i + 1) * fragment]),
            ]
            .concat();
            format!("ur:{ur_type}/{}-{count}/{}", i + 1, words(&part))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// An `hdkey` (tag 40303) of `xpub` at `m/purpose'/0'/0'`, its origin naming `source` when given,
/// with `extra` fields.
fn hdkey(xpub: &str, purpose: u64, source: Option<u32>, extra: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let x = Xpub::from_str(xpub).expect("xpub");
    let mut origin = vec![(1, array(&[uint(purpose), vec![TRUE], uint(0), vec![TRUE], uint(0), vec![TRUE]]))];
    if let Some(f) = source {
        origin.push((2, uint(u64::from(f))));
    }
    let mut fields = vec![
        (3, bytes(&x.public_key.serialize())),
        (4, bytes(x.chain_code.as_bytes())),
        (6, tag(40304, map(&origin))),
        (8, uint(u64::from(u32::from_be_bytes(x.parent_fingerprint.to_bytes())))),
    ];
    fields.extend(extra.iter().cloned());
    fields.sort_by_key(|(k, _)| *k);
    tag(40303, map(&fields))
}

/// A `detailed-account` whose account is the output descriptor `source` of `key` (an hdkey).
fn detailed(source: &str, key: Vec<u8>) -> Vec<u8> {
    map(&[(1, tag(40308, map(&[(1, text(source)), (2, array(&[key]))])))])
}

/// A `portfolio-coin` (tag 41403) of coin type `coin_type` (curve secp256k1), its accounts, and its
/// master fingerprint when given.
fn coin(curve: u64, coin_type: u64, accounts: &[Vec<u8>], master: Option<u32>) -> Vec<u8> {
    let mut fields = vec![
        (1, tag(41401, map(&[(1, uint(curve)), (2, uint(coin_type))]))),
        (2, array(&accounts.iter().map(|a| tag(41402, a.clone())).collect::<Vec<_>>())),
    ];
    if let Some(m) = master {
        fields.push((3, uint(u64::from(m))));
    }
    tag(41403, map(&fields))
}

fn portfolio(coins: &[Vec<u8>], metadata: Option<Vec<u8>>) -> Vec<u8> {
    let mut fields = vec![(1, array(coins))];
    if let Some(m) = metadata {
        fields.push((2, tag(41404, m)));
    }
    map(&fields)
}

fn wpkh() -> String {
    format!("wpkh([73c5da0a/84h/0h/0h]{BIP84_XPUB}/<0;1>/*)")
}
fn tr() -> String {
    format!("tr([73c5da0a/86h/0h/0h]{BIP86_XPUB}/<0;1>/*)")
}

/// The Bitcoin and Ethereum coins of a portfolio as the ZERO shows it, the master fingerprint beside
/// the Bitcoin coin.
fn zero_portfolio() -> Vec<u8> {
    let eth = map(&[(1, hdkey(BIP84_XPUB, 44, None, &[]))]);
    portfolio(
        &[
            coin(8, 60, &[eth], None),
            coin(
                8,
                0,
                &[
                    detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, None, &[])),
                    detailed("tr(@0)", hdkey(BIP86_XPUB, 86, None, &[])),
                ],
                Some(MASTER),
            ),
        ],
        Some(map(&[(2, text("en")), (3, text("1.8")), (4, text("NGRAVE ZERO"))])),
    )
}

fn read(text: &str) -> Result<Vec<String>, String> {
    account_code_descriptors(text, Network::Bitcoin, "pasted text").map_err(|e| e.to_string())
}

// ---- PASSING --------------------------------------------------------------------------------------

#[test]
fn passing_a_detailed_account_and_a_portfolio_of_the_zero_read_as_their_bitcoin_descriptors() {
    let account = detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[]));
    for code in [single("detailed-account", &account), animated("detailed-account", &account, 3)] {
        assert!(is_account_code(&code), "{code}");
        assert_eq!(read(&code), Ok(vec![wpkh()]));
    }
    let code = animated("portfolio", &zero_portfolio(), 4);
    assert_eq!(read(&code), Ok(vec![wpkh(), tr()]), "the Bitcoin coin's two accounts, the Ethereum coin passed over");
    // Through the door of a descriptor file, each descriptor with its fingerprint.
    let file = parse_descriptor_file_noting(&code, Network::Bitcoin, "descriptor file 1").expect("read");
    assert_eq!(file.descriptors.len(), 2);
    assert!(file.descriptors.iter().all(|d| d.fingerprints == ["73c5da0a".to_string()]));
}

// ---- BREAKING -------------------------------------------------------------------------------------

#[test]
fn breaking_what_is_not_a_bitcoin_account_a_signer_can_sign_for_is_refused_with_what_to_give() {
    // NGRAVE's own example: a Solana key, no chain code.
    assert!(is_account_code(SOLANA_EXAMPLE));
    assert!(read(SOLANA_EXAMPLE).is_err());
    let cases: Vec<(Vec<u8>, &str, &str)> = vec![
        (
            portfolio(&[coin(8, 60, &[map(&[(1, hdkey(BIP84_XPUB, 44, None, &[]))])], None)], None),
            "portfolio",
            "the portfolio holds no Bitcoin account",
        ),
        (
            detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, None, &[])),
            "detailed-account",
            "its key's origin names no master fingerprint: a signer would find no key of its own and sign nothing",
        ),
        (
            detailed("wsh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[])),
            "detailed-account",
            "an output of another kind than wpkh, tr, sh(wpkh) or pkh of one key: give the wallet's descriptor",
        ),
        (
            map(&[(
                1,
                tag(
                    40308,
                    map(&[
                        (1, text("wpkh(@0)")),
                        (
                            2,
                            array(&[
                                hdkey(BIP84_XPUB, 84, Some(MASTER), &[]),
                                hdkey(BIP86_XPUB, 86, Some(MASTER), &[]),
                            ]),
                        ),
                    ]),
                ),
            )]),
            "detailed-account",
            "its output descriptor holds not one key: give the wallet's descriptor",
        ),
        (
            detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[(5, tag(40305, map(&[(2, uint(1))])))])),
            "detailed-account",
            "the account is of a test network: choose Testnet4, Testnet3, Signet or Regtest",
        ),
        (
            portfolio(
                &[coin(
                    8,
                    0,
                    &[detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, None, &[(5, tag(40305, map(&[(2, uint(1))])))]))],
                    Some(MASTER),
                )],
                None,
            ),
            "portfolio",
            "its key is of another network than the coin it is listed under",
        ),
        (
            map(&[(1, uint(7)), (3, uint(1))]),
            "detailed-account",
            "the code's content is not an account (detailed-account)",
        ),
    ];
    for (cbor, ur_type, refusal) in cases {
        let e = read(&single(ur_type, &cbor)).expect_err(refusal);
        assert!(e.ends_with(refusal), "{e}");
    }
    // A private key is refused as a secret, whatever else the key says.
    let private = detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[(2, vec![TRUE])]));
    let e = read(&single("detailed-account", &private)).expect_err("a private key");
    assert!(e.ends_with(Secret::PrivateKey.refusal()), "{e}");
    // A part of NGRAVE's code among the parts of a crypto-account: one code at a time.
    let mixed = format!(
        "{}\n{}",
        single("detailed-account", &detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[]))),
        SOLANA_EXAMPLE.replace("detailed-account", "crypto-account")
    );
    assert!(read(&mixed).is_err());
}

// ---- NEUTRAL --------------------------------------------------------------------------------------

#[test]
fn neutral_a_crypto_account_reads_as_before_and_is_not_taken_for_ngraves_codes() {
    let parts =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fix4_keystone/export-sparrow.ur.txt"))
            .expect("the Keystone's export");
    assert!(is_crypto_account(&parts) && is_account_code(&parts));
    assert_eq!(
        read(&parts).expect("read"),
        crypto_account_descriptors(&parts, Network::Bitcoin, "pasted text").expect("read")
    );
    let code = single("detailed-account", &detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[])));
    assert!(!is_crypto_account(&code));
    assert!(crypto_account_descriptors(&code, Network::Bitcoin, "pasted text").is_err());
    for text in ["ur:portfolios/oead", "ur:detailed-accounts/oead", "ur:sign-request/oead", "wpkh(xpub)"] {
        assert!(!is_account_code(text), "{text}");
    }
}

// ---- INVERSE --------------------------------------------------------------------------------------

#[test]
fn inverse_an_extended_key_alone_reads_as_the_extended_key_door_reads_it() {
    let alone = single("detailed-account", &map(&[(1, hdkey(BIP84_XPUB, 84, Some(MASTER), &[]))]));
    let from_code = parse_account_code(&alone, Network::Bitcoin, "code").expect("code");
    let from_key = parse_xpub(&format!("[73c5da0a/84h/0h/0h]{BIP84_XPUB}"), Network::Bitcoin, "key").expect("key");
    let keyed: Vec<_> = from_key.descriptors.into_iter().map(|(_, d)| d).collect();
    assert_eq!(from_code, keyed, "as the extended key door reads the same key and origin");
    assert_eq!(from_code.len(), 1, "the one type purpose 84 names");
    // A portfolio of a test network reads on a test network, as tpub keys.
    let test_portfolio =
        portfolio(&[coin(8, 1, &[detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, None, &[]))], Some(MASTER))], None);
    let read_test =
        account_code_descriptors(&single("portfolio", &test_portfolio), Network::Testnet4, "code").expect("test");
    assert!(read_test[0].starts_with("wpkh([73c5da0a/84h/0h/0h]tpub"), "{read_test:?}");
    let e = read(&single("portfolio", &test_portfolio)).expect_err("main network chosen");
    assert!(e.contains("choose Testnet4"), "{e}");
}

// ---- DERIVED --------------------------------------------------------------------------------------

#[test]
fn derived_the_master_fingerprint_is_the_origins_then_the_coins_then_the_metadatas_and_nothing_is_repeated() {
    let other = 0x1122_3344_u32;
    // The key's origin names its own: it wins over the coin's.
    let own =
        portfolio(&[coin(8, 0, &[detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, Some(MASTER), &[]))], Some(other))], None);
    assert_eq!(read(&single("portfolio", &own)), Ok(vec![wpkh()]));
    // Without a fingerprint beside the coin, the one of the metadata, as NBCR-2023-002's example writes it.
    let meta = portfolio(
        &[coin(8, 0, &[detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, None, &[]))], None)],
        Some(map(&[(1, uint(u64::from(MASTER)))])),
    );
    assert_eq!(read(&single("portfolio", &meta)), Ok(vec![wpkh()]));
    // A sync id of 16 bytes (the CDDL's metadata) names no fingerprint.
    let sync_id = portfolio(
        &[coin(8, 0, &[detailed("wpkh(@0)", hdkey(BIP84_XPUB, 84, None, &[]))], None)],
        Some(map(&[(1, bytes(&[7; 16]))])),
    );
    assert!(read(&single("portfolio", &sync_id)).expect_err("no fingerprint").contains("names no master fingerprint"));
    // Deterministic, and no refusal repeats the code.
    let code = animated("portfolio", &zero_portfolio(), 5);
    assert_eq!(read(&code), read(&code));
    let broken = single(
        "portfolio",
        &portfolio(&[coin(8, 0, &[detailed("sh(@0)", hdkey(BIP84_XPUB, 84, None, &[]))], Some(MASTER))], None),
    );
    let e = read(&broken).expect_err("refused");
    let body = broken.rsplit('/').next().unwrap_or_default();
    assert!((0..body.len() - 12).step_by(4).all(|i| !e.contains(&body[i..i + 12])), "{e}");
    assert!(!e.contains(BIP84_XPUB) && !e.contains(&BIP84_XPUB[4..20]), "{e}");
}

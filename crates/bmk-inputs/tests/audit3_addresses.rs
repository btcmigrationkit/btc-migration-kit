//! Audit 3, scope "classification": what an address list accepts. Witness versions, the two bech32
//! checksums, letter case, networks taken for one another, lengths, and what a text editor adds.
//! Every address is built here from fixed bytes with the encoders rust-bitcoin uses.

use bitcoin::bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
use bitcoin::bech32::{Bech32, Bech32m, Fe32, Hrp};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, Network, PubkeyHash, ScriptBuf, ScriptHash};
use bmk_core::{recognize, ScriptType};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::parse_descriptor;
use bmk_inputs::secrets::{contains_recovery_phrase, Secret};

const NETWORKS: [Network; 5] =
    [Network::Bitcoin, Network::Testnet, Network::Testnet4, Network::Signet, Network::Regtest];

fn hrp(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bc",
        Network::Regtest => "bcrt",
        _ => "tb",
    }
}

/// A segwit address with the checksum of BIP 173 (`m == false`) or of BIP 350, whatever the version.
fn segwit(prefix: &str, version: u8, program: &[u8], m: bool) -> String {
    let hrp = Hrp::parse(prefix).expect("hrp");
    let version = Fe32::try_from(version).expect("version");
    if m {
        program
            .iter()
            .copied()
            .bytes_to_fes()
            .with_checksum::<Bech32m>(&hrp)
            .with_witness_version(version)
            .chars()
            .collect()
    } else {
        program
            .iter()
            .copied()
            .bytes_to_fes()
            .with_checksum::<Bech32>(&hrp)
            .with_witness_version(version)
            .chars()
            .collect()
    }
}

/// `len` fixed bytes, different for each `n`, with no pattern.
fn bytes(n: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for part in 0u32.. {
        if out.len() >= len {
            break;
        }
        out.extend(sha256::Hash::hash(format!("audit3 program {n} {part}").as_bytes()).to_byte_array());
    }
    out.truncate(len);
    out
}

fn script(prefix: &[u8], rest: &[u8]) -> Vec<u8> {
    [prefix, rest].concat()
}

fn read(text: &str, network: Network) -> Result<Vec<ScriptBuf>, String> {
    parse_address_list(text, network, "list")
        .map(|entries| entries.into_iter().map(|e| e.script_pubkey).collect())
        .map_err(|e| e.message)
}

#[test]
fn passing_every_standard_address_of_a_network_is_read_into_its_script() {
    for network in NETWORKS {
        let h = hrp(network);
        let cases: Vec<(String, Vec<u8>)> = vec![
            (segwit(h, 0, &bytes(1, 20), false), script(&[0x00, 0x14], &bytes(1, 20))),
            (segwit(h, 0, &bytes(2, 32), false), script(&[0x00, 0x20], &bytes(2, 32))),
            (segwit(h, 1, &bytes(3, 32), true), script(&[0x51, 0x20], &bytes(3, 32))),
            (segwit(h, 1, &[0x4e, 0x73], true), vec![0x51, 0x02, 0x4e, 0x73]),
            (segwit(h, 2, &bytes(4, 32), true), script(&[0x52, 0x20], &bytes(4, 32))),
            (segwit(h, 16, &bytes(5, 40), true), script(&[0x60, 0x28], &bytes(5, 40))),
            (
                Address::p2pkh(PubkeyHash::from_byte_array([0x66; 20]), network).to_string(),
                script(&[0x76, 0xa9, 0x14], &script(&[0x66; 20], &[0x88, 0xac])),
            ),
            (
                Address::p2sh_from_hash(ScriptHash::from_byte_array([0x77; 20]), network).to_string(),
                script(&[0xa9, 0x14], &script(&[0x77; 20], &[0x87])),
            ),
        ];
        for (address, expected) in cases {
            assert_eq!(read(&address, network), Ok(vec![ScriptBuf::from_bytes(expected)]), "{network}: {address}");
        }
    }
}

#[test]
fn breaking_a_checksum_of_the_other_kind_a_wrong_length_and_mixed_case_are_refused() {
    let refused = |address: String, why: &str| {
        assert_eq!(
            read(&address, Network::Bitcoin),
            Err("not a valid Bitcoin address".to_string()),
            "{why}: {address}"
        );
    };
    // Version 0 takes the checksum of BIP 173 only; versions 1 to 16 the one of BIP 350 only.
    refused(segwit("bc", 0, &bytes(1, 20), true), "version 0 with the BIP 350 checksum");
    refused(segwit("bc", 0, &bytes(2, 32), true), "version 0 with the BIP 350 checksum");
    for version in 1..=16 {
        refused(segwit("bc", version, &bytes(3, 32), false), "version 1 to 16 with the BIP 173 checksum");
    }
    // Version 0 has programs of 20 or 32 bytes; every version has 2 to 40.
    for len in (2..=40).filter(|l| *l != 20 && *l != 32) {
        refused(segwit("bc", 0, &bytes(1, len), false), "version 0 with another length");
    }
    refused(segwit("bc", 1, &bytes(3, 1), true), "a program of one byte");
    refused(segwit("bc", 1, &bytes(3, 41), true), "a program of 41 bytes");
    // One changed character breaks the checksum; mixed case is refused even with a right one.
    let good = segwit("bc", 0, &bytes(1, 20), false);
    let last = good.chars().last().expect("character");
    let changed = format!("{}{}", &good[..good.len() - 1], if last == 'q' { 'p' } else { 'q' });
    refused(changed, "one character changed");
    let mixed = format!("{}{}", &good[..10], good[10..].to_uppercase());
    refused(mixed, "mixed case");
    let legacy = Address::p2pkh(PubkeyHash::from_byte_array([0x66; 20]), Network::Bitcoin).to_string();
    refused(legacy.to_lowercase(), "a base58 address in lowercase");
    refused(format!("{legacy}1"), "a base58 address one character longer");
}

#[test]
fn breaking_an_address_of_another_network_is_refused_as_such_and_never_read() {
    for from in NETWORKS {
        let h = hrp(from);
        let addresses = [
            segwit(h, 0, &bytes(1, 20), false),
            segwit(h, 1, &bytes(3, 32), true),
            Address::p2pkh(PubkeyHash::from_byte_array([0x66; 20]), from).to_string(),
            Address::p2sh_from_hash(ScriptHash::from_byte_array([0x77; 20]), from).to_string(),
        ];
        for to in NETWORKS {
            for (i, address) in addresses.iter().enumerate() {
                // The test networks share their base58 versions; testnet, testnet4 and signet share `tb`.
                let test = |n: Network| n != Network::Bitcoin;
                let same = if i < 2 { hrp(from) == hrp(to) } else { test(from) == test(to) };
                match read(address, to) {
                    Ok(scripts) => assert!(same && scripts.len() == 1, "{from} read as {to}: {address}"),
                    Err(e) => {
                        assert!(!same && e == "an address for another network", "{from} read as {to}: {address}: {e}")
                    }
                }
            }
        }
    }
}

#[test]
fn inverse_an_address_in_capitals_is_the_address_in_lowercase() {
    // BIP 173 lets a QR code carry the address in capitals.
    for (version, program, m) in [(0, bytes(1, 20), false), (0, bytes(2, 32), false), (1, bytes(3, 32), true)] {
        let lower = segwit("bc", version, &program, m);
        let upper = lower.to_uppercase();
        assert_eq!(read(&upper, Network::Bitcoin), read(&lower, Network::Bitcoin));
        // Both in one list are one address, kept once, as written first.
        let both = parse_address_list(&format!("{upper}\n{lower}\n"), Network::Bitcoin, "list").expect("list");
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].address, upper);
    }
}

#[test]
fn derived_what_an_address_is_read_into_is_what_the_classifier_recognizes() {
    let cases: Vec<(String, &str)> = vec![
        (segwit("bc", 0, &bytes(1, 20), false), "p2wpkh"),
        (segwit("bc", 0, &bytes(2, 32), false), "p2wsh"),
        (segwit("bc", 1, &bytes(3, 32), true), "p2tr"),
        (segwit("bc", 2, &bytes(4, 32), true), "p2mr"),
        (segwit("bc", 1, &[0x4e, 0x73], true), "witness_unknown"),
        (segwit("bc", 3, &bytes(5, 32), true), "witness_unknown"),
        (Address::p2pkh(PubkeyHash::from_byte_array([0x66; 20]), Network::Bitcoin).to_string(), "p2pkh"),
        (Address::p2sh_from_hash(ScriptHash::from_byte_array([0x77; 20]), Network::Bitcoin).to_string(), "p2sh"),
    ];
    for (address, name) in cases {
        let scripts = read(&address, Network::Bitcoin).expect("read");
        let recognized = recognize(scripts[0].as_bytes());
        assert_eq!(recognized.name(), name, "{address}");
        assert!(
            !matches!(recognized, ScriptType::NonStandard | ScriptType::P2pk { .. } | ScriptType::P2ms { .. }),
            "no address encodes these"
        );
    }
}

#[test]
fn neutral_blank_lines_comments_crlf_and_spaces_around_an_address_change_nothing() {
    let a = segwit("bc", 0, &bytes(1, 20), false);
    let b = segwit("bc", 1, &bytes(3, 32), true);
    let plain = read(&format!("{a}\n{b}\n"), Network::Bitcoin).expect("plain");
    for text in [
        format!("{a}\r\n{b}\r\n"),
        format!("# my addresses\n\n  {a}  \n\t{b}\t# savings\n\n"),
        format!("{a} # one\n{b} # two"),
        format!("{a}\n{b}\n{a}\n"),
    ] {
        assert_eq!(read(&text, Network::Bitcoin).expect("read"), plain, "{text:?}");
    }
}

// RED: an address list saved as "UTF-8 with BOM" (what PowerShell 5's `Out-File -Encoding utf8` and
// several Windows editors write) is refused at its first line as "not a valid Bitcoin address": the
// byte order mark U+FEFF is not white space for `str::trim`, so it stays glued to the first address.
// The same mark before a descriptor file gives "character 1 is not allowed in a descriptor", and
// before a listdescriptors JSON export it hides the opening brace. Severity: BASSE (nothing wrong
// is read; the kit ships for Windows and the message does not say what is wrong with the file).
// Proposed fix: `parse_address_list` and `parse_descriptor_file_noting` drop one leading U+FEFF
// (`text.strip_prefix('\u{feff}')`) before anything else; the file's SHA-256 in the report stays
// the one of the bytes as given. Vectors: unchanged. API of bmk-inputs: unchanged.
#[test]
fn breaking_an_address_list_saved_with_a_byte_order_mark_is_read() {
    let a = segwit("bc", 0, &bytes(1, 20), false);
    let plain = read(&format!("{a}\n"), Network::Bitcoin).expect("plain");
    assert_eq!(read(&format!("\u{feff}{a}\n"), Network::Bitcoin), Ok(plain));
}

// RED: a valid address is refused as a recovery phrase. The phrase rule counts runs of 3 to 8
// letters whatever separates them, digits included: the digits of a bech32 address cut it into such
// runs, and an address of 62 characters (Taproot, P2WSH, P2MR) is long enough to hold twelve in a
// row. Of 300000 Taproot-form addresses of pseudo-random programs, some are refused, by every door,
// with "looks like a recovery phrase (12 or more words)": the address list is not read, the page
// answers "This looks like a private key or a recovery phrase", and `addr(ADDRESS)` is refused the
// same way, so the kit cannot check or move the coins of such an address.
// Severity: HAUTE (a real wallet that holds one such address cannot be scanned; measured here: 4 of
// 300000, one in 75000, where the site's census counts 5114606 distinct Taproot keys with coins).
// Proposed fix: in `contains_recovery_phrase`, `lines_hold_recovery_phrase` and
// `arguments_hold_secret`, a word is a run of letters between white space, commas or line breaks,
// with at most a number and its punctuation before it ("12.", "3)"): digits inside a token no
// longer separate words, so that no token of an address, a key or a descriptor counts for twelve.
// Vectors: unchanged. API of bmk-inputs: unchanged (same functions; fewer false answers).
#[test]
fn breaking_no_valid_taproot_address_is_refused_as_a_recovery_phrase() {
    let mut refused = Vec::new();
    for n in 0..300_000u32 {
        let address = segwit("bc", 1, &bytes(1_000_000 + n, 32), true);
        if contains_recovery_phrase(&address) {
            let e = parse_address_list(&address, Network::Bitcoin, "list").expect_err("refused");
            assert_eq!(e.message, Secret::RecoveryPhrase.refusal());
            let e =
                parse_descriptor(&format!("addr({address})"), Network::Bitcoin, "descriptor 1").expect_err("refused");
            assert_eq!(e.message, Secret::RecoveryPhrase.refusal());
            refused.push(address);
        }
    }
    assert!(
        refused.is_empty(),
        "{} of 300000 valid addresses are refused as a recovery phrase; the first: {}",
        refused.len(),
        refused[..refused.len().min(3)].join(", ")
    );
}

#[test]
fn inverse_no_address_of_forty_two_characters_or_in_base58_can_be_taken_for_a_phrase() {
    // Twelve runs of three letters and the eleven digits between them need 47 characters.
    for n in 0..300_000u32 {
        let address = segwit("bc", 0, &bytes(2_000_000 + n, 20), false);
        assert_eq!(address.len(), 42);
        assert!(!contains_recovery_phrase(&address), "{address}");
    }
    for n in 0..50_000u32 {
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&bytes(3_000_000 + n, 20));
        for address in [
            Address::p2pkh(PubkeyHash::from_byte_array(hash), Network::Bitcoin).to_string(),
            Address::p2sh_from_hash(ScriptHash::from_byte_array(hash), Network::Bitcoin).to_string(),
        ] {
            assert!(!contains_recovery_phrase(&address), "{address}");
        }
    }
}

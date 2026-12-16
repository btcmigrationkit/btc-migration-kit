//! External-style audit of the inputs (report BMK-PLAN of 2026-12-16): each finding's proof, red
//! before its fix, and the sound points of the checklist (8.5 network and addresses, 8.6 descriptors
//! and derivation) proven by a test, in the five families. Each test names the finding it proves.

use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, NetworkKind};
use bmk_inputs::account::{coin_type_of, off_coin_type};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, Deriver};
use bmk_inputs::xpub::{parse_extended_key, parse_xpub};
use miniscript::{Descriptor, DescriptorPublicKey};

/// The first hardened index (BIP 32): a public key cannot derive it.
const FIRST_HARDENED_INDEX: u32 = 0x8000_0000;

/// The fixed test seed of every key here.
const SEED: [u8; 32] = [9; 32];

/// A key of the fixed test seed at `path`, with the master's fingerprint, for `network`.
fn account_key(network: NetworkKind, path: &str) -> (String, Xpub) {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(network, &SEED).expect("a 32-byte seed");
    let derivation = DerivationPath::from_str(path).expect("a path");
    let account = master.derive_priv(&secp, &derivation).expect("derivable");
    (master.fingerprint(&secp).to_string(), Xpub::from_priv(&secp, &account))
}

fn descriptor(text: &str) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(text).expect("a valid descriptor")
}

/// `wpkh([fingerprint/<path>]key/0/*)` on `network`, the key derived at `path`.
fn destination_on(network: NetworkKind, path: &str) -> Descriptor<DescriptorPublicKey> {
    let (fingerprint, key) = account_key(network, path);
    let origin = path.trim_start_matches("m/");
    descriptor(&format!("wpkh([{fingerprint}/{origin}]{key}/0/*)"))
}

// ---- BMK-PLAN-04: a destination on the other network's coin type -----------------------------------

#[test]
fn breaking_a_main_network_destination_under_the_test_coin_type_is_named() {
    let destination = destination_on(NetworkKind::Main, "m/84h/1h/0h");
    assert_eq!(off_coin_type(&destination, Network::Bitcoin), Some(("m/84h/1h".to_string(), 0)));
}

#[test]
fn inverse_a_test_network_destination_under_the_main_coin_type_is_named() {
    let destination = destination_on(NetworkKind::Test, "m/84h/0h/0h");
    for network in [Network::Testnet, Network::Testnet4, Network::Signet, Network::Regtest] {
        assert_eq!(off_coin_type(&destination, network), Some(("m/84h/0h".to_string(), 1)), "{network}");
    }
}

#[test]
fn passing_a_destination_on_its_network_s_coin_type_is_not_named() {
    let main = destination_on(NetworkKind::Main, "m/84h/0h/0h");
    assert_eq!(off_coin_type(&main, Network::Bitcoin), None);
    let test = destination_on(NetworkKind::Test, "m/84h/1h/0h");
    assert_eq!(off_coin_type(&test, Network::Signet), None);
}

#[test]
fn neutral_keys_on_no_coin_type_path_are_none_of_its_concern() {
    // A master key, a key without origin, a BIP 45 multisig path and a plain public key.
    let (_, master) = account_key(NetworkKind::Main, "m");
    assert_eq!(off_coin_type(&descriptor(&format!("wpkh({master}/0/*)")), Network::Bitcoin), None);
    let (_, account) = account_key(NetworkKind::Main, "m/84h/1h/0h");
    assert_eq!(off_coin_type(&descriptor(&format!("wpkh({account}/0/*)")), Network::Bitcoin), None);
    let (fingerprint, cosigner) = account_key(NetworkKind::Main, "m/45h");
    let bip45 = descriptor(&format!("sh(multi(1,[{fingerprint}/45h]{cosigner}/0/*))"));
    assert_eq!(off_coin_type(&bip45, Network::Bitcoin), None);
    let single = descriptor("wpkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)");
    assert_eq!(off_coin_type(&single, Network::Bitcoin), None);
}

#[test]
fn derived_every_purpose_with_a_coin_type_is_checked_and_a_multisig_cosigner_too() {
    for purpose in [44, 49, 84, 86] {
        let off = destination_on(NetworkKind::Main, &format!("m/{purpose}h/1h/0h"));
        assert_eq!(off_coin_type(&off, Network::Bitcoin), Some((format!("m/{purpose}h/1h"), 0)), "{purpose}");
    }
    let (fingerprint, on_coin_type) = account_key(NetworkKind::Main, "m/48h/0h/0h/2h");
    let (_, off) = account_key(NetworkKind::Main, "m/48h/1h/0h/2h");
    let multisig = descriptor(&format!(
        "wsh(sortedmulti(1,[{fingerprint}/48h/0h/0h/2h]{on_coin_type}/0/*,[{fingerprint}/48h/1h/0h/2h]{off}/0/*))"
    ));
    assert_eq!(off_coin_type(&multisig, Network::Bitcoin), Some(("m/48h/1h".to_string(), 0)));
    assert_eq!(coin_type_of(Network::Bitcoin), 0);
    assert_eq!(coin_type_of(Network::Testnet4), 1);
}

// ---- BMK-PLAN-08: a key origin checked against its key ---------------------------------------------

#[test]
fn breaking_an_origin_whose_length_is_not_the_key_s_depth_is_refused() {
    // A master key (depth 0) given with an account's origin: no path of three steps leads to it.
    let (fingerprint, master) = account_key(NetworkKind::Main, "m");
    let with_origin = format!("[{fingerprint}/84h/0h/0h]{master}");
    let alone = parse_extended_key(&with_origin, Network::Bitcoin, "k").unwrap_err();
    assert!(alone.message.contains("more steps than the key's depth"), "{alone}");
    let in_descriptor = parse_descriptor(&format!("wpkh({with_origin}/0/*)"), Network::Bitcoin, "d").unwrap_err();
    assert!(in_descriptor.message.contains("more steps than the key's depth"), "{in_descriptor}");
}

#[test]
fn breaking_a_master_key_with_another_fingerprint_is_refused() {
    let (_, master) = account_key(NetworkKind::Main, "m");
    let error = parse_extended_key(&format!("[deadbeef]{master}"), Network::Bitcoin, "k").unwrap_err();
    assert!(error.message.contains("another fingerprint than the key's own"), "{error}");
}

#[test]
fn breaking_an_origin_whose_last_step_is_not_the_child_number_is_refused() {
    let (fingerprint, account) = account_key(NetworkKind::Main, "m/84h/0h/0h");
    let wrong_account = format!("[{fingerprint}/84h/0h/1h]{account}");
    let alone = parse_extended_key(&wrong_account, Network::Bitcoin, "k").unwrap_err();
    assert!(alone.message.contains("child number"), "{alone}");
    // The same contradiction in a multipath key expression.
    let multipath = parse_descriptor(&format!("wpkh({wrong_account}/<0;1>/*)"), Network::Bitcoin, "d").unwrap_err();
    assert!(multipath.message.contains("child number"), "{multipath}");
}

#[test]
fn passing_an_account_key_with_its_true_origin_is_read() {
    let (fingerprint, account) = account_key(NetworkKind::Main, "m/84h/0h/0h");
    let with_origin = format!("[{fingerprint}/84h/0h/0h]{account}");
    let key = parse_extended_key(&with_origin, Network::Bitcoin, "k").expect("read");
    assert_eq!(key.xpub, account);
    let parsed = parse_descriptor(&format!("wpkh({with_origin}/<0;1>/*)"), Network::Bitcoin, "d").expect("read");
    assert_eq!(parsed.fingerprints, vec![fingerprint]);
}

#[test]
fn inverse_an_origin_that_starts_below_the_master_is_read() {
    // BIP 380: the fingerprint is that of the key the derivation starts from; here the account's
    // parent, one step above it.
    let (_, parent) = account_key(NetworkKind::Main, "m/84h/0h");
    let (_, account) = account_key(NetworkKind::Main, "m/84h/0h/0h");
    let from_parent = format!("[{}/0h]{account}", parent.fingerprint());
    assert!(parse_extended_key(&from_parent, Network::Bitcoin, "k").is_ok());
    let own = format!("[{}]{account}", account.fingerprint());
    assert!(parse_extended_key(&own, Network::Bitcoin, "k").is_ok(), "a key's own fingerprint, no step");
}

#[test]
fn neutral_a_key_without_origin_is_read_as_before() {
    let (_, account) = account_key(NetworkKind::Main, "m/84h/0h/0h");
    let key = parse_extended_key(&account.to_string(), Network::Bitcoin, "k").expect("read");
    assert!(key.origin.is_none());
    assert!(parse_descriptor(&format!("wpkh({account}/0/*)"), Network::Bitcoin, "d").is_ok());
}

#[test]
fn derived_an_origin_refusal_repeats_no_key() {
    let (fingerprint, master) = account_key(NetworkKind::Main, "m");
    let error = parse_extended_key(&format!("[{fingerprint}/84h]{master}"), Network::Bitcoin, "k").unwrap_err();
    assert!(!error.to_string().contains(&master.to_string()), "{error}");
}

// ---- BMK-PLAN-12: every own form is written back with its checksum ---------------------------------

#[test]
fn derived_every_own_form_is_written_back_with_its_checksum() {
    let (_, master) = account_key(NetworkKind::Main, "m");
    let forms = [
        "addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)".to_string(),
        "raw(0014751e76e8199196d454941c45d1b3a323f1433bd6)".to_string(),
        format!("rawtr({master}/0/*)"),
        format!("combo({master}/0/*)"),
    ];
    for form in forms {
        let parsed = parse_descriptor(&form, Network::Bitcoin, "d").expect("read");
        let (body, checksum) = parsed.text.rsplit_once('#').expect("a checksum");
        assert_eq!(checksum.len(), 8, "{form}");
        assert_eq!(checksum, parsed.checksum, "{form}");
        assert!(!body.is_empty(), "{form}");
        assert!(parse_descriptor(&parsed.text, Network::Bitcoin, "d").is_ok(), "{form}: reads back");
    }
}

// ---- Sound points: 8.5 network and addresses -----------------------------------------------------------

#[test]
fn breaking_an_extended_key_of_the_other_network_is_refused_in_a_descriptor_and_alone() {
    let (_, test_key) = account_key(NetworkKind::Test, "m");
    let in_descriptor = parse_descriptor(&format!("wpkh({test_key}/<0;1>/*)"), Network::Bitcoin, "d").unwrap_err();
    assert!(in_descriptor.message.contains("another network"), "{in_descriptor}");
    let alone = parse_extended_key(&test_key.to_string(), Network::Bitcoin, "k").unwrap_err();
    assert!(alone.message.contains("another network"), "{alone}");
    let (_, main_key) = account_key(NetworkKind::Main, "m");
    let on_regtest = parse_descriptor(&format!("tr({main_key}/0/*)"), Network::Regtest, "d").unwrap_err();
    assert!(on_regtest.message.contains("another network"), "{on_regtest}");
}

#[test]
fn inverse_the_test_networks_share_their_keys_and_their_base58_addresses() {
    // tpub keys and m/n/2 addresses have one form on testnet, testnet4, signet and regtest: what
    // tells those networks apart is the facts' source, not the input.
    let (_, test_key) = account_key(NetworkKind::Test, "m");
    for network in [Network::Testnet, Network::Testnet4, Network::Signet, Network::Regtest] {
        assert!(parse_descriptor(&format!("wpkh({test_key}/0/*)"), network, "d").is_ok(), "{network}");
        assert!(parse_address_list("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", network, "a").is_ok(), "{network}");
    }
}

#[test]
fn breaking_a_regtest_address_is_refused_on_testnet_and_a_testnet_one_on_regtest() {
    let regtest = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    let testnet = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    assert!(parse_address_list(regtest, Network::Testnet, "a").is_err());
    assert!(parse_address_list(testnet, Network::Regtest, "a").is_err());
    assert!(parse_address_list(regtest, Network::Regtest, "a").is_ok());
}

#[test]
fn derived_an_addr_descriptor_is_held_to_the_network_as_an_address_list_is() {
    let main_address = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    let error = parse_descriptor(&format!("addr({main_address})"), Network::Signet, "d").unwrap_err();
    assert!(error.message.contains("another network"), "{error}");
    assert!(parse_descriptor(&format!("addr({main_address})"), Network::Bitcoin, "d").is_ok());
}

#[test]
fn neutral_a_slip132_key_of_the_other_network_is_refused_as_another_network_not_another_form() {
    // A vpub (BIP 84, test networks) given on the main network.
    let vpub = "vpub5Y6cjg78GGuNLsaPhmYsiw4gYX3HoQiRBiSwDaBXKUafCt9bNwWQiitDk5VZ5BVxYnQdwoTyXSs2JHRPAgjAvtbBrf8ZhDYe2jWAqvZVnsc";
    let error = parse_xpub(vpub, Network::Bitcoin, "k").unwrap_err();
    assert!(error.message.contains("another network"), "{error}");
}

// ---- Sound points: 8.6 descriptors and derivation ---------------------------------------------------

#[test]
fn breaking_a_hardened_wildcard_after_an_extended_public_key_is_refused() {
    let (_, key) = account_key(NetworkKind::Main, "m");
    for hardened in [format!("wpkh({key}/0/*h)"), format!("wpkh({key}/0h/*)")] {
        let error = parse_descriptor(&hardened, Network::Bitcoin, "d").unwrap_err();
        assert!(error.message.contains("hardened"), "{hardened}: {error}");
    }
}

#[test]
fn breaking_a_derivation_at_a_hardened_index_is_refused_not_wrapped() {
    let (_, key) = account_key(NetworkKind::Main, "m");
    let parsed = parse_descriptor(&format!("wpkh({key}/0/*)"), Network::Bitcoin, "d").expect("a descriptor");
    let deriver = Deriver::default();
    assert!(deriver.derive(&parsed.singles[0], FIRST_HARDENED_INDEX - 1, "d").is_ok());
    assert!(deriver.derive(&parsed.singles[0], FIRST_HARDENED_INDEX, "d").is_err());
    assert!(deriver.derive(&parsed.singles[0], u32::MAX, "d").is_err());
}

#[test]
fn breaking_a_descriptor_nested_thousands_deep_is_refused_without_exhausting_the_stack() {
    let key = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    let depth = 5_000;
    let deep = format!("wsh({}pk({key}){})", format!("or_d(pk({key}),").repeat(depth), ")".repeat(depth));
    assert!(parse_descriptor(&deep, Network::Bitcoin, "d").is_err());
}

#[test]
fn inverse_a_multipath_key_splits_into_one_descriptor_per_path_and_unequal_paths_are_refused() {
    let (_, first) = account_key(NetworkKind::Main, "m/1");
    let (_, second) = account_key(NetworkKind::Main, "m/2");
    let parsed = parse_descriptor(&format!("wpkh({first}/<0;1>/*)"), Network::Bitcoin, "d").expect("a descriptor");
    assert_eq!(parsed.singles.len(), 2);
    let unequal = format!("wsh(multi(1,{first}/<0;1>/*,{second}/<0;1;2>/*))");
    assert!(parse_descriptor(&unequal, Network::Bitcoin, "d").is_err());
}

#[test]
fn derived_the_checksum_is_checked_when_given_and_written_when_not() {
    let (_, key) = account_key(NetworkKind::Main, "m");
    let parsed = parse_descriptor(&format!("wpkh({key}/0/*)"), Network::Bitcoin, "d").expect("a descriptor");
    assert_eq!(parsed.checksum.len(), 8);
    assert!(parse_descriptor(&parsed.text, Network::Bitcoin, "d").is_ok());
    let mut wrong = parsed.text.clone();
    let last = wrong.pop().expect("a checksum");
    wrong.push(if last == 'q' { 'p' } else { 'q' });
    let error = parse_descriptor(&wrong, Network::Bitcoin, "d").unwrap_err();
    assert!(error.message.contains("checksum"), "{error}");
}

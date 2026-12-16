//! External audit of 16/12/2026, part PQX (the kit's limits found by the cross-check with
//! pq-exposure's mainnet vectors): BMK-PQX-02 (a past block older than BIP 34) and BMK-PQX-03 (the
//! other forms of a key hash or script hash given as `raw()`), five test classes each. BMK-PQX-01
//! and BMK-PQX-04 are read against the fake Esplora server of `tests/esplora.rs` (modules
//! `counted_history` and `genesis_key`). No public server is asked.

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{PublicKey, ScriptBuf, WScriptHash};
use bmk_sources::derive::{hash_neighbours, key_neighbours};
use bmk_sources::work::check_height_stated;

/// The main network's first block whose coinbase states its height (BIP 34).
const BIP34_HEIGHT: u32 = 227_931;

fn key(byte: u8) -> PublicKey {
    PublicKey::new(SecretKey::from_slice(&[byte; 32]).expect("a key").public_key(&Secp256k1::new()))
}

mod past_block_before_bip34 {
    use super::*;

    #[test]
    fn breaking_a_block_older_than_bip34_is_refused_saying_why_and_what_to_do() {
        let refused = check_height_stated(165_000).expect_err("refused");
        assert!(refused.contains("block 165000 is older than block 227931"), "{refused}");
        assert!(refused.contains("states its height (BIP 34)"), "{refused}");
        assert!(refused.contains("Read at block 227931 or later, or from your own node (bmk-facts full"), "{refused}");
    }

    #[test]
    fn passing_the_first_block_that_states_its_height_is_read() {
        assert_eq!(check_height_stated(BIP34_HEIGHT), Ok(()));
    }

    #[test]
    fn neutral_a_recent_block_is_read_as_before() {
        assert_eq!(check_height_stated(978_700), Ok(()));
    }

    #[test]
    fn inverse_the_block_just_before_is_refused() {
        assert!(check_height_stated(BIP34_HEIGHT - 1).is_err());
    }

    #[test]
    fn derived_the_rule_holds_past_blocks_only_on_the_main_network() {
        let source =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/script_scan.rs")).expect("source");
        let at = source.find("work::check_height_stated(block.height)?;").expect("called");
        let before = &source[..at];
        assert!(before.contains("if network != Network::Bitcoin {"), "the main network only");
        assert!(before.ends_with("if checkpoint_rule == CheckpointRule::Ignored {\n        "), "past blocks only");
        assert_eq!(bitcoin::params::Params::MAINNET.bip34_height, BIP34_HEIGHT);
    }
}

mod raw_script_neighbours {
    use super::*;

    #[test]
    fn passing_a_p2wpkh_script_asks_the_p2pkh_and_p2sh_p2wpkh_forms_of_its_key_hash() {
        // tv07 of pq-exposure: a P2WPKH whose key a P2SH-P2WPKH spend of the same key showed.
        let hash = key(3).wpubkey_hash().expect("compressed");
        let given = ScriptBuf::new_p2wpkh(&hash);
        let wrapped = ScriptBuf::new_p2sh(&given.script_hash());
        let neighbours = hash_neighbours(&given);
        assert!(neighbours.contains(&wrapped), "{neighbours:?}");
        assert!(neighbours.contains(&ScriptBuf::new_p2pkh(&key(3).pubkey_hash())), "{neighbours:?}");
        assert_eq!(neighbours.len(), 2, "never the script itself");
    }

    #[test]
    fn breaking_a_p2sh_script_gives_no_neighbour_its_hash_could_not_name() {
        let p2sh = ScriptBuf::new_p2sh(&ScriptBuf::new_p2wpkh(&key(3).wpubkey_hash().expect("c")).script_hash());
        assert!(hash_neighbours(&p2sh).is_empty());
    }

    #[test]
    fn neutral_the_forms_are_those_the_key_itself_gives_when_it_is_known() {
        let known = key_neighbours(&key(3).inner.x_only_public_key().0.serialize());
        for neighbour in hash_neighbours(&ScriptBuf::new_p2pkh(&key(3).pubkey_hash())) {
            assert!(known.contains(&neighbour), "{neighbour:?}");
        }
    }

    #[test]
    fn inverse_a_p2wsh_script_asks_its_p2sh_p2wsh_wrapper() {
        let witness_script = ScriptBuf::from_bytes(vec![0x51]);
        let given = ScriptBuf::new_p2wsh(&WScriptHash::hash(witness_script.as_bytes()));
        let wrapper = ScriptBuf::new_p2sh(&given.script_hash());
        assert_eq!(hash_neighbours(&given), vec![wrapper]);
    }

    #[test]
    fn derived_a_script_that_shows_its_key_needs_no_neighbour_by_hash() {
        let p2tr = ScriptBuf::from_bytes([&[0x51, 0x20][..], &[7; 32][..]].concat());
        assert!(hash_neighbours(&p2tr).is_empty());
        let source =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/script_scan.rs")).expect("source");
        assert!(source.contains("neighbour_scripts.extend(hash_neighbours(&wallet_script.script));"));
    }
}

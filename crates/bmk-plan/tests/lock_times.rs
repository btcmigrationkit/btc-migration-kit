//! What each input's script asks of the transaction: the sequence of an input whose every spending
//! path needs a relative lock time (BIP 68), and the refusal of one whose every path needs an
//! absolute lock time. Five test classes.
//!
//! The audit of 2026-12-13 found that every planned input had the sequence 0xfffffffd, which
//! disables relative lock times: a wallet whose only path needs `older(144)` got a plan no signature
//! could ever make valid.

use std::collections::BTreeMap;
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Sequence, Txid};
use bmk_core::Level;
use bmk_plan::{plan, sequence_for, Candidate, Destination, Grouping, Options, PlanError, SEQUENCE};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::{Descriptor, DescriptorPublicKey};

fn xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap())
}

/// `template` with `A` and `B` replaced by two ranged test keys, at index 0 (in one pass: an extended
/// key holds capitals of its own).
fn definite(template: &str) -> Descriptor<DefiniteDescriptorKey> {
    let text: String = template
        .chars()
        .map(|c| match c {
            'A' => format!("{}/0/*", xpub(1)),
            'B' => format!("{}/0/*", xpub(3)),
            c => c.to_string(),
        })
        .collect();
    Descriptor::<DescriptorPublicKey>::from_str(&text)
        .unwrap_or_else(|e| panic!("{template}: {e}"))
        .at_derivation_index(0)
        .unwrap()
}

fn candidate(template: &str, vout: u32) -> Candidate {
    let d = definite(template);
    Candidate {
        outpoint: OutPoint { txid: Txid::from_byte_array([vout as u8 + 1; 32]), vout },
        value: Amount::from_sat(50_000),
        script_pubkey: d.script_pubkey(),
        level: Level::ExposedAtRest,
        descriptor: Some(d),
        cluster: None,
    }
}

fn destination() -> Destination {
    Destination { descriptor: Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(2))).unwrap(), first_fresh_index: 0 }
}

fn options() -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(2).unwrap(),
        max_fee: Amount::from_sat(100_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    }
}

/// The sequence of each input of the plan of `templates`, in the order of the candidates.
fn sequences(templates: &[&str]) -> Vec<Sequence> {
    let candidates: Vec<Candidate> = templates.iter().zip(0..).map(|(t, v)| candidate(t, v)).collect();
    let p = plan(&candidates, &destination(), &options()).unwrap();
    let tx = &p.transactions[0].unsigned_tx;
    candidates
        .iter()
        .map(|c| tx.input.iter().find(|i| i.previous_output == c.outpoint).expect("planned").sequence)
        .collect()
}

const OLDER_144: &str = "wsh(and_v(v:pk(A),older(144)))";

#[test]
fn passing_a_wallet_whose_only_path_needs_older_144_gets_that_sequence_and_stays_replaceable() {
    let c = candidate(OLDER_144, 0);
    let p = plan(&[c], &destination(), &options()).unwrap();
    let tx = &p.transactions[0].unsigned_tx;
    let sequence = tx.input[0].sequence;
    assert_eq!(sequence, Sequence::from_height(144));
    assert!(sequence.is_relative_lock_time() && sequence.is_height_locked());
    assert!(sequence.is_rbf(), "every input stays replaceable (BIP 125)");
    assert_eq!(tx.version, bitcoin::transaction::Version::TWO, "BIP 68 applies to version 2 transactions");
    assert_eq!(tx.lock_time, bitcoin::absolute::LockTime::ZERO);
}

#[test]
fn breaking_a_wallet_whose_every_path_needs_an_absolute_lock_time_is_refused_by_name() {
    for template in [
        "wsh(and_v(v:pk(A),after(800000)))",
        "wsh(and_v(v:pk(A),and_v(v:older(144),after(800000))))",
        "wsh(or_i(and_v(v:pk(A),after(800000)),and_v(v:pk(B),after(900000))))",
    ] {
        let c = candidate(template, 3);
        let e = plan(std::slice::from_ref(&c), &destination(), &options()).unwrap_err();
        assert_eq!(e, PlanError::NeedsAbsoluteLockTime(c.outpoint), "{template}");
        assert_eq!(
            e.to_string(),
            format!(
                "{}: every spending path of its descriptor needs an absolute lock time (after()), which a plan \
                 does not set: its transaction could never be valid",
                c.outpoint
            )
        );
        // Nothing else of the wallet is planned around it.
        let with_others = [candidate("wpkh(B)", 4), c.clone()];
        assert_eq!(
            plan(&with_others, &destination(), &options()).unwrap_err(),
            PlanError::NeedsAbsoluteLockTime(c.outpoint)
        );
    }
}

#[test]
fn neutral_a_path_without_a_lock_time_keeps_the_sequence_that_disables_relative_lock_times() {
    for template in [
        "wpkh(A)",
        "pkh(A)",
        "sh(wpkh(A))",
        "wsh(sortedmulti(1,A,B))",
        "wsh(or_d(pk(A),and_v(v:pk(B),older(144))))",
        "wsh(or_d(pk(A),and_v(v:pk(B),after(800000))))",
        "tr(A,and_v(v:pk(B),older(144)))",
    ] {
        assert_eq!(sequences(&[template]), [SEQUENCE], "{template}");
        assert_eq!(SEQUENCE.to_consensus_u32(), 0xffff_fffd);
    }
    // Next to an input that needs a relative lock time, the others keep theirs.
    assert_eq!(sequences(&["wpkh(B)", OLDER_144, "sh(wpkh(B))"]), [SEQUENCE, Sequence::from_height(144), SEQUENCE]);
}

#[test]
fn inverse_a_lock_counted_in_time_gets_a_sequence_counted_in_time_and_two_paths_the_earliest() {
    // older(4194305): one unit of 512 seconds (BIP 68's type flag, bit 22).
    let time = sequences(&["wsh(and_v(v:pk(A),older(4194305)))"])[0];
    assert_eq!(time, Sequence::from_512_second_intervals(1));
    assert!(time.is_time_locked() && time.is_rbf());
    // Two paths, 1,000 blocks or 144: the earliest opens, whichever is written first.
    for template in [
        "wsh(or_i(and_v(v:pk(A),older(1000)),and_v(v:pk(B),older(144))))",
        "wsh(or_i(and_v(v:pk(B),older(144)),and_v(v:pk(A),older(1000))))",
    ] {
        assert_eq!(sequences(&[template]), [Sequence::from_height(144)], "{template}");
    }
    // A path that needs two relative lock times gets the larger: the smaller one alone opens nothing.
    assert_eq!(sequences(&["wsh(and_v(v:pk(A),and_v(v:older(144),older(1000))))"]), [Sequence::from_height(1000)]);
    // 144 blocks (about 24 hours) against 100 units of 512 seconds (about 14 hours): the time opens first.
    assert_eq!(
        sequences(&["wsh(or_i(and_v(v:pk(A),older(144)),and_v(v:pk(B),older(4194404))))"]),
        [Sequence::from_512_second_intervals(100)]
    );
}

#[test]
fn derived_with_the_plan_s_sequence_the_descriptor_is_satisfied_and_with_the_old_one_it_is_not() {
    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&[7; 32]).unwrap();
    let signature = bitcoin::ecdsa::Signature::sighash_all(secp.sign_ecdsa(&Message::from_digest([1; 32]), &key));
    for template in [
        OLDER_144,
        "wsh(and_v(v:pk(A),older(4194305)))",
        "wsh(or_i(and_v(v:pk(A),older(1000)),and_v(v:pk(B),older(144))))",
        "wsh(and_v(v:pk(A),and_v(v:older(144),older(1000))))",
        "sh(wsh(and_v(v:pk(A),older(144))))",
    ] {
        let d = definite(template);
        let signatures: BTreeMap<DefiniteDescriptorKey, bitcoin::ecdsa::Signature> =
            d.iter_pk().map(|k| (k, signature)).collect();
        let sequence = sequence_for(&d, OutPoint::null()).unwrap();
        assert_eq!(sequences(&[template]), [sequence], "the plan uses sequence_for: {template}");
        assert!(d.get_satisfaction((&signatures, sequence)).is_ok(), "{template} with {sequence:#x}");
        assert!(d.get_satisfaction((&signatures, SEQUENCE)).is_err(), "{template} with 0xfffffffd");
    }
    // The txid fixed before signing counts the sequence.
    let c = candidate(OLDER_144, 0);
    let p = plan(&[c], &destination(), &options()).unwrap();
    let t = &p.transactions[0];
    assert_eq!(t.txid, Some(t.unsigned_tx.compute_txid()));
    let mut other = t.unsigned_tx.clone();
    other.input[0].sequence = SEQUENCE;
    assert_ne!(t.txid, Some(other.compute_txid()));
}

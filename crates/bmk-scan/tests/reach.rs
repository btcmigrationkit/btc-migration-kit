//! The derivation rule the scan and the sources of facts share (`derivation_reach`), five test
//! classes, on made-up answers: no key, no chain.
//!
//!   PASSING   a ranged item is derived by its gap limit, then every chain up to the wallet's highest
//!             used index plus one per script holding coins;
//!   BREAKING  no index past the highest one is ever asked, and the item says it stopped;
//!   NEUTRAL   a wallet with nothing used, or whose plan fits in its gap, is derived by the gap limit
//!             alone, as before;
//!   INVERSE   an item that is not ranged is asked its one script and counts its coins, but is never
//!             extended;
//!   DERIVED   a script used past the gap limit, found while making room for the plan, extends its
//!             chain by the gap limit again and raises the floor of the others; every range is asked
//!             once, in order, with no gap and no overlap.

use std::collections::BTreeMap;

use bmk_scan::{derivation_reach, DerivationReach, ScriptUse};

/// The answers of a made-up chain: per item, the used indexes and those holding coins.
struct Chain {
    used: Vec<Vec<u32>>,
    holding: Vec<Vec<u32>>,
}

/// Runs the rule; returns what it reached and every range asked, in order.
fn walk(chain: &Chain, ranged: &[bool], gap: u32, max: u32) -> (DerivationReach, Vec<(usize, u32, u32)>) {
    let mut asked = Vec::new();
    let reach = derivation_reach(ranged, gap, max, &mut |k, start, end| {
        asked.push((k, start, end));
        Ok::<_, ()>(
            (start..end)
                .map(|i| ScriptUse {
                    used: chain.used[k].contains(&i) || chain.holding[k].contains(&i),
                    holding: chain.holding[k].contains(&i),
                })
                .collect(),
        )
    })
    .expect("no error");
    (reach, asked)
}

#[test]
fn passing_the_gap_limit_then_room_for_every_script_holding_coins() {
    // Receive: 22 scripts holding coins (0 to 21); change unused.
    let chain = Chain { used: vec![vec![], vec![]], holding: vec![(0..22).collect(), vec![]] };
    let (reach, _) = walk(&chain, &[true, true], 20, u32::MAX);
    // 21 + 1 + 22 = 44 on both; receive's own gap ends at 42.
    assert_eq!(reach.scripts, vec![44, 44]);
    assert_eq!(reach.stopped, vec![false, false]);
}

#[test]
fn breaking_no_index_past_the_highest_is_asked_and_the_item_says_it_stopped() {
    let chain = Chain { used: vec![vec![], vec![]], holding: vec![(0..22).collect(), vec![]] };
    let (reach, asked) = walk(&chain, &[true, true], 20, 29);
    assert_eq!(reach.scripts, vec![30, 30], "indexes 0 to 29 only");
    assert_eq!(reach.stopped, vec![true, true]);
    assert!(asked.iter().all(|(_, _, end)| *end <= 30), "{asked:?}");
}

#[test]
fn neutral_nothing_used_or_a_plan_that_fits_is_derived_by_the_gap_limit_alone() {
    let unused = Chain { used: vec![vec![], vec![]], holding: vec![vec![], vec![]] };
    assert_eq!(walk(&unused, &[true, true], 20, u32::MAX).0.scripts, vec![20, 20]);
    // Used up to 2, three scripts holding coins: 2 + 1 + 3 = 6, below every gap end.
    let small = Chain { used: vec![vec![], vec![0]], holding: vec![vec![0, 1, 2], vec![]] };
    let (reach, asked) = walk(&small, &[true, true], 20, u32::MAX);
    assert_eq!(reach.scripts, vec![23, 21], "2 + 1 + 20 and 0 + 1 + 20, as before");
    assert_eq!(asked, vec![(0, 0, 20), (0, 20, 23), (1, 0, 20), (1, 20, 21)], "the gap rule's own batches");
}

#[test]
fn inverse_an_item_that_is_not_ranged_counts_its_coins_but_is_never_extended() {
    // A single address holding coins, and a ranged chain used at 30.
    let chain = Chain { used: vec![vec![], (0..31).collect()], holding: vec![vec![0], vec![]] };
    let (reach, asked) = walk(&chain, &[false, true], 20, u32::MAX);
    assert_eq!(reach.scripts[0], 1);
    assert_eq!(asked.iter().filter(|(k, _, _)| *k == 0).count(), 1, "asked once: {asked:?}");
    // 30 + 1 + 20 = 51 by the gap; the floor 30 + 1 + 1 = 32 is below it.
    assert_eq!(reach.scripts[1], 51);
}

#[test]
fn derived_a_script_found_while_making_room_extends_its_chain_and_raises_the_others() {
    // Receive holds coins at 0 to 9; change holds coins at 25, past its gap (0 to 19). The floor,
    // 9 + 1 + 10 = 20, does not reach 25: the gap rule alone decides.
    let hidden = Chain { used: vec![vec![], vec![]], holding: vec![(0..10).collect(), vec![25]] };
    assert_eq!(walk(&hidden, &[true, true], 20, u32::MAX).0.scripts, vec![30, 20], "the gap rule alone");
    // With 15 scripts holding coins on receive, the floor (14 + 1 + 15 = 30) reaches change's 25:
    // change then extends by its gap (25 + 1 + 20 = 46), and the floor rises to 25 + 1 + 16 = 42.
    let found = Chain { used: vec![vec![], vec![]], holding: vec![(0..15).collect(), vec![25]] };
    let (reach, asked) = walk(&found, &[true, true], 20, u32::MAX);
    assert_eq!(reach.scripts, vec![42, 46]);
    // Every range asked once, contiguous from 0, per item.
    let mut next: BTreeMap<usize, u32> = BTreeMap::new();
    for (k, start, end) in &asked {
        assert_eq!(*next.get(k).unwrap_or(&0), *start, "{asked:?}");
        assert!(end > start);
        next.insert(*k, *end);
    }
    assert_eq!(next.values().map(|n| u64::from(*n)).collect::<Vec<_>>(), reach.scripts);
}

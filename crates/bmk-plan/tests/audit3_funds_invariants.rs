//! Audit 3 (funds): what a plan must always hold, on thousands of generated wallets.
//!
//! The wallets come from a fixed generator written here (splitmix64, no dependency): ten kinds of
//! source script (`pk`, `pkh`, `wpkh`, `sh(wpkh)`, `tr`, `wsh(multi)`, `sh(multi)`,
//! `sh(wsh(sortedmulti))`, bare `multi`, a `wsh` whose only path needs `older(144)`), several outputs
//! per script, amounts from 1 sat to 100 BTC, the four levels, outputs without a descriptor, labels,
//! five kinds of destination, twelve rates from 0.1 sat/vB, four caps, both groupings. Every check
//! reads the unsigned transaction, which is what a signer signs, and recomputes from the candidates
//! given: nothing a plan says of itself is taken for granted. Test keys only, from fixed seeds.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;
use std::sync::OnceLock;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{absolute, Amount, FeeRate, NetworkKind, OutPoint, ScriptBuf, Txid};
use bmk_core::Level;
use bmk_plan::{
    plan, Candidate, Destination, Grouping, KeptReason, Options, Plan, PlanError, Warning, MAX_STANDARD_WEIGHT,
    SMALL_OUTPUT_SATS,
};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::json;

/// splitmix64: the same wallets on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

const KINDS: usize = 10;
/// How the descriptors whose input carries a witness begin: their transaction's txid is fixed
/// before signing.
const SEGWIT_FORMS: [&str; 5] = ["wpkh(", "sh(wpkh(", "tr(", "wsh(", "sh(wsh("];

fn source(kind: usize) -> Descriptor<DescriptorPublicKey> {
    let (a, b, c) = (tpub(11), tpub(12), tpub(13));
    let text = match kind {
        0 => format!("pk({a}/0/*)"),
        1 => format!("pkh({a}/1/*)"),
        2 => format!("wpkh({a}/2/*)"),
        3 => format!("sh(wpkh({a}/3/*))"),
        4 => format!("tr({a}/4/*)"),
        5 => format!("wsh(multi(2,{a}/5/*,{b}/5/*,{c}/5/*))"),
        6 => format!("sh(multi(2,{a}/6/*,{b}/6/*,{c}/6/*))"),
        7 => format!("sh(wsh(sortedmulti(2,{a}/7/*,{b}/7/*,{c}/7/*)))"),
        8 => format!("multi(1,{a}/8/*,{b}/8/*,{c}/8/*)"),
        _ => format!("wsh(and_v(v:pk({a}/9/*),older(144)))"),
    };
    Descriptor::from_str(&text).expect("source descriptor")
}

fn destination(kind: u64) -> Descriptor<DescriptorPublicKey> {
    let (a, b, c) = (tpub(21), tpub(22), tpub(23));
    let text = match kind {
        0 => format!("wpkh({a}/0/*)"),
        1 => format!("sh(wpkh({a}/0/*))"),
        2 => format!("pkh({a}/0/*)"),
        3 => format!("wsh(multi(2,{a}/0/*,{b}/0/*,{c}/0/*))"),
        _ => format!("sh(wsh(multi(2,{a}/0/*,{b}/0/*,{c}/0/*)))"),
    };
    Descriptor::from_str(&text).expect("destination descriptor")
}

/// The sources at their first indexes, derived once.
fn pool() -> &'static Vec<Vec<Descriptor<DefiniteDescriptorKey>>> {
    static POOL: OnceLock<Vec<Vec<Descriptor<DefiniteDescriptorKey>>>> = OnceLock::new();
    POOL.get_or_init(|| {
        (0..KINDS)
            .map(|k| {
                let d = source(k);
                (0..12).map(|i| d.at_derivation_index(i).expect("index")).collect()
            })
            .collect()
    })
}

/// Bitcoin Core's `GetDustThreshold` at its default `-dustrelayfee` of 3,000 sat/kvB
/// (policy/policy.cpp): the output's serialized size plus the size of an input spending it, 67
/// bytes for a witness program and 148 otherwise, times 3. The Core oracle of this audit
/// (`bmk-ops/tests/audit3_core_oracle.rs`) holds these numbers against Bitcoin Core 32.1 itself.
fn core_dust(script: &ScriptBuf) -> u64 {
    let spend = if script.is_witness_program() { 67 } else { 148 };
    (8 + 1 + script.len() as u64 + spend) * 3
}

struct Wallet {
    candidates: Vec<Candidate>,
    dest: Destination,
    options: Options,
}

fn outpoint(wallet: u64, n: u64) -> OutPoint {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&wallet.to_le_bytes());
    id[8..16].copy_from_slice(&n.to_le_bytes());
    OutPoint { txid: Txid::from_byte_array(id), vout: (n % 3) as u32 }
}

fn amount(rng: &mut Rng) -> u64 {
    match rng.below(12) {
        0 => 1 + rng.below(600),
        1 => 330,
        2 => 546,
        3 => 600 + rng.below(9_401),
        4 => SMALL_OUTPUT_SATS + 1 + rng.below(200),
        5..=8 => SMALL_OUTPUT_SATS + 1 + rng.below(2_000_000),
        9 => 1_000_000 + rng.below(10_000_000_000),
        _ => SMALL_OUTPUT_SATS,
    }
}

const RATES_SAT_KWU: [u64; 12] = [25, 26, 37, 63, 100, 250, 251, 500, 1_250, 2_500, 12_500, 125_000];
const CAPS: [u64; 4] = [1_000, 20_000, 1_000_000, 100_000_000];

fn options(rng: &mut Rng) -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_kwu(RATES_SAT_KWU[rng.below(12) as usize]),
        max_fee: Amount::from_sat(CAPS[rng.below(4) as usize]),
        grouping: if rng.below(3) == 0 { Grouping::OnePerCluster } else { Grouping::OneTransaction },
        include_small: rng.below(3) == 0,
        tip_height: (rng.below(4) != 0)
            .then(|| absolute::Height::from_consensus(1 + rng.below(900_000) as u32).expect("height")),
    }
}

/// A wallet of `outputs` unspent outputs spread over the scripts `(kind, index)` given by `script`.
fn wallet_with(n: u64, rng: &mut Rng, outputs: u64, mut script: impl FnMut(&mut Rng) -> (usize, u32)) -> Wallet {
    // What is true of a script is true of each of its outputs: its level, its descriptor, its label.
    let mut of_script: BTreeMap<(usize, u32), (Level, bool, Option<String>)> = BTreeMap::new();
    let mut definite: BTreeMap<(usize, u32), Descriptor<DefiniteDescriptorKey>> = BTreeMap::new();
    let mut candidates = Vec::new();
    for i in 0..outputs {
        let at = script(rng);
        let d = definite
            .entry(at)
            .or_insert_with(|| match pool()[at.0].get(at.1 as usize) {
                Some(d) => d.clone(),
                None => source(at.0).at_derivation_index(at.1).expect("index"),
            })
            .clone();
        let (level, described, cluster) = of_script
            .entry(at)
            .or_insert_with(|| {
                let level = match rng.below(8) {
                    0 => Level::ExposedOnSpend,
                    1 => Level::NotExposed,
                    2 | 3 => Level::Undetermined,
                    _ => Level::ExposedAtRest,
                };
                let cluster = match rng.below(4) {
                    0 => None,
                    k => Some(format!("label-{k}")),
                };
                (level, rng.below(15) != 0, cluster)
            })
            .clone();
        candidates.push(Candidate {
            outpoint: outpoint(n, i),
            value: Amount::from_sat(amount(rng)),
            script_pubkey: d.script_pubkey(),
            level,
            descriptor: described.then_some(d),
            cluster,
        });
    }
    let dest = Destination { descriptor: destination(rng.below(5)), first_fresh_index: rng.below(2_000) as u32 };
    Wallet { candidates, dest, options: options(rng) }
}

fn wallet(n: u64) -> Wallet {
    let mut rng = Rng(0xA0D1_7000 + n);
    let outputs = 1 + rng.below(40);
    wallet_with(n, &mut rng, outputs, |r| (r.below(KINDS as u64) as usize, r.below(12) as u32))
}

fn movable(c: &Candidate, o: &Options) -> bool {
    matches!(c.level, Level::ExposedAtRest | Level::Undetermined)
        && c.descriptor.is_some()
        && (o.include_small || c.value.to_sat() > SMALL_OUTPUT_SATS)
}

/// Every invariant of funds a plan must hold; panics with the wallet's number otherwise.
fn hold(n: u64, w: &Wallet, p: &Plan) {
    let by_outpoint: BTreeMap<OutPoint, &Candidate> = w.candidates.iter().map(|c| (c.outpoint, c)).collect();
    let lock = w.options.tip_height.map_or(0, |h| h.to_consensus_u32());
    let mut spent = BTreeSet::new();
    let mut indexes = BTreeSet::new();
    let mut paid = BTreeSet::new();
    let mut moved_in: BTreeMap<ScriptBuf, usize> = BTreeMap::new();
    assert!(!p.transactions.is_empty(), "wallet {n}: a plan without a transaction");
    for (t, tx) in p.transactions.iter().enumerate() {
        let u = &tx.unsigned_tx;
        assert_eq!(u.version, bitcoin::transaction::Version::TWO, "wallet {n}, transaction {t}");
        assert_eq!(u.lock_time.to_consensus_u32(), lock, "wallet {n}, transaction {t}: the lock time is the tip");
        assert_eq!(u.input.len(), tx.inputs.len(), "wallet {n}, transaction {t}");
        assert_eq!(u.output.len(), tx.outputs.len(), "wallet {n}, transaction {t}");
        assert!(!u.input.is_empty() && !u.output.is_empty(), "wallet {n}, transaction {t}: empty");
        let mut sum_in = 0u64;
        let mut of_script: BTreeMap<ScriptBuf, u64> = BTreeMap::new();
        let mut first_sats = Vec::new();
        for (txin, i) in u.input.iter().zip(&tx.inputs) {
            assert_eq!(txin.previous_output, i.candidate.outpoint, "wallet {n}, transaction {t}");
            let c = by_outpoint.get(&txin.previous_output).unwrap_or_else(|| {
                panic!("wallet {n}, transaction {t}: spends {}, which the wallet does not hold", txin.previous_output)
            });
            assert!(spent.insert(c.outpoint), "wallet {n}: {} is spent twice", c.outpoint);
            assert!(movable(c, &w.options), "wallet {n}: {} moves and should stay", c.outpoint);
            assert_eq!((c.value, &c.script_pubkey), (i.candidate.value, &i.candidate.script_pubkey), "wallet {n}");
            assert!(txin.sequence.is_rbf(), "wallet {n}, transaction {t}: an input that signals no replacement");
            assert!(txin.script_sig.is_empty() && txin.witness.is_empty(), "wallet {n}: unsigned");
            if let Some(before) = moved_in.insert(c.script_pubkey.clone(), t) {
                assert_eq!(before, t, "wallet {n}: the outputs of one script move in two transactions");
            }
            first_sats.push((c.outpoint, sum_in));
            sum_in += c.value.to_sat();
            *of_script.entry(c.script_pubkey.clone()).or_default() += c.value.to_sat();
        }
        let mut sum_out = 0u64;
        for (txout, o) in u.output.iter().zip(&tx.outputs) {
            assert_eq!((txout.value, &txout.script_pubkey), (o.value, &o.script_pubkey), "wallet {n}, transaction {t}");
            let derived = w.dest.descriptor.at_derivation_index(o.index).expect("index").script_pubkey();
            assert_eq!(txout.script_pubkey, derived, "wallet {n}: output not at the destination's index {}", o.index);
            assert!(o.index >= w.dest.first_fresh_index, "wallet {n}: index {} is before the first fresh", o.index);
            assert!(indexes.insert(o.index), "wallet {n}: destination index {} is paid twice", o.index);
            assert!(paid.insert(txout.script_pubkey.clone()), "wallet {n}: a destination script is paid twice");
            assert!(
                txout.value.to_sat() >= core_dust(&txout.script_pubkey),
                "wallet {n}, transaction {t}: an output of {} sats is dust",
                txout.value.to_sat()
            );
            let held = of_script.remove(&o.from_script).unwrap_or_else(|| {
                panic!("wallet {n}, transaction {t}: an output for a script the transaction does not spend")
            });
            assert!(txout.value.to_sat() <= held, "wallet {n}, transaction {t}: an output above its script's coins");
            sum_out += txout.value.to_sat();
        }
        assert!(of_script.is_empty(), "wallet {n}, transaction {t}: a script it spends has no output of its own");
        assert_eq!(sum_in, sum_out + tx.fee.to_sat(), "wallet {n}, transaction {t}: inputs = outputs + fee");
        assert!(tx.fee <= w.options.max_fee, "wallet {n}, transaction {t}: fee above the cap");
        let rate = w.options.fee_rate.to_sat_per_kwu();
        // BMK-PLAN-14: the rate on the weight's bound rounded up to whole virtual bytes, then to the sat.
        let weight_of_virtual_size_max = 4 * tx.weight.to_wu().div_ceil(4);
        let fee_expected = (rate * weight_of_virtual_size_max).div_ceil(1_000);
        assert_eq!(tx.fee.to_sat(), fee_expected, "wallet {n}, transaction {t}: the fee");
        // Bitcoin Core's minimum relay fee at 100 sat/kvB, on the virtual size of the weight's bound.
        assert!(tx.fee.to_sat() >= (100 * tx.weight.to_wu().div_ceil(4)).div_ceil(1_000), "wallet {n}: below relay");
        assert!(tx.weight <= MAX_STANDARD_WEIGHT, "wallet {n}, transaction {t}: {} weight units", tx.weight.to_wu());
        assert!(tx.weight >= u.weight(), "wallet {n}, transaction {t}: a bound under the unsigned weight");
        let segwit = tx.inputs.iter().all(|i| {
            let text = i.candidate.descriptor.as_ref().expect("planned").to_string();
            SEGWIT_FORMS.iter().any(|form| text.starts_with(form))
        });
        assert_eq!(
            tx.txid.is_some(),
            segwit,
            "wallet {n}, transaction {t}: a txid fixed only when every input is segwit"
        );
        if w.options.grouping == Grouping::OnePerCluster {
            assert!(tx.clusters.len() <= 1, "wallet {n}, transaction {t}: links {:?}", tx.clusters);
        }
        // Ordinal flow: an input the plan does not name keeps its first sat in an output.
        let named: BTreeSet<OutPoint> = p
            .warnings
            .iter()
            .filter_map(|x| match x {
                Warning::FirstSatToFee { transaction, outpoints } if *transaction == t => Some(outpoints.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        for (outpoint, at) in first_sats {
            assert_eq!(
                at >= sum_out,
                named.contains(&outpoint),
                "wallet {n}, transaction {t}: first sat of {outpoint}"
            );
        }
    }
    let first = w.dest.first_fresh_index;
    let in_a_row: BTreeSet<u32> = (first..first + indexes.len() as u32).collect();
    assert_eq!(indexes, in_a_row, "wallet {n}: indexes in a row from the first");
    // Every output of the wallet moves or stays, once.
    let mut kept = BTreeSet::new();
    for k in &p.kept {
        let c = by_outpoint.get(&k.outpoint).unwrap_or_else(|| panic!("wallet {n}: keeps an unknown output"));
        assert!(kept.insert(k.outpoint), "wallet {n}: {} is kept twice", k.outpoint);
        let reason = match c.level {
            Level::ExposedOnSpend => KeptReason::ExposedOnSpend,
            Level::NotExposed => KeptReason::NotExposed,
            _ if c.descriptor.is_none() => KeptReason::NoDescriptor,
            _ => KeptReason::Small,
        };
        assert_eq!(k.reason, reason, "wallet {n}: {}", k.outpoint);
        assert!(!movable(c, &w.options), "wallet {n}: {} stays and should move", k.outpoint);
    }
    assert!(spent.is_disjoint(&kept), "wallet {n}: an output both spent and kept");
    assert_eq!(spent.len() + kept.len(), w.candidates.len(), "wallet {n}: an output neither spent nor kept");
}

const WALLETS: u64 = 3_000;

/// PASSING. Every plan the generator gets holds every invariant: inputs = outputs + fee, a fee at
/// the rate on the weight's bound and under the cap, no dust, each output at a new index of the
/// destination paid once, no input twice, a script never cut in two, every output of the wallet moved
/// or kept once, the tip as lock time, every input replaceable.
#[test]
fn passing_three_thousand_generated_wallets_keep_every_invariant_of_funds() {
    let mut planned = 0u64;
    let mut transactions = 0u64;
    for n in 0..WALLETS {
        let w = wallet(n);
        if let Ok(p) = plan(&w.candidates, &w.dest, &w.options) {
            hold(n, &w, &p);
            planned += 1;
            transactions += p.transactions.len() as u64;
        }
    }
    eprintln!("audit3: {planned} plans of {WALLETS} wallets, {transactions} transactions, every invariant held");
    assert!(planned > WALLETS / 3, "the generator must reach the planner's passing path: {planned} plans");
}

/// BREAKING. Every refusal of the generator names a cause that holds for that wallet: nothing can
/// move, a fee above the cap given, a fee above what the outputs can pay, an output under the dust.
#[test]
fn breaking_every_refusal_on_generated_wallets_names_a_cause_that_holds() {
    let mut causes: BTreeMap<&'static str, u64> = BTreeMap::new();
    for n in 0..WALLETS {
        let w = wallet(n);
        let Err(e) = plan(&w.candidates, &w.dest, &w.options) else { continue };
        let moving: Vec<&Candidate> = w.candidates.iter().filter(|c| movable(c, &w.options)).collect();
        let floor = core_dust(&w.dest.descriptor.at_derivation_index(0).expect("index").script_pubkey());
        let mut totals: BTreeMap<&ScriptBuf, u64> = BTreeMap::new();
        for c in &moving {
            *totals.entry(&c.script_pubkey).or_default() += c.value.to_sat();
        }
        let cause = match e {
            PlanError::NothingToMove => {
                assert!(moving.is_empty(), "wallet {n}: something could move");
                "nothing to move"
            }
            // Since the matrix on the main network (0.1.3): nothing moves and k outputs exposed at
            // rest or undetermined stay only for being small; the same cause, its count checked.
            PlanError::OnlySmallOutputs(k) => {
                assert!(moving.is_empty(), "wallet {n}: something could move");
                let small = w
                    .candidates
                    .iter()
                    .filter(|c| {
                        matches!(c.level, Level::ExposedAtRest | Level::Undetermined)
                            && c.descriptor.is_some()
                            && !w.options.include_small
                            && c.value.to_sat() <= bmk_plan::SMALL_OUTPUT_SATS
                    })
                    .count();
                assert_eq!(k, small, "wallet {n}: the small outputs kept");
                "nothing to move"
            }
            PlanError::FeeOverCap { fee, cap, .. } => {
                assert!(fee > cap && cap == w.options.max_fee, "wallet {n}: {fee} against {cap}");
                "fee over the cap"
            }
            PlanError::FeeAboveOutputs { fee, payable, .. } => {
                assert!(payable < fee, "wallet {n}");
                if w.options.grouping == Grouping::OneTransaction {
                    let could: u64 = totals.values().map(|t| t.saturating_sub(floor)).sum();
                    assert_eq!(could, payable.to_sat(), "wallet {n}: what the outputs could pay");
                }
                "fee above the outputs"
            }
            PlanError::Dust { value, .. } => {
                assert!(value.to_sat() < floor, "wallet {n}: {value} is no dust");
                assert!(totals.values().any(|t| *t == value.to_sat()), "wallet {n}: no script holds {value}");
                "a script under the dust"
            }
            other => panic!("wallet {n}: a refusal the generator should not reach: {other}"),
        };
        *causes.entry(cause).or_default() += 1;
    }
    eprintln!("audit3: refusals by cause: {causes:?}");
    assert_eq!(causes.len(), 4, "the generator must reach the four refusals: {causes:?}");
}

/// NEUTRAL. The order in which the outputs are given changes no plan: same digest.
#[test]
fn neutral_the_order_of_the_outputs_given_changes_no_plan_of_a_generated_wallet() {
    let mut compared = 0;
    for n in 0..WALLETS / 4 {
        let mut w = wallet(n);
        let Ok(p) = plan(&w.candidates, &w.dest, &w.options) else { continue };
        let mut rng = Rng(n ^ 0x5EED);
        for i in (1..w.candidates.len()).rev() {
            w.candidates.swap(i, rng.below(i as u64 + 1) as usize);
        }
        let q = plan(&w.candidates, &w.dest, &w.options).expect("the same wallet");
        let (a, b) = (p.to_value(), q.to_value());
        assert_eq!(a["transactions"], b["transactions"], "wallet {n}");
        assert_eq!(a["warnings"], b["warnings"], "wallet {n}");
        compared += 1;
    }
    assert!(compared > 200, "{compared} wallets compared");
}

/// DERIVED. The fee bump: a plan made again at a higher rate spends the same outputs in the same
/// transactions and pays each script's coins to the same new address, so each of its transactions
/// conflicts with the one it replaces and no address is paid by both; only the fee grows, by what
/// the outputs lose.
#[test]
fn derived_a_plan_made_again_at_a_higher_rate_spends_the_same_outputs_to_the_same_addresses() {
    let mut raised = 0;
    for n in 0..WALLETS {
        let w = wallet(n);
        let Ok(first) = plan(&w.candidates, &w.dest, &w.options) else { continue };
        // One sat/vB more, or half as much again: what the window proposes (desktop/ui/personal.js, raiseFee).
        let was = w.options.fee_rate.to_sat_per_kwu();
        let mut again = w.options.clone();
        again.fee_rate = FeeRate::from_sat_per_kwu((was + 250).max(was * 3 / 2));
        again.max_fee = Amount::MAX_MONEY;
        let Ok(second) = plan(&w.candidates, &w.dest, &again) else { continue };
        hold(n, &Wallet { candidates: w.candidates.clone(), dest: w.dest.clone(), options: again }, &second);
        assert_eq!(first.transactions.len(), second.transactions.len(), "wallet {n}");
        for (t, (a, b)) in first.transactions.iter().zip(&second.transactions).enumerate() {
            let inputs = |p: &bmk_plan::PlannedTransaction| -> BTreeSet<OutPoint> {
                p.inputs.iter().map(|i| i.candidate.outpoint).collect()
            };
            assert_eq!(inputs(a), inputs(b), "wallet {n}, transaction {t}: other inputs");
            let to = |p: &bmk_plan::PlannedTransaction| -> BTreeMap<ScriptBuf, (u32, ScriptBuf)> {
                p.outputs.iter().map(|o| (o.from_script.clone(), (o.index, o.script_pubkey.clone()))).collect()
            };
            assert_eq!(to(a), to(b), "wallet {n}, transaction {t}: a script's coins go to another address");
            assert!(b.fee > a.fee, "wallet {n}, transaction {t}: the fee does not grow");
            let out = |p: &bmk_plan::PlannedTransaction| -> u64 { p.outputs.iter().map(|o| o.value.to_sat()).sum() };
            assert_eq!(out(a) - out(b), (b.fee - a.fee).to_sat(), "wallet {n}, transaction {t}");
        }
        assert_eq!(first.kept, second.kept, "wallet {n}: what stays does not depend on the rate");
        raised += 1;
    }
    assert!(raised > WALLETS / 4, "{raised} plans raised");
}

/// PASSING. Wallets too heavy for one transaction: each transaction of the cut holds every
/// invariant, no script is cut in two, no input and no new address is used by two of them.
#[test]
fn passing_wallets_cut_by_weight_keep_every_invariant_across_their_transactions() {
    for n in 0..3u64 {
        let mut rng = Rng(0xB16_0000 + n);
        let scripts = 900 + rng.below(600) as u32;
        let mut w = wallet_with(1_000_000 + n, &mut rng, 6_000, |r| {
            ([1, 2, 4][r.below(3) as usize], r.below(u64::from(scripts)) as u32)
        });
        // The small outputs stay (one script under the dust would refuse the whole plan), at 1 sat/vB.
        w.options = Options {
            fee_rate: FeeRate::from_sat_per_kwu(250),
            max_fee: Amount::MAX_MONEY,
            grouping: Grouping::OneTransaction,
            include_small: false,
            tip_height: w.options.tip_height,
        };
        let p = plan(&w.candidates, &w.dest, &w.options).expect("a large wallet is planned");
        hold(1_000_000 + n, &w, &p);
        assert!(p.transactions.len() > 1, "wallet {n}: one transaction for {} outputs", w.candidates.len());
        let cut: Vec<&Warning> = p.warnings.iter().filter(|x| matches!(x, Warning::CutByWeight { .. })).collect();
        assert_eq!(cut.len(), 1, "wallet {n}: the cut is said once");
        eprintln!("audit3: large wallet {n}: {} transactions", p.transactions.len());
    }
}

/// What a report says of an output, as `bmk scan` writes it (the members the check after reads).
fn reported(outpoint: &str, script: &ScriptBuf, sats: u64, height: u64, level: &str) -> serde_json::Value {
    json!({ "outpoint": outpoint, "script_pubkey": script.to_hex_string(), "value_sats": sats, "height": height, "level": level })
}

/// INVERSE. The replacement confirms in place of the first transaction (and the other way round):
/// the check after holds for the plan whose transaction confirmed and fails for the other on its
/// missing outputs, with no deposit alerted; the first transaction's inputs are gone for both.
#[test]
fn inverse_the_check_after_holds_for_the_transaction_that_confirmed_and_fails_for_the_one_it_replaced() {
    let d = source(4).at_derivation_index(0).expect("index");
    let candidates = vec![Candidate {
        outpoint: outpoint(7, 0),
        value: Amount::from_sat(500_000),
        script_pubkey: d.script_pubkey(),
        level: Level::ExposedAtRest,
        descriptor: Some(d.clone()),
        cluster: None,
    }];
    let dest = Destination { descriptor: destination(0), first_fresh_index: 3 };
    let at = |kwu: u64| Options {
        fee_rate: FeeRate::from_sat_per_kwu(kwu),
        max_fee: Amount::from_sat(100_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: Some(absolute::Height::from_consensus(200).expect("height")),
    };
    let first = plan(&candidates, &dest, &at(250)).expect("first");
    let second = plan(&candidates, &dest, &at(500)).expect("second");
    let (a, b) = (&first.transactions[0], &second.transactions[0]);
    assert_ne!(a.txid, b.txid, "two transactions");
    assert_eq!(a.outputs[0].script_pubkey, b.outputs[0].script_pubkey, "to the same new address");
    let before = json!({
        "facts": { "tip": { "height": 200 } },
        "outputs": [reported(&candidates[0].outpoint.to_string(), &d.script_pubkey(), 500_000, 150, "EXPOSED_AT_REST")],
    });
    let confirmed = |t: &bmk_plan::PlannedTransaction| {
        json!({
            "facts": { "tip": { "height": 206 } },
            "outputs": [reported(&format!("{}:0", t.txid.expect("segwit")), &t.outputs[0].script_pubkey,
                                 t.outputs[0].value.to_sat(), 201, "EXPOSED_ON_SPEND")],
        })
    };
    for (won, lost, name) in [(&second, &first, "the replacement"), (&first, &second, "the first")] {
        let report = confirmed(&won.transactions[0]);
        let ok = bmk_plan::after::verify(won, &before, &report, 6);
        assert!(ok.ok(), "{name} confirmed: its own plan holds: {:?}", ok.checks);
        let other = bmk_plan::after::verify(lost, &before, &report, 6);
        assert!(!other.ok(), "{name} confirmed: the other plan does not hold");
        let failed: Vec<&str> = other.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect();
        assert_eq!(failed, ["a planned output arrived, script and amount, confirmed enough"], "{name} confirmed");
        assert!(other.deposits_on_migrated_scripts.is_empty(), "{name} confirmed: no deposit is alerted");
    }
}

/// BREAKING. After a reorganisation the check after does not hold: read at a tip that is not later,
/// it says so; read later with the transaction no longer in the chain, the planned output is
/// missing and the input is back, which is named by "a spent output is gone" and is no deposit. A
/// payment to the old address after the migration, once the transaction is back in a block, is the
/// one thing alerted as a deposit.
#[test]
fn breaking_after_a_reorganisation_the_check_after_fails_on_what_is_gone_and_alerts_no_deposit() {
    let d = source(4).at_derivation_index(1).expect("index");
    let coin = Candidate {
        outpoint: outpoint(8, 0),
        value: Amount::from_sat(500_000),
        script_pubkey: d.script_pubkey(),
        level: Level::ExposedAtRest,
        descriptor: Some(d.clone()),
        cluster: None,
    };
    let options = Options {
        fee_rate: FeeRate::from_sat_per_kwu(250),
        max_fee: Amount::from_sat(100_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: Some(absolute::Height::from_consensus(200).expect("height")),
    };
    let p =
        plan(std::slice::from_ref(&coin), &Destination { descriptor: destination(0), first_fresh_index: 0 }, &options)
            .expect("plan");
    let t = &p.transactions[0];
    let old = reported(&coin.outpoint.to_string(), &d.script_pubkey(), 500_000, 150, "EXPOSED_AT_REST");
    let new = reported(
        &format!("{}:0", t.txid.expect("segwit")),
        &t.outputs[0].script_pubkey,
        t.outputs[0].value.to_sat(),
        201,
        "EXPOSED_ON_SPEND",
    );
    let report = |tip: u64, outputs: Vec<serde_json::Value>| json!({ "facts": { "tip": { "height": tip } }, "outputs": outputs });
    let before = report(200, vec![old.clone()]);
    let failed = |after: &serde_json::Value| -> Vec<&'static str> {
        bmk_plan::after::verify(&p, &before, after, 1).checks.iter().filter(|c| !c.ok).map(|c| c.name).collect()
    };
    assert!(
        bmk_plan::after::verify(&p, &before, &report(201, vec![new.clone()]), 1).ok(),
        "confirmed: the check holds"
    );
    // The block is reorganised away and the facts are read again at the same height: not later.
    assert_eq!(
        failed(&report(200, vec![old.clone()])),
        [
            "the second report was read at a later tip",
            "a spent output is gone",
            "a planned output arrived, script and amount, confirmed enough",
        ]
    );
    // Read later, the transaction still out of the chain: the input is back, and it is no deposit.
    let gone = bmk_plan::after::verify(&p, &before, &report(203, vec![old.clone()]), 1);
    assert!(!gone.ok() && gone.deposits_on_migrated_scripts.is_empty(), "{:?}", gone.deposits_on_migrated_scripts);
    assert_eq!(
        failed(&report(203, vec![old])),
        ["a spent output is gone", "a planned output arrived, script and amount, confirmed enough"]
    );
    // Back in a block, and someone pays the old address again: that output is the deposit alerted.
    let paid_again = reported(&format!("{}:1", outpoint(9, 0).txid), &d.script_pubkey(), 7_000, 204, "EXPOSED_AT_REST");
    let later = bmk_plan::after::verify(&p, &before, &report(205, vec![new, paid_again.clone()]), 1);
    assert_eq!(later.deposits_on_migrated_scripts, [paid_again["outpoint"].as_str().expect("outpoint")]);
    assert!(!later.ok(), "a deposit on a migrated address fails the check");
}

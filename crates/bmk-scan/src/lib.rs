//! The exposure scan: derives the scripts of the inputs, finds their unspent
//! outputs in the chain facts, classifies each output under BIP 362, attaches
//! the attributes that never change a level, and builds the report.
//!
//! Scripts are looked up as they are derived; only those that hold unspent
//! outputs are kept, so memory grows with the outputs found, not with the
//! gap limit. A script that several inputs yield is reported once, under the
//! first input that yields it by a descriptor that can spend it (not `addr()`,
//! `raw()`, `rawtr()` or an address list), else under the first of all, with
//! the keys and declared disclosures of all of them. A script written two ways
//! is one script: when the inputs' numbers, as a plan counts them
//! ([`scripts_counted_by_inputs`]), are not the distinct scripts derived, the
//! report gives that number too.
//!
//! No I/O, no network: inputs and facts arrive parsed.

#![forbid(unsafe_code)]

pub mod canonical;
pub mod pdf;
pub mod report;

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Network, OutPoint, ScriptBuf};
use bmk_core::classify::{script_commits_to_key, DerivedVia};
use bmk_core::facts::{Disclosure, History, Sighting, Utxo};
use bmk_core::facts_json::{network_name, FactsMeta};
use bmk_core::keys::XCoord;
use bmk_core::{classify, Action, ChainFacts, Evidence, Level};
use bmk_inputs::addresses::AddressEntry;
use bmk_inputs::descriptors::{Deriver, ParsedDescriptor, SingleDescriptor, SingleForm};
use bmk_inputs::disclosure::{xkey_derivable_from, DisclosedXpub, SignedMessage};
use bmk_inputs::xpub::XpubInput;
use bmk_inputs::InputError;

use crate::canonical::report_digest;
use crate::report::{
    level_key, AttributeReport, DeclarationReport, EvidenceReport, FactsCountsReport, FactsReport, InputReport,
    LevelTotals, OutputReport, ProvenanceReport, Report, SourceReport, StandardInfo, Summary, TipReport, ToolInfo,
    Totals, NOTICE, REPORT_FORMAT,
};

/// Name written in reports.
pub const TOOL_NAME: &str = "btc-migration-kit";

/// Largest derivation index reached on a ranged descriptor (BIP 32 unhardened
/// limit), the default of [`ScanOptions::max_derivation_index`].
pub const MAX_DERIVATION_INDEX: u32 = 0x7fff_ffff;

/// Largest gap limit accepted. A larger one would make a scan of an extended
/// public key derive millions of scripts per chain.
pub const MAX_GAP_LIMIT: u32 = 100_000;

/// One scan input, already parsed.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ScanInput {
    /// One output descriptor.
    Descriptor {
        /// Its parsed form.
        parsed: ParsedDescriptor,
    },
    /// A file of descriptors (lines, `listdescriptors` output or a Coldcard export).
    DescriptorFile {
        /// Its descriptors.
        parsed: Vec<ParsedDescriptor>,
        /// SHA-256 of the file.
        file_sha256: String,
        /// Multisig sections of a Coldcard export that no multisig setup file given with it covers
        /// (cosigner keys alone): the report warns.
        left_out: Vec<String>,
    },
    /// An extended public key and the descriptors it stands for.
    Xpub {
        /// Its parsed form.
        parsed: XpubInput,
    },
    /// An address list.
    Addresses {
        /// Its entries.
        entries: Vec<AddressEntry>,
        /// SHA-256 of the file.
        file_sha256: String,
    },
}

/// Declared off-chain disclosures.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct Declarations {
    /// Extended public keys given to third parties.
    pub xpubs: Vec<DisclosedXpub>,
    /// Published signed messages.
    pub signed_messages: Vec<SignedMessage>,
}

/// Scan settings.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ScanOptions {
    /// The network the inputs and facts must belong to.
    pub network: Network,
    /// Unused consecutive scripts after the last used one, per ranged
    /// descriptor: from 1 to [`MAX_GAP_LIMIT`].
    pub gap_limit: u32,
    /// The highest index derived on a ranged descriptor; the scan stops there
    /// with a warning. At most [`MAX_DERIVATION_INDEX`], its default.
    pub max_derivation_index: u32,
}

impl ScanOptions {
    /// Settings for `network` and `gap_limit`, deriving up to the last
    /// unhardened index.
    #[must_use]
    pub fn new(network: Network, gap_limit: u32) -> Self {
        ScanOptions { network, gap_limit, max_derivation_index: MAX_DERIVATION_INDEX }
    }
}

/// The facts document as the report describes it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FactsInfo {
    /// What the document says about itself.
    pub meta: FactsMeta,
    /// SHA-256 of the document bytes, hex.
    pub sha256: String,
}

impl FactsInfo {
    /// The facts document `meta`, whose bytes have the SHA-256 `sha256` (hex).
    pub fn new(meta: FactsMeta, sha256: impl Into<String>) -> Self {
        FactsInfo { meta, sha256: sha256.into() }
    }
}

/// Why a scan cannot run.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanError {
    /// The facts describe another network.
    NetworkMismatch {
        /// The facts' network.
        facts: String,
        /// The requested network.
        requested: String,
    },
    /// The gap limit is zero.
    GapLimitZero,
    /// The gap limit is above [`MAX_GAP_LIMIT`].
    GapLimitTooLarge,
    /// An input cannot be derived.
    Input(InputError),
}

impl core::fmt::Display for ScanError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ScanError::NetworkMismatch { facts, requested } => {
                write!(formatter, "the facts describe {facts}, but the scan is for {requested}")
            }
            ScanError::GapLimitZero => formatter.write_str("the gap limit must be at least 1"),
            ScanError::GapLimitTooLarge => write!(formatter, "the gap limit must be at most {MAX_GAP_LIMIT}"),
            ScanError::Input(input_error) => input_error.fmt(formatter),
        }
    }
}

impl std::error::Error for ScanError {}

impl From<InputError> for ScanError {
    fn from(input_error: InputError) -> Self {
        ScanError::Input(input_error)
    }
}

/// A script that holds unspent outputs, with what every input that yields it
/// knows about it.
struct Found {
    /// The first input that yields it by a descriptor that can spend it, else the first of all, and
    /// its derivation index there.
    input: usize,
    derivation_index: Option<u32>,
    /// Whether `input` yields it by a descriptor a plan can spend it by.
    spendable: bool,
    /// Keys of the script, from every input that yields it.
    keys: BTreeSet<XCoord>,
    /// Declared extended keys from which it derives, from every input.
    disclosed_by_xpub: BTreeSet<usize>,
    utxos: Vec<Utxo>,
}

/// Where a script offered to the [`Collector`] comes from.
struct Origin<'a> {
    /// The input that yields it.
    input: usize,
    /// Its derivation index, for a ranged descriptor.
    derivation_index: Option<u32>,
    /// The keys of the script, when the input knows them.
    keys: &'a [XCoord],
    /// The declared extended keys from which it derives.
    disclosed_by_xpub: &'a [usize],
    /// Whether the input yields it by a descriptor a plan can spend it by.
    spendable: bool,
}

/// Scripts as they are derived or listed.
struct Collector<'a> {
    facts: &'a dyn ChainFacts,
    found: BTreeMap<ScriptBuf, Found>,
    /// Per input: scripts derived or listed.
    scripts: Vec<u64>,
    /// Per input: distinct scripts that hold unspent outputs.
    with_unspent: Vec<BTreeSet<ScriptBuf>>,
}

impl Collector<'_> {
    fn offer(&mut self, script_pubkey: ScriptBuf, origin: &Origin<'_>) {
        self.scripts[origin.input] += 1;
        if let Some(found) = self.found.get_mut(&script_pubkey) {
            // A descriptor that can spend the script takes it from an input that only names it.
            if origin.spendable && !found.spendable {
                found.input = origin.input;
                found.derivation_index = origin.derivation_index;
                found.spendable = true;
            }
            found.keys.extend(origin.keys.iter().copied());
            found.disclosed_by_xpub.extend(origin.disclosed_by_xpub.iter().copied());
            self.with_unspent[origin.input].insert(script_pubkey);
            return;
        }
        let utxos = self.facts.unspent_outputs(&script_pubkey);
        if utxos.is_empty() {
            return;
        }
        self.with_unspent[origin.input].insert(script_pubkey.clone());
        let found = Found {
            input: origin.input,
            derivation_index: origin.derivation_index,
            spendable: origin.spendable,
            keys: origin.keys.iter().copied().collect(),
            disclosed_by_xpub: origin.disclosed_by_xpub.iter().copied().collect(),
            utxos,
        };
        self.found.insert(script_pubkey, found);
    }
}

/// Input labels as the report writes them.
#[must_use]
pub fn input_label(input: &ScanInput, ordinal: usize) -> String {
    match input {
        ScanInput::Descriptor { .. } => format!("descriptor {ordinal}"),
        ScanInput::DescriptorFile { .. } => format!("descriptor file {ordinal}"),
        ScanInput::Xpub { .. } => format!("extended public key {ordinal}"),
        ScanInput::Addresses { .. } => format!("address list {ordinal}"),
    }
}

/// What the chain facts show of one script, for the derivation rule of [`derivation_reach`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScriptUse {
    /// The script was used: it holds an unspent output, or has a transaction or a spend.
    pub used: bool,
    /// It holds unspent outputs.
    pub holding: bool,
}

/// How far [`derivation_reach`] derived each item of a wallet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DerivationReach {
    /// Per item, the scripts derived: indexes `0..scripts[i]` of a ranged item, index 0 of another.
    pub scripts: Vec<u64>,
    /// Per item, whether its derivation stopped at the highest index before its rule was met.
    pub stopped: Vec<bool>,
}

/// The most scripts one call of the derivation callback is asked for. A chain raised far out at
/// once (to the floor another chain sets) is derived, held in memory and sent to a server in batches
/// of this size, never in one piece; the reach is the same.
const DERIVATION_BATCH: u32 = 1_000;

/// Where the derivation of each item of a wallet stands. Indexes are below the derivation limit,
/// at most `MAX_DERIVATION_INDEX + 1` (2^31), so they fit a `u32`.
struct Walk {
    /// Per item, the next index to derive.
    next: Vec<u32>,
    /// Per item, the highest index found used.
    last_used: Vec<Option<u32>>,
    /// Per item, whether the highest index stopped it before its rule was met.
    stopped: Vec<bool>,
    /// Scripts found holding unspent outputs, over every item.
    holding: u64,
}

/// The derivation callback of [`derivation_reach`]: derives indexes `start..end` of item `i` and
/// says what the facts show of each, exactly one answer per index, in order.
pub type Ask<'a, E> = dyn FnMut(usize, u32, u32) -> Result<Vec<ScriptUse>, E> + 'a;

/// The bounds of a derivation step.
struct StepBounds {
    /// Derive at least up to this index (exclusive).
    floor: u64,
    /// Unused consecutive scripts wanted after the last used one.
    gap: u64,
    /// No index at or above this one is derived.
    limit: u32,
}

/// Why the derivation rule stopped without a reach ([`derivation_reach`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReachError<E> {
    /// The error the callback returned, unchanged.
    Callback(E),
    /// The callback answered another number of scripts than it was asked for: taken as it is, its
    /// missing scripts would be counted as unused, and the wallet's gap reached too early.
    WrongAnswerCount {
        /// The item asked.
        item: usize,
        /// The first index asked.
        start: u32,
        /// The index after the last one asked.
        end: u32,
        /// How many answers came back.
        answered: usize,
    },
}

impl<E: std::fmt::Display> std::fmt::Display for ReachError<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Callback(error) => write!(formatter, "{error}"),
            Self::WrongAnswerCount { item, start, end, answered } => write!(
                formatter,
                "the derivation callback answered {answered} script(s) for the {} index(es) {start}..{end} of item {item}",
                end - start
            ),
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for ReachError<E> {}

/// Asks `ask` for indexes `start..end` of `item` and checks that it answered once per index.
fn ask_range<E>(ask: &mut Ask<'_, E>, item: usize, start: u32, end: u32) -> Result<Vec<ScriptUse>, ReachError<E>> {
    let uses = ask(item, start, end).map_err(ReachError::Callback)?;
    let asked = end - start;
    let answers_each_index = u32::try_from(uses.len()).is_ok_and(|answered| answered == asked);
    if !answers_each_index {
        return Err(ReachError::WrongAnswerCount { item, start, end, answered: uses.len() });
    }
    Ok(uses)
}

/// Derives ranged item `item` up to the floor and past it by its gap rule, in batches of at most
/// [`DERIVATION_BATCH`] scripts; whether anything was derived.
fn extend<E>(walk: &mut Walk, item: usize, bounds: &StepBounds, ask: &mut Ask<'_, E>) -> Result<bool, ReachError<E>> {
    let mut grew = false;
    loop {
        let gap_end = walk.last_used[item].map_or(bounds.gap, |last_used| u64::from(last_used) + 1 + bounds.gap);
        let wanted_end = bounds.floor.max(gap_end);
        if wanted_end > u64::from(bounds.limit) {
            walk.stopped[item] = true;
        }
        // An end that does not fit a u32 is beyond the limit, which then bounds the step.
        let end_within_limit = u32::try_from(wanted_end).map_or(bounds.limit, |end| end.min(bounds.limit));
        let start = walk.next[item];
        let end = end_within_limit.min(start.saturating_add(DERIVATION_BATCH));
        if start >= end {
            return Ok(grew);
        }
        let uses = ask_range(ask, item, start, end)?;
        for (index, script_use) in (start..end).zip(&uses) {
            if script_use.used {
                walk.last_used[item] = Some(index);
            }
            if script_use.holding {
                walk.holding += 1;
            }
        }
        walk.next[item] = end;
        grew = true;
    }
}

/// How far the scripts of a wallet are derived: the scan's rule, which the sources of facts
/// (`bmk-sources`) follow too, so that the facts cover exactly the scripts the scan looks up.
///
/// 1. A ranged item is derived until `gap_limit` consecutive scripts after its last used one are
///    unused (the first `gap_limit` when none is).
/// 2. Then every ranged item is derived at least up to the wallet's highest used index (over all
///    its ranged items), plus one, plus one per script that holds unspent outputs: a migration plan
///    gives each script it moves a new address past the last index its destination's chain used, or
///    a chain of the same keys used, and finds them all among the scripts read. A script used there
///    extends its item by the gap limit again, and the floor is computed again, until nothing grows.
///
/// `ranged[i]` says whether item `i` is ranged. `ask(i, start, end)` derives indexes `start..end`
/// of item `i` in that order (index 0 of an item that is not ranged), and says what the facts show
/// of each, exactly one answer per index; it is never asked for more than a thousand indexes at
/// once. No index above `max_index` is derived.
///
/// # Errors
///
/// [`ReachError::Callback`] with the first error `ask` returns, unchanged;
/// [`ReachError::WrongAnswerCount`] when `ask` answers another number of scripts than it was asked
/// for.
pub fn derivation_reach<E>(
    ranged: &[bool],
    gap_limit: u32,
    max_index: u32,
    ask: &mut Ask<'_, E>,
) -> Result<DerivationReach, ReachError<E>> {
    let item_count = ranged.len();
    let gap = u64::from(gap_limit);
    // At most MAX_DERIVATION_INDEX + 1 = 2^31: no overflow.
    let limit = max_index.min(MAX_DERIVATION_INDEX) + 1;
    let mut walk = Walk {
        next: vec![0; item_count],
        last_used: vec![None; item_count],
        stopped: vec![false; item_count],
        holding: 0,
    };
    for (item, is_ranged) in ranged.iter().enumerate() {
        if *is_ranged {
            extend(&mut walk, item, &StepBounds { floor: 0, gap, limit }, ask)?;
            continue;
        }
        let only_script = ask_range(ask, item, 0, 1)?;
        if only_script.first().is_some_and(|script_use| script_use.holding) {
            walk.holding += 1;
        }
        walk.next[item] = 1;
    }
    let ranged_items: Vec<usize> = (0..item_count).filter(|item| ranged[*item]).collect();
    loop {
        let highest_used = ranged_items.iter().filter_map(|item| walk.last_used[*item]).max();
        let Some(highest_used) = highest_used else {
            break;
        };
        // Room for the plan: one new address past the highest used index per script holding coins.
        let floor = u64::from(highest_used) + 1 + walk.holding;
        let mut grew = false;
        for &item in &ranged_items {
            grew |= extend(&mut walk, item, &StepBounds { floor, gap, limit }, ask)?;
        }
        if !grew {
            break;
        }
    }
    let scripts = walk.next.into_iter().map(u64::from).collect();
    Ok(DerivationReach { scripts, stopped: walk.stopped })
}

/// How a plan counts the scripts of a scan from its report: the sum of each input's, but for an input
/// whose single descriptors another input derives too (all of them and more, or the same ones before
/// it), which adds none. `inputs` gives each input's scripts and, when it holds descriptors, their
/// forms. A scan whose distinct scripts are another number writes it in its report
/// (`distinct_scripts`): the same script written two ways, which the forms do not show.
#[must_use]
pub fn scripts_counted_by_inputs(inputs: &[(u64, Option<Vec<&SingleForm>>)]) -> u64 {
    let derives_none_of_its_own = |input: usize, forms: &[&SingleForm]| {
        inputs.iter().enumerate().any(|(other_input, (_, other_forms))| {
            let Some(other_forms) = other_forms else {
                return false;
            };
            let covers_all = forms.iter().all(|form| other_forms.contains(form));
            let more_or_earlier = other_forms.len() > forms.len() || other_input < input;
            other_input != input && covers_all && more_or_earlier
        })
    };
    let mut counted = 0u64;
    for (input, (scripts, forms)) in inputs.iter().enumerate() {
        let adds_none = forms.as_ref().is_some_and(|forms| derives_none_of_its_own(input, forms));
        if !adds_none {
            counted += scripts;
        }
    }
    counted
}

/// One item of a scan's derivation: a single descriptor of an input, or an address of a list.
enum Item<'a> {
    Single { single: &'a SingleDescriptor, input: usize, label: String, disclosed_by_xpub: Vec<usize> },
    Address { script_pubkey: &'a ScriptBuf, input: usize },
}

/// The declared extended keys from which `single` derives.
fn disclosed_by(single: &SingleDescriptor, declarations: &Declarations, deriver: &Deriver) -> Vec<usize> {
    let xkeys = single.xkeys();
    let mut disclosing = Vec::new();
    for (declaration, disclosed) in declarations.xpubs.iter().enumerate() {
        let derives_from_it = xkeys.iter().any(|xkey| xkey_derivable_from(xkey, &disclosed.key, deriver.secp()));
        if derives_from_it {
            disclosing.push(declaration);
        }
    }
    disclosing
}

/// What [`push_parsed`] needs besides the descriptor.
struct ItemContext<'a> {
    input: usize,
    declarations: &'a Declarations,
    deriver: &'a Deriver,
}

fn push_parsed<'a>(items: &mut Vec<Item<'a>>, parsed: &'a ParsedDescriptor, label: &str, context: &ItemContext<'_>) {
    let has_several_paths = parsed.singles.len() > 1;
    for (path, single) in parsed.singles.iter().enumerate() {
        let label = if has_several_paths { format!("{label}, path {path}") } else { label.to_string() };
        let disclosed_by_xpub = disclosed_by(single, context.declarations, context.deriver);
        items.push(Item::Single { single, input: context.input, label, disclosed_by_xpub });
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.to_lower_hex_string()
}

/// The report form of a derived disclosure.
fn derived_evidence_report(via: DerivedVia, sighting: &Sighting) -> EvidenceReport {
    let txid = sighting.at.map(|at| at.txid.to_string());
    let height = sighting.at.map(|at| at.height);
    let via = via.as_str().to_string();
    match &sighting.disclosure {
        Disclosure::PublishedKey { x_coordinate, encoding } => EvidenceReport::DerivedPublishedKey {
            via,
            public_key_x: hex32(x_coordinate),
            encoding: encoding.as_str().to_string(),
            txid,
            height,
        },
        Disclosure::RevealedScript { script_sha256 } => {
            EvidenceReport::DerivedRevealedScript { via, script_sha256: hex32(script_sha256), txid, height }
        }
        Disclosure::Indexed { table, index_height } => EvidenceReport::DerivedIndexRecord {
            via,
            table: table.file_name().to_string(),
            index_height: *index_height,
        },
        Disclosure::RevealedLeaf { leaf_hash, leaf_version, depth } => EvidenceReport::DerivedRevealedLeaf {
            via,
            leaf_hash: hex32(leaf_hash),
            leaf_version: *leaf_version,
            depth: *depth,
            txid,
            height,
        },
    }
}

/// The report form of one piece of evidence of an output created by `utxo_txid` at `utxo_height`.
fn evidence_report(evidence: &Evidence, utxo_txid: &str, utxo_height: u32) -> EvidenceReport {
    match evidence {
        Evidence::StructuralPublicKey { valid_keys } => EvidenceReport::StructuralPublicKey {
            valid_keys: *valid_keys as u64,
            txid: utxo_txid.to_string(),
            height: utxo_height,
        },
        Evidence::NoValidPublicKey => EvidenceReport::NoValidPublicKey,
        Evidence::UnrecognizedScript => EvidenceReport::UnrecognizedScript,
        Evidence::OwnSpendCount { count, first_spend } => EvidenceReport::OwnSpendCount {
            count: *count,
            txid: first_spend.map(|spend| spend.txid.to_string()),
            height: first_spend.map(|spend| spend.height),
        },
        Evidence::Derived { via, sighting } => derived_evidence_report(*via, sighting),
        Evidence::DerivedConditionNotMet { tip_height } => {
            EvidenceReport::DerivedConditionNotMet { tip_height: *tip_height }
        }
        Evidence::PartialHistory { spend_count } => EvidenceReport::PartialHistory { spend_count: *spend_count },
    }
}

const P2MR_NOTE: &str = "witness version 2, 32-byte output while BIP 360 is not active: anyone can spend it; the level describes it as P2MR";

/// Counts one more output of `value_sats` in `totals`.
fn add_output(totals: &mut Totals, value_sats: u64) {
    totals.outputs += 1;
    totals.value_sats = totals.value_sats.saturating_add(value_sats);
}

/// Refuses settings the scan cannot run with.
fn check_options(facts: &dyn ChainFacts, options: &ScanOptions) -> Result<(), ScanError> {
    if facts.network() != options.network {
        return Err(ScanError::NetworkMismatch {
            facts: network_name(facts.network()).to_string(),
            requested: network_name(options.network).to_string(),
        });
    }
    if options.gap_limit == 0 {
        return Err(ScanError::GapLimitZero);
    }
    if options.gap_limit > MAX_GAP_LIMIT {
        return Err(ScanError::GapLimitTooLarge);
    }
    Ok(())
}

/// What the report says of one input, gathered while its items are listed.
struct InputDescription {
    kind: &'static str,
    label: String,
    file_sha256: Option<String>,
    checksums: Vec<String>,
    fingerprints: Vec<String>,
}

/// Adds the items of one parsed descriptor and what identifies it.
fn describe_parsed<'a>(
    items: &mut Vec<Item<'a>>,
    description: &mut InputDescription,
    parsed: &'a ParsedDescriptor,
    label: &str,
    context: &ItemContext<'_>,
) {
    push_parsed(items, parsed, label, context);
    description.checksums.push(parsed.checksum.clone());
    description.fingerprints.extend(parsed.fingerprints.iter().cloned());
}

/// The items to derive, input by input, and what each input's report says of it.
fn list_items<'a>(
    inputs: &'a [ScanInput],
    declarations: &Declarations,
    deriver: &Deriver,
    warnings: &mut BTreeSet<String>,
) -> (Vec<Item<'a>>, Vec<InputDescription>) {
    let mut items: Vec<Item<'a>> = Vec::new();
    let mut descriptions = Vec::new();
    for (input_index, input) in inputs.iter().enumerate() {
        let label = input_label(input, input_index + 1);
        let context = ItemContext { input: input_index, declarations, deriver };
        let mut description = InputDescription {
            kind: "descriptor",
            label: label.clone(),
            file_sha256: None,
            checksums: Vec::new(),
            fingerprints: Vec::new(),
        };
        match input {
            ScanInput::Descriptor { parsed } => {
                describe_parsed(&mut items, &mut description, parsed, &label, &context);
            }
            ScanInput::DescriptorFile { parsed, file_sha256, left_out } => {
                if !left_out.is_empty() {
                    warnings.insert(format!(
                        "{label}: the multisig section(s) {} of the generic JSON export (Coldcard's format, which a \
                         Passport writes too) name one cosigner's key, not a wallet, and were not scanned; give the \
                         wallet's multisig setup file or its descriptor",
                        left_out.join(", ")
                    ));
                }
                for (ordinal, descriptor) in (1..).zip(parsed) {
                    let descriptor_label = format!("{label}, descriptor {ordinal}");
                    describe_parsed(&mut items, &mut description, descriptor, &descriptor_label, &context);
                }
                description.kind = "descriptor_file";
                description.file_sha256 = Some(file_sha256.clone());
            }
            ScanInput::Xpub { parsed } => {
                for (name, descriptor) in &parsed.descriptors {
                    let descriptor_label = format!("{label} ({name})");
                    describe_parsed(&mut items, &mut description, descriptor, &descriptor_label, &context);
                }
                description.fingerprints.push(parsed.key.xpub.fingerprint().to_string());
                description.kind = "xpub";
            }
            ScanInput::Addresses { entries, file_sha256 } => {
                for entry in entries {
                    items.push(Item::Address { script_pubkey: &entry.script_pubkey, input: input_index });
                }
                description.kind = "address_list";
                description.file_sha256 = Some(file_sha256.clone());
            }
        }
        description.fingerprints.sort();
        description.fingerprints.dedup();
        descriptions.push(description);
    }
    (items, descriptions)
}

/// The scripts of the items that are not ranged, each marked `false` until a ranged item derives it.
fn fixed_scripts(items: &[Item<'_>], deriver: &Deriver) -> Result<BTreeMap<ScriptBuf, bool>, ScanError> {
    let mut fixed = BTreeMap::new();
    for item in items {
        match item {
            Item::Single { single, label, .. } if !single.ranged => {
                fixed.insert(deriver.derive(single, 0, label)?.script_pubkey, false);
            }
            Item::Address { script_pubkey, .. } => {
                fixed.insert((*script_pubkey).clone(), false);
            }
            Item::Single { .. } => {}
        }
    }
    Ok(fixed)
}

/// What deriving the items found.
struct Derivation<'a> {
    collector: Collector<'a>,
    /// Per item, whether its derivation stopped at the highest index.
    stopped: Vec<bool>,
    /// The distinct scripts derived, as a source of facts is asked about them.
    distinct: u64,
}

/// Derives every item by the rule the sources of facts follow too, looking each script up as it
/// is derived.
fn derive_items<'a>(
    items: &[Item<'_>],
    input_count: usize,
    facts: &'a dyn ChainFacts,
    options: &ScanOptions,
    deriver: &Deriver,
) -> Result<Derivation<'a>, ScanError> {
    let max_index = options.max_derivation_index.min(MAX_DERIVATION_INDEX);
    let mut collector = Collector {
        facts,
        found: BTreeMap::new(),
        scripts: vec![0; input_count],
        with_unspent: vec![BTreeSet::new(); input_count],
    };
    let ranged: Vec<bool> =
        items.iter().map(|item| matches!(item, Item::Single { single, .. } if single.ranged)).collect();
    let use_of = |script: &ScriptBuf| ScriptUse {
        used: facts.script_used(script),
        holding: !facts.unspent_outputs(script).is_empty(),
    };
    // The distinct scripts, as a source of facts is asked about them: each ranged chain once, known by
    // its first script, and each script of an item that is not ranged which no ranged one derives. So
    // memory grows with the items, not with the gap limit.
    let mut fixed = fixed_scripts(items, deriver)?;
    let mut first_of: Vec<Option<ScriptBuf>> = vec![None; items.len()];
    let reach = derivation_reach(&ranged, options.gap_limit, max_index, &mut |item_index, start, end| {
        let mut uses = Vec::new();
        match &items[item_index] {
            Item::Single { single, input, label, disclosed_by_xpub } => {
                let spendable = matches!(single.form, SingleForm::Miniscript(_));
                for index in start..end {
                    let derived_script = deriver.derive(single, index, label)?;
                    uses.push(use_of(&derived_script.script_pubkey));
                    if single.ranged {
                        if index == 0 {
                            first_of[item_index] = Some(derived_script.script_pubkey.clone());
                        }
                        if let Some(derived_by_a_chain) = fixed.get_mut(&derived_script.script_pubkey) {
                            *derived_by_a_chain = true;
                        }
                    }
                    let derivation_index = if single.ranged { derived_script.index } else { None };
                    let origin = Origin {
                        input: *input,
                        derivation_index,
                        keys: &derived_script.keys,
                        disclosed_by_xpub,
                        spendable,
                    };
                    collector.offer(derived_script.script_pubkey, &origin);
                }
            }
            Item::Address { script_pubkey, input } => {
                uses.push(use_of(script_pubkey));
                let origin = Origin {
                    input: *input,
                    derivation_index: None,
                    keys: &[],
                    disclosed_by_xpub: &[],
                    spendable: false,
                };
                collector.offer((*script_pubkey).clone(), &origin);
            }
        }
        Ok::<_, ScanError>(uses)
    })
    .map_err(|refusal| match refusal {
        ReachError::Callback(scan_error) => scan_error,
        // The callback above answers once per index it is asked, by construction: another count is
        // a defect of the kit, said rather than taken.
        wrong_count @ ReachError::WrongAnswerCount { .. } => {
            ScanError::Input(InputError::new("the wallet's derivation", wrong_count.to_string()))
        }
    })?;
    // The same chain reaches as far, whatever wrote it.
    let mut chains: BTreeMap<ScriptBuf, u64> = BTreeMap::new();
    for (first_script, reached) in first_of.into_iter().zip(&reach.scripts) {
        if let Some(first_script) = first_script {
            chains.insert(first_script, *reached);
        }
    }
    let fixed_not_derived = fixed.values().filter(|derived_by_a_chain| !**derived_by_a_chain).count() as u64;
    let distinct = chains.values().sum::<u64>() + fixed_not_derived;
    Ok(Derivation { collector, stopped: reach.stopped, distinct })
}

/// The distinct scripts of the inputs, when a plan counting them input by input
/// ([`scripts_counted_by_inputs`]) would find another number.
fn distinct_scripts_if_different(items: &[Item<'_>], scripts_per_input: &[u64], distinct: u64) -> Option<u64> {
    let mut forms: Vec<Vec<&SingleForm>> = vec![Vec::new(); scripts_per_input.len()];
    for item in items {
        if let Item::Single { single, input, .. } = item {
            forms[*input].push(&single.form);
        }
    }
    let mut counts: Vec<(u64, Option<Vec<&SingleForm>>)> = Vec::new();
    for (scripts, input_forms) in scripts_per_input.iter().zip(forms) {
        let descriptor_forms = if input_forms.is_empty() { None } else { Some(input_forms) };
        counts.push((*scripts, descriptor_forms));
    }
    let counted_by_inputs = scripts_counted_by_inputs(&counts);
    if distinct == counted_by_inputs {
        None
    } else {
        Some(distinct)
    }
}

/// One declared off-chain disclosure, by its place in [`Declarations`].
#[derive(Clone, Copy)]
enum Declared {
    /// `xpubs[i]`.
    Xpub(usize),
    /// `signed_messages[i]`.
    SignedMessage(usize),
}

/// Per declaration, the outputs it marks.
struct DeclarationCounts {
    by_xpub: Vec<u64>,
    by_signed_message: Vec<u64>,
}

impl DeclarationCounts {
    fn new(declarations: &Declarations) -> Self {
        DeclarationCounts {
            by_xpub: vec![0; declarations.xpubs.len()],
            by_signed_message: vec![0; declarations.signed_messages.len()],
        }
    }

    fn count(&mut self, declared: Declared) {
        let counter = match declared {
            Declared::Xpub(index) => &mut self.by_xpub[index],
            Declared::SignedMessage(index) => &mut self.by_signed_message[index],
        };
        *counter += 1;
    }
}

/// The off-chain disclosure attributes of a script, and the declarations that mark it.
fn out_of_band_attributes(
    script_pubkey: &ScriptBuf,
    found: &Found,
    declarations: &Declarations,
) -> (Vec<AttributeReport>, Vec<Declared>) {
    let mut attributes = Vec::new();
    let mut marking = Vec::new();
    for &declaration in &found.disclosed_by_xpub {
        marking.push(Declared::Xpub(declaration));
        attributes.push(AttributeReport::OutOfBandDisclosure {
            chain_derived: false,
            via: "extended_public_key".to_string(),
            reference: declarations.xpubs[declaration].key.xpub.fingerprint().to_string(),
            advice: Action::Migrate,
        });
    }
    for (message_index, message) in declarations.signed_messages.iter().enumerate() {
        let shows_the_key = found.keys.contains(&message.x) || script_commits_to_key(script_pubkey, &message.x);
        if shows_the_key {
            marking.push(Declared::SignedMessage(message_index));
            attributes.push(AttributeReport::OutOfBandDisclosure {
                chain_derived: false,
                via: "signed_message".to_string(),
                reference: message.address.clone(),
                advice: Action::Migrate,
            });
        }
    }
    (attributes, marking)
}

/// The report of every unspent output found, ordered by outpoint, and per declaration the outputs
/// it marks.
fn output_reports(
    found_scripts: BTreeMap<ScriptBuf, Found>,
    declarations: &Declarations,
    facts: &dyn ChainFacts,
    network: Network,
) -> (Vec<OutputReport>, DeclarationCounts) {
    let mut outputs: Vec<(OutPoint, OutputReport)> = Vec::new();
    let mut declaration_counts = DeclarationCounts::new(declarations);
    for (script_pubkey, found) in found_scripts {
        // Each script is classified once; all its unspent outputs share the level.
        let classification = classify(&script_pubkey, facts);
        let (mut attributes, marking) = out_of_band_attributes(&script_pubkey, &found, declarations);
        if classification.p2mr_pre_activation {
            attributes.insert(0, AttributeReport::P2mrPreActivation { note: P2MR_NOTE.to_string() });
        }
        let address = Address::from_script(&script_pubkey, network).ok().map(|address| address.to_string());
        for utxo in found.utxos {
            for &declared in &marking {
                declaration_counts.count(declared);
            }
            let txid = utxo.outpoint.txid.to_string();
            let evidence =
                classification.evidence.iter().map(|evidence| evidence_report(evidence, &txid, utxo.height)).collect();
            let report = OutputReport {
                outpoint: utxo.outpoint.to_string(),
                height: utxo.height,
                value_sats: utxo.value.to_sat(),
                script_pubkey: script_pubkey.to_hex_string(),
                address: address.clone(),
                script_type: (&classification.script_type).into(),
                level: classification.level,
                action: classification.level.action(),
                evidence,
                attributes: attributes.clone(),
                source: SourceReport { input: found.input as u64, derivation_index: found.derivation_index },
            };
            outputs.push((utxo.outpoint, report));
        }
    }
    // Ordered as the report writes outpoints: by transaction id as displayed, then output index.
    outputs.sort_by_cached_key(|(outpoint, _)| (outpoint.txid.to_string(), outpoint.vout));
    let outputs = outputs.into_iter().map(|(_, report)| report).collect();
    (outputs, declaration_counts)
}

/// The totals of the report: per level, in all, with an off-chain disclosure, and flagged as
/// witness version 2 before BIP 360.
fn summary_of(outputs: &[OutputReport]) -> Summary {
    let mut per_level: BTreeMap<Level, Totals> = Level::ALL.iter().map(|level| (*level, Totals::default())).collect();
    let mut total = Totals::default();
    let mut out_of_band = Totals::default();
    let mut pre_activation = Totals::default();
    for output in outputs {
        add_output(per_level.entry(output.level).or_default(), output.value_sats);
        add_output(&mut total, output.value_sats);
        let has_out_of_band_disclosure =
            output.attributes.iter().any(|attribute| matches!(attribute, AttributeReport::OutOfBandDisclosure { .. }));
        if has_out_of_band_disclosure {
            add_output(&mut out_of_band, output.value_sats);
        }
        let is_pre_activation =
            output.attributes.iter().any(|attribute| matches!(attribute, AttributeReport::P2mrPreActivation { .. }));
        if is_pre_activation {
            add_output(&mut pre_activation, output.value_sats);
        }
    }
    let mut by_level = BTreeMap::new();
    for (level, totals) in per_level {
        let level_totals =
            LevelTotals { outputs: totals.outputs, value_sats: totals.value_sats, action: level.action() };
        by_level.insert(level_key(level), level_totals);
    }
    Summary { by_level, total, out_of_band_disclosure: out_of_band, p2mr_pre_activation: pre_activation }
}

/// The warnings the facts and the totals call for.
fn facts_warnings(meta: &FactsMeta, summary: &Summary, warnings: &mut BTreeSet<String>) {
    if meta.history == History::Partial {
        warnings.insert(
            "history is partial: a hash-committed output with no positive spend count and no matching published key, \
             script or leaf is UNDETERMINED, as BIP 362 requires; only facts checked against every confirmed \
             transaction can establish EXPOSED_ON_SPEND"
                .to_string(),
        );
    }
    if summary.p2mr_pre_activation.outputs > 0 {
        warnings.insert(format!(
            "{} output(s) are witness version 2, 32-byte outputs: before BIP 360 activates, anyone can spend them",
            summary.p2mr_pre_activation.outputs
        ));
    }
    if meta.counts.ignored_keys > 0 {
        warnings.insert(format!(
            "{} published key entr(ies) of the facts are not valid secp256k1 points and were ignored",
            meta.counts.ignored_keys
        ));
    }
    if let Some(provenance) =
        meta.provenance.as_ref().filter(|provenance| provenance.remote && provenance.scripts_asked > 0)
    {
        warnings.insert(format!(
            "the facts come from a server on another machine ({}, {}): it received {} script(s) of this wallet and can \
             link them",
            provenance.server_kind, provenance.server, provenance.scripts_asked
        ));
    }
    let unmatched = (meta.counts.utxos as u64).saturating_sub(summary.total.outputs);
    if unmatched > 0 {
        warnings.insert(format!(
            "{unmatched} unspent output(s) of the facts belong to none of the scanned scripts and are not reported"
        ));
    }
}

/// Per declaration, what it is and how many outputs it marks.
fn declarations_report(declarations: &Declarations, declaration_counts: &DeclarationCounts) -> Vec<DeclarationReport> {
    let mut reports = Vec::new();
    for (disclosed, outputs) in declarations.xpubs.iter().zip(&declaration_counts.by_xpub) {
        reports.push(DeclarationReport {
            via: "extended_public_key".to_string(),
            reference: disclosed.key.xpub.fingerprint().to_string(),
            outputs: *outputs,
        });
    }
    for (message, outputs) in declarations.signed_messages.iter().zip(&declaration_counts.by_signed_message) {
        reports.push(DeclarationReport {
            via: "signed_message".to_string(),
            reference: message.address.clone(),
            outputs: *outputs,
        });
    }
    reports
}

/// What the report says of the facts it was computed from.
fn facts_report(facts_info: &FactsInfo) -> FactsReport {
    let meta = &facts_info.meta;
    let history = match meta.history {
        History::Complete => "complete",
        History::Partial => "partial",
    };
    FactsReport {
        format: meta.format.clone(),
        sha256: facts_info.sha256.clone(),
        tip: TipReport { height: meta.tip.height, hash: meta.tip.hash.to_string() },
        history: history.to_string(),
        bip360_active: meta.bip360_active,
        source: meta.source.clone(),
        counts: FactsCountsReport {
            utxos: meta.counts.utxos as u64,
            scripts: meta.counts.scripts as u64,
            published_keys: meta.counts.published_keys as u64,
            ignored_published_keys: meta.counts.ignored_keys as u64,
            revealed_scripts: meta.counts.revealed_scripts as u64,
            revealed_leaves: meta.counts.revealed_leaves as u64,
            transactions: meta.counts.transactions as u64,
            indexed_commitments: meta.counts.indexed_commitments as u64,
        },
        provenance: meta.provenance.as_ref().map(ProvenanceReport::from),
    }
}

/// Runs a scan.
///
/// # Errors
///
/// [`ScanError`] when the facts are of another network than the options, when the gap limit is
/// zero or above [`MAX_GAP_LIMIT`], or when an input cannot be derived.
pub fn scan(
    inputs: &[ScanInput],
    declarations: &Declarations,
    facts: &dyn ChainFacts,
    facts_info: &FactsInfo,
    options: &ScanOptions,
) -> Result<Report, ScanError> {
    check_options(facts, options)?;
    let deriver = Deriver::default();
    let mut warnings = BTreeSet::new();
    let (items, descriptions) = list_items(inputs, declarations, &deriver, &mut warnings);
    let derivation = derive_items(&items, inputs.len(), facts, options, &deriver)?;
    let max_index = options.max_derivation_index.min(MAX_DERIVATION_INDEX);
    for (item, stopped) in items.iter().zip(&derivation.stopped) {
        if let (Item::Single { label, .. }, true) = (item, stopped) {
            warnings
                .insert(format!("{label}: derivation stopped at index {max_index}; later scripts were not scanned"));
        }
    }
    let collector = derivation.collector;
    let distinct_scripts = distinct_scripts_if_different(&items, &collector.scripts, derivation.distinct);
    let mut input_reports = Vec::new();
    for ((description, scripts), with_unspent) in
        descriptions.into_iter().zip(&collector.scripts).zip(&collector.with_unspent)
    {
        input_reports.push(InputReport {
            kind: description.kind.to_string(),
            label: description.label,
            file_sha256: description.file_sha256,
            descriptor_checksums: description.checksums,
            key_fingerprints: description.fingerprints,
            scripts: *scripts,
            scripts_with_unspent_outputs: with_unspent.len() as u64,
        });
    }
    let (outputs, declaration_counts) = output_reports(collector.found, declarations, facts, options.network);
    let summary = summary_of(&outputs);
    facts_warnings(&facts_info.meta, &summary, &mut warnings);
    let mut report = Report {
        format: REPORT_FORMAT.to_string(),
        tool: ToolInfo { name: TOOL_NAME.to_string(), version: env!("CARGO_PKG_VERSION").to_string() },
        standard: StandardInfo {
            bip362: bmk_core::BIP362_VERSION.to_string(),
            bip362_text_commit: bmk_core::BIP362_TEXT_COMMIT.to_string(),
            bip360: bmk_core::BIP360_VERSION.to_string(),
        },
        notice: NOTICE.to_string(),
        network: network_name(options.network).to_string(),
        facts: facts_report(facts_info),
        inputs: input_reports,
        distinct_scripts,
        declarations: declarations_report(declarations, &declaration_counts),
        summary,
        outputs,
        warnings: warnings.into_iter().collect(),
        digest: String::new(),
    };
    report.digest = report_digest(&report.to_value());
    Ok(report)
}

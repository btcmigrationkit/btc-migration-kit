//! Runners for the BIP 362 test vectors.
//!
//! Two sources are read, both as text the caller supplies:
//!
//! * the vectors written in `bip-0362.md` itself (11 script vectors and 13
//!   history conditions) and the four rows of its Appendix A (level and action
//!   key), copied into this repository under the BIP's licence as
//!   `vectors/bip362-0.8.1-text.json`;
//! * the reference implementation's `test_vectors.json` (schema version 1: 14
//!   script, 20 history, 75 classification and 36 extraction vectors), copied
//!   unchanged under CC0 1.0 as `vectors/reference/test_vectors.json` (its
//!   README gives the commit and the SHA-256). At the commit copied
//!   (`148e96180470a113fe326ba62279c3f39c648874`) the reference
//!   implementation's `bip-0362.md` says "Version: 0.8.0"; its author moved it
//!   to 0.8.1 (commit `735bb6f`) without changing a rule or a vector, as the
//!   0.8.1 changelog reads "no test vector changes" (only one line of its
//!   `extraction_notes` changed). Both implementations apply the spend-count
//!   rule: a positive count of confirmed spends establishes `EXPOSED_AT_REST`
//!   for P2PKH, P2WPKH, P2SH and P2WSH, whether or not the spend published a
//!   key.
//!
//! The runners perform no I/O.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Network, Script, ScriptBuf, Transaction};
use serde_json::Value;

use crate::classify::classify;
use crate::extract::extract;
use crate::facts::{ChainFacts, ChainTip, History, Lookup, Sighting, SpendCount, Utxo};
use crate::index::EvidenceIndex;
use crate::keys::KeyForms;
use crate::leaf::RevealedLeaf;
use crate::level::Level;

/// Facts made of one vector's evidence: the aggregate count and the
/// completeness flag apply to whatever script is classified, as in the
/// reference implementation's `ChainEvidence`.
struct VectorFacts {
    index: EvidenceIndex,
    own_spend_count: Option<u64>,
    complete: bool,
    bip360_active: bool,
}

impl ChainFacts for VectorFacts {
    fn network(&self) -> Network {
        Network::Bitcoin
    }
    fn tip(&self) -> ChainTip {
        self.index.tip()
    }
    fn bip360_active(&self) -> bool {
        self.bip360_active
    }
    fn history_complete(&self, _script_pubkey: &Script) -> bool {
        self.complete
    }
    fn spend_count(&self, _script_pubkey: &Script) -> Option<SpendCount> {
        self.own_spend_count.map(|count| SpendCount { count, first_spend: None })
    }
    fn lookup(&self, query: &Lookup) -> Option<Sighting> {
        self.index.lookup(query)
    }
    fn unspent_outputs(&self, _script_pubkey: &Script) -> Vec<Utxo> {
        Vec::new()
    }
    fn script_used(&self, _script_pubkey: &Script) -> bool {
        false
    }
}

fn empty_index(history: History, bip360_active: bool) -> EvidenceIndex {
    let tip = ChainTip { height: 0, hash: BlockHash::all_zeros() };
    EvidenceIndex::new(Network::Bitcoin, tip, history, bip360_active)
}

/// Outcome of a vector run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VectorRun {
    /// Script vectors run.
    pub script: usize,
    /// History vectors run.
    pub history: usize,
    /// Classification vectors run.
    pub classification: usize,
    /// Extraction vectors run.
    pub extraction: usize,
    /// Additional classification targets checked inside vectors.
    pub targets: usize,
    /// Rows of BIP 362 Appendix A (level and action key) checked.
    pub appendix_a: usize,
    /// Identifiers of the vectors of the BIP document (`script-NN`, `history-NN`) met along the way.
    pub document_ids: BTreeSet<String>,
    /// One line per failed check.
    pub failures: Vec<String>,
}

impl VectorRun {
    /// Total number of vectors run.
    #[must_use]
    pub fn total(&self) -> usize {
        self.script + self.history + self.classification + self.extraction
    }
}

fn field<'a>(object: &'a Value, name: &str, id: &str) -> Result<&'a Value, String> {
    object.get(name).ok_or_else(|| format!("{id}: missing field {name}"))
}

fn str_field<'a>(object: &'a Value, name: &str, id: &str) -> Result<&'a str, String> {
    field(object, name, id)?.as_str().ok_or_else(|| format!("{id}: field {name} is not a string"))
}

fn hex_field(object: &Value, name: &str, id: &str) -> Result<Vec<u8>, String> {
    Vec::<u8>::from_hex(str_field(object, name, id)?).map_err(|_| format!("{id}: field {name} is not hex"))
}

fn level_field(object: &Value, name: &str, id: &str) -> Result<Level, String> {
    Level::from_str(str_field(object, name, id)?).map_err(|_| format!("{id}: field {name} is not a level"))
}

fn array<'a>(object: &'a Value, name: &str, id: &str) -> Result<&'a Vec<Value>, String> {
    field(object, name, id)?.as_array().ok_or_else(|| format!("{id}: field {name} is not an array"))
}

/// The strings of the array `name`, as a set; an entry that is not a string is refused.
fn hex_text_set(object: &Value, name: &str, id: &str) -> Result<BTreeSet<String>, String> {
    let mut texts = BTreeSet::new();
    for entry in array(object, name, id)? {
        let text = entry.as_str().ok_or_else(|| format!("{id}: an entry of {name} is not a string"))?;
        texts.insert(text.to_string());
    }
    Ok(texts)
}

/// One entry of a list of hexadecimal strings; `what` names the entry in the error.
fn hex_entry(entry: &Value, what: &str, id: &str) -> Result<Vec<u8>, String> {
    let text = entry.as_str().ok_or_else(|| format!("{id}: {what} is not a string"))?;
    Vec::<u8>::from_hex(text).map_err(|_| format!("{id}: {what} is not hex"))
}

fn leaf_from(object: &Value, id: &str) -> Result<RevealedLeaf, String> {
    let version = field(object, "version", id)?
        .as_u64()
        .and_then(|number| u8::try_from(number).ok())
        .ok_or_else(|| format!("{id}: leaf version"))?;
    let script = hex_field(object, "script", id)?;
    let mut path = Vec::new();
    for hash in array(object, "path", id)? {
        let step = hash.as_str().and_then(|text| <[u8; 32]>::from_hex(text).ok());
        path.push(step.ok_or_else(|| format!("{id}: Merkle path hash"))?);
    }
    RevealedLeaf::new(version, script, path).map_err(|leaf_error| format!("{id}: {leaf_error}"))
}

fn facts_from_evidence(evidence: &Value, id: &str) -> Result<VectorFacts, String> {
    let complete = field(evidence, "complete", id)?.as_bool().ok_or_else(|| format!("{id}: complete"))?;
    let bip360_active =
        field(evidence, "bip360_active", id)?.as_bool().ok_or_else(|| format!("{id}: bip360_active"))?;
    let own_spend_count_value = field(evidence, "own_spend_count", id)?;
    let own_spend_count = if own_spend_count_value.is_null() {
        None
    } else {
        Some(own_spend_count_value.as_u64().ok_or_else(|| format!("{id}: own_spend_count"))?)
    };
    let history = if complete { History::Complete } else { History::Partial };
    let mut index = empty_index(history, bip360_active);
    for key in array(evidence, "published_keys", id)? {
        // A key that is not a point is ignored, as the reference implementation ignores it.
        index.publish_key(&hex_entry(key, "published key", id)?, KeyForms::SecOrXOnly, None);
    }
    for script in array(evidence, "revealed_scripts", id)? {
        index.reveal_script(&hex_entry(script, "revealed script", id)?, None);
    }
    for leaf in array(evidence, "revealed_leaves", id)? {
        index.reveal_leaf(&leaf_from(leaf, id)?, None);
    }
    Ok(VectorFacts { index, own_spend_count, complete, bip360_active })
}

fn check_level(run: &mut VectorRun, id: &str, script: &[u8], facts: &VectorFacts, expected: Level) {
    let got = classify(Script::from_bytes(script), facts).level;
    if got != expected {
        run.failures.push(format!("{id}: script {} expected {expected}, got {got}", script.to_lower_hex_string()));
    }
}

fn run_targets(run: &mut VectorRun, id: &str, vector: &Value, facts: &VectorFacts) -> Result<(), String> {
    if let Some(targets) = vector.get("classifications") {
        let targets = targets.as_array().ok_or_else(|| format!("{id}: classifications"))?;
        for target in targets {
            let script = hex_field(target, "script_pubkey", id)?;
            let expected = level_field(target, "expected", id)?;
            check_level(run, &format!("{id} target"), &script, facts, expected);
            if let Some(bip) = target.get("bip").and_then(Value::as_str) {
                run.document_ids.insert(bip.to_string());
            }
            run.targets += 1;
        }
    }
    Ok(())
}

fn run_evidence_vector(run: &mut VectorRun, vector: &Value) -> Result<(), String> {
    let id = str_field(vector, "id", "vector")?.to_string();
    let script = hex_field(vector, "script_pubkey", &id)?;
    let expected = level_field(vector, "expected", &id)?;
    let facts = facts_from_evidence(field(vector, "evidence", &id)?, &id)?;
    check_level(run, &id, &script, &facts, expected);
    if let Some(flag) = vector.get("expected_p2mr_pre_activation") {
        let flag = flag.as_bool().ok_or_else(|| format!("{id}: expected_p2mr_pre_activation"))?;
        let got = classify(Script::from_bytes(&script), &facts).p2mr_pre_activation;
        if got != flag {
            run.failures.push(format!("{id}: pre-activation flag expected {flag}, got {got}"));
        }
    }
    if let Some(bip) = vector.get("bip").and_then(Value::as_str) {
        run.document_ids.insert(bip.to_string());
    }
    run_targets(run, &id, vector, &facts)
}

fn run_extraction_vector(run: &mut VectorRun, vector: &Value) -> Result<(), String> {
    let id = str_field(vector, "id", "extraction vector")?.to_string();
    let tx_bytes = hex_field(vector, "tx", &id)?;
    let tx: Transaction =
        deserialize(&tx_bytes).map_err(|decode_error| format!("{id}: transaction: {decode_error}"))?;
    // One script per input, hexadecimal, or null for a coinbase input.
    let mut prevouts = Vec::new();
    for prevout in array(vector, "prevout_scripts", &id)? {
        if prevout.is_null() {
            prevouts.push(None);
            continue;
        }
        let bytes = prevout.as_str().and_then(|hex| Vec::<u8>::from_hex(hex).ok());
        let bytes = bytes.ok_or_else(|| format!("{id}: prevout_scripts"))?;
        prevouts.push(Some(ScriptBuf::from_bytes(bytes)));
    }
    let refs: Vec<Option<&Script>> = prevouts.iter().map(Option::as_deref).collect();
    let bip360_active = field(vector, "bip360_active", &id)?.as_bool().ok_or_else(|| format!("{id}: bip360_active"))?;
    let extracted = match extract(&tx, &refs) {
        Ok(extracted) => extracted,
        Err(extract_error) => {
            run.failures.push(format!("{id}: extraction failed: {extract_error}"));
            return Ok(());
        }
    };
    let expected = field(vector, "expected_evidence", &id)?;
    let expected_keys = hex_text_set(expected, "published_keys", &id)?;
    let got_keys: BTreeSet<String> =
        extracted.all_published_keys().iter().map(DisplayHex::to_lower_hex_string).collect();
    if got_keys != expected_keys {
        run.failures.push(format!("{id}: published keys differ: expected {expected_keys:?}, got {got_keys:?}"));
    }
    let expected_scripts = hex_text_set(expected, "revealed_scripts", &id)?;
    let got_scripts: BTreeSet<String> =
        extracted.revealed_scripts.iter().map(DisplayHex::to_lower_hex_string).collect();
    if got_scripts != expected_scripts {
        run.failures.push(format!("{id}: revealed scripts differ"));
    }
    let mut expected_leaves = Vec::new();
    for leaf in array(expected, "revealed_leaves", &id)? {
        expected_leaves.push(leaf_from(leaf, &id)?);
    }
    if extracted.revealed_leaves != expected_leaves {
        run.failures.push(format!("{id}: revealed leaves differ"));
    }
    // Absent, the classification targets of an extraction vector are read with partial history.
    let complete = match vector.get("classification_complete") {
        None => false,
        Some(flag) => flag.as_bool().ok_or_else(|| format!("{id}: classification_complete"))?,
    };
    let mut index = empty_index(if complete { History::Complete } else { History::Partial }, bip360_active);
    index.add_extracted(&extracted, None);
    let facts = VectorFacts { index, own_spend_count: None, complete, bip360_active };
    run_targets(run, &id, vector, &facts)
}

/// Runs the reference implementation's `test_vectors.json` (schema version 1).
///
/// # Errors
///
/// A message naming the vector when the file is not JSON, not of schema version 1, or holds an
/// entry of the wrong shape. A level that differs is not an error: it is listed in
/// [`VectorRun::failures`].
pub fn run_reference_vectors(json: &str) -> Result<VectorRun, String> {
    let root: Value = serde_json::from_str(json).map_err(|parse_error| format!("not JSON: {parse_error}"))?;
    if root.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err("expected schema_version 1".to_string());
    }
    let mut run = VectorRun::default();
    for vector in array(&root, "script_vectors", "root")? {
        run_evidence_vector(&mut run, vector)?;
        run.script += 1;
    }
    for vector in array(&root, "history_vectors", "root")? {
        run_evidence_vector(&mut run, vector)?;
        run.history += 1;
    }
    for vector in array(&root, "classification_vectors", "root")? {
        run_evidence_vector(&mut run, vector)?;
        run.classification += 1;
    }
    for vector in array(&root, "extraction_vectors", "root")? {
        run_extraction_vector(&mut run, vector)?;
        run.extraction += 1;
    }
    if let Some(actions) = root.get("appendix_a_actions").and_then(Value::as_object) {
        for (level, action) in actions {
            let action =
                action.as_str().ok_or_else(|| format!("appendix_a_actions: the action of {level} is not a string"))?;
            check_appendix_row(&mut run, level, action);
        }
        if actions.len() != Level::ALL.len() {
            run.failures.push(format!("appendix_a_actions has {} rows, not {}", actions.len(), Level::ALL.len()));
        }
    } else {
        run.failures.push("appendix_a_actions missing".to_string());
    }
    Ok(run)
}

/// Checks one row of BIP 362 Appendix A against [`Level::action`].
fn check_appendix_row(run: &mut VectorRun, level: &str, action: &str) {
    let matches_the_bip = Level::from_str(level).is_ok_and(|named| named.action().as_str() == action);
    if !matches_the_bip {
        run.failures.push(format!("appendix A: the action key for {level} differs"));
    }
    run.appendix_a += 1;
}

/// A history condition of the BIP document's table, which carries no data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HistoryCondition {
    /// `history-NN`.
    pub id: String,
    /// The condition, as written in the BIP.
    pub condition: String,
    /// The required level.
    pub expected: Level,
}

/// Runs the script vectors and the Appendix A rows of the BIP document (copied
/// in `vectors/bip362-0.8.1-text.json`) and returns its history conditions,
/// which the caller realizes as scenarios. Each script vector is classified
/// with no derived disclosure and complete history, as the BIP states. The
/// file must name the BIP 362 version this crate implements.
///
/// # Errors
///
/// A message naming the entry when the file is not JSON or holds an entry of the wrong shape.
pub fn run_text_vectors(json: &str) -> Result<(VectorRun, Vec<HistoryCondition>), String> {
    let root: Value = serde_json::from_str(json).map_err(|parse_error| format!("not JSON: {parse_error}"))?;
    let mut run = VectorRun::default();
    let version = str_field(&root, "bip362_version", "root")?;
    if version != crate::BIP362_VERSION {
        run.failures
            .push(format!("the vectors are of BIP 362 {version}, this crate implements {}", crate::BIP362_VERSION));
    }
    let rows = array(&root, "appendix_a", "root")?;
    for row in rows {
        check_appendix_row(&mut run, str_field(row, "level", "appendix_a")?, str_field(row, "action", "appendix_a")?);
    }
    let named: BTreeSet<&str> = rows.iter().filter_map(|row| row.get("level").and_then(Value::as_str)).collect();
    let misses_a_level = Level::ALL.iter().any(|level| !named.contains(level.as_str()));
    if rows.len() != Level::ALL.len() || misses_a_level {
        run.failures.push("appendix_a does not give exactly one row per level".to_string());
    }
    for vector in array(&root, "script_vectors", "root")? {
        let id = str_field(vector, "id", "script vector")?.to_string();
        let script = hex_field(vector, "script_pubkey", &id)?;
        let expected = level_field(vector, "expected", &id)?;
        let facts = VectorFacts {
            index: empty_index(History::Complete, false),
            own_spend_count: Some(0),
            complete: true,
            bip360_active: false,
        };
        check_level(&mut run, &id, &script, &facts, expected);
        run.document_ids.insert(id);
        run.script += 1;
    }
    let mut conditions = Vec::new();
    for vector in array(&root, "history_vectors", "root")? {
        let id = str_field(vector, "id", "history vector")?.to_string();
        conditions.push(HistoryCondition {
            condition: str_field(vector, "condition", &id)?.to_string(),
            expected: level_field(vector, "expected", &id)?,
            id,
        });
    }
    Ok((run, conditions))
}

//! One output script classified, for the site's /bip-362/ page: the export `classify_script` of the
//! page module (wasm/build.mjs, wasm/pkg-page/, feature `page`). The same core rules as
//! [`crate::api::classify_address`], read from the `scriptPubKey` itself, so that an output that has
//! no address (pay-to-public-key, bare multisig) is classified too, with what set its level. This
//! module adds no rule. The module of wasm/pkg/, the npm package's, is built without it.

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{Address, ScriptBuf};
use bmk_core::{Evidence, TxRef};
use bmk_inputs::secrets::{contains_private_key, contains_recovery_phrase, is_hex_key, Secret, HEX_KEY_REFUSAL};
use wasm_bindgen::prelude::*;

use crate::api::{facts_for, network};

/// The largest script read, in bytes: the consensus limit of a script.
pub const MAX_SCRIPT_BYTES: usize = 10_000;

/// The refusal of a text that is not a script.
pub const NOT_A_SCRIPT: &str = "input refused: not a scriptPubKey in hexadecimal";

/// The script a text writes, secrets refused first by their form; white space is read as nothing.
fn script_of(text: &str) -> Result<ScriptBuf, String> {
    let refused = |reason: &str| format!("input refused: {reason}");
    if contains_private_key(text) {
        return Err(refused(Secret::PrivateKey.refusal()));
    }
    if contains_recovery_phrase(text) {
        return Err(refused(Secret::RecoveryPhrase.refusal()));
    }
    let compact: String = text.chars().filter(|character| !character.is_whitespace()).collect();
    if is_hex_key(&compact) {
        return Err(refused(HEX_KEY_REFUSAL));
    }
    if compact.is_empty() || compact.len() > 2 * MAX_SCRIPT_BYTES {
        return Err(NOT_A_SCRIPT.to_string());
    }
    Vec::<u8>::from_hex(&compact).map(ScriptBuf::from_bytes).map_err(|_| NOT_A_SCRIPT.to_string())
}

/// What set a level, as one JSON object named by its `kind`.
fn evidence_json(evidence: &Evidence) -> serde_json::Value {
    let height = |at: &Option<TxRef>| at.map(|transaction| transaction.height);
    match evidence {
        Evidence::StructuralPublicKey { valid_keys } => {
            serde_json::json!({ "kind": "structural", "valid_keys": valid_keys })
        }
        Evidence::NoValidPublicKey => serde_json::json!({ "kind": "no_valid_key" }),
        Evidence::UnrecognizedScript => serde_json::json!({ "kind": "unrecognized" }),
        Evidence::OwnSpendCount { count, first_spend } => {
            serde_json::json!({ "kind": "spend_count", "count": count, "height": height(first_spend) })
        }
        Evidence::Derived { via, sighting } => {
            serde_json::json!({ "kind": "derived", "via": via.as_str(), "height": height(&sighting.at) })
        }
        Evidence::DerivedConditionNotMet { tip_height } => {
            serde_json::json!({ "kind": "not_met", "height": tip_height })
        }
        Evidence::PartialHistory { spend_count } => {
            serde_json::json!({ "kind": "partial", "spend_count": spend_count })
        }
    }
}

/// Classifies the output whose `scriptPubKey` is `script_pubkey` (hexadecimal) under the facts, and
/// returns JSON: the level, its action key, the script type, the P2MR pre-activation flag, the
/// script in lowercase, its address on the network (null for a script that has none) and what set
/// the level. A refusal is a fixed text that never repeats the input.
pub fn classify_script(facts_json: &str, script_pubkey: &str, network_name_in: &str) -> Result<String, String> {
    let scan_network = network(network_name_in)?;
    let script = script_of(script_pubkey)?;
    let parsed = facts_for(facts_json, scan_network)?;
    let classification = bmk_core::classify(&script, &parsed.index);
    // A script with no address form (pay-to-public-key, bare multisig) has none: null, not a refusal.
    let address = Address::from_script(&script, scan_network).ok().map(|address| address.to_string());
    let evidence: Vec<serde_json::Value> = classification.evidence.iter().map(evidence_json).collect();
    Ok(serde_json::json!({
      "level": classification.level.as_str(),
      "action": classification.action().as_str(),
      "script_type": classification.script_type.name(),
      "p2mr_pre_activation": classification.p2mr_pre_activation,
      "script_pubkey": script.as_bytes().to_lower_hex_string(),
      "address": address,
      "evidence": evidence,
    })
    .to_string())
}

/// [`classify_script`].
#[wasm_bindgen(js_name = classify_script)]
pub fn classify_script_export(facts_json: &str, script_pubkey: &str, network_name: &str) -> Result<String, JsError> {
    classify_script(facts_json, script_pubkey, network_name).map_err(|refusal| JsError::new(&refusal))
}

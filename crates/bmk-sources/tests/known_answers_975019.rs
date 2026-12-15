//! The known answers at block 975,019 (`vectors/known-answers-975019/`), replayed offline: real
//! outputs of the main network whose level at that block was established apart from the kit, from
//! the facts two public Esplora servers gave for them as the chain stood at that block. The kit's classifier must
//! give every one of them its known level from the facts of either server, and the level its history
//! would give when the history is taken as complete.
//!
//! Nothing here opens a connection: `refetch.mjs`, beside the files, reads them again from the chain.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::{OutPoint, ScriptBuf};
use bmk_core::facts_json::parse_facts;
use bmk_core::{classify, recognize, ChainFacts};
use serde_json::Value;

const SERVERS: [&str; 2] = ["mempool.space", "blockstream.info"];
const HEIGHT: u64 = 975_019;
const BLOCK_HASH: &str = "0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6";

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/known-answers-975019")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn json(name: &str) -> Value {
    serde_json::from_str(&read(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn facts_of(server: &str) -> String {
    read(&format!("facts-975019-{server}.json"))
}

/// The facts document `text`, changed by `edit`.
fn edited(text: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut v: Value = serde_json::from_str(text).expect("facts");
    edit(&mut v);
    serde_json::to_string(&v).expect("facts")
}

/// One known output.
#[derive(Clone, Debug)]
struct Known {
    outpoint: String,
    script: String,
    script_pubkey: ScriptBuf,
    kind: String,
    value: u64,
    height: u32,
    level: String,
    if_complete: Option<String>,
    census: Option<String>,
}

fn known() -> Vec<Known> {
    let k = json("known-answers.json");
    let scripts: BTreeMap<String, String> = k["scripts"]
        .as_array()
        .expect("scripts")
        .iter()
        .map(|s| (s["id"].as_str().expect("id").to_string(), s["script_pubkey"].as_str().expect("script").to_string()))
        .collect();
    k["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .map(|e| {
            let script = e["script"].as_str().expect("script").to_string();
            let text = |f: &str| e[f].as_str().map(str::to_string);
            Known {
                outpoint: text("outpoint").expect("outpoint"),
                script_pubkey: ScriptBuf::from_hex(&scripts[&script]).expect("hex"),
                script,
                kind: text("type").expect("type"),
                value: e["value_sats"].as_u64().expect("value"),
                height: u32::try_from(e["height"].as_u64().expect("height")).expect("height"),
                level: text("level").expect("level"),
                if_complete: text("level_if_history_complete"),
                census: text("census"),
            }
        })
        .collect()
}

/// What the kit says of each known output from the facts `text`: its type and level, or why it is
/// not an unspent output of the facts.
fn replay(text: &str, known: &[Known]) -> Result<BTreeMap<String, (String, String)>, String> {
    let parsed = parse_facts(text).map_err(|e| e.to_string())?;
    let facts = &parsed.index;
    let mut out = BTreeMap::new();
    for k in known {
        let outpoint = OutPoint::from_str(&k.outpoint).expect("outpoint");
        let utxo = facts
            .unspent_outputs(&k.script_pubkey)
            .into_iter()
            .find(|u| u.outpoint == outpoint)
            .ok_or_else(|| format!("{}: not an unspent output of the facts", k.outpoint))?;
        if utxo.value.to_sat() != k.value || utxo.height != k.height {
            return Err(format!("{}: another value or height in the facts", k.outpoint));
        }
        let c = classify(&k.script_pubkey, facts);
        out.insert(k.outpoint.clone(), (c.script_type.name().to_string(), c.level.as_str().to_string()));
    }
    Ok(out)
}

/// The known outputs whose answer `got` does not give, each said.
fn mismatches(known: &[Known], got: &BTreeMap<String, (String, String)>, complete: bool) -> Vec<String> {
    known
        .iter()
        .filter_map(|k| {
            let want = if complete { k.if_complete.clone()? } else { k.level.clone() };
            let (kind, level) = got.get(&k.outpoint)?;
            (kind != &k.kind || level != &want)
                .then(|| format!("{} ({}): {kind} {level}, known {} {want}", k.outpoint, k.script, k.kind))
        })
        .collect()
}

#[test]
fn passing_every_known_output_gets_its_level_from_the_facts_of_either_server() {
    let known = known();
    for server in SERVERS {
        let got = replay(&facts_of(server), &known).unwrap_or_else(|e| panic!("{server}: {e}"));
        assert_eq!(got.len(), known.len(), "{server}");
        let wrong = mismatches(&known, &got, false);
        assert!(wrong.is_empty(), "{server}: {wrong:#?}");
    }
}

#[test]
fn passing_the_facts_are_those_of_block_975019_and_hold_every_known_output_and_no_other() {
    let known = known();
    for server in SERVERS {
        let f: Value = serde_json::from_str(&facts_of(server)).expect("facts");
        assert_eq!(f["tip"]["height"].as_u64(), Some(HEIGHT), "{server}");
        assert_eq!(f["tip"]["hash"].as_str(), Some(BLOCK_HASH), "{server}");
        assert_eq!(f["history"].as_str(), Some("partial"), "{server}");
        assert_eq!(f["provenance"]["server"].as_str(), Some(format!("https://{server}/api").as_str()), "{server}");
        let utxos: BTreeSet<&str> =
            f["utxos"].as_array().expect("utxos").iter().map(|u| u["outpoint"].as_str().expect("outpoint")).collect();
        let listed: BTreeSet<&str> = known.iter().map(|k| k.outpoint.as_str()).collect();
        assert_eq!(utxos, listed, "{server}");
        for t in f["transactions"].as_array().expect("transactions") {
            assert!(t["height"].as_u64().expect("height") <= HEIGHT, "{server}");
        }
    }
}

#[test]
fn inverse_with_the_history_taken_as_complete_the_outputs_without_evidence_are_exposed_on_spend() {
    let known = known();
    let established = known.iter().filter(|k| k.if_complete.is_some()).count();
    let on_spend = known.iter().filter(|k| k.if_complete.as_deref() == Some("EXPOSED_ON_SPEND")).count();
    assert!(on_spend >= 5 && established >= known.len() - 15, "{on_spend} of {established}");
    for server in SERVERS {
        let complete = edited(&facts_of(server), |v| v["history"] = Value::from("complete"));
        let got = replay(&complete, &known).unwrap_or_else(|e| panic!("{server}: {e}"));
        let wrong = mismatches(&known, &got, true);
        assert!(wrong.is_empty(), "{server}: {wrong:#?}");
    }
}

#[test]
fn neutral_the_two_servers_differ_only_in_where_the_facts_were_read() {
    let known = known();
    let [a, b] = SERVERS.map(|s| {
        let v: Value = serde_json::from_str(&facts_of(s)).expect("facts");
        (v["utxos"].clone(), v["transactions"].clone(), replay(&facts_of(s), &known).expect("replay"))
    });
    assert_eq!(a, b);
}

#[test]
fn neutral_the_source_and_the_provenance_change_no_level() {
    let known = known();
    let text = facts_of(SERVERS[0]);
    let bare = edited(&text, |v| {
        let o = v.as_object_mut().expect("object");
        o.remove("source");
        o.remove("provenance");
    });
    assert_eq!(replay(&bare, &known).expect("bare"), replay(&text, &known).expect("facts"));
}

#[test]
fn breaking_facts_read_one_block_lower_are_refused_not_judged() {
    let known = known();
    for server in SERVERS {
        let lower = edited(&facts_of(server), |v| v["tip"]["height"] = Value::from(HEIGHT - 1));
        let e = replay(&lower, &known).expect_err("an output of block 975,019 above the tip");
        assert!(e.contains("above the tip height 975018"), "{server}: {e}");
    }
}

#[test]
fn breaking_facts_without_a_script_s_own_spends_lose_its_level_and_the_comparison_says_so() {
    let known = known();
    let reused = known.iter().find(|k| k.script == "p2wpkh-reused-a").expect("p2wpkh-reused-a");
    let spk = reused.script_pubkey.to_hex_string();
    let cut = edited(&facts_of(SERVERS[0]), |v| {
        let txs = v["transactions"].as_array_mut().expect("transactions");
        txs.retain(|t| !t["prevout_scripts"].as_array().expect("prevouts").iter().any(|p| p.as_str() == Some(&spk)));
    });
    let got = replay(&cut, &known).expect("still facts");
    assert_eq!(got[&reused.outpoint].1, "UNDETERMINED");
    let wrong = mismatches(&known, &got, false);
    assert!(!wrong.is_empty() && wrong.iter().all(|w| w.contains("p2wpkh-reused-a")), "{wrong:#?}");
}

#[test]
fn breaking_a_known_answer_changed_is_caught() {
    let mut known = known();
    let got = replay(&facts_of(SERVERS[0]), &known).expect("replay");
    known[0].level = "NOT_EXPOSED".to_string();
    assert_eq!(mismatches(&known, &got, false).len(), 1);
}

#[test]
fn derived_the_set_covers_every_output_type_and_every_level_the_chain_can_show() {
    let known = known();
    assert!((60..=120).contains(&known.len()), "{} outputs", known.len());
    let kinds: BTreeSet<&str> = known.iter().map(|k| k.kind.as_str()).collect();
    let want = ["nonstandard", "p2ms", "p2pk", "p2pkh", "p2sh", "p2tr", "p2wpkh", "p2wsh", "witness_unknown"];
    assert_eq!(kinds, want.into_iter().collect());
    let levels: BTreeSet<&str> = known.iter().map(|k| k.level.as_str()).collect();
    assert_eq!(levels, ["EXPOSED_AT_REST", "UNDETERMINED"].into_iter().collect());
    let complete: BTreeSet<&str> = known.iter().filter_map(|k| k.if_complete.as_deref()).collect();
    assert_eq!(complete, ["EXPOSED_AT_REST", "EXPOSED_ON_SPEND", "UNDETERMINED"].into_iter().collect());
    // NOT_EXPOSED is reserved for output types no implementation knows yet: the chain holds none.
    assert!(!read("known-answers.json").contains("NOT_EXPOSED"));
    for k in &known {
        assert_eq!(recognize(k.script_pubkey.as_bytes()).name(), k.kind, "{}", k.outpoint);
    }
}

#[test]
fn derived_the_census_bucket_follows_the_level_but_for_the_hybrid_key_the_census_check_refuses() {
    let mut odd = BTreeSet::new();
    for k in known() {
        let expected = match (k.level.as_str(), k.if_complete.as_deref()) {
            ("EXPOSED_AT_REST", _) => Some("visible"),
            (_, Some("EXPOSED_ON_SPEND")) => Some("spend"),
            (_, Some("UNDETERMINED")) => Some("unknown"),
            _ => None,
        };
        if k.census.as_deref() != expected {
            odd.insert((k.script, k.census));
        }
    }
    assert_eq!(odd, [("p2pk-hybrid-valid".to_string(), Some("unknown".to_string()))].into_iter().collect());
}

#[test]
fn derived_the_files_are_those_sha256sums_names_and_the_readme_states_the_counts() {
    let sums = read("SHA256SUMS");
    let mut named = 0;
    for line in sums.lines() {
        let (digest, name) = line.split_once("  ").expect("a SHA256SUMS line");
        let bytes = std::fs::read(dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(sha256::Hash::hash(&bytes).to_string(), digest, "{name}");
        named += 1;
    }
    let files: BTreeSet<String> = std::fs::read_dir(dir())
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
        .filter(|n| n != "SHA256SUMS")
        .collect();
    assert_eq!(named, files.len(), "{files:?}");
    let k = json("known-answers.json");
    let (outputs, scripts) =
        (k["entries"].as_array().expect("entries").len(), k["scripts"].as_array().expect("s").len());
    let readme = read("README.md").split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        readme.contains(&format!("{outputs} outputs of {scripts} scripts")),
        "README.md: {outputs} outputs of {scripts} scripts"
    );
}

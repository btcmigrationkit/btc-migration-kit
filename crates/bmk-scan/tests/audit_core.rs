//! External audit of 16/12/2026, part CORE (`bmk-scan`): one module per finding, each with the test
//! that showed it and the five families around its fix, then the sound points the audit proved.

use bitcoin::{Network, ScriptBuf};
use bmk_core::facts_json::parse_facts;
use bmk_inputs::addresses::AddressEntry;
use bmk_scan::canonical::{canonical_json, report_digest};
use bmk_scan::pdf::report_pdf;
use bmk_scan::report::Report;
use bmk_scan::{derivation_reach, scan, Declarations, DerivationReach, FactsInfo, ScanInput, ScanOptions, ScriptUse};
use serde_json::{json, Value};

/// The most scripts one call of the derivation callback may be asked for (`bmk-scan`'s
/// `DERIVATION_BATCH`).
const DERIVATION_BATCH: u32 = 1_000;

/// Runs the derivation rule on a made-up chain where item `k` uses the indexes `used_indexes[k]`;
/// returns what it reached and every range asked, in order.
fn walk(used_indexes: &[Vec<u32>], ranged: &[bool], gap: u32, max: u32) -> (DerivationReach, Vec<(usize, u32, u32)>) {
    let mut asked = Vec::new();
    let reach = derivation_reach(ranged, gap, max, &mut |item, start, end| {
        asked.push((item, start, end));
        let script_uses =
            (start..end).map(|index| ScriptUse { used: used_indexes[item].contains(&index), holding: false }).collect();
        Ok::<_, ()>(script_uses)
    })
    .expect("no error");
    (reach, asked)
}

/// The largest number of scripts one call was asked for.
fn largest_ask(asked: &[(usize, u32, u32)]) -> u32 {
    asked.iter().map(|(_, start, end)| end - start).max().unwrap_or(0)
}

/// BMK-CORE-01: the rule asked a whole range in one call, however long: a receive chain used far
/// out made the change chain be derived (and its scripts held in memory, and sent to a server in
/// one batch by the sources of facts) all at once.
mod derivation_batches {
    use super::*;

    /// Receive chain used at every index below `last`, with a gap limit of 1: the change chain must
    /// then reach `last` too.
    fn far_used_receive_chain(last: u32) -> Vec<Vec<u32>> {
        vec![(0..last).collect(), Vec::new()]
    }

    #[test]
    fn breaking_no_call_is_asked_for_more_than_one_batch_of_scripts() {
        let (_, asked) = walk(&far_used_receive_chain(20_000), &[true, true], 1, u32::MAX);
        assert!(largest_ask(&asked) <= DERIVATION_BATCH, "one call asked {} scripts", largest_ask(&asked));
    }

    #[test]
    fn passing_the_reach_is_the_same_as_in_one_call() {
        let (reach, _) = walk(&far_used_receive_chain(20_000), &[true, true], 1, u32::MAX);
        // Receive: last used 19 999, gap 1, so 20 001; change: the floor 19 999 + 1 = 20 000.
        assert_eq!(reach.scripts, vec![20_001, 20_000]);
        assert_eq!(reach.stopped, vec![false, false]);
    }

    #[test]
    fn neutral_a_small_wallet_is_asked_exactly_as_before() {
        let used = vec![vec![0, 3], vec![]];
        let (reach, asked) = walk(&used, &[true, true], 20, u32::MAX);
        assert_eq!(asked, vec![(0, 0, 20), (0, 20, 24), (1, 0, 20)]);
        assert_eq!(reach.scripts, vec![24, 20]);
    }

    #[test]
    fn inverse_the_highest_index_still_stops_a_batched_chain_and_says_so() {
        let (reach, asked) = walk(&far_used_receive_chain(5_000), &[true, true], 1, 2_999);
        // Receive stops at the highest index; change is raised to the floor 3 000, which fits.
        assert_eq!(reach.scripts, vec![3_000, 3_000]);
        assert_eq!(reach.stopped, vec![true, false]);
        assert!(asked.iter().all(|(_, _, end)| *end <= 3_000), "{asked:?}");
        assert!(largest_ask(&asked) <= DERIVATION_BATCH);
    }

    #[test]
    fn derived_the_ranges_asked_of_each_item_follow_each_other_from_zero_to_its_reach() {
        let used = vec![(0..4_321).step_by(3).collect(), vec![2_500], vec![]];
        let (reach, asked) = walk(&used, &[true, true, false], 7, u32::MAX);
        for (item, reached) in reach.scripts.iter().enumerate() {
            let mut next = 0u64;
            for (_, start, end) in asked.iter().filter(|(asked_item, _, _)| *asked_item == item) {
                assert_eq!(u64::from(*start), next, "item {item}: {asked:?}");
                assert!(end > start);
                next = u64::from(*end);
            }
            assert_eq!(next, *reached, "item {item}");
        }
        assert!(largest_ask(&asked) <= DERIVATION_BATCH);
    }
}

/// A minimal report value with a valid digest.
fn digested(mut report: Value) -> Value {
    report["digest"] = json!(report_digest(&report));
    report
}

fn minimal_report() -> Value {
    digested(json!({
        "format": "exposure-report/1",
        "tool": { "name": "btc-migration-kit", "version": "0.1.5" },
        "outputs": [{ "outpoint": format!("{}:0", "11".repeat(32)), "value_sats": 1000, "level": "EXPOSED_AT_REST" }],
        "warnings": []
    }))
}

/// BMK-CORE-02: the PDF module said that a report edited by hand is refused, so that the PDF never
/// states facts the scan did not write; the digest is a plain SHA-256 that anyone recomputes.
mod pdf_digest_claim {
    use super::*;

    const PDF_SOURCE: &str = include_str!("../src/pdf.rs");

    fn module_doc(source: &str) -> String {
        let lines: Vec<&str> = source
            .lines()
            .take_while(|line| line.starts_with("//!"))
            .map(|line| line.trim_start_matches("//!").trim())
            .collect();
        lines.join(" ")
    }

    #[test]
    fn breaking_the_module_doc_does_not_promise_that_an_edited_report_is_refused() {
        let documented = module_doc(PDF_SOURCE);
        assert!(!documented.contains("a report edited by hand is refused"), "{documented}");
        assert!(documented.contains("not a signature"), "{documented}");
    }

    #[test]
    fn passing_an_untouched_report_becomes_a_pdf() {
        assert!(report_pdf(&minimal_report()).is_ok());
    }

    #[test]
    fn neutral_an_edit_that_leaves_the_digest_stale_is_still_refused() {
        let mut report = minimal_report();
        report["outputs"][0]["level"] = json!("EXPOSED_ON_SPEND");
        assert!(report_pdf(&report).is_err());
    }

    #[test]
    fn inverse_an_edit_whose_digest_is_computed_again_is_accepted_as_the_doc_now_says() {
        let mut report = minimal_report();
        report["outputs"][0]["level"] = json!("EXPOSED_ON_SPEND");
        let report = digested(report);
        let pdf = String::from_utf8(report_pdf(&report).expect("a consistent report")).expect("ASCII");
        assert!(pdf.contains("EXPOSED_ON_SPEND"));
    }

    #[test]
    fn derived_the_refusal_message_names_a_mismatch_not_a_forgery() {
        let mut report = minimal_report();
        report["warnings"] = json!(["added"]);
        let error = report_pdf(&report).expect_err("stale digest").to_string();
        assert!(error.contains("digest"), "{error}");
        assert!(!error.contains("forged"), "{error}");
    }
}

/// BMK-CORE-05: the canonical form was said to match RFC 8785 for every value a report holds; RFC
/// 8785 writes numbers as ECMAScript does, which rounds integers above 2^53.
mod canonical_claim {
    use super::*;

    const CANONICAL_SOURCE: &str = include_str!("../src/canonical.rs");

    #[test]
    fn breaking_the_doc_states_the_integer_bound_of_the_rfc_8785_match() {
        let documented: String = CANONICAL_SOURCE
            .lines()
            .take_while(|line| line.starts_with("//!"))
            .map(|line| line.trim_start_matches("//!").trim())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(documented.contains("2^53"), "{documented}");
    }

    #[test]
    fn passing_an_integer_up_to_2_pow_53_is_written_as_rfc_8785_writes_it() {
        assert_eq!(canonical_json(&json!(9_007_199_254_740_992u64)), "9007199254740992");
        assert_eq!(canonical_json(&json!(2_100_000_000_000_000u64)), "2100000000000000");
    }

    #[test]
    fn neutral_an_integer_above_2_pow_53_is_written_in_full_not_rounded() {
        // RFC 8785 (ECMAScript) would write 9007199254740992; the kit keeps every digit.
        assert_eq!(canonical_json(&json!(9_007_199_254_740_993u64)), "9007199254740993");
    }

    #[test]
    fn inverse_keys_are_sorted_and_strings_escaped_as_rfc_8785_does() {
        let value = json!({ "b": "\u{1f}\"\\/\u{7f}é", "a": [true, null, 0] });
        assert_eq!(canonical_json(&value), "{\"a\":[true,null,0],\"b\":\"\\u001f\\\"\\\\/\u{7f}é\"}");
    }

    #[test]
    fn derived_strings_are_escaped_exactly_as_serde_json_escapes_them() {
        let mut texts: Vec<String> = (0u8..=0x7f).map(|byte| char::from(byte).to_string()).collect();
        texts.extend(["é", "\u{2028}", "\u{ffff}", "\u{1f600}", "mixed \"quoted\" \\ text\n"].map(str::to_string));
        for text in texts {
            let expected = serde_json::to_string(&text).expect("a string serializes");
            assert_eq!(canonical_json(&json!(text)), expected, "{text:?}");
        }
    }

    #[test]
    fn derived_the_digest_ignores_layout_and_its_own_member() {
        let report = minimal_report();
        let mut reordered: serde_json::Map<String, Value> = serde_json::Map::new();
        let object = report.as_object().expect("object");
        for key in object.keys().rev() {
            reordered.insert(key.clone(), object[key].clone());
        }
        let mut reordered = Value::Object(reordered);
        reordered["digest"] = json!("sha256:00");
        assert_eq!(report_digest(&reordered), report["digest"].as_str().expect("digest"));
    }
}

/// BMK-CORE-17: the derivation rule took a callback's answer as one per index without checking it,
/// so a shorter answer counted the missing scripts as unused. It is now refused by an error the
/// caller handles ([`ReachError::WrongAnswerCount`]), never a panic.
mod derivation_contract {
    use super::*;
    use bmk_scan::ReachError;

    /// Runs the rule on one ranged item whose callback answers `answer(start, end)` scripts.
    fn reach_with_answers(answer: fn(u32, u32) -> usize) -> Result<DerivationReach, ReachError<String>> {
        derivation_reach(&[true], 20, u32::MAX, &mut |_, start, end| {
            Ok::<_, String>(vec![ScriptUse::default(); answer(start, end)])
        })
    }

    #[test]
    fn breaking_a_callback_that_answers_fewer_scripts_than_asked_is_named() {
        let outcome = reach_with_answers(|_, _| 1);
        let expected = ReachError::WrongAnswerCount { item: 0, start: 0, end: 20, answered: 1 };
        assert_eq!(outcome, Err(expected.clone()));
        assert_eq!(
            expected.to_string(),
            "the derivation callback answered 1 script(s) for the 20 index(es) 0..20 of item 0"
        );
    }

    #[test]
    fn passing_a_callback_that_answers_once_per_index_reaches_its_gap() {
        let reach = reach_with_answers(|start, end| usize::try_from(end - start).expect("a u32 fits a usize"))
            .expect("no error");
        assert_eq!(reach.scripts, vec![20]);
        assert_eq!(reach.stopped, vec![false]);
    }

    #[test]
    fn neutral_an_item_that_is_not_ranged_is_asked_one_index_and_answers_one() {
        let mut asked = Vec::new();
        let reach = derivation_reach(&[false], 20, u32::MAX, &mut |item, start, end| {
            asked.push((item, start, end));
            Ok::<_, ()>(vec![ScriptUse { used: true, holding: true }])
        })
        .expect("no error");
        assert_eq!(asked, vec![(0, 0, 1)]);
        assert_eq!(reach.scripts, vec![1]);
    }

    #[test]
    fn inverse_a_callback_that_answers_more_scripts_than_asked_is_named_too() {
        let outcome = reach_with_answers(|start, end| usize::try_from(end - start).expect("a u32 fits a usize") + 1);
        assert_eq!(outcome, Err(ReachError::WrongAnswerCount { item: 0, start: 0, end: 20, answered: 21 }));
    }

    #[test]
    fn derived_the_error_of_the_callback_comes_back_unchanged() {
        let outcome = derivation_reach(&[true, false], 20, u32::MAX, &mut |_, _, _| {
            Err::<Vec<ScriptUse>, _>("the server is down".to_string())
        });
        assert_eq!(outcome, Err(ReachError::Callback("the server is down".to_string())));
        let shown = outcome.expect_err("an error").to_string();
        assert_eq!(shown, "the server is down");
    }
}

/// A scan of one script, given as an address list, over facts whose unspent outputs are `utxos`.
fn scan_one_script(script: &ScriptBuf, utxos: &Value, provenance: Option<Value>) -> Report {
    let mut facts = json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 1000, "hash": "07".repeat(32) },
        "history": "complete",
        "bip360_active": false,
        "utxos": utxos.clone()
    });
    if let Some(provenance) = provenance {
        facts["provenance"] = provenance;
    }
    let parsed = parse_facts(&facts.to_string()).expect("valid facts");
    let entries = vec![AddressEntry { line: 1, address: String::new(), script_pubkey: script.clone() }];
    let inputs = [ScanInput::Addresses { entries, file_sha256: "00".repeat(32) }];
    let info = FactsInfo::new(parsed.meta.clone(), "00".repeat(32));
    let options = ScanOptions::new(Network::Bitcoin, 20);
    scan(&inputs, &Declarations::default(), &parsed.index, &info, &options).expect("a scan")
}

/// A P2WPKH script (its key hash need not be a key's).
fn p2wpkh_script() -> ScriptBuf {
    ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0x5a; 20]].concat())
}

fn utxo_at(outpoint: &str, script: &ScriptBuf, value_sats: u64) -> Value {
    json!({ "outpoint": outpoint, "script_pubkey": script.to_hex_string(), "value_sats": value_sats, "height": 900 })
}

/// BMK-CORE-09: the outputs were sorted by parsing their `txid:vout` text again, with silent
/// defaults; they are now sorted on the outpoint itself.
mod output_order {
    use super::*;

    fn outpoints(report: &Report) -> Vec<String> {
        report.outputs.iter().map(|output| output.outpoint.clone()).collect()
    }

    #[test]
    fn neutral_outputs_keep_the_order_txid_then_index_when_sorted_on_the_outpoint() {
        let script = p2wpkh_script();
        let same_txid = "aa".repeat(32);
        let utxos = json!([
            utxo_at(&format!("{same_txid}:2"), &script, 1_000),
            utxo_at(&format!("{same_txid}:10"), &script, 2_000),
            utxo_at(&format!("{same_txid}:1"), &script, 3_000),
            utxo_at(&format!("{}:7", "33".repeat(32)), &script, 4_000),
        ]);
        let report = scan_one_script(&script, &utxos, None);
        let expected = [
            format!("{}:7", "33".repeat(32)),
            format!("{same_txid}:1"),
            format!("{same_txid}:2"),
            format!("{same_txid}:10"),
        ];
        assert_eq!(outpoints(&report), expected);
    }

    #[test]
    fn passing_the_totals_per_level_add_up_the_outputs() {
        let script = p2wpkh_script();
        let utxos = json!([utxo_at(&format!("{}:0", "aa".repeat(32)), &script, 1_000)]);
        let report = scan_one_script(&script, &utxos, None);
        let exposed_on_spend = &report.summary.by_level["EXPOSED_ON_SPEND"];
        assert_eq!((exposed_on_spend.outputs, exposed_on_spend.value_sats), (1, 1_000));
        assert_eq!((report.summary.total.outputs, report.summary.total.value_sats), (1, 1_000));
    }

    #[test]
    fn breaking_an_output_of_another_script_is_not_reported() {
        let script = p2wpkh_script();
        let other = ScriptBuf::from_bytes([vec![0x00, 0x14], vec![0x6b; 20]].concat());
        let utxos = json!([utxo_at(&format!("{}:0", "aa".repeat(32)), &other, 1_000)]);
        let report = scan_one_script(&script, &utxos, None);
        assert!(report.outputs.is_empty());
        assert!(report.warnings.iter().any(|warning| warning.contains("belong to none of the scanned scripts")));
    }

    #[test]
    fn inverse_the_order_of_the_facts_does_not_change_the_report() {
        let script = p2wpkh_script();
        let first = utxo_at(&format!("{}:1", "aa".repeat(32)), &script, 1_000);
        let second = utxo_at(&format!("{}:0", "bb".repeat(32)), &script, 2_000);
        let forward = scan_one_script(&script, &json!([first.clone(), second.clone()]), None);
        let backward = scan_one_script(&script, &json!([second, first]), None);
        assert_eq!(forward.outputs, backward.outputs);
    }

    #[test]
    fn derived_every_level_has_its_totals_even_when_none_of_its_outputs_is_found() {
        let script = p2wpkh_script();
        let report = scan_one_script(&script, &json!([]), None);
        let levels: Vec<&str> = report.summary.by_level.keys().map(String::as_str).collect();
        let mut expected: Vec<&str> = bmk_core::Level::ALL.iter().map(|level| level.as_str()).collect();
        expected.sort_unstable();
        assert_eq!(levels, expected);
        assert!(report.summary.by_level.values().all(|totals| totals.outputs == 0));
    }
}

/// BMK-CORE-16 and BMK-CORE-06: the provenance was copied member by member in the scan, and the
/// doc of its mode named three of the four modes.
mod provenance_report {
    use super::*;

    const REPORT_SOURCE: &str = include_str!("../src/report.rs");

    fn provenance_member() -> Value {
        json!({
            "mode": "tables", "server_kind": "exposure-index", "server": "/data/index", "software": null,
            "remote": false, "scripts_asked": 12, "neighbour_scripts_asked": 2, "merkle_proofs_checked": 0,
            "unconfirmed_ignored": 0
        })
    }

    #[test]
    fn derived_the_report_provenance_is_the_facts_provenance() {
        let script = p2wpkh_script();
        let report = scan_one_script(&script, &json!([]), Some(provenance_member()));
        let written = serde_json::to_value(&report.facts.provenance).expect("serializes");
        assert_eq!(written, provenance_member());
    }

    #[test]
    fn passing_a_report_without_provenance_writes_none() {
        let report = scan_one_script(&p2wpkh_script(), &json!([]), None);
        assert_eq!(report.facts.provenance, None);
    }

    #[test]
    fn breaking_the_provenance_mode_doc_names_every_mode_the_parser_accepts() {
        let (before_member, _) = REPORT_SOURCE.split_once("pub mode: String").expect("ProvenanceReport::mode");
        let doc_line = before_member.trim_end().lines().last().expect("a doc line");
        for mode in bmk_core::facts_json::PROVENANCE_MODES {
            assert!(doc_line.contains(&format!("`{mode}`")), "ProvenanceReport::mode misses {mode}: {doc_line}");
        }
    }

    #[test]
    fn neutral_no_stray_doc_line_is_left_above_the_provenance_report() {
        assert!(!REPORT_SOURCE.contains("/// One scan input.\n/// The facts' `provenance` member"));
    }

    #[test]
    fn inverse_a_remote_provenance_still_warns_that_the_server_saw_the_scripts() {
        let mut provenance = provenance_member();
        provenance["remote"] = json!(true);
        let report = scan_one_script(&p2wpkh_script(), &json!([]), Some(provenance));
        assert!(
            report.warnings.iter().any(|warning| warning.contains("received 12 script(s)")),
            "{:?}",
            report.warnings
        );
    }
}

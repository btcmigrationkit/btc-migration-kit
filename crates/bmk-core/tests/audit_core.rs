//! External audit of 16/12/2026, part CORE (`bmk-core`): one module per finding, each with the test
//! that showed it and the five families around its fix, then the sound points the audit proved.

mod common;

use bitcoin::hex::DisplayHex;
use bmk_core::facts_json::{parse_facts, FactsError, PROVENANCE_MODES};
use bmk_core::keys::KeyForms;
use bmk_core::vectors::run_reference_vectors;
use bmk_core::Level;
use common::*;
use serde_json::{json, Value};

const TIP_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000007";
const REFERENCE_VECTORS: &str = include_str!("../../../vectors/reference/test_vectors.json");

fn txid_hex(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// A small valid facts document with one unspent output and one transaction waiting in the mempool
/// that spends it.
fn facts_with_a_waiting_spend() -> Value {
    json!({
        "format": "chain-facts/1",
        "network": "bitcoin",
        "tip": { "height": 1000, "hash": TIP_HASH },
        "history": "complete",
        "bip360_active": false,
        "utxos": [{
            "outpoint": format!("{}:0", txid_hex(1)),
            "script_pubkey": p2pkh(&key02(G_X)).to_hex_string(),
            "value_sats": 5000,
            "height": 900
        }],
        "published_keys": [{ "key": h(G3_X).to_lower_hex_string(), "txid": txid_hex(4), "height": 10 }],
        "mempool_spends": [{ "outpoint": format!("{}:0", txid_hex(1)), "txid": txid_hex(9) }]
    })
}

fn refused(document: &Value) -> FactsError {
    match parse_facts(&document.to_string()) {
        Ok(_) => panic!("accepted: {document}"),
        Err(error) => error,
    }
}

/// BMK-CORE-03: the shape that locates a problem after a failed strict parse took the optional
/// `fee_sats` and `vsize` of `mempool_spends[]` for required integers, so a `null` there, which the
/// strict parse accepts, was named as the problem instead of the real one.
mod located_errors {
    use super::*;

    #[test]
    fn breaking_a_null_fee_and_size_do_not_hide_the_real_problem_further_on() {
        let mut document = facts_with_a_waiting_spend();
        document["mempool_spends"][0]["fee_sats"] = Value::Null;
        document["mempool_spends"][0]["vsize"] = Value::Null;
        document["published_keys"][0]["key"] = json!(5);
        let error = refused(&document);
        assert_eq!(error.at, "published_keys[0].key", "{error}");
        assert_eq!(error.message, "expected a string");
    }

    #[test]
    fn passing_a_null_fee_and_size_read_as_absent() {
        let mut document = facts_with_a_waiting_spend();
        document["mempool_spends"][0]["fee_sats"] = Value::Null;
        document["mempool_spends"][0]["vsize"] = Value::Null;
        let parsed = parse_facts(&document.to_string()).expect("null optional members are absent");
        assert_eq!(parsed.meta.counts.mempool_spends, 1);
    }

    #[test]
    fn neutral_a_fee_of_the_wrong_type_is_still_named_at_its_place() {
        let mut document = facts_with_a_waiting_spend();
        document["mempool_spends"][0]["fee_sats"] = json!("a lot");
        document["mempool_spends"][0]["vsize"] = json!(200);
        let error = refused(&document);
        assert_eq!(error.at, "mempool_spends[0].fee_sats", "{error}");
        assert_eq!(error.message, "expected a non-negative integer");
    }

    #[test]
    fn inverse_a_fee_without_its_size_is_refused_by_the_checks_after_the_parse() {
        let mut document = facts_with_a_waiting_spend();
        document["mempool_spends"][0]["fee_sats"] = json!(300);
        document["mempool_spends"][0]["vsize"] = Value::Null;
        let error = refused(&document);
        assert_eq!(error.at, "mempool_spends[0].vsize", "{error}");
        assert_eq!(error.message, "required with fee_sats");
    }

    #[test]
    fn derived_every_optional_member_given_null_leaves_the_real_problem_named() {
        // Every member the strict parse reads as an `Option`: null there is "absent", never the
        // problem the error names.
        type MakeNull = fn(&mut Value);
        let optional_members: [(&str, MakeNull); 8] = [
            ("source", |d| d["source"] = Value::Null),
            ("provenance", |d| d["provenance"] = Value::Null),
            ("mempool_spends[0].fee_sats", |d| d["mempool_spends"][0]["fee_sats"] = Value::Null),
            ("mempool_spends[0].vsize", |d| d["mempool_spends"][0]["vsize"] = Value::Null),
            ("scripts[0].tx_count", |d| {
                d["scripts"] = json!([{ "script_pubkey": "00", "tx_count": null }]);
            }),
            ("scripts[0].spend_count", |d| {
                d["scripts"] = json!([{ "script_pubkey": "00", "spend_count": null }]);
            }),
            ("scripts[0].first_spend", |d| {
                d["scripts"] = json!([{ "script_pubkey": "00", "first_spend": null }]);
            }),
            ("revealed_scripts[0].txid", |d| {
                d["revealed_scripts"] = json!([{ "script": "51", "txid": null, "height": null }]);
            }),
        ];
        for (member, make_null) in optional_members {
            let mut document = facts_with_a_waiting_spend();
            make_null(&mut document);
            parse_facts(&document.to_string()).unwrap_or_else(|error| panic!("{member} = null refused: {error}"));
            document["utxos"][0]["value_sats"] = json!("five");
            let error = refused(&document);
            assert_eq!(error.at, "utxos[0].value_sats", "{member} = null: {error}");
        }
    }
}

/// BMK-CORE-04: the reference vector runner read a published key or a revealed script that is not
/// a string as the empty string, so an empty script was recorded as revealed and a malformed
/// vectors file still ran.
mod vector_runner {
    use super::*;

    fn with_first_classification_vector(change: impl Fn(&mut Value)) -> String {
        let mut root: Value = serde_json::from_str(REFERENCE_VECTORS).expect("embedded reference vectors");
        change(&mut root["classification_vectors"][0]["evidence"]);
        root.to_string()
    }

    #[test]
    fn breaking_a_published_key_or_revealed_script_that_is_not_a_string_is_refused() {
        let key_as_number = with_first_classification_vector(|evidence| evidence["published_keys"] = json!([7]));
        let error = run_reference_vectors(&key_as_number).expect_err("a number is not a key");
        assert!(error.contains("published key"), "{error}");
        let script_as_null = with_first_classification_vector(|evidence| evidence["revealed_scripts"] = json!([null]));
        let error = run_reference_vectors(&script_as_null).expect_err("null is not a script");
        assert!(error.contains("revealed script"), "{error}");
    }

    #[test]
    fn passing_the_embedded_reference_vectors_run_clean() {
        let run = run_reference_vectors(REFERENCE_VECTORS).expect("reference vectors");
        assert!(run.failures.is_empty(), "{:#?}", run.failures);
        assert_eq!((run.script, run.history, run.classification, run.extraction), (14, 20, 75, 36));
    }

    #[test]
    fn neutral_a_key_string_that_is_not_a_point_is_still_ignored_as_the_reference_does() {
        let off_curve = with_first_classification_vector(|evidence| {
            evidence["published_keys"] = json!([format!("02{}", "ff".repeat(32))]);
        });
        run_reference_vectors(&off_curve).expect("an invalid point is evidence the reference ignores");
    }

    #[test]
    fn inverse_an_empty_script_given_as_text_is_still_a_revealed_script() {
        // The empty string is a valid hex script: revealed, it opens the P2SH output of HASH160("").
        let empty_script_p2sh = p2sh(&[]).to_hex_string();
        let mut root: Value = serde_json::from_str(REFERENCE_VECTORS).expect("embedded reference vectors");
        let vector = &mut root["classification_vectors"][0];
        vector["script_pubkey"] = json!(empty_script_p2sh);
        vector["expected"] = json!("EXPOSED_AT_REST");
        vector["evidence"]["revealed_scripts"] = json!([""]);
        vector["evidence"]["own_spend_count"] = Value::Null;
        vector.as_object_mut().expect("vector").remove("classifications");
        let run = run_reference_vectors(&root.to_string()).expect("runs");
        assert!(run.failures.is_empty(), "{:#?}", run.failures);
    }

    #[test]
    fn derived_a_malformed_entry_anywhere_in_a_vector_is_named_by_its_vector() {
        let first_id = {
            let root: Value = serde_json::from_str(REFERENCE_VECTORS).expect("embedded reference vectors");
            root["classification_vectors"][0]["id"].as_str().expect("id").to_string()
        };
        let key_as_object = with_first_classification_vector(|evidence| evidence["published_keys"] = json!([{}]));
        let error = run_reference_vectors(&key_as_object).expect_err("an object is not a key");
        assert!(error.starts_with(&format!("{first_id}:")), "{error}");
    }
}

/// BMK-CORE-06: comments that no longer said what the code does.
mod documentation {
    use super::*;

    const FACTS_JSON_SOURCE: &str = include_str!("../src/facts_json.rs");
    const VECTORS_SOURCE: &str = include_str!("../src/vectors.rs");
    const VECTORS_TEST_SOURCE: &str = include_str!("vectors.rs");

    /// The module documentation of `source` (its `//!` lines), as one line of text.
    fn module_doc(source: &str) -> String {
        let lines: Vec<&str> = source
            .lines()
            .take_while(|line| line.starts_with("//!"))
            .map(|line| line.trim_start_matches("//!").trim())
            .collect();
        lines.join(" ")
    }

    /// The doc comment lines just above the line that holds `item`.
    fn doc_above(source: &str, item: &str) -> String {
        let lines: Vec<&str> = source.lines().collect();
        let item_line = lines.iter().position(|line| line.contains(item)).unwrap_or_else(|| panic!("{item}"));
        let mut doc = Vec::new();
        for line in lines[..item_line].iter().rev() {
            let trimmed = line.trim_start();
            if !trimmed.starts_with("///") {
                break;
            }
            doc.push(trimmed);
        }
        doc.reverse();
        doc.join("\n")
    }

    #[test]
    fn breaking_the_provenance_mode_doc_names_every_mode_the_parser_accepts() {
        let doc = doc_above(FACTS_JSON_SOURCE, "pub mode: String,");
        for mode in PROVENANCE_MODES {
            assert!(doc.contains(&format!("`{mode}`")), "the doc of Provenance::mode misses {mode}: {doc}");
        }
    }

    #[test]
    fn passing_the_vector_runner_doc_says_the_reference_vectors_are_in_the_repository() {
        let documented = module_doc(VECTORS_SOURCE);
        assert!(documented.contains("vectors/reference/test_vectors.json"), "{documented}");
        assert!(!documented.contains("not copied here"), "{documented}");
    }

    #[test]
    fn neutral_the_vector_tests_doc_no_longer_says_the_reference_test_is_ignored() {
        let documented = module_doc(VECTORS_TEST_SOURCE);
        assert!(!documented.contains("is not copied into this repository"), "{documented}");
        assert!(documented.contains("vectors/reference/test_vectors.json"), "{documented}");
    }

    #[test]
    fn inverse_an_error_may_name_a_number_of_the_document_and_the_module_doc_says_so() {
        let mut document = facts_with_a_waiting_spend();
        document["utxos"][0]["height"] = json!(1001);
        let error = refused(&document);
        assert!(error.message.contains("1001"), "{error}");
        let documented = module_doc(FACTS_JSON_SOURCE);
        assert!(!documented.contains("never repeat a value of the document"), "{documented}");
        assert!(documented.contains("never repeat a text of the document"), "{documented}");
    }

    #[test]
    fn derived_the_text_errors_still_repeat_no_text_of_the_document() {
        const PHRASE: &str = "abandon ability able about above absent";
        let mut document = facts_with_a_waiting_spend();
        document["mempool_spends"][0]["txid"] = json!(PHRASE);
        let error = refused(&document);
        assert!(!error.to_string().contains("abandon"), "{error}");
    }
}

/// BMK-CORE-08: the facts parser was one function of 421 lines; split into one function per step,
/// it must still refuse a document with several problems at the same one, in the same order.
mod parser_order {
    use super::*;

    type Fix = fn(&mut Value);

    /// A document with one problem in each member, in the order the parser reads them.
    fn document_with_a_problem_everywhere() -> Value {
        let mut document = facts_with_a_waiting_spend();
        document["utxos"][0]["height"] = json!(1001);
        document["mempool_spends"][0]["txid"] = json!("not a transaction id");
        document["mempool_pays"] = json!([{ "script_pubkey": "0g", "txid": txid_hex(9) }]);
        document["scripts"] = json!([{ "script_pubkey": "00" }, { "script_pubkey": "00" }]);
        document["published_keys"][0]["key"] = json!("00");
        document["revealed_scripts"] = json!([{ "script": "5" }]);
        document["revealed_leaves"] = json!([{ "leaf_version": 0xc0, "script": "51", "path": ["00"] }]);
        document["transactions"] = json!([{ "txid": txid_hex(3), "height": 1, "hex": "00", "prevout_scripts": [] }]);
        document["indexed_commitments"] = json!([{
            "lookup": "key_hash", "hash": "11".repeat(32), "table": "pubkey_hash_index.bin", "index_height": 500
        }]);
        document["provenance"] = json!({
            "mode": "light", "server_kind": "electrum", "server": "127.0.0.1:50001", "remote": false,
            "scripts_asked": 1, "neighbour_scripts_asked": 2, "merkle_proofs_checked": 0, "unconfirmed_ignored": 0
        });
        document
    }

    /// Each problem, where the parser names it, and how to mend it, in the order of the parser.
    fn problems_in_parser_order() -> [(&'static str, Fix); 10] {
        [
            ("utxos[0].height", |document| document["utxos"][0]["height"] = json!(900)),
            ("mempool_spends[0].txid", |document| document["mempool_spends"][0]["txid"] = json!(txid_hex(9))),
            ("mempool_pays[0].script_pubkey", |document| document["mempool_pays"][0]["script_pubkey"] = json!("00")),
            ("scripts[1].script_pubkey", |document| document["scripts"] = json!([{ "script_pubkey": "00" }])),
            ("published_keys[0].key", |document| {
                document["published_keys"][0]["key"] = json!(h(G3_X).to_lower_hex_string());
            }),
            ("revealed_scripts[0].script", |document| document["revealed_scripts"][0]["script"] = json!("51")),
            ("revealed_leaves[0].path[0]", |document| document["revealed_leaves"][0]["path"] = json!([])),
            ("transactions[0].hex", |document| document["transactions"] = json!([])),
            ("indexed_commitments[0].hash", |document| {
                document["indexed_commitments"][0]["hash"] = json!("11".repeat(20));
            }),
            ("provenance.neighbour_scripts_asked", |document| {
                document["provenance"]["neighbour_scripts_asked"] = json!(0);
            }),
        ]
    }

    #[test]
    fn derived_the_refactored_parser_refuses_at_the_same_place() {
        let mut document = document_with_a_problem_everywhere();
        for (expected_at, mend) in problems_in_parser_order() {
            let error = refused(&document);
            assert_eq!(error.at, expected_at, "{error}");
            mend(&mut document);
        }
        parse_facts(&document.to_string()).expect("every problem mended");
    }

    #[test]
    fn passing_a_document_with_every_member_is_read_whole() {
        let mut document = document_with_a_problem_everywhere();
        for (_, mend) in problems_in_parser_order() {
            mend(&mut document);
        }
        let parsed = parse_facts(&document.to_string()).expect("a valid document");
        let counts = parsed.meta.counts;
        assert_eq!((counts.utxos, counts.mempool_spends, counts.mempool_pays, counts.scripts), (1, 1, 1, 1));
        assert_eq!((counts.published_keys, counts.revealed_scripts, counts.revealed_leaves), (1, 1, 1));
        assert_eq!((counts.transactions, counts.indexed_commitments), (0, 1));
    }

    #[test]
    fn breaking_the_last_problem_alone_is_still_found() {
        let mut document = document_with_a_problem_everywhere();
        let problems = problems_in_parser_order();
        let (last_at, _) = problems[problems.len() - 1];
        for (_, mend) in &problems[..problems.len() - 1] {
            mend(&mut document);
        }
        let error = refused(&document);
        assert_eq!(error.at, last_at, "{error}");
        assert_eq!(error.message, "above scripts_asked");
    }

    #[test]
    fn neutral_the_messages_of_each_step_are_unchanged() {
        let mut document = document_with_a_problem_everywhere();
        let expected_messages = [
            "height 1001 is above the tip height 1000",
            "a transaction id is 64 hexadecimal characters",
            "not an even-length hexadecimal string",
            "listed twice",
            "a public key is 32, 33 or 65 bytes",
            "not an even-length hexadecimal string",
            "must be 32 bytes",
        ];
        for ((_, mend), expected_message) in problems_in_parser_order().into_iter().zip(expected_messages) {
            let error = refused(&document);
            assert_eq!(error.message, expected_message, "{error}");
            mend(&mut document);
        }
    }

    #[test]
    fn inverse_mending_in_the_reverse_order_still_names_the_first_problem_each_time() {
        let mut document = document_with_a_problem_everywhere();
        let problems = problems_in_parser_order();
        for (_, mend) in problems.iter().rev().take(problems.len() - 1) {
            mend(&mut document);
            let error = refused(&document);
            assert_eq!(error.at, problems[0].0, "{error}");
        }
    }
}

/// BMK-CORE-10 and BMK-CORE-16: the kind of an indexed commitment was matched twice (its width,
/// then its constructor behind an `expect`) and its names written three times.
mod indexed_hashes {
    use super::*;

    /// Each kind of commitment, a table that holds it, and the width of its hash.
    const KINDS: [(&str, &str, usize); 5] = [
        ("key_hash", "pubkey_hash_index.bin", 20),
        ("wrapped_key_hash", "pubkey_hash_index.bin", 20),
        ("script_hash", "script_hash_index_20.bin", 20),
        ("wrapped_script_hash", "script_hash_index_20.bin", 20),
        ("script_sha256", "script_hash_index_32.bin", 32),
    ];

    fn with_record(lookup: &str, hash_bytes: usize, table: &Value) -> Value {
        let mut document = facts_with_a_waiting_spend();
        document["indexed_commitments"] = json!([{
            "lookup": lookup, "hash": "11".repeat(hash_bytes), "table": table, "index_height": 500
        }]);
        document
    }

    #[test]
    fn breaking_an_indexed_hash_of_the_wrong_width_is_refused_at_its_hash() {
        let error = refused(&with_record("script_sha256", 20, &json!("script_hash_index_32.bin")));
        assert_eq!(error.at, "indexed_commitments[0].hash", "{error}");
        assert_eq!(error.message, "a script_sha256 is 32 bytes");
        let error = refused(&with_record("key_hash", 32, &json!("pubkey_hash_index.bin")));
        assert_eq!(error.at, "indexed_commitments[0].hash", "{error}");
        assert_eq!(error.message, "a key_hash is 20 bytes");
    }

    #[test]
    fn passing_every_kind_of_commitment_is_read_with_its_width() {
        for (lookup, table, width) in KINDS {
            let document = with_record(lookup, width, &json!(table));
            let parsed = parse_facts(&document.to_string()).unwrap_or_else(|error| panic!("{lookup}: {error}"));
            assert_eq!(parsed.meta.counts.indexed_commitments, 1, "{lookup}");
        }
    }

    #[test]
    fn neutral_an_unknown_kind_is_named_with_the_same_list_as_before() {
        let error = refused(&with_record("pubkey", 20, &json!("pubkey_hash_index.bin")));
        assert_eq!(error.at, "indexed_commitments[0].lookup", "{error}");
        assert_eq!(
            error.message,
            "expected one of: key_hash, wrapped_key_hash, script_hash, wrapped_script_hash, script_sha256"
        );
    }

    #[test]
    fn inverse_a_kind_in_a_table_that_does_not_hold_it_is_refused_at_the_table() {
        let error = refused(&with_record("key_hash", 20, &json!("script_hash_index_32.bin")));
        assert_eq!(error.at, "indexed_commitments[0].table", "{error}");
        assert_eq!(error.message, "script_hash_index_32.bin does not hold a key_hash");
    }

    #[test]
    fn derived_a_table_of_the_wrong_type_is_located_with_the_table_names_of_the_index() {
        let error = refused(&with_record("key_hash", 20, &json!(5)));
        assert_eq!(error.at, "indexed_commitments[0].table", "{error}");
        let names: Vec<&str> = bmk_core::facts::IndexTable::ALL.iter().map(|table| table.file_name()).collect();
        assert_eq!(error.message, format!("expected one of: {}", names.join(", ")));
        let error = refused(&with_record("key_hash", 20, &json!(null)));
        assert_eq!(error.at, "indexed_commitments[0].table", "{error}");
    }
}

/// BMK-CORE-16: the provenance was copied member by member from the parser's structure; it is now
/// read as written into the public structure.
mod provenance_read {
    use super::*;

    fn provenance_member() -> Value {
        json!({
            "mode": "utxo-set", "server_kind": "bitcoind", "server": "127.0.0.1:8332", "software": "Satoshi:29.0.0",
            "remote": true, "scripts_asked": 40, "neighbour_scripts_asked": 4, "merkle_proofs_checked": 3,
            "unconfirmed_ignored": 1
        })
    }

    fn with_provenance(provenance: Value) -> Value {
        let mut document = facts_with_a_waiting_spend();
        document["provenance"] = provenance;
        document
    }

    #[test]
    fn passing_a_provenance_is_read_as_written() {
        let parsed = parse_facts(&with_provenance(provenance_member()).to_string()).expect("valid");
        let provenance = parsed.meta.provenance.expect("a provenance");
        assert_eq!((provenance.mode.as_str(), provenance.server_kind.as_str()), ("utxo-set", "bitcoind"));
        assert_eq!(provenance.server, "127.0.0.1:8332");
        assert_eq!(provenance.software.as_deref(), Some("Satoshi:29.0.0"));
        assert!(provenance.remote);
        assert_eq!(provenance.scripts_asked, 40);
        assert_eq!(provenance.neighbour_scripts_asked, 4);
        assert_eq!(provenance.merkle_proofs_checked, 3);
        assert_eq!(provenance.unconfirmed_ignored, 1);
    }

    #[test]
    fn breaking_an_unknown_provenance_member_is_named() {
        let mut provenance = provenance_member();
        provenance["port"] = json!(8332);
        let error = refused(&with_provenance(provenance));
        assert_eq!(error.at, "provenance.port", "{error}");
        assert_eq!(error.message, "unknown member");
    }

    #[test]
    fn neutral_the_software_may_be_left_out() {
        let mut provenance = provenance_member();
        provenance.as_object_mut().expect("object").remove("software");
        let parsed = parse_facts(&with_provenance(provenance).to_string()).expect("valid");
        assert_eq!(parsed.meta.provenance.expect("a provenance").software, None);
    }

    #[test]
    fn inverse_a_null_software_reads_as_absent_and_a_missing_count_is_named() {
        let mut provenance = provenance_member();
        provenance["software"] = Value::Null;
        let parsed = parse_facts(&with_provenance(provenance.clone()).to_string()).expect("valid");
        assert_eq!(parsed.meta.provenance.expect("a provenance").software, None);
        provenance.as_object_mut().expect("object").remove("scripts_asked");
        let error = refused(&with_provenance(provenance));
        assert_eq!(error.at, "provenance.scripts_asked", "{error}");
        assert_eq!(error.message, "missing");
    }

    #[test]
    fn derived_the_checks_after_the_parse_still_run() {
        let mut provenance = provenance_member();
        provenance["server"] = json!("s".repeat(bmk_core::facts_json::MAX_PROVENANCE_TEXT + 1));
        let error = refused(&with_provenance(provenance));
        assert_eq!(error.at, "provenance.server", "{error}");
        let mut provenance = provenance_member();
        provenance["mode"] = json!("rumour");
        let error = refused(&with_provenance(provenance));
        assert_eq!(error.at, "provenance.mode", "{error}");
        assert_eq!(error.message, format!("expected one of: {}", PROVENANCE_MODES.join(", ")));
    }
}

/// BMK-CORE-16: the names of the script types were written twice (`ScriptType::name`, read by the
/// WebAssembly build, and the serde names of `ScriptTypeName`, read by the report).
mod script_type_names {
    use super::*;
    use bmk_core::script::{recognize, ScriptType, ScriptTypeName};

    /// One script of each type.
    fn one_script_of_each_type() -> Vec<Vec<u8>> {
        let key = key02(G_X);
        vec![
            p2pk(&key).to_bytes(),
            multisig(1, &[&key]),
            p2pkh(&key).to_bytes(),
            p2sh(&[0x51]).to_bytes(),
            p2wpkh(&key).to_bytes(),
            p2wsh(&[0x51]).to_bytes(),
            p2tr(&x32(G_X)).to_bytes(),
            p2mr(&[0x22; 32]).to_bytes(),
            [&[0x53, 0x02][..], &[0xab, 0xcd]].concat(),
            vec![0x6a, 0x01, 0x00],
        ]
    }

    fn serde_name(name: ScriptTypeName) -> String {
        serde_json::to_value(name).expect("a name serializes").as_str().expect("a string").to_string()
    }

    #[test]
    fn derived_the_script_type_names_of_the_wasm_and_of_the_report_are_one() {
        let script_types: Vec<ScriptType> = one_script_of_each_type().iter().map(|script| recognize(script)).collect();
        let names: Vec<ScriptTypeName> = script_types.iter().map(ScriptTypeName::from).collect();
        assert_eq!(names, ScriptTypeName::ALL.to_vec(), "one script of each type, in declaration order");
        for script_type in &script_types {
            assert_eq!(script_type.name(), serde_name(ScriptTypeName::from(script_type)), "{script_type:?}");
        }
    }

    #[test]
    fn passing_a_name_serializes_as_reports_write_it() {
        assert_eq!(serde_json::to_string(&ScriptTypeName::P2wpkh).expect("serializes"), "\"p2wpkh\"");
        assert_eq!(serde_name(ScriptTypeName::WitnessUnknown), "witness_unknown");
        assert_eq!(serde_name(ScriptTypeName::Nonstandard), "nonstandard");
    }

    #[test]
    fn breaking_a_name_that_is_not_a_script_type_is_refused() {
        assert!(serde_json::from_str::<ScriptTypeName>("\"p2xx\"").is_err());
        assert!(serde_json::from_str::<ScriptTypeName>("\"P2WPKH\"").is_err());
        assert!(serde_json::from_str::<ScriptTypeName>("7").is_err());
    }

    #[test]
    fn neutral_the_names_are_those_of_the_published_schema() {
        const SCHEMA: &str = include_str!("../../../schema/exposure-report-1.schema.json");
        for name in ScriptTypeName::ALL {
            assert!(SCHEMA.contains(&format!("\"{}\"", name.as_str())), "{name:?} is not in the schema");
        }
    }

    #[test]
    fn inverse_each_name_reads_back_to_its_type() {
        for name in ScriptTypeName::ALL {
            let read: ScriptTypeName = serde_json::from_value(json!(name.as_str())).expect("a known name");
            assert_eq!(read, name);
        }
    }
}

/// BMK-CORE-07: `_` arms in the matches on `ScriptType` would have routed a new output type to a
/// default rule without a compile error.
mod script_type_matches {
    use super::*;
    use bmk_core::classify::{derived_lookups, script_commits_to_key};
    use bmk_core::script::{recognize, ScriptType};
    use bmk_core::{classify, Evidence};

    const CLASSIFY_SOURCE: &str = include_str!("../src/classify.rs");
    const EXTRACT_SOURCE: &str = include_str!("../src/extract.rs");
    const LIB_SOURCE: &str = include_str!("../src/lib.rs");

    #[test]
    fn derived_every_script_type_is_matched_by_name_in_the_classifier() {
        for (file, source) in [("classify.rs", CLASSIFY_SOURCE), ("extract.rs", EXTRACT_SOURCE)] {
            let wildcard_arms: Vec<&str> =
                source.lines().filter(|line| line.trim_start().starts_with("_ =>")).collect();
            assert!(wildcard_arms.is_empty(), "{file}: {wildcard_arms:?}");
        }
        assert!(LIB_SOURCE.contains("#![warn(clippy::wildcard_enum_match_arm)]"));
    }

    #[test]
    fn passing_a_hash_committed_type_with_nothing_known_is_exposed_on_spend() {
        assert_eq!(level(&p2pkh(&key02(G2_X)), &complete()), Level::ExposedOnSpend);
        assert_eq!(level(&p2wsh(&[0x51]), &complete()), Level::ExposedOnSpend);
    }

    #[test]
    fn breaking_an_unrecognized_script_is_undetermined_with_its_reason() {
        let data_carrier = spk(vec![0x6a, 0x01, 0x00]);
        let classification = classify(&data_carrier, &complete());
        assert_eq!(classification.level, Level::Undetermined);
        assert_eq!(classification.evidence, vec![Evidence::UnrecognizedScript]);
    }

    #[test]
    fn neutral_types_classified_from_the_script_alone_ask_no_derived_question() {
        let key = key02(G_X);
        let scripts = [p2pk(&key).to_bytes(), multisig(1, &[&key]), p2tr(&x32(G_X)).to_bytes(), vec![0x6a]];
        for script in scripts {
            assert!(derived_lookups(&recognize(&script)).is_empty(), "{script:?}");
        }
        let witness_v3 = recognize(&[0x53, 0x02, 0xab, 0xcd]);
        assert!(matches!(witness_v3, ScriptType::WitnessUnknown { version: 3, program_len: 2 }));
        assert!(derived_lookups(&witness_v3).is_empty());
    }

    #[test]
    fn inverse_a_script_behind_a_hash_or_a_tree_shows_no_key() {
        let key = key02(G_X);
        let witness_script = [push(&key), vec![0xac]].concat();
        assert!(!script_commits_to_key(&p2wsh(&witness_script), &x32(G_X)));
        assert!(!script_commits_to_key(&p2mr(&[0x22; 32]), &x32(G_X)));
        assert!(script_commits_to_key(&p2wpkh(&key), &x32(G_X)));
    }
}

/// BMK-CORE-13: magic numbers and narrowing casts in the `CompactSize`, template and control-block
/// code, now named constants and slice patterns.
mod named_constants {
    use super::*;
    use bitcoin::consensus::encode::{serialize, VarInt};
    use bmk_core::extract::{revealed_by_script_path, ScriptPath};
    use bmk_core::hashes::{compact_size, hash160};
    use bmk_core::script::{recognize, ScriptType};

    /// The tapscript leaf version (BIP 342).
    const LEAF_VERSION: u8 = 0xc0;
    /// A P2MR control byte: the leaf version with its lowest bit set (BIP 360).
    const P2MR_CONTROL_BYTE: u8 = LEAF_VERSION | 0x01;

    fn control_block(first_byte: u8, path_steps: usize) -> Vec<u8> {
        [vec![first_byte], vec![0x33; 32 * path_steps]].concat()
    }

    /// What a P2MR script-path spend with these witness items reveals.
    fn p2mr_reveal(witness: &[&Vec<u8>]) -> Option<bmk_core::extract::ScriptPathReveal> {
        let items: Vec<&[u8]> = witness.iter().map(|item| item.as_slice()).collect();
        revealed_by_script_path(ScriptPath::MerkleRoot, &items)
    }

    #[test]
    fn derived_compact_size_matches_rust_bitcoin_at_every_boundary() {
        let boundaries = [0, 1, 252, 253, 254, 0xffff, 0x1_0000, 0xffff_ffff, 0x1_0000_0000, u64::MAX];
        for value in boundaries {
            assert_eq!(compact_size(value), serialize(&VarInt(value)), "{value}");
        }
    }

    #[test]
    fn passing_the_p2pkh_and_p2sh_templates_are_recognized() {
        let key = key02(G_X);
        assert_eq!(recognize(p2pkh(&key).as_bytes()), ScriptType::P2pkh { key_hash: hash160(&key) });
        assert_eq!(recognize(p2sh(&[0x51]).as_bytes()), ScriptType::P2sh { script_hash: hash160(&[0x51]) });
    }

    #[test]
    fn breaking_a_template_with_one_byte_changed_or_added_is_not_that_type() {
        let mut wrong_push = p2pkh(&key02(G_X)).to_bytes();
        wrong_push[2] = 0x15;
        assert_eq!(recognize(&wrong_push), ScriptType::NonStandard);
        let longer = [p2sh(&[0x51]).to_bytes(), vec![0x87]].concat();
        assert_eq!(recognize(&longer), ScriptType::NonStandard);
    }

    #[test]
    fn neutral_a_witness_program_of_every_length_from_2_to_40_is_recognized() {
        for program_len in 2..=40u8 {
            let script = [vec![0x53, program_len], vec![0xab; usize::from(program_len)]].concat();
            let expected = ScriptType::WitnessUnknown { version: 3, program_len: usize::from(program_len) };
            assert_eq!(recognize(&script), expected, "{program_len}");
        }
        let too_long = [vec![0x53, 41], vec![0xab; 41]].concat();
        assert_eq!(recognize(&too_long), ScriptType::NonStandard);
    }

    #[test]
    fn inverse_a_p2mr_control_block_with_its_lowest_bit_clear_reveals_nothing() {
        let leaf_script = vec![0x51];
        let cleared = control_block(LEAF_VERSION, 1);
        assert!(p2mr_reveal(&[&leaf_script, &cleared]).is_none());
        let set = control_block(P2MR_CONTROL_BYTE, 1);
        let reveal = p2mr_reveal(&[&leaf_script, &set]).expect("revealed");
        assert_eq!(reveal.leaf.version(), LEAF_VERSION);
        let annex = vec![0x50, 0x01];
        let with_annex = p2mr_reveal(&[&leaf_script, &set, &annex]);
        assert_eq!(with_annex.map(|reveal| reveal.leaf), Some(reveal.leaf));
    }

    #[test]
    fn passing_a_path_of_128_steps_is_read_and_129_is_not() {
        let leaf_script = vec![0x51];
        let longest = control_block(P2MR_CONTROL_BYTE, 128);
        let reveal = p2mr_reveal(&[&leaf_script, &longest]).expect("revealed");
        assert_eq!(reveal.leaf.path().len(), 128);
        let too_long = control_block(P2MR_CONTROL_BYTE, 129);
        assert!(p2mr_reveal(&[&leaf_script, &too_long]).is_none());
        let ragged = [control_block(P2MR_CONTROL_BYTE, 1), vec![0x00]].concat();
        assert!(p2mr_reveal(&[&leaf_script, &ragged]).is_none());
    }
}

/// BMK-CORE-09: the depth of a revealed leaf's node was a `try_from` with a silent default.
mod leaf_depths {
    use super::*;
    use bmk_core::Disclosure;

    /// The depths of the revealed leaf nodes an index holds, smallest first.
    fn leaf_node_depths(index: &bmk_core::EvidenceIndex) -> Vec<u8> {
        let mut depths: Vec<u8> = index
            .sightings()
            .filter_map(|(_, sighting)| match sighting.disclosure {
                Disclosure::RevealedLeaf { depth, .. } => Some(depth),
                Disclosure::PublishedKey { .. } | Disclosure::RevealedScript { .. } | Disclosure::Indexed { .. } => {
                    None
                }
            })
            .collect();
        depths.sort_unstable();
        depths
    }

    #[test]
    fn neutral_the_nodes_of_a_revealed_leaf_are_numbered_from_the_leaf() {
        let mut index = complete();
        index.reveal_leaf(&leaf(checksig_leaf(&x32(G3_X)), path_of(3)), None);
        assert_eq!(leaf_node_depths(&index), vec![0, 1, 2, 3]);
    }

    #[test]
    fn derived_the_deepest_node_of_the_longest_path_is_numbered_128() {
        let mut index = complete();
        index.reveal_leaf(&leaf(vec![0x51], path_of(128)), None);
        let depths = leaf_node_depths(&index);
        assert_eq!(depths.len(), 129);
        assert_eq!(depths.last(), Some(&128));
    }
}

/// Sound points of the checklist, proved rather than read.
mod sound_points {
    use super::*;
    use bmk_core::script::{decode, recognize, ScriptType};
    use bmk_core::{classify, EvidenceIndex};

    #[test]
    fn passing_a_p2pk_key_pushed_by_any_push_opcode_is_recognized_as_bip_362_0_8_1_says() {
        // 0.8.1 reference README: "Key pushes in both may use any push opcode (direct,
        // OP_PUSHDATA1, OP_PUSHDATA2 or OP_PUSHDATA4)".
        let key = key02(G_X);
        let pushdata1 = [&[0x4c, 33][..], &key, &[0xac]].concat();
        let pushdata2 = [&[0x4d, 33, 0][..], &key, &[0xac]].concat();
        let pushdata4 = [&[0x4e, 33, 0, 0, 0][..], &key, &[0xac]].concat();
        for script in [pushdata1, pushdata2, pushdata4] {
            assert_eq!(recognize(&script), ScriptType::P2pk { key: key.clone() });
            assert_eq!(level(&spk(script), &partial()), Level::ExposedAtRest);
        }
    }

    #[test]
    fn breaking_a_pushdata_length_that_runs_past_the_script_stops_decoding_without_panic() {
        for script in [vec![0x4c], vec![0x4d, 0xff], vec![0x4e, 0xff, 0xff, 0xff, 0xff, 0x00], vec![0x21, 0x02]] {
            let decoded = decode(&script);
            assert!(!decoded.complete, "{script:?}");
            assert_eq!(recognize(&script), ScriptType::NonStandard);
        }
    }

    #[test]
    fn neutral_decoding_continues_past_op_success_opcodes() {
        // 0.8.1 reference README: "Script decoding continues past OP_SUCCESSx".
        let key = key02(G_X);
        let leaf_script = [&[0x50, 0x62, 0x89][..], &push(&key), &[0xac]].concat();
        let pushes: Vec<&[u8]> = decode(&leaf_script).instructions.iter().filter_map(|step| step.data).collect();
        assert_eq!(pushes, vec![key.as_slice()]);
    }

    #[test]
    fn inverse_an_unrecognized_type_stays_undetermined_whatever_the_evidence() {
        let witness_v3 = spk([&[0x53, 0x20][..], &[0x11; 32]].concat());
        let mut facts = complete();
        spends(&mut facts, &witness_v3, 5);
        assert!(facts.publish_x(&x32(G_X), None));
        let classification = classify(&witness_v3, &facts);
        assert_eq!(classification.level, Level::Undetermined);
    }

    #[test]
    fn derived_the_evidence_index_answers_the_same_whatever_order_the_evidence_comes_in() {
        let key = key02(G2_X);
        let script = multisig(1, &[&key]);
        let leaf_a = leaf(checksig_leaf(&x32(G3_X)), path_of(3));
        let mut forward = EvidenceIndex::new(bitcoin::Network::Bitcoin, tip(), bmk_core::History::Complete, false);
        forward.publish_key(&key, KeyForms::Sec, Some(txref(2, 20)));
        forward.reveal_script(&script, Some(txref(3, 30)));
        forward.reveal_leaf(&leaf_a, Some(txref(4, 40)));
        let mut backward = EvidenceIndex::new(bitcoin::Network::Bitcoin, tip(), bmk_core::History::Complete, false);
        backward.reveal_leaf(&leaf_a, Some(txref(4, 40)));
        backward.reveal_script(&script, Some(txref(3, 30)));
        backward.publish_key(&key, KeyForms::Sec, Some(txref(2, 20)));
        let forward_sightings: Vec<_> = forward.sightings().collect();
        let backward_sightings: Vec<_> = backward.sightings().collect();
        assert_eq!(forward_sightings, backward_sightings);
    }
}

/// BMK-CORE-11 and BMK-CORE-12 (cross-crate step): the encodings a key is read in are a type, no
/// longer an anonymous boolean, and a published key's disclosure names its x-coordinate in full.
mod typed_key_forms {
    use super::*;
    use bmk_core::facts::{Disclosure, Lookup};
    use bmk_core::hashes::hash160;
    use bmk_core::keys::key_x;
    use bmk_core::ChainFacts;

    #[test]
    fn passing_sec_or_x_only_reads_a_32_byte_x_only_key() {
        assert_eq!(key_x(&h(G_X), KeyForms::SecOrXOnly), Some(x32(G_X)));
    }

    #[test]
    fn breaking_sec_alone_refuses_a_32_byte_key_and_the_index_counts_it_ignored() {
        assert_eq!(key_x(&h(G_X), KeyForms::Sec), None);
        let mut evidence = complete();
        assert!(!evidence.publish_key(&h(G_X), KeyForms::Sec, None));
        assert_eq!(evidence.ignored_keys(), 1);
    }

    #[test]
    fn neutral_an_sec_key_reads_the_same_under_both_forms() {
        let compressed = key02(G_X);
        assert_eq!(key_x(&compressed, KeyForms::Sec), key_x(&compressed, KeyForms::SecOrXOnly));
        assert_eq!(key_x(&compressed, KeyForms::Sec), Some(x32(G_X)));
    }

    #[test]
    fn inverse_a_32_byte_text_that_is_no_curve_point_is_refused_under_both_forms() {
        let not_on_the_curve = [0xff; 32];
        assert_eq!(key_x(&not_on_the_curve, KeyForms::SecOrXOnly), None);
        assert_eq!(key_x(&not_on_the_curve, KeyForms::Sec), None);
    }

    #[test]
    fn derived_a_published_key_is_disclosed_by_its_x_coordinate() {
        let mut evidence = complete();
        assert!(evidence.publish_key(&key02(G_X), KeyForms::Sec, Some(txref(1, 10))));
        let sighting = evidence.lookup(&Lookup::KeyHash(hash160(&key02(G_X)))).expect("the key's hash is recorded");
        match sighting.disclosure {
            Disclosure::PublishedKey { x_coordinate, .. } => assert_eq!(x_coordinate, x32(G_X)),
            other => panic!("another disclosure: {other:?}"),
        }
    }
}

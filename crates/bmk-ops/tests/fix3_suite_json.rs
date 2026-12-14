//! Correction of audit 3, lot "suite-a", n° 5: a plan, a report, the facts or a BIP 329 label that
//! writes a member twice in one object was read with the last of the two, in silence (the class of
//! the decoders' n° 8, for the policy): `bmk_ops::json_text` and `bmk_ops::migrate::clusters`
//! refuse it, with the line of the second writing and without the member's name or value.
//!
//!   PASSING   every JSON file the kit writes, in the examples and the proof, is read as before
//!   BREAKING  a member written twice is refused at every depth, in every spelling of its name, the
//!             same value too, and a label line that writes one twice
//!   NEUTRAL   one name in two objects, in an array's objects, and a member-like text inside a
//!             string are no repeat
//!   INVERSE   the same plan with its repeat taken out is read, with the value a person reads
//!   DERIVED   the refusal keeps the caller's exit code, names the line of the second writing, and
//!             agrees with bmk_custody::member_written_twice on every text

use bmk_ops::{json_text, EXIT_FACTS, EXIT_INPUT};

const PLAN: &str = include_str!("../../../examples/mainnet-proof-2026-12/2-raised/plan.json");
const REPORT: &str = include_str!("../../../examples/mainnet-proof-2026-12/report.json");
const FACTS: &str = include_str!("../../../examples/mainnet-proof-2026-12/facts.json");
const AFTER: &str = include_str!("../../../examples/mainnet-proof-2026-12/after/report-after.json");
const REGTEST_FACTS: &str = include_str!("../../../examples/regtest-facts.json");

/// Texts that write a member twice in one object, and the line of the second writing.
fn repeats() -> Vec<(String, usize)> {
    vec![
        (r#"{"a":1,"a":1}"#.to_string(), 1),
        (r#"{"a":1,"b":{"c":2,"c":3}}"#.to_string(), 1),
        ("{\n\"a\": [ {\"x\": 1}, {\"x\": 1,\n\"x\": 2} ]\n}".to_string(), 3),
        (r#"{"digest":"aa","dig\u0065st":"bb"}"#.to_string(), 1),
        ("{\"k\":\"v\",\n\n\"\\u006b\":\"v\"}".to_string(), 3),
        (PLAN.replacen("{\n", &format!("{{\n  \"digest\": \"{}\",\n", "0".repeat(64)), 1), 13),
    ]
}

#[test]
fn passing_every_json_the_kit_writes_is_read_as_before() {
    for (name, text) in
        [("plan", PLAN), ("report", REPORT), ("facts", FACTS), ("after", AFTER), ("regtest", REGTEST_FACTS)]
    {
        let v = json_text(text, name, EXIT_INPUT).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(v, serde_json::from_str::<serde_json::Value>(text).expect("json"), "{name}");
    }
}

#[test]
fn breaking_a_member_written_twice_is_refused_at_every_depth_and_in_a_label_line() {
    for (text, line) in repeats() {
        let e = json_text(&text, "plan", EXIT_INPUT).expect_err("refused");
        assert_eq!(e.code, EXIT_INPUT);
        assert!(e.message.starts_with(&format!("the plan names a member twice in one object (line {line})")), "{e}");
        assert!(!e.message.contains("digest") && !e.message.contains("\"a\""), "no member named: {e}");
    }
    let label = r#"{"type":"addr","ref":"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu","label":"cold","label":"spend"}"#;
    let e = bmk_ops::migrate::clusters(&format!("{label}\n")).expect_err("refused");
    assert_eq!(e.code, EXIT_INPUT);
    assert_eq!(e.message, "labels: line 1 names a member twice");
}

#[test]
fn neutral_one_name_in_two_objects_and_member_like_text_in_a_string_are_no_repeat() {
    for text in [
        r#"{"a":{"x":1},"b":{"x":1}}"#,
        r#"[{"x":1},{"x":2},{"x":3}]"#,
        r#"{"note":"\"a\":1,\"a\":2","a":3}"#,
        r#"{"a":"{\"b\":1,\"b\":2}"}"#,
        r#"{"a":[1,"a",{"a":0}]}"#,
    ] {
        assert!(json_text(text, "report", EXIT_INPUT).is_ok(), "{text}");
    }
    let labels =
        "{\"type\":\"addr\",\"ref\":\"r1\",\"label\":\"a\"}\n{\"type\":\"addr\",\"ref\":\"r2\",\"label\":\"a\"}\n";
    let (by_address, _) = bmk_ops::migrate::clusters(labels).expect("labels");
    assert_eq!(by_address.len(), 2);
}

#[test]
fn inverse_the_plan_with_its_repeat_taken_out_is_read_with_the_value_a_person_reads() {
    let (twice, _) = repeats().pop().expect("the plan");
    assert!(json_text(&twice, "plan", EXIT_INPUT).is_err());
    let once = twice.replacen(&format!("  \"digest\": \"{}\",\n", "0".repeat(64)), "", 1);
    assert_eq!(once, PLAN);
    let v = json_text(&once, "plan", EXIT_INPUT).expect("read");
    let first_digest = PLAN.lines().find(|l| l.trim_start().starts_with("\"digest\"")).expect("digest line");
    assert!(first_digest.contains(v["digest"].as_str().expect("digest")), "the value read is the one written");
    // Before 0.1.3 the plan written twice was read, with the last value: the one the person did not
    // read first.
    let last_wins: serde_json::Value = serde_json::from_str(&twice).expect("a JSON reader reads it");
    assert_eq!(last_wins["digest"], v["digest"]);
}

#[test]
fn derived_the_refusal_keeps_the_caller_s_code_names_the_second_line_and_agrees_with_the_custody_rule() {
    for (text, line) in repeats() {
        assert_eq!(bmk_custody::member_written_twice(&text).map(|(_, l)| l), Some(line), "{text}");
        let e = json_text(&text, "facts file", EXIT_FACTS).expect_err("refused");
        assert_eq!(e.code, EXIT_FACTS);
        assert!(e.message.contains(&format!("(line {line})")), "{e}");
    }
    for text in [PLAN, REPORT, FACTS, AFTER, REGTEST_FACTS] {
        assert_eq!(bmk_custody::member_written_twice(text), None);
    }
    // Not JSON stays "not JSON", with its line and column, before any repeat is looked for.
    let e = json_text("{\"a\":1,\"a\":", "plan", EXIT_INPUT).expect_err("refused");
    assert!(e.message.starts_with("the plan is not JSON (line 1, column"), "{e}");
}

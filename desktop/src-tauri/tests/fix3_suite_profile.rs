//! Correction of audit 3, lot "suite-b": the window's release profile checks integer overflows, as the
//! kit's own workspace does since decodeurs n° 13 of the third audit, in five families. The window is a
//! workspace of its own (desktop/src-tauri/Cargo.toml): the kit's profile does not reach it, and every
//! package it builds, the kit's crates included, takes the window's.

use std::path::Path;

/// The text of a Cargo.toml, `at` from this crate's directory.
fn manifest(at: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(at)).expect("a Cargo.toml")
}

/// The lines of the section `[name]` of `text`, comments and blank lines aside, without spaces.
fn section(text: &str, name: &str) -> Vec<String> {
    let Some(start) = text.split(&format!("\n[{name}]\n")).nth(1) else { return Vec::new() };
    start
        .split("\n[")
        .next()
        .expect("its lines")
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().replace(' ', ""))
        .filter(|l| !l.is_empty())
        .collect()
}

/// The names of the sections of `text`.
fn sections(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix('[')?.strip_suffix(']').map(str::to_string)).collect()
}

// Fixed in 0.1.3: `overflow-checks = true` under `[profile.release]` of desktop/src-tauri/Cargo.toml.
#[test]
fn passing_the_window_s_release_profile_checks_integer_overflows() {
    assert!(section(&manifest("Cargo.toml"), "profile.release").contains(&"overflow-checks=true".to_string()));
}

#[test]
fn breaking_an_integer_that_overflows_stops_the_window_s_code_in_the_build_these_tests_run_in() {
    let add = |a: u64, b: u64| std::hint::black_box(a) + std::hint::black_box(b);
    assert_eq!(add(1, 2), 3);
    let outcome = std::panic::catch_unwind(|| add(u64::MAX, 1));
    assert!(outcome.is_err(), "u64::MAX + 1 gave {:?}: the overflow wrapped in silence", outcome.ok());
}

#[test]
fn neutral_the_window_s_release_profile_changes_nothing_else() {
    assert_eq!(section(&manifest("Cargo.toml"), "profile.release"), ["overflow-checks=true"]);
    // Its only profile: the debug builds keep Cargo's defaults, which check overflows already.
    let profiles: Vec<String> =
        sections(&manifest("Cargo.toml")).into_iter().filter(|s| s.starts_with("profile")).collect();
    assert_eq!(profiles, ["profile.release"]);
}

#[test]
fn inverse_the_kit_s_workspace_asks_the_same_and_no_profile_of_either_turns_them_off() {
    let kit = manifest("../../Cargo.toml");
    assert!(section(&kit, "profile.release").contains(&"overflow-checks=true".to_string()));
    for text in [manifest("Cargo.toml"), kit] {
        assert!(
            !text.lines().any(|l| l.replace(' ', "").starts_with("overflow-checks=false")),
            "a profile turns them off"
        );
    }
}

#[test]
fn derived_no_package_of_the_window_s_build_is_given_a_profile_of_its_own() {
    // A `[profile.release.package.<name>]` or a build override could turn the checks off for one crate,
    // a kit's crate the window links among them: none is written.
    let window = manifest("Cargo.toml");
    let overrides: Vec<String> =
        sections(&window).into_iter().filter(|s| s.starts_with("profile.") && s.matches('.').count() > 1).collect();
    assert!(overrides.is_empty(), "{overrides:?}");
    assert!(!window.contains("build-override"));
}

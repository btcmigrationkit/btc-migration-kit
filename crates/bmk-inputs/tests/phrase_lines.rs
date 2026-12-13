//! A recovery phrase written across the lines of an address list or of a descriptor file (one word
//! per line, numbered or not, or a few per line), named as a recovery phrase and never repeated.
//! Five test classes.
//!
//! Before the fix of 2026-12-13 (audit, line 20), such a file was refused at its first line as "not a
//! valid Bitcoin address" or "not a descriptor": nothing repeated, but the person was not told that
//! what they gave is a recovery phrase.

use bitcoin::Network;
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::parse_descriptor_file;
use bmk_inputs::secrets::{lines_hold_recovery_phrase, Secret, PHRASE_WORDS};
use bmk_inputs::InputError;

/// The BIP 39 test phrase (public test data), 12 words, and a 24-word one.
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PHRASE_24: &str = "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth \
     useful legal winner thank year wave sausage worth title";
const MAINNET_ADDRESS: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";
const DESCRIPTOR: &str = "wpkh([73c5da0a/84h/0h/0h]xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/0/*)";

/// `words` written `per_line` to a line, each line numbered as `number` writes it.
fn written(words: &str, per_line: usize, number: impl Fn(usize) -> String) -> String {
    let words: Vec<&str> = words.split(' ').collect();
    words
        .chunks(per_line)
        .enumerate()
        .map(|(i, chunk)| format!("{}{}\n", number(i * per_line + 1), chunk.join("  ")))
        .collect()
}

/// The ways a phrase is written down, one word per line or a few.
fn layouts(words: &str) -> Vec<String> {
    vec![
        written(words, 1, |n| format!("{n}. ")),
        written(words, 1, |n| format!("{n}) ")),
        written(words, 1, |n| format!("{n:02} ")),
        written(words, 1, |_| String::new()),
        written(&words.to_uppercase(), 1, |n| format!("{n}: ")),
        written(words, 2, |_| String::new()),
        written(words, 3, |n| format!("{n}. ")),
        written(words, 4, |_| String::new()),
        // Blank lines between the words.
        words.split(' ').map(|w| format!("{w}\n\n")).collect(),
        // Numbers on lines of their own.
        words.split(' ').enumerate().map(|(i, w)| format!("{}\n{w}\n", i + 1)).collect(),
    ]
}

fn repeats(e: &InputError, words: &str) -> bool {
    let shown = e.to_string().to_lowercase();
    words.split(' ').any(|w| shown.contains(w))
}

fn both(text: &str) -> [Result<usize, InputError>; 2] {
    [
        parse_address_list(text, Network::Bitcoin, "address list 1").map(|v| v.len()),
        parse_descriptor_file(text, Network::Bitcoin, "descriptor file 1").map(|v| v.len()),
    ]
}

#[test]
fn passing_a_phrase_written_across_lines_is_named_as_a_recovery_phrase_and_not_repeated() {
    for words in [PHRASE, PHRASE_24] {
        for text in layouts(words) {
            assert!(lines_hold_recovery_phrase(text.lines()), "{text}");
            for r in both(&text) {
                let e = r.expect_err("a phrase");
                assert!(e.message.contains("recovery phrase"), "{e}");
                assert_eq!(e.message, Secret::RecoveryPhrase.refusal());
                assert!(!repeats(&e, words), "{e}");
            }
        }
    }
}

#[test]
fn breaking_a_phrase_after_a_valid_line_refuses_the_whole_file_before_any_line_is_read() {
    let addresses = format!("{MAINNET_ADDRESS}\n{}", written(PHRASE, 1, |n| format!("{n}. ")));
    let e = parse_address_list(&addresses, Network::Bitcoin, "address list 1").expect_err("a phrase");
    assert_eq!(e.input, "address list 1", "the whole list, no line of it: {e}");
    assert!(e.message.contains("recovery phrase") && !repeats(&e, PHRASE), "{e}");
    let descriptors = format!("{DESCRIPTOR}\n{}", written(PHRASE, 1, |_| String::new()));
    let e = parse_descriptor_file(&descriptors, Network::Bitcoin, "descriptor file 1").expect_err("a phrase");
    assert_eq!(e.input, "descriptor file 1", "{e}");
    assert!(e.message.contains("recovery phrase") && !repeats(&e, PHRASE), "{e}");
}

#[test]
fn neutral_files_without_a_phrase_and_phrases_in_comments_read_as_before() {
    // The kit's example list, and a list and a file of public data.
    let example = include_str!("../../../examples/regtest-addresses.txt");
    assert!(!lines_hold_recovery_phrase(example.lines()));
    assert!(!parse_address_list(example, Network::Regtest, "example").expect("example").is_empty());
    assert_eq!(parse_address_list(&format!("{MAINNET_ADDRESS}\n"), Network::Bitcoin, "l").expect("list").len(), 1);
    assert_eq!(parse_descriptor_file(&format!("{DESCRIPTOR}\n"), Network::Bitcoin, "f").expect("file").len(), 1);
    // Comments are prose: a phrase-shaped text in comment lines, or after an address, is not read.
    let commented: String = PHRASE.split(' ').map(|w| format!("# {w}\n")).collect();
    assert_eq!(
        parse_address_list(&format!("{commented}{MAINNET_ADDRESS}\n"), Network::Bitcoin, "l").expect("l").len(),
        1
    );
    assert_eq!(
        parse_descriptor_file(&format!("{commented}{DESCRIPTOR}\n"), Network::Bitcoin, "f").expect("f").len(),
        1
    );
    let after: String = PHRASE.split(' ').map(|w| format!("{MAINNET_ADDRESS} # {w}\n")).collect();
    assert_eq!(parse_address_list(&after, Network::Bitcoin, "l").expect("comments after addresses").len(), 1);
    // Eleven words are not a phrase: refused line by line, as before.
    let eleven = written(&PHRASE.split(' ').take(PHRASE_WORDS - 1).collect::<Vec<_>>().join(" "), 1, |_| String::new());
    assert!(!lines_hold_recovery_phrase(eleven.lines()));
    let [a, d] = both(&eleven);
    assert_eq!(a.expect_err("not an address").to_string(), "address list 1, line 1: not a valid Bitcoin address");
    assert!(!d.expect_err("not a descriptor").message.contains("recovery phrase"));
}

#[test]
fn inverse_a_phrase_across_lines_gets_the_refusal_a_phrase_on_one_line_gets() {
    for text in layouts(PHRASE) {
        let [across_a, across_d] = both(&text);
        let [line_a, line_d] = both(PHRASE);
        assert_eq!(across_a.expect_err("list").message, line_a.expect_err("list").message);
        assert_eq!(across_d.expect_err("file").message, line_d.expect_err("file").message);
    }
    // A line of another form breaks the run on either side: six words, an address, six words.
    let mut broken: Vec<String> = PHRASE.split(' ').map(|w| format!("{w}\n")).collect();
    broken.insert(6, format!("{MAINNET_ADDRESS}\n"));
    assert!(!lines_hold_recovery_phrase(broken.iter().map(|l| l.trim_end())));
}

#[test]
fn derived_no_line_of_an_address_or_a_descriptor_counts_toward_a_phrase() {
    for line in [
        MAINNET_ADDRESS,
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        DESCRIPTOR,
        "wsh(sortedmulti(2,xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*,xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw/0/*))#tjg09x5t",
    ] {
        // Twelve copies of the line in a row: still no phrase.
        let twelve = [line; PHRASE_WORDS];
        assert!(!lines_hold_recovery_phrase(twelve.iter().copied()), "{line}");
    }
    // Every word of the phrase on its own line adds one, whatever the layout: the count is the words'.
    for per_line in 1..=4 {
        let words: Vec<&str> = PHRASE.split(' ').take(PHRASE_WORDS - 1).collect();
        let text = written(&words.join(" "), per_line, |n| format!("{n}. "));
        assert!(!lines_hold_recovery_phrase(text.lines()), "eleven words, {per_line} per line");
        let text = written(PHRASE, per_line, |n| format!("{n}. "));
        assert!(lines_hold_recovery_phrase(text.lines()), "twelve words, {per_line} per line");
    }
}

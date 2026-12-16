//! The string literals of the crate's sources, for the test that the renaming of BMK-SRC-11 left
//! every text the crate writes as it was. Pure standard library, so that the snapshot it compares
//! with is made by this very code (compiled alone with `rustc`), never by a second reader that could
//! disagree with it.
//!
//! A literal is kept as written between its quotes, with two changes that a renaming may cause
//! without changing the text written: a line continued by a backslash is joined, and the name inside
//! a format placeholder is dropped (`{height}` and `{h}` both read `{}`, `{amount:>8}` reads
//! `{:>8}`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Every normalised string literal of the `.rs` files under `directory`, at any depth.
pub fn literals_under(directory: &Path) -> Result<BTreeSet<String>, String> {
    let mut literals = BTreeSet::new();
    let entries = fs::read_dir(directory).map_err(|error| format!("{}: {error}", directory.display()))?;
    for entry in entries {
        let path = entry.map_err(|error| format!("{}: {error}", directory.display()))?.path();
        if path.is_dir() {
            literals.extend(literals_under(&path)?);
            continue;
        }
        if path.extension().and_then(|extension| extension.to_str()) != Some("rs") {
            continue;
        }
        let source = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        for literal in string_literals(&source) {
            literals.insert(normalise(&literal));
        }
    }
    Ok(literals)
}

/// Every string literal of `source` (plain, byte and raw), as written between its quotes, comments
/// and character literals skipped.
pub fn string_literals(source: &str) -> Vec<String> {
    let characters: Vec<char> = source.chars().collect();
    let mut literals = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        let current = characters[index];
        let next = characters.get(index + 1).copied();
        if current == '/' && next == Some('/') {
            index = end_of_line(&characters, index);
            continue;
        }
        if current == '/' && next == Some('*') {
            index = end_of_block_comment(&characters, index);
            continue;
        }
        if current == '\'' {
            index = end_of_character_literal_or_lifetime(&characters, index);
            continue;
        }
        if current == '"' {
            let (literal, end) = read_quoted(&characters, index);
            literals.push(literal);
            index = end;
            continue;
        }
        if current.is_alphabetic() || current == '_' {
            let word_end = end_of_word(&characters, index);
            let word: String = characters[index..word_end].iter().collect();
            let is_raw_prefix = word == "r" || word == "br";
            if is_raw_prefix && starts_raw_string(&characters, word_end) {
                let (literal, end) = read_raw(&characters, word_end);
                literals.push(literal);
                index = end;
                continue;
            }
            index = word_end;
            continue;
        }
        index += 1;
    }
    literals
}

/// The literal with its continued lines joined, any raw line break written `\n`, and the names
/// of its format placeholders dropped.
pub fn normalise(literal: &str) -> String {
    let joined = join_continued_lines(literal);
    let one_line = joined.replace('\n', "\\n");
    drop_placeholder_names(&one_line)
}

fn end_of_line(characters: &[char], start: usize) -> usize {
    let mut index = start;
    while index < characters.len() && characters[index] != '\n' {
        index += 1;
    }
    index
}

/// The index after the `*/` that closes the comment opened at `start`, nested comments counted.
fn end_of_block_comment(characters: &[char], start: usize) -> usize {
    let mut depth = 0usize;
    let mut index = start;
    while index < characters.len() {
        let current = characters[index];
        let next = characters.get(index + 1).copied();
        if current == '/' && next == Some('*') {
            depth += 1;
            index += 2;
            continue;
        }
        if current == '*' && next == Some('/') {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return index;
            }
            continue;
        }
        index += 1;
    }
    index
}

/// After `'x'` or `'\n'` (a character literal), or after the `'` of a lifetime.
fn end_of_character_literal_or_lifetime(characters: &[char], start: usize) -> usize {
    let next = characters.get(start + 1).copied();
    if next == Some('\\') {
        let mut index = start + 3;
        while index < characters.len() && characters[index] != '\'' {
            index += 1;
        }
        return index + 1;
    }
    if characters.get(start + 2).copied() == Some('\'') {
        return start + 3;
    }
    start + 1
}

fn end_of_word(characters: &[char], start: usize) -> usize {
    let mut index = start;
    while index < characters.len() && (characters[index].is_alphanumeric() || characters[index] == '_') {
        index += 1;
    }
    index
}

/// Whether the characters at `start` open a raw string: hashes, then a quote.
fn starts_raw_string(characters: &[char], start: usize) -> bool {
    let mut index = start;
    while index < characters.len() && characters[index] == '#' {
        index += 1;
    }
    characters.get(index).copied() == Some('"')
}

/// The text of the quoted literal opened at `start`, escapes kept as written, and the index after
/// its closing quote.
fn read_quoted(characters: &[char], start: usize) -> (String, usize) {
    let mut literal = String::new();
    let mut index = start + 1;
    while index < characters.len() {
        let current = characters[index];
        if current == '\\' {
            literal.push(current);
            if let Some(escaped) = characters.get(index + 1) {
                literal.push(*escaped);
            }
            index += 2;
            continue;
        }
        if current == '"' {
            return (literal, index + 1);
        }
        literal.push(current);
        index += 1;
    }
    (literal, index)
}

/// The text of the raw literal whose hashes start at `start`, and the index after its end.
fn read_raw(characters: &[char], start: usize) -> (String, usize) {
    let mut hash_count = 0;
    while characters.get(start + hash_count).copied() == Some('#') {
        hash_count += 1;
    }
    let body_start = start + hash_count + 1;
    let mut index = body_start;
    while index < characters.len() {
        let closes = characters[index] == '"'
            && (1..=hash_count).all(|offset| characters.get(index + offset).copied() == Some('#'));
        if closes {
            let literal: String = characters[body_start..index].iter().collect();
            return (literal, index + 1 + hash_count);
        }
        index += 1;
    }
    let literal: String = characters[body_start..].iter().collect();
    (literal, index)
}

/// A backslash at the end of a line, the line break and the next line's leading blanks removed,
/// as the compiler does.
fn join_continued_lines(literal: &str) -> String {
    let characters: Vec<char> = literal.chars().collect();
    let mut joined = String::new();
    let mut index = 0;
    while index < characters.len() {
        let current = characters[index];
        if current == '\\' && characters.get(index + 1).copied() == Some('\n') {
            index += 2;
            while index < characters.len() && characters[index].is_whitespace() {
                index += 1;
            }
            continue;
        }
        if current == '\\' {
            joined.push(current);
            if let Some(escaped) = characters.get(index + 1) {
                joined.push(*escaped);
            }
            index += 2;
            continue;
        }
        joined.push(current);
        index += 1;
    }
    joined
}

/// `{name}` read `{}` and `{name:spec}` read `{:spec}`; `{{`, and braces around anything that is
/// not a name, kept as they are.
fn drop_placeholder_names(literal: &str) -> String {
    let mut output = String::new();
    let mut rest = literal;
    while let Some(open) = rest.find('{') {
        output.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(after_escaped_brace) = after_open.strip_prefix('{') {
            output.push_str("{{");
            rest = after_escaped_brace;
            continue;
        }
        let Some(close) = after_open.find('}') else {
            output.push_str(&rest[open..]);
            return output;
        };
        let inside = &after_open[..close];
        let (name, spec) = match inside.split_once(':') {
            Some((name, spec)) => (name, Some(spec)),
            None => (inside, None),
        };
        let is_name = name.chars().all(|character| character.is_alphanumeric() || character == '_');
        output.push('{');
        if is_name {
            if let Some(spec) = spec {
                output.push(':');
                output.push_str(spec);
            }
        } else {
            output.push_str(inside);
        }
        output.push('}');
        rest = &after_open[close + 1..];
    }
    output.push_str(rest);
    output
}

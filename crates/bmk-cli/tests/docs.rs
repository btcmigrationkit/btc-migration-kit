//! The documentation held to the tools (lot M5c), five test classes: every command line in a code
//! block of the README and of docs/ names a subcommand and options the tool itself documents; every
//! subcommand appears somewhere; the API reference names exactly the schema's methods and parameters.
//!
//! And the guides held to the library (lot M2i): every block of code of the README, of docs/, of
//! the crates' READMEs and of the npm package's README is a run of lines of an example the CI runs
//! (`<!-- snippet: PATH -->` names which), every example is shown somewhere, the commands of the
//! guides name crates, examples, packages and scripts that exist, and the examples' data are the
//! migration vector they copy.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

const FACTS_HELP: &str = include_str!("../../bmk-sources/src/bin/help.txt");
const CUSTODY_SOURCE: &str = include_str!("../../bmk-custody/src/bin/bmk-custody.rs");
const API_SOURCE: &str = include_str!("../../bmk-api/src/bin/bmk-api.rs");
const TOOLS: [&str; 4] = ["bmk", "bmk-facts", "bmk-custody", "bmk-api"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn documents() -> Vec<(String, String)> {
    let mut files = vec![root().join("README.md")];
    for e in std::fs::read_dir(root().join("docs")).expect("docs") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "md") {
            files.push(p);
        }
    }
    files.sort();
    files.into_iter().map(|p| (p.display().to_string(), std::fs::read_to_string(&p).expect("doc"))).collect()
}

/// Splits a shell line into words: quotes group, a backslash at the end of a line continues it.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The command lines of the kit's tools in the code blocks of `text`, joined over `\` continuations.
fn commands(text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut in_block = false;
    let mut pending = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_block = !in_block;
            pending.clear();
            continue;
        }
        if !in_block {
            continue;
        }
        let line = line.split("  #").next().unwrap_or(line);
        pending.push_str(line.trim_end().trim_end_matches('\\'));
        pending.push(' ');
        if line.trim_end().ends_with('\\') {
            continue;
        }
        let mut w = words(&pending);
        pending.clear();
        if let Some(first) = w.first_mut() {
            *first = first.trim_start_matches("target/release/").to_string();
        }
        if w.first().is_some_and(|f| TOOLS.contains(&f.as_str())) {
            out.push(w);
        }
    }
    out
}

/// The options a tool documents for a subcommand, and whether the subcommand exists.
fn documented(tool: &str, sub: Option<&str>) -> Option<BTreeSet<String>> {
    let flags = |text: &str| -> BTreeSet<String> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| w.starts_with("--") && w.len() > 2)
            .map(str::to_string)
            .collect()
    };
    match tool {
        "bmk" => {
            let sub = sub?;
            let o = Command::new(env!("CARGO_BIN_EXE_bmk")).args([sub, "--help"]).output().expect("bmk");
            o.status.success().then(|| flags(&String::from_utf8_lossy(&o.stdout)))
        }
        "bmk-facts" => {
            let sub = sub?;
            let mut block = String::new();
            let mut inside = false;
            for line in FACTS_HELP.lines() {
                if let Some(rest) = line.strip_prefix("  bmk-facts ") {
                    inside = rest.split_whitespace().next() == Some(sub);
                }
                if line.starts_with("INPUTS") {
                    inside = false;
                }
                if inside {
                    block.push_str(line);
                    block.push('\n');
                }
            }
            if block.is_empty() {
                return None;
            }
            let mut f = flags(&block);
            if block.contains("INPUTS") {
                f.extend(["--descriptor", "--descriptor-file", "--xpub", "--addresses"].map(String::from));
            }
            Some(f)
        }
        "bmk-custody" | "bmk-api" => {
            let source = if tool == "bmk-custody" { CUSTODY_SOURCE } else { API_SOURCE };
            let header: Vec<&str> = source.lines().take_while(|l| l.starts_with("//!") || l.is_empty()).collect();
            let mut block = String::new();
            let mut inside = false;
            for line in header {
                let body = line.trim_start_matches("//!").trim_start();
                if let Some(rest) = body.strip_prefix(&format!("{tool} ")) {
                    inside = match sub {
                        Some(s) => rest.split_whitespace().next() == Some(s),
                        None => true,
                    };
                } else if !body.starts_with("--") && !body.starts_with('[') {
                    inside = false;
                }
                if inside {
                    block.push_str(body);
                    block.push('\n');
                }
            }
            (!block.is_empty()).then(|| flags(&block))
        }
        _ => None,
    }
}

/// The problems of one command line: an unknown subcommand, or options the tool does not document.
fn problems(w: &[String]) -> Vec<String> {
    let tool = w[0].as_str();
    let sub = if tool == "bmk-api" { None } else { w.get(1).map(String::as_str) };
    let Some(known) = documented(tool, sub) else {
        return vec![format!("{tool} {}: no such subcommand", sub.unwrap_or_default())];
    };
    w.iter()
        .filter(|x| x.starts_with("--") && x.len() > 2)
        .map(|x| x.split('=').next().unwrap_or(x).to_string())
        .filter(|f| !known.contains(f))
        .map(|f| format!("{tool} {}: {f} is not an option of this command", sub.unwrap_or_default()))
        .collect()
}

#[test]
fn passing_every_command_line_of_the_docs_uses_subcommands_and_options_the_tools_document() {
    let mut found = Vec::new();
    let mut count = 0;
    for (file, text) in documents() {
        for w in commands(&text) {
            count += 1;
            for p in problems(&w) {
                found.push(format!("{file}: {p}: {}", w.join(" ")));
            }
        }
    }
    assert!(count >= 40, "only {count} command lines found");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn breaking_a_made_up_option_or_subcommand_is_caught() {
    let w = words("bmk plan --report r.json --fees 3");
    assert_eq!(problems(&w), ["bmk plan: --fees is not an option of this command"]);
    assert_eq!(problems(&words("bmk migrate --plan p")), ["bmk migrate: no such subcommand"]);
    assert_eq!(
        problems(&words("bmk-facts esplora --esplora x --electrum y")).len(),
        1,
        "--electrum is light's, not esplora's"
    );
    assert_eq!(problems(&words("bmk-custody export --plan p --secret-key-file k")).len(), 1);
    assert_eq!(problems(&words("bmk-api --listen 127.0.0.1:0 --port 1")).len(), 1);
}

#[test]
fn neutral_continuations_quotes_and_comments_do_not_change_a_command() {
    let one = commands("```\nbmk plan --report 'a b.json' --fee-rate 2  # a comment\n```\n");
    let split = commands("```\nbmk plan \\\n  --report \"a b.json\" \\\n  --fee-rate 2\n```\n");
    assert_eq!(one, split);
    assert_eq!(one[0], ["bmk", "plan", "--report", "a b.json", "--fee-rate", "2"]);
    assert!(commands("bmk plan --report r.json\n").is_empty(), "outside a code block, prose");
}

#[test]
fn inverse_every_subcommand_of_the_tools_appears_in_the_docs() {
    let used: BTreeSet<(String, String)> = documents()
        .iter()
        .flat_map(|(_, t)| commands(t))
        .filter_map(|w| Some((w[0].clone(), w.get(1)?.clone())))
        .collect();
    let o = Command::new(env!("CARGO_BIN_EXE_bmk")).arg("--help").output().expect("bmk");
    let help = String::from_utf8_lossy(&o.stdout).to_string();
    let bmk_subs: Vec<String> = help
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .filter(|s| s != "help")
        .collect();
    assert!(bmk_subs.len() >= 7, "{bmk_subs:?}");
    let custody_subs = ["pubkey", "approve", "check", "log-checkpoint", "log-verify", "export"];
    let missing: Vec<String> = bmk_subs
        .iter()
        .map(|s| ("bmk".to_string(), s.clone()))
        .chain(custody_subs.iter().map(|s| ("bmk-custody".to_string(), s.to_string())))
        .filter(|k| !used.contains(k))
        .map(|(t, s)| format!("{t} {s}"))
        .collect();
    assert!(missing.is_empty(), "no example in the docs: {missing:?}");
}

#[test]
fn derived_the_api_reference_names_exactly_the_schema_s_methods_and_their_parameters() {
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root().join("schema/bmk-api-1.json")).expect("schema"))
            .expect("JSON");
    let api = std::fs::read_to_string(root().join("docs/API.md")).expect("API.md");
    let headings: Vec<&str> = api.lines().filter_map(|l| l.strip_prefix("### `")?.strip_suffix('`')).collect();
    let methods: Vec<&str> =
        schema["methods"].as_array().expect("methods").iter().filter_map(|m| m["name"].as_str()).collect();
    assert_eq!(headings, methods);
    for m in schema["methods"].as_array().expect("methods") {
        let name = m["name"].as_str().expect("name");
        let section =
            api.split(&format!("### `{name}`")).nth(1).expect("section").split("\n### ").next().expect("text");
        for p in m["params"].as_array().expect("params") {
            let param = p["name"].as_str().expect("param");
            assert!(section.contains(&format!("| `{param}` |")), "{name}: {param} missing from docs/API.md");
        }
    }
}

/// Audit of 2026-12-13, the inverse of the case above for `bmk-facts`: every subcommand its help
/// lists has an example in the docs. RED until the documentation shows `index-sync` and
/// `electrum-tip`, which the help lists and no document runs.
#[test]
fn inverse_every_subcommand_of_bmk_facts_appears_in_the_docs() {
    let used: BTreeSet<String> = documents()
        .iter()
        .flat_map(|(_, t)| commands(t))
        .filter(|w| w[0] == "bmk-facts")
        .filter_map(|w| w.get(1).cloned())
        .collect();
    let subs: BTreeSet<String> = FACTS_HELP
        .lines()
        .filter_map(|l| l.strip_prefix("  bmk-facts ")?.split_whitespace().next().map(str::to_string))
        .collect();
    assert!(subs.len() >= 10, "{subs:?}");
    let missing: Vec<&String> = subs.iter().filter(|s| !used.contains(*s)).collect();
    assert!(missing.is_empty(), "bmk-facts subcommands with no example in the docs: {missing:?}");
}

// ---- The guides held to the library's examples.

/// The languages of the blocks of code a reader may copy into a program: each must be part of an example.
const HELD: [&str; 7] = ["rust", "js", "javascript", "mjs", "ts", "typescript", "html"];

/// The guides: the README and docs/ (as above), and the READMEs of the crates and of the npm package.
fn guides() -> Vec<(String, String)> {
    let mut out = documents();
    let mut more = vec![root().join("wasm/README.md")];
    for e in std::fs::read_dir(root().join("crates")).expect("crates") {
        let readme = e.expect("entry").path().join("README.md");
        if readme.exists() {
            more.push(readme);
        }
    }
    more.sort();
    out.extend(more.into_iter().map(|p| (p.display().to_string(), std::fs::read_to_string(&p).expect("readme"))));
    out
}

/// A text of the repository, by its path from the root, if it exists.
fn repo_text(path: &str) -> Option<String> {
    std::fs::read_to_string(root().join(path)).ok()
}

/// A block of code: the language of its fence, the source the line before it names
/// (`<!-- snippet: PATH -->`), and its lines.
#[derive(Debug, PartialEq)]
struct Block {
    lang: String,
    source: Option<String>,
    lines: Vec<String>,
}

fn blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut current: Option<Block> = None;
    let mut previous = "";
    for line in text.lines() {
        let fence = line.trim_start().starts_with("```");
        match current.take() {
            Some(block) if fence => out.push(block),
            Some(mut block) => {
                block.lines.push(line.to_string());
                current = Some(block);
            }
            None if fence => {
                let source = previous
                    .trim()
                    .strip_prefix("<!-- snippet: ")
                    .and_then(|s| s.strip_suffix(" -->"))
                    .map(str::to_string);
                let lang = line.trim_start().trim_start_matches('`').trim().to_string();
                current = Some(Block { lang, source, lines: Vec::new() });
            }
            None => {}
        }
        previous = line;
    }
    out
}

/// Lines without their common indentation and their trailing spaces.
fn dedent(lines: &[String]) -> Vec<String> {
    let indent =
        lines.iter().filter(|l| !l.trim().is_empty()).map(|l| l.len() - l.trim_start().len()).min().unwrap_or(0);
    lines.iter().map(|l| if l.trim().is_empty() { String::new() } else { l[indent..].trim_end().to_string() }).collect()
}

/// Whether `snippet` is a run of consecutive lines of `source`, indentation aside.
fn is_part_of(snippet: &[String], source: &str) -> bool {
    let want = dedent(snippet);
    let lines: Vec<String> = source.lines().map(str::to_string).collect();
    !want.is_empty() && lines.windows(want.len()).any(|w| dedent(w) == want)
}

/// The examples the CI runs: `crates/<crate>/examples/<name>.rs` (step test of scripts/ci.sh) and
/// the files of `wasm/examples/` (step wasm, wasm/package.test.mjs).
fn is_example(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["crates", _, "examples", name] if name.ends_with(".rs"))
        || matches!(parts.as_slice(), ["wasm", "examples", name]
            if name.ends_with(".js") || name.ends_with(".mjs") || name.ends_with(".html"))
}

/// The problems of the blocks of code of one guide: a block with no source, a source that is not an
/// example the CI runs or does not exist, a block that is not part of its source.
fn snippet_problems(file: &str, text: &str, read: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out = Vec::new();
    for b in blocks(text).into_iter().filter(|b| HELD.contains(&b.lang.as_str())) {
        let Some(source) = &b.source else {
            out.push(format!("{file}: a {} block names no source", b.lang));
            continue;
        };
        if !is_example(source) {
            out.push(format!("{file}: {source} is not an example the CI runs"));
        } else {
            match read(source) {
                None => out.push(format!("{file}: {source} does not exist")),
                Some(code) if !is_part_of(&b.lines, &code) => {
                    out.push(format!("{file}: a block is not part of {source}"))
                }
                Some(_) => {}
            }
        }
    }
    out
}

/// The texts of a guide a reader may type: its inline code, and the lines of its blocks that are not
/// held as snippets.
fn typed(text: &str) -> Vec<String> {
    let mut out: Vec<String> = blocks(text)
        .into_iter()
        .filter(|b| !HELD.contains(&b.lang.as_str()))
        .flat_map(|b| b.lines.into_iter())
        .map(|l| l.split("  #").next().unwrap_or_default().trim().to_string())
        .collect();
    let mut prose = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            inside = !inside;
        } else if !inside {
            prose.push_str(line);
            prose.push(' ');
        }
    }
    out.extend(prose.split('`').skip(1).step_by(2).map(str::to_string));
    out
}

/// The kit's version, from `[workspace.package]`.
fn workspace_version() -> String {
    let cargo = repo_text("Cargo.toml").expect("Cargo.toml");
    let section = cargo.split("\n[").find(|s| s.starts_with("workspace.package]")).expect("[workspace.package]");
    section.lines().find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"')).expect("version").to_string()
}

/// Whether the crate `name` says `publish = true` in its manifest.
fn published(name: &str) -> bool {
    repo_text(&format!("crates/{name}/Cargo.toml")).is_some_and(|m| m.lines().any(|l| l == "publish = true"))
}

/// The problems of what a guide gives to type: `cargo run -p C --example E` for an example that does
/// not exist, `npm install` of another package than the kit's, `node F` for a script that is not in
/// the repository, a dependency on a crate that is not published, at another version, or from
/// another repository.
fn command_problems(file: &str, text: &str, read: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let package: serde_json::Value =
        serde_json::from_str(&read("wasm/package.json").unwrap_or_default()).unwrap_or_default();
    let version = workspace_version();
    let mut out = Vec::new();
    for line in typed(text) {
        // A dependency line is read as it is written: its quotes matter.
        if let Some((krate, value)) = line.split_once(" = ").filter(|(k, _)| k.starts_with("bmk-")) {
            if !published(krate) {
                out.push(format!("{file}: {line}: {krate} is not published"));
            }
            if let Some(v) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                if !format!("{version}.").starts_with(&format!("{v}.")) {
                    out.push(format!("{file}: {line}: the kit is version {version}"));
                }
            } else if !value.contains("git = \"https://github.com/btcmigrationkit/btc-migration-kit\"") {
                out.push(format!("{file}: {line}: not the kit's repository"));
            }
            continue;
        }
        let w = words(&line);
        let w: Vec<&str> = w.iter().map(String::as_str).collect();
        match w.as_slice() {
            ["cargo", "run", .., "-p", krate, "--example", example] => {
                if read(&format!("crates/{krate}/examples/{example}.rs")).is_none() {
                    out.push(format!("{file}: {line}: no example {example} in {krate}"));
                }
            }
            ["npm", "install", name] if !name.starts_with('/') => {
                if Some(*name) != package["name"].as_str() {
                    out.push(format!("{file}: {line}: the package is {}", package["name"]));
                }
            }
            ["node", rest @ ..] => {
                if let Some(script) = rest.iter().find(|a| a.ends_with(".mjs") || a.ends_with(".js")) {
                    if read(script).is_none() {
                        out.push(format!("{file}: {line}: {script} is not in the repository"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[test]
fn passing_every_snippet_of_the_guides_is_part_of_an_example_the_ci_runs() {
    let mut found = Vec::new();
    let mut count = 0;
    for (file, text) in guides() {
        count += blocks(&text).iter().filter(|b| HELD.contains(&b.lang.as_str())).count();
        found.extend(snippet_problems(&file, &text, &repo_text));
        found.extend(command_problems(&file, &text, &repo_text));
    }
    assert!(count >= 15, "only {count} snippets found");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn breaking_a_changed_line_a_block_without_source_or_from_elsewhere_and_a_wrong_command_are_caught() {
    let code = |path: &str| match path {
        "crates/bmk-x/examples/a.rs" => Some("fn main() {\n    let a = 1;\n    let b = 2;\n}\n".to_string()),
        "wasm/package.json" => Some(r#"{ "name": "@btcmigrationkit/wasm" }"#.to_string()),
        _ => None,
    };
    let guide = |source: &str, body: &str| format!("<!-- snippet: {source} -->\n```rust\n{body}\n```\n");
    assert!(snippet_problems("g", &guide("crates/bmk-x/examples/a.rs", "let a = 1;\nlet b = 2;"), &code).is_empty());
    assert_eq!(
        snippet_problems("g", &guide("crates/bmk-x/examples/a.rs", "let a = 1;\nlet b = 3;"), &code),
        ["g: a block is not part of crates/bmk-x/examples/a.rs"]
    );
    assert_eq!(snippet_problems("g", "```rust\nlet a = 1;\n```\n", &code), ["g: a rust block names no source"]);
    assert_eq!(
        snippet_problems("g", &guide("crates/bmk-x/src/lib.rs", "let a = 1;"), &code),
        ["g: crates/bmk-x/src/lib.rs is not an example the CI runs"]
    );
    assert_eq!(
        snippet_problems("g", &guide("crates/bmk-x/examples/b.rs", "let a = 1;"), &code),
        ["g: crates/bmk-x/examples/b.rs does not exist"]
    );
    // Lines of the example, but not consecutive ones.
    assert_eq!(
        snippet_problems("g", &guide("crates/bmk-x/examples/a.rs", "fn main() {\n    let b = 2;"), &code).len(),
        1
    );
    let typed = "`cargo run -p bmk-x --example b` and `npm install @someone/wasm` and `node web/nope.mjs`\n";
    assert_eq!(command_problems("g", typed, &code).len(), 3, "{:?}", command_problems("g", typed, &code));
    let toml =
        "```toml\nbmk-sources = \"0.1\"\nbmk-ops = \"9.9\"\nbmk-core = { git = \"https://example.org/fork\" }\n```\n";
    assert_eq!(command_problems("g", toml, &code).len(), 3, "{:?}", command_problems("g", toml, &code));
}

#[test]
fn neutral_indentation_trailing_spaces_and_blocks_of_other_languages_do_not_change_anything() {
    let code =
        |_: &str| Some("fn main() {\n    let a = 1;   \n    if a > 0 {\n        let b = a;\n    }\n}\n".to_string());
    let indented =
        "<!-- snippet: crates/bmk-x/examples/a.rs -->\n```rust\nlet a = 1;\nif a > 0 {\n    let b = a;\n}\n```\n";
    let as_is = "<!-- snippet: crates/bmk-x/examples/a.rs -->\n```rust\n    let a = 1;\n    if a > 0 {\n        let b = a;\n    }\n```\n";
    assert!(snippet_problems("g", indented, &code).is_empty());
    assert!(snippet_problems("g", as_is, &code).is_empty());
    for lang in ["", "text", "toml", "json", "sh"] {
        assert!(snippet_problems("g", &format!("```{lang}\nanything at all\n```\n"), &code).is_empty(), "{lang}");
    }
    assert_eq!(blocks("text\n```rust\nlet a = 1;\n```\nmore\n").len(), 1);
}

#[test]
fn inverse_every_example_is_shown_in_a_guide_and_every_published_crate_has_a_readme() {
    let shown: BTreeSet<String> = guides().iter().flat_map(|(_, t)| blocks(t)).filter_map(|b| b.source).collect();
    let mut examples = Vec::new();
    for e in std::fs::read_dir(root().join("crates")).expect("crates") {
        let dir = e.expect("entry").path();
        let name = dir.file_name().expect("name").to_string_lossy().into_owned();
        if published(&name) {
            assert!(dir.join("README.md").exists(), "{name} has no README");
        }
        let Ok(files) = std::fs::read_dir(dir.join("examples")) else { continue };
        for f in files {
            let f = f.expect("entry").file_name().to_string_lossy().into_owned();
            if f.ends_with(".rs") {
                assert!(published(&name), "{name} has examples but is not published");
                examples.push(format!("crates/{name}/examples/{f}"));
            }
        }
    }
    examples.extend(["wasm/examples/node.mjs".to_string(), "wasm/examples/browser.js".to_string()]);
    assert!(examples.len() >= 6, "{examples:?}");
    let missing: Vec<&String> = examples.iter().filter(|e| !shown.contains(*e)).collect();
    assert!(missing.is_empty(), "examples no guide shows: {missing:?}");
}

#[test]
fn derived_the_examples_data_are_the_migration_vector_they_copy() {
    let vectors: serde_json::Value =
        serde_json::from_str(&repo_text("vectors/migration/migration-vectors-1.json").expect("vectors")).expect("JSON");
    let case = vectors["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
    let copy: serde_json::Value =
        serde_json::from_str(&repo_text("crates/bmk-ops/examples/data/wpkh-at-rest.json").expect("data"))
            .expect("JSON");
    assert_eq!(&copy, case, "crates/bmk-ops/examples/data/wpkh-at-rest.json is not the vector's case: copy it again");
    // The PSBT of the transport's example, joined from its pieces, is the vector's.
    let example = repo_text("crates/bmk-transport/examples/qr_parts.rs").expect("example");
    let pieces = example.split("concat!(").nth(1).expect("concat!").split(");").next().expect("end");
    let psbt: String = pieces.split('"').skip(1).step_by(2).collect();
    assert_eq!(psbt, case["psbts"][0]["base64"].as_str().expect("PSBT"));
    // The version a guide asks for is the kit's.
    assert!(guides().iter().any(|(_, t)| t.contains("bmk-ops = \"0.1\"")));
    assert!(workspace_version().starts_with("0.1."));
}

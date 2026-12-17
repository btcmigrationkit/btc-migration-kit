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

/// The README and every Markdown file of docs/, its folders included.
fn documents() -> Vec<(String, String)> {
    let mut files = vec![root().join("README.md")];
    markdown_under(&root().join("docs"), &mut files);
    files.sort();
    files.into_iter().map(|p| (p.display().to_string(), std::fs::read_to_string(&p).expect("doc"))).collect()
}

/// The Markdown files under `dir`, at any depth.
fn markdown_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).expect("folder") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            markdown_under(&p, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            out.push(p);
        }
    }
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

// ---- The command reference (docs/command-line/reference/) held to the tools' own help.
//
// Under a heading that names a command with a help of its own (`bmk` and each of its subcommands,
// `bmk-facts`, `bmk-custody`, `bmk-api`), the first block of code is that help, as the tool gives it.
// After a change of the tools, `BMK_WRITE_DOCS=1 cargo test -p bmk-cli --test docs` writes it again.

/// Where the reference pages are, in docs/.
const REFERENCE: &str = "command-line/reference";

/// What a heading of the command reference names: a command with a help of its own (the help, as the
/// tool gives it), a command of a tool whose help covers it, or nothing the tools know.
#[derive(Debug, PartialEq)]
enum Named {
    Help(String),
    Covered,
    Unknown,
}

/// The header of a tool's source after its title: its usage, its notes and its exit codes, as written.
fn header_help(source: &str) -> String {
    let lines: Vec<&str> = source
        .lines()
        .take_while(|l| l.starts_with("//!"))
        .map(|l| l.trim_start_matches("//!"))
        .map(|l| l.strip_prefix(' ').unwrap_or(l))
        .collect();
    let rest: Vec<&str> = lines.into_iter().skip_while(|l| !l.is_empty()).skip(1).collect();
    format!("{}\n", rest.join("\n").trim_end())
}

fn bmk_help(args: &[&str]) -> Option<String> {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk");
    o.status.success().then(|| format!("{}\n", String::from_utf8_lossy(&o.stdout).trim_end()))
}

fn named(command: &str) -> Named {
    let w: Vec<&str> = command.split(' ').collect();
    let help = |h: Option<String>| h.map_or(Named::Unknown, Named::Help);
    match w.as_slice() {
        ["bmk"] => help(bmk_help(&["--help"])),
        ["bmk", "help"] => Named::Unknown,
        ["bmk", sub] => help(bmk_help(&[*sub, "--help"])),
        ["bmk-facts"] => Named::Help(format!("{}\n", FACTS_HELP.trim_end())),
        ["bmk-custody"] => Named::Help(header_help(CUSTODY_SOURCE)),
        ["bmk-api"] => Named::Help(header_help(API_SOURCE)),
        [tool @ ("bmk-facts" | "bmk-custody"), sub] if documented(tool, Some(*sub)).is_some() => Named::Covered,
        _ => Named::Unknown,
    }
}

/// The command a heading names: a heading whose whole text is one command of the tools in backticks.
fn heading_command(line: &str) -> Option<String> {
    let text = line.trim_end().trim_start_matches('#');
    if text.len() == line.trim_end().len() || !text.starts_with(' ') {
        return None;
    }
    let inner = text.trim().strip_prefix('`')?.strip_suffix('`')?;
    TOOLS.contains(&inner.split(' ').next()?).then(|| inner.to_string())
}

/// A page of the command reference with each help written again: under a heading that names a command
/// with a help of its own, the first block of code is that help. Also the faults (a heading of no
/// command, a help heading with no block before the next heading) and the number of helps.
fn with_help(page: &str, text: &str, named: &dyn Fn(&str) -> Named) -> (String, Vec<String>, usize) {
    let mut out = String::new();
    let mut problems = Vec::new();
    let mut helps = 0;
    let mut pending: Option<(String, String)> = None;
    let (mut inside, mut replacing) = (false, false);
    for line in text.split_inclusive('\n') {
        let fence = line.trim_start().starts_with("```");
        if replacing {
            if fence {
                out.push_str(line);
                replacing = false;
            }
            continue;
        }
        if inside {
            inside = !fence;
            out.push_str(line);
            continue;
        }
        if fence {
            out.push_str(line);
            match pending.take() {
                Some((_, help)) => {
                    out.push_str(&help);
                    replacing = true;
                    helps += 1;
                }
                None => inside = true,
            }
            continue;
        }
        if line.starts_with('#') {
            if let Some((command, _)) = pending.take() {
                problems.push(format!("{page}: {command} has no block for its help before the next heading"));
            }
            if let Some(command) = heading_command(line) {
                match named(&command) {
                    Named::Help(help) => pending = Some((command, help)),
                    Named::Covered => {}
                    Named::Unknown => problems.push(format!("{page}: {command} is not a command of the tools")),
                }
            }
        }
        out.push_str(line);
    }
    if let Some((command, _)) = pending {
        problems.push(format!("{page}: {command} has no block for its help"));
    }
    (out, problems, helps)
}

/// The reference pages.
fn reference_pages() -> Vec<PathBuf> {
    let mut files = Vec::new();
    markdown_under(&root().join("docs").join(REFERENCE), &mut files);
    files.sort();
    files
}

/// A text without its blocks of code.
fn prose(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            inside = !inside;
        } else if !inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The commands the reference pages name in their headings.
fn reference_commands() -> BTreeSet<String> {
    reference_pages()
        .iter()
        .flat_map(|p| {
            prose(&std::fs::read_to_string(p).expect("page")).lines().filter_map(heading_command).collect::<Vec<_>>()
        })
        .collect()
}

/// The subcommands `bmk --help` lists, `help` aside.
fn bmk_subcommands() -> Vec<String> {
    bmk_help(&["--help"])
        .expect("bmk --help")
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .filter(|s| s != "help")
        .collect()
}

#[test]
fn passing_the_command_reference_holds_each_tool_s_help_as_the_tool_gives_it() {
    let write = std::env::var_os("BMK_WRITE_DOCS").is_some();
    let mut found = Vec::new();
    let mut helps = 0;
    for path in reference_pages() {
        let page = path.display().to_string();
        let text = std::fs::read_to_string(&path).expect("page");
        let (fresh, problems, n) = with_help(&page, &text, &named);
        found.extend(problems);
        helps += n;
        if fresh != text {
            if write {
                std::fs::write(&path, &fresh).expect("write");
            } else {
                found.push(format!(
                    "{page}: a help is not the tool's (BMK_WRITE_DOCS=1 cargo test -p bmk-cli --test docs)"
                ));
            }
        }
    }
    // bmk and each of its subcommands, bmk-facts, bmk-custody and bmk-api.
    assert_eq!(helps, bmk_subcommands().len() + 4, "helps found in docs/{REFERENCE}");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn breaking_a_stale_help_a_heading_of_no_command_and_a_help_without_its_block_are_caught() {
    let tools = |c: &str| match c {
        "bmk plan" => Named::Help("Usage: bmk plan\n  --fee-rate\n".to_string()),
        "bmk-facts esplora" => Named::Covered,
        _ => Named::Unknown,
    };
    // A help that is not the tool's is written again, so a page holding it is not the page written.
    let stale = "# R\n\n## `bmk plan`\n\n```text\nUsage: bmk plan\n```\n";
    let (fresh, problems, helps) = with_help("r.md", stale, &tools);
    assert!(problems.is_empty() && helps == 1 && fresh != stale);
    assert_eq!(fresh, "# R\n\n## `bmk plan`\n\n```text\nUsage: bmk plan\n  --fee-rate\n```\n");
    let (_, problems, _) =
        with_help("r.md", "## `bmk migrate`\n\n## `bmk plan`\n\n## Examples\n\n```\nx\n```\n", &tools);
    assert_eq!(
        problems,
        [
            "r.md: bmk migrate is not a command of the tools",
            "r.md: bmk plan has no block for its help before the next heading"
        ]
    );
    let (_, problems, _) = with_help("r.md", "## `bmk plan`\n\nNo block.\n", &tools);
    assert_eq!(problems, ["r.md: bmk plan has no block for its help"]);
    // The real tools know none of these.
    for unknown in ["bmk migrate", "bmk help", "bmk-facts nowhere", "bmk-custody sign", "bitcoin-cli getinfo"] {
        assert_eq!(named(unknown), Named::Unknown, "{unknown}");
    }
}

#[test]
fn neutral_writing_the_reference_again_changes_nothing_and_a_heading_in_a_block_of_code_is_not_read() {
    // Each reference page, written again from the tools, is itself, and so is the result written again.
    for path in reference_pages() {
        let text = std::fs::read_to_string(&path).expect("page");
        let (once, _, _) = with_help("p", &text, &named);
        let (twice, _, _) = with_help("p", &once, &named);
        assert_eq!(once, twice, "{}", path.display());
    }
    // A heading in prose that names no tool, a command heading inside a block of code: neither is read.
    let page = "# Title\n\n## Examples\n\n```\n## `bmk nothing`\n```\n\n---\n\nText.\n";
    let (same, problems, helps) = with_help("p.md", page, &named);
    assert!(same == page && problems.is_empty() && helps == 0);
    assert_eq!(heading_command("## Examples"), None);
    assert_eq!(heading_command("##`bmk plan`"), None);
    assert_eq!(heading_command("### `bmk-facts esplora`"), Some("bmk-facts esplora".to_string()));
}

#[test]
fn inverse_every_command_and_mode_of_the_tools_has_its_section_in_the_reference() {
    let in_reference = reference_commands();
    let mut wanted: BTreeSet<String> = ["bmk", "bmk-facts", "bmk-custody", "bmk-api"].map(String::from).into();
    wanted.extend(bmk_subcommands().into_iter().map(|s| format!("bmk {s}")));
    for line in FACTS_HELP.lines() {
        if let Some(rest) = line.strip_prefix("  bmk-facts ") {
            wanted.insert(format!("bmk-facts {}", rest.split_whitespace().next().expect("mode")));
        }
    }
    wanted.extend(
        ["pubkey", "approve", "check", "log-checkpoint", "log-verify", "export"].map(|s| format!("bmk-custody {s}")),
    );
    assert!(wanted.len() >= 25, "{wanted:?}");
    let missing: Vec<&String> = wanted.iter().filter(|c| !in_reference.contains(*c)).collect();
    assert!(missing.is_empty(), "no section in docs/{REFERENCE} for {missing:?}");
    // And the other way: the reference names no command the tools do not know.
    let unknown: Vec<&String> = in_reference.iter().filter(|c| named(c) == Named::Unknown).collect();
    assert!(unknown.is_empty(), "{unknown:?}");
}

#[test]
fn derived_the_reference_shows_every_option_the_tools_document_and_the_headers_as_written() {
    // Every option bmk's subcommands print, every option of bmk-facts' help: each is in the reference.
    let text: String = reference_pages().iter().map(|p| std::fs::read_to_string(p).expect("page")).collect();
    let mut options = BTreeSet::new();
    for sub in bmk_subcommands() {
        options.extend(documented("bmk", Some(sub.as_str())).expect("subcommand"));
    }
    for line in FACTS_HELP.lines().filter_map(|l| l.strip_prefix("  bmk-facts ")) {
        options.extend(documented("bmk-facts", line.split_whitespace().next()).expect("mode"));
    }
    assert!(options.len() >= 40, "{options:?}");
    let absent: Vec<&String> = options.iter().filter(|o| !text.contains(o.as_str())).collect();
    assert!(absent.is_empty(), "options the reference does not show: {absent:?}");
    // The usage of bmk-custody and bmk-api is their source's header, title aside.
    assert!(header_help(CUSTODY_SOURCE).starts_with("  bmk-custody pubkey --secret-key-file KEY\n"));
    assert!(header_help(API_SOURCE).starts_with("  bmk-api --listen 127.0.0.1:PORT"));
    assert!(!header_help(API_SOURCE).contains("`bmk-api`:"), "the title line is left out");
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
/// lists has an example in the docs (`index-sync` and `electrum-tip` had none; the command reference
/// of docs/command-line/reference/bmk-facts.md shows each one).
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
    // bmk-sources at the kit's own version, so that its one fault is that it is not published.
    let kit_version = workspace_version();
    let kit_requirement = kit_version.rsplit_once('.').expect("a version X.Y.Z").0;
    let toml_block = format!(
        "```toml\n\
         bmk-sources = \"{kit_requirement}\"\n\
         bmk-ops = \"9.9\"\n\
         bmk-core = {{ git = \"https://example.org/fork\" }}\n\
         ```\n"
    );
    let toml_problems = command_problems("g", &toml_block, &code);
    assert_eq!(toml_problems.len(), 3, "{toml_problems:?}");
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
    // The version a guide asks for is the kit's: Cargo reads "0.y" as any 0.y.z, so a guide that
    // names the kit's minor version takes every compatible release of it and no breaking one.
    let kit_version = workspace_version();
    let mut version_parts = kit_version.split('.');
    let major_version = version_parts.next().expect("major version");
    let minor_version = version_parts.next().expect("minor version");
    let requirement_line = format!("bmk-ops = \"{major_version}.{minor_version}\"");
    assert!(
        guides().iter().any(|(_, guide_text)| guide_text.contains(&requirement_line)),
        "no guide asks for {requirement_line}, the kit being {kit_version}"
    );
}

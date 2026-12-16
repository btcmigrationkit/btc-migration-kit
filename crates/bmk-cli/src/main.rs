//! `bmk`: the exposure scanner's command line.
//!
//! It reads local files only and opens no network connection: the chain facts
//! come from a JSON file (`--facts`). Exit codes:
//!
//! * 0: the report was written;
//! * 1: internal error;
//! * 2: usage error (bad or missing arguments);
//! * 3: an input (descriptor, extended key, address list, declaration) was refused;
//! * 4: the facts file was refused, or describes another network;
//! * 5: the report could not be written;
//! * 6: `vectors`: a test vector failed;
//! * 7: `finalize` or `after`: a check before or after the broadcast failed; after it, the migration
//!   is not complete yet (a transaction waits): run `after` again later;
//! * 8: `after`: an alert, to act on now: coins paid to a migrated address, or planned inputs spent by
//!   a transaction no version of the plan made.
//!
//! No message repeats what the command could not use, whether or not it looks
//! like a secret: a path that cannot be opened, read or written is named by
//! its option and its rank among that option's values (`path of --addresses
//! no. 2`), and
//! a command line that cannot be read is answered with the kind of the fault,
//! the option and the position of the argument at fault, and the usage, never
//! with the text of an argument. A path the command would make a file or a
//! folder of (`--out`, `--out-dir`, `--log`) that looks like private key
//! material or a recovery phrase in one of its components is refused with
//! exit code 2 before anything is read or written: no file takes such a name.

#![forbid(unsafe_code)]

mod files;
mod migrate;

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bitcoin::hex::DisplayHex;
use bmk_core::vectors::{run_reference_vectors, run_text_vectors};
use bmk_inputs::secrets::path_holds_secret;
use bmk_scan::report::Report;
use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Args, CommandFactory, Parser, Subcommand};

pub(crate) const EXIT_INTERNAL: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_INPUT: u8 = 3;
const EXIT_FACTS: u8 = 4;
const EXIT_OUTPUT: u8 = 5;
const EXIT_VECTORS: u8 = 6;

const MAX_FACTS_BYTES: u64 = 256 << 20;
const MAX_LIST_BYTES: u64 = 64 << 20;
const MAX_MESSAGE_BYTES: u64 = 1 << 20;

const TEXT_VECTORS: &str = include_str!("../../../vectors/bip362-0.8.1-text.json");
const REFERENCE_VECTORS: &str = include_str!("../../../vectors/reference/test_vectors.json");

#[derive(Parser)]
#[command(
    name = "bmk",
    version,
    about = "Classifies Bitcoin outputs under BIP 362 (output public key exposure). Offline: reads local files only.",
    after_help = "Exit codes: 0 report written, 1 internal error, 2 usage error, 3 input refused, \
                  4 facts refused or for another network, 5 report not written, 6 a test vector failed, \
                  7 a check before or after broadcast failed (after it: not complete yet, run it again later), \
                  8 after: an alert to act on now."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Classify the unspent outputs of descriptors, extended public keys or address lists.
    Scan(ScanArgs),
    /// Run the BIP 362 test vectors.
    Vectors(VectorsArgs),
    /// Write the PDF of a report (the same report always gives the same bytes; a report whose digest
    /// does not match is refused).
    ReportPdf(ReportPdfArgs),
    /// Plan the migration of the exposed outputs of a report to fresh hash-committed destinations.
    Plan(migrate::PlanArgs),
    /// Write the PSBT of each transaction of a plan for a signer, with its QR parts.
    Psbt(migrate::PsbtArgs),
    /// Verify the signers' answers and hold the finalized transaction to the plan before broadcast.
    Finalize(migrate::FinalizeArgs),
    /// Verify on chain, from a report before and a report after, that the migration happened.
    After(migrate::AfterArgs),
}

#[derive(Args)]
struct ReportPdfArgs {
    /// The JSON report written by `bmk scan`.
    #[arg(long, value_name = "PATH")]
    report: PathBuf,
    /// Where to write the PDF.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

#[derive(Args)]
struct ScanArgs {
    /// Chain facts file (format chain-facts/1, see docs/FACTS-FORMAT.md).
    #[arg(long, value_name = "PATH")]
    facts: PathBuf,
    /// Network: bitcoin, testnet, testnet4, signet or regtest.
    #[arg(long, value_name = "NETWORK")]
    network: String,
    /// A public output descriptor (repeatable).
    #[arg(long = "descriptor", value_name = "DESCRIPTOR")]
    descriptors: Vec<String>,
    /// A file of descriptors, one per line, or Bitcoin Core listdescriptors output (repeatable).
    #[arg(long = "descriptor-file", value_name = "PATH")]
    descriptor_files: Vec<PathBuf>,
    /// An extended public key, BIP 32 or SLIP-132, optionally with a [fingerprint/path] origin whose
    /// purpose names its script type (repeatable).
    #[arg(long = "xpub", value_name = "KEY")]
    xpubs: Vec<String>,
    /// A file of addresses, one per line (repeatable).
    #[arg(long = "addresses", value_name = "PATH")]
    address_files: Vec<PathBuf>,
    /// Consecutive unused scripts to derive past the last used one, per ranged descriptor (1 to 100000).
    #[arg(long, value_name = "N", default_value_t = 20)]
    gap_limit: u32,
    /// Declare an extended public key as given to a third party (repeatable).
    #[arg(long = "disclosed-xpub", value_name = "KEY")]
    disclosed_xpubs: Vec<String>,
    /// Declare a published BIP 137 signed message, armored (repeatable).
    #[arg(long = "signed-message", value_name = "PATH")]
    signed_messages: Vec<PathBuf>,
    /// Where to write the JSON report; standard output when absent or "-".
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct VectorsArgs {
    /// Path to test_vectors.json of the BIP 362 reference implementation.
    #[arg(long, value_name = "PATH")]
    reference: Option<PathBuf>,
}

struct Failure {
    code: u8,
    message: String,
}

fn fail(code: u8, message: impl Into<String>) -> Failure {
    Failure { code, message: message.into() }
}

/// A refusal of bmk-ops (the operations shared with the local API) as the command line's failure: its
/// exit code and its message.
fn failure_of(refused: bmk_ops::Failure) -> Failure {
    fail(refused.code, refused.message)
}

/// A path as error messages name it: by the option that gave it and its rank among that option's
/// values ("(path of --addresses no. 2)"), never by its text. A path that cannot be opened may be a
/// secret typed where a path is expected: whether or not it looks like one, it is not repeated.
fn shown(path: &Path) -> String {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    path_given(path, &arguments)
}

/// [`shown`] for the command line `arguments` (without the program's name). A path the command made
/// in a folder it was given is named by its file name, which the command chose, and by the folder's
/// option.
fn path_given(path: &Path, arguments: &[OsString]) -> String {
    if let Some(given) = given_with(path.as_os_str(), arguments) {
        return format!("(path of {given})");
    }
    if let (Some(folder), Some(name)) = (path.parent(), path.file_name()) {
        if let Some(given) = given_with(folder.as_os_str(), arguments) {
            return format!("({} in the folder of {given})", name.to_string_lossy());
        }
    }
    "(a path of the command line)".to_string()
}

/// "--addresses no. 2": the option whose value `value` is, as `--option VALUE` or `--option=VALUE`,
/// and which of that option's values it is, from 1. The option's name is one the command line
/// accepted, since it was parsed.
fn given_with(value: &OsStr, arguments: &[OsString]) -> Option<String> {
    let mut uses: Vec<(&[u8], usize)> = Vec::new();
    for (i, argument) in arguments.iter().enumerate() {
        let bytes = argument.as_encoded_bytes();
        let Some(option) = bytes.strip_prefix(b"--").filter(|option_name| !option_name.is_empty()) else { continue };
        let (name, inline) = match option.iter().position(|&byte| byte == b'=') {
            Some(at) => (&option[..at], Some(&option[at + 1..])),
            None => (option, None),
        };
        let rank = match uses.iter_mut().find(|(used_name, _)| *used_name == name) {
            Some((_, count)) => {
                *count += 1;
                *count
            }
            None => {
                uses.push((name, 1));
                1
            }
        };
        let holds = match inline {
            Some(inline_value) => inline_value == value.as_encoded_bytes(),
            None => arguments.get(i + 1).is_some_and(|next| next.as_os_str() == value),
        };
        if holds {
            return Some(format!("--{} no. {rank}", String::from_utf8_lossy(name)));
        }
    }
    None
}

/// A path the command wrote, as its summary names it: its text. A path that looks like a secret is
/// refused before anything is written ([`no_secret_path`]), so none reaches the summary.
fn written(path: &Path) -> String {
    path.display().to_string()
}

/// Refuses a path the command would make a file or a folder of (`--out`, `--out-dir`, `--log`)
/// when one of its components looks like private key material or a recovery phrase
/// ([`bmk_inputs::secrets::path_holds_secret`]): such a text was typed where a path is expected,
/// and it never becomes a file's name. Checked before anything is read or written; the path is
/// named by its option, never repeated.
fn no_secret_path(path: &Path) -> Result<(), Failure> {
    if path_holds_secret(path) {
        return Err(fail(
            EXIT_USAGE,
            format!(
                "refused {}: it looks like private key material or a recovery phrase; no file is made of \
                 that name, nothing was written, and the text is not repeated here",
                shown(path)
            ),
        ));
    }
    Ok(())
}

/// The answer to a command line the parser refused: the kind of the fault, the option it concerns
/// and the position of the argument at fault, then the usage. Never the parser's own message,
/// which quotes the argument it could not use: that may be a secret typed in the wrong place,
/// whether or not it looks like one. Only the names of the command's own options, subcommands and
/// values are written.
fn usage_error(parse_error: &clap::Error, arguments: &[OsString]) -> String {
    let texts: Vec<String> = arguments.iter().skip(1).map(|argument| argument.to_string_lossy().into_owned()).collect();
    let mut command = Cli::command();
    command.build();
    // The command named, if any: its usage, and which of its options take a value.
    let named = texts
        .first()
        .and_then(|first| command.find_subcommand(first))
        .map(|subcommand| subcommand.get_name().to_string());
    let command = match named.as_deref() {
        Some(name) => command.find_subcommand_mut(name).expect("found above").clone(),
        None => command,
    };
    let takes_value = |argument: &str| {
        argument.strip_prefix("--").filter(|option_text| !option_text.contains('=')).is_some_and(|long| {
            command
                .get_arguments()
                .any(|defined| defined.get_long() == Some(long) && defined.get_action().takes_values())
        })
    };
    let ours = |kind: ContextKind| match parse_error.get(kind) {
        Some(ContextValue::String(text)) => Some(text.clone()),
        Some(ContextValue::Strings(texts)) => Some(texts.join(", ")),
        _ => None,
    };
    let theirs = |kind: ContextKind| match parse_error.get(kind) {
        Some(ContextValue::String(text)) => Some(text.clone()),
        _ => None,
    };
    let at = |position: Option<usize>| match position {
        Some(index) => format!("argument {} of the command line, not repeated here", index + 1),
        None => "not repeated here".to_string(),
    };
    // An argument that stands alone where the parser found the text at fault: not the value of an
    // option before it.
    let alone = |text: Option<String>| {
        let text = text?;
        (0..texts.len()).find(|&i| texts[i] == text && !(i > 0 && takes_value(&texts[i - 1])))
    };
    // The value of `option` ("--gap-limit <N>" names "--gap-limit"), given after it or after `=`.
    let value_of = |option: &str, value: &str| {
        let long = option.split(' ').next().unwrap_or(option);
        (0..texts.len())
            .find(|&i| (i > 0 && texts[i - 1] == long && texts[i] == value) || texts[i] == format!("{long}={value}"))
    };
    let option = ours(ContextKind::InvalidArg);
    let mut lines = Vec::new();
    match parse_error.kind() {
        ErrorKind::UnknownArgument => {
            lines.push(format!("unexpected argument: {}", at(alone(theirs(ContextKind::InvalidArg)))));
            if let Some(similar) = ours(ContextKind::SuggestedArg) {
                lines.push(format!("  tip: an option of this command is {similar}"));
            }
        }
        ErrorKind::InvalidSubcommand => {
            lines.push(format!("unknown command: {}", at(alone(theirs(ContextKind::InvalidSubcommand)))));
            if let Some(similar) = ours(ContextKind::SuggestedSubcommand) {
                lines.push(format!("  tip: a command of the kit is {similar}"));
            }
        }
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            let option = option.unwrap_or_else(|| "an option".to_string());
            match theirs(ContextKind::InvalidValue).filter(|invalid| !invalid.is_empty()) {
                Some(value) => lines.push(format!("invalid value for {option}: {}", at(value_of(&option, &value)))),
                None => lines.push(format!("a value is required for {option}")),
            }
            if let Some(values) = ours(ContextKind::ValidValue) {
                lines.push(format!("  possible values: {values}"));
            }
        }
        ErrorKind::TooManyValues => {
            let option = option.unwrap_or_else(|| "an option".to_string());
            let value = theirs(ContextKind::InvalidValue).unwrap_or_default();
            lines.push(format!("too many values for {option}: {}", at(alone(Some(value)))));
        }
        ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues | ErrorKind::NoEquals => {
            lines.push(format!("wrong number of values for {}", option.unwrap_or_else(|| "an option".to_string())));
        }
        ErrorKind::ArgumentConflict => {
            let option = option.unwrap_or_else(|| "an option".to_string());
            match ours(ContextKind::PriorArg) {
                Some(prior) if prior != option => lines.push(format!("{option} cannot be used with {prior}")),
                _ => lines.push(format!("{option} cannot be given more than once")),
            }
        }
        ErrorKind::MissingRequiredArgument => {
            lines.push(format!("required arguments were not given: {}", option.unwrap_or_default()));
        }
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            let names: Vec<&str> = command.get_subcommands().map(|subcommand| subcommand.get_name()).collect();
            lines.push(format!("a command is required: {}", names.join(", ")));
        }
        ErrorKind::InvalidUtf8 => lines.push("an argument is not valid UTF-8 text".to_string()),
        _ => lines.push("the command line cannot be read".to_string()),
    }
    // The usage, built from the command's definition alone.
    let mut command = command;
    let usage = command.render_usage().to_string();
    let help = match named {
        Some(name) => format!("bmk {name} --help"),
        None => "bmk --help".to_string(),
    };
    format!("error: {}\n\n{}\n\nFor more information, try '{help}'.", lines.join("\n"), usage.trim_end())
}

fn read_limited(path: &Path, limit: u64, what: &str, code: u8) -> Result<Vec<u8>, Failure> {
    let file =
        File::open(path).map_err(|error| fail(code, format!("cannot open the {what} {}: {error}", shown(path))))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| fail(code, format!("cannot read the {what} {}: {error}", shown(path))))?;
    if bytes.len() as u64 > limit {
        return Err(fail(code, format!("the {what} {} is larger than {limit} bytes", shown(path))));
    }
    Ok(bytes)
}

fn read_text(path: &Path, limit: u64, what: &str, code: u8) -> Result<(String, String), Failure> {
    let bytes = read_limited(path, limit, what, code)?;
    let sha256_hex = bmk_core::hashes::sha256(&bytes).to_lower_hex_string();
    let text =
        String::from_utf8(bytes).map_err(|_| fail(code, format!("the {what} {} is not UTF-8 text", shown(path))))?;
    Ok((text, sha256_hex))
}

fn print_summary(report: &Report, read: &[bmk_ops::scan::DescriptorRead], out: &str) {
    let mut stderr = std::io::stderr();
    let summary = &report.summary;
    let _ = writeln!(stderr, "{} {}, BIP 362 {}", report.tool.name, report.tool.version, report.standard.bip362);
    let _ = writeln!(
        stderr,
        "facts: {} at height {} ({}), history {}",
        report.network, report.facts.tip.height, report.facts.tip.hash, report.facts.history
    );
    // Each descriptor read, whole, as bmk plan reads it back (--descriptor, --destination): a device's
    // export shows neither its keys nor its descriptors.
    for descriptor in read {
        let _ = writeln!(stderr, "read: {}: {}", descriptor.label, descriptor.text);
        for (step, text) in &descriptor.chains {
            let which = match step {
                0 => "receive chain".to_string(),
                1 => "change chain".to_string(),
                other => format!("chain {other}"),
            };
            let _ = writeln!(stderr, "  {which}: {text}");
        }
    }
    let _ = writeln!(stderr, "outputs: {} ({} sats)", summary.total.outputs, summary.total.value_sats);
    for (level, totals) in &summary.by_level {
        let meaning = match level.as_str() {
            "EXPOSED_ON_SPEND" => "  (no exposure found on chain up to the tip)",
            _ => "",
        };
        let _ = writeln!(
            stderr,
            "  {level:<17} {:>7} outputs {:>18} sats  action {}{meaning}",
            totals.outputs, totals.value_sats, totals.action
        );
    }
    if summary.out_of_band_disclosure.outputs > 0 {
        let _ = writeln!(
            stderr,
            "  declared off-chain disclosure (not from the chain, level unchanged): {} outputs, {} sats",
            summary.out_of_band_disclosure.outputs, summary.out_of_band_disclosure.value_sats
        );
    }
    for warning in &report.warnings {
        let _ = writeln!(stderr, "warning: {warning}");
    }
    let _ = writeln!(stderr, "report: {out} (digest {})", report.digest);
}

fn run_scan(args: ScanArgs) -> Result<(), Failure> {
    if let Some(path) = args.out.as_deref().filter(|out| *out != Path::new("-")) {
        no_secret_path(path)?;
    }
    let mut request = bmk_ops::scan::ScanRequest {
        network: args.network.clone(),
        descriptors: args.descriptors.clone(),
        // Counted before they are read: the checks that need no file come first.
        descriptor_files: vec![String::new(); args.descriptor_files.len()],
        xpubs: args.xpubs.clone(),
        address_lists: vec![String::new(); args.address_files.len()],
        gap_limit: args.gap_limit,
        disclosed_xpubs: args.disclosed_xpubs.clone(),
        signed_messages: Vec::new(),
        facts: Vec::new(),
    };
    bmk_ops::scan::precheck(&request).map_err(failure_of)?;
    for (index, path) in args.descriptor_files.iter().enumerate() {
        request.descriptor_files[index] = read_text(path, MAX_LIST_BYTES, "descriptor file", EXIT_INPUT)?.0;
    }
    for (index, path) in args.address_files.iter().enumerate() {
        request.address_lists[index] = read_text(path, MAX_LIST_BYTES, "address list", EXIT_INPUT)?.0;
    }
    for path in &args.signed_messages {
        request.signed_messages.push(read_text(path, MAX_MESSAGE_BYTES, "signed message", EXIT_INPUT)?.0);
    }
    request.facts = read_limited(&args.facts, MAX_FACTS_BYTES, "facts file", EXIT_FACTS)?;
    let report = bmk_ops::scan::run(&request).map_err(failure_of)?;
    let read = bmk_ops::scan::descriptors_read(&request).map_err(failure_of)?;

    let json = report.to_json_pretty();
    let destination = match args.out.as_deref() {
        Some(path) if path != Path::new("-") => {
            bmk_inputs::files::write_whole(path, json.as_bytes())
                .map_err(|error| fail(EXIT_OUTPUT, format!("cannot write the report to {}: {error}", shown(path))))?;
            written(path)
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(json.as_bytes())
                .and_then(|_| stdout.flush())
                .map_err(|error| fail(EXIT_OUTPUT, format!("cannot write the report to standard output: {error}")))?;
            "standard output".to_string()
        }
    };
    print_summary(&report, &read, &destination);
    Ok(())
}

fn run_vectors(args: VectorsArgs) -> Result<(), Failure> {
    let mut stderr = std::io::stderr();
    let (run, conditions) = run_text_vectors(TEXT_VECTORS).map_err(|reason| fail(EXIT_INTERNAL, reason))?;
    let _ = writeln!(
        stderr,
        "BIP 362 {} document: {} script vectors and {} Appendix A rows run, {} failures; its {} history conditions are \
         realized as scenarios by the test suite",
        bmk_core::BIP362_VERSION,
        run.script,
        run.appendix_a,
        run.failures.len(),
        conditions.len()
    );
    let mut failures = run.failures;
    // The reference implementation's 145 vectors, embedded (vectors/reference, CC0 1.0); --reference
    // runs another copy instead.
    let (label, text) = match args.reference {
        Some(path) => {
            let bytes = read_limited(&path, MAX_LIST_BYTES, "vector file", EXIT_USAGE)?;
            (
                "reference vectors",
                String::from_utf8(bytes).map_err(|_| fail(EXIT_USAGE, "the vector file is not UTF-8 text"))?,
            )
        }
        None => ("reference vectors, embedded (commit 148e9618)", REFERENCE_VECTORS.to_string()),
    };
    let reference_run =
        run_reference_vectors(&text).map_err(|reason| fail(EXIT_USAGE, format!("vector file refused: {reason}")))?;
    let _ = writeln!(
        stderr,
        "{label}: {} run ({} script, {} history, {} classification, {} extraction), {} classification \
         targets, {} Appendix A rows, {} failures",
        reference_run.total(),
        reference_run.script,
        reference_run.history,
        reference_run.classification,
        reference_run.extraction,
        reference_run.targets,
        reference_run.appendix_a,
        reference_run.failures.len()
    );
    failures.extend(reference_run.failures);
    for failure in &failures {
        let _ = writeln!(stderr, "FAIL {failure}");
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(fail(EXIT_VECTORS, format!("{} vector check(s) failed", failures.len())))
    }
}

fn run_report_pdf(args: ReportPdfArgs) -> Result<(), Failure> {
    no_secret_path(&args.out)?;
    let (text, _) = read_text(&args.report, MAX_FACTS_BYTES, "report", EXIT_INPUT)?;
    // serde_json's message may quote the text: only where it stopped is said.
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
        fail(EXIT_INPUT, format!("the report is not JSON (line {}, column {})", error.line(), error.column()))
    })?;
    let pdf =
        bmk_scan::pdf::report_pdf(&value).map_err(|reason| fail(EXIT_INPUT, format!("report refused: {reason}")))?;
    bmk_inputs::files::write_whole(&args.out, &pdf)
        .map_err(|error| fail(EXIT_OUTPUT, format!("cannot write the PDF to {}: {error}", shown(&args.out))))?;
    let _ = writeln!(std::io::stderr(), "PDF: {} ({} bytes)", written(&args.out), pdf.len());
    Ok(())
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    let cli = match Cli::try_parse_from(&arguments) {
        Ok(cli) => cli,
        Err(parse_error) => {
            if !parse_error.use_stderr() {
                // Help or version, on standard output.
                let _ = parse_error.print();
                return ExitCode::SUCCESS;
            }
            // The parser's own message quotes the argument it could not use: never shown.
            let _ = writeln!(std::io::stderr(), "{}", usage_error(&parse_error, &arguments));
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let result = match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Vectors(args) => run_vectors(args),
        Command::ReportPdf(args) => run_report_pdf(args),
        Command::Plan(args) => migrate::run_plan(args),
        Command::Psbt(args) => migrate::run_psbt(args),
        Command::Finalize(args) => migrate::run_finalize(args),
        Command::After(args) => migrate::run_after(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let _ = writeln!(std::io::stderr(), "error: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

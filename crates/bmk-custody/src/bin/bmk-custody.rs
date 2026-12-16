//! `bmk-custody`: the custodian mode's command.
//!
//!   bmk-custody pubkey --secret-key-file KEY
//!   bmk-custody approve (--policy FILE | --plan FILE) --secret-key-file KEY [--approvals FILE]
//!   bmk-custody check --policy FILE --approvals FILE --plan FILE [--at UNIX] [--log FILE]
//!   bmk-custody log-checkpoint --log FILE --policy FILE --secret-key-file KEY
//!   bmk-custody log-verify --log FILE --policy FILE
//!   bmk-custody export --plan FILE --before FILE [--after FILE [--min-confirmations N]] --policy FILE
//!                      --log FILE --out-json FILE --out-csv FILE
//!
//! The key it reads is an approver's (32 bytes of hex in a file only its owner can read), never a
//! wallet's: approving a plan moves nothing, it lets `bmk psbt` and `bmk finalize` go on. Exit
//! codes: 0 done or held; 2 usage; 3 an input refused (a clock before 1970 among them); 5 a file
//! or the standard output could not be written; 7 a check of the policy, a quorum or the log failed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::ExitCode;

use bitcoin::hex::DisplayHex;
use bmk_custody::approval::{parse_file, Subject};
use bmk_custody::key::ApproverKey;
use bmk_custody::{engine, export, log, policy};
use bmk_inputs::secrets::path_holds_secret;
use serde_json::{json, Value};
use zeroize::Zeroizing;

const USAGE: &str = "usage: bmk-custody pubkey|approve|check|log-checkpoint|log-verify|export ... (bmk-custody --help)";
/// What `bmk-custody --help` prints: every subcommand as the header of this file gives it, and every
/// option.
const HELP: &str = "\
bmk-custody: the custodian mode of btc-migration-kit. It signs approvals and log checkpoints with an
approver's key, checks a plan against the custodian's policy, verifies the audit log and exports a
batch. It never reads a wallet's key and moves no coin.

Usage:
  bmk-custody pubkey --secret-key-file KEY
  bmk-custody approve (--policy FILE | --plan FILE) --secret-key-file KEY [--approvals FILE]
  bmk-custody check --policy FILE --approvals FILE --plan FILE [--at UNIX] [--log FILE]
  bmk-custody log-checkpoint --log FILE --policy FILE --secret-key-file KEY
  bmk-custody log-verify --log FILE --policy FILE
  bmk-custody export --plan FILE --before FILE [--after FILE [--min-confirmations N]] --policy FILE
                     --log FILE --out-json FILE --out-csv FILE

Subcommands:
  pubkey          print the x-only public key of an approver's secret key, for the policy
  approve         sign the SHA-256 of a policy file, or the digest of a plan, as an approver
  check           hold a plan to the policy and count both quorums; every check is printed
  log-checkpoint  append a checkpoint of the audit log, signed by an approver
  log-verify      redo the audit log's chain and name the first line that breaks it
  export          write one batch as JSON and CSV, tied to the head of the audit log

Options:
  --secret-key-file KEY   an approver's secret key, 32 bytes of hex in a file only its owner can
                          read (chmod 600); never a wallet's key, never printed
  --policy FILE           the custodian's policy (custody-policy/1, JSON)
  --plan FILE             a plan written by bmk plan (migration-plan/1)
  --approvals FILE        the approvals, one JSON line each; approve appends to it, or prints the
                          approval when it is absent
  --at UNIX               the time the policy's hours are checked at, in Unix seconds (default: now)
  --log FILE              the audit log, JSON lines appended only
  --before FILE           the report of the scan before the migration
  --after FILE            the report of the scan after it, to say where each output arrived
  --min-confirmations N   the confirmations a planned output needs (default 6); only with --after
  --out-json FILE         where export writes its JSON (custody-export/1)
  --out-csv FILE          where export writes its CSV

Exit codes: 0 done or held; 2 usage; 3 an input refused (a clock before 1970 among them); 5 a file
or the standard output could not be written; 7 a check of the policy, a quorum or the log failed.
";
/// The largest file the command reads (a policy, a plan, a report, an approvals file), in bytes.
const MAX_INPUT_FILE_BYTES: u64 = 64 << 20;
/// A key file holds 64 hex characters and a line end: anything above this is no key.
const MAX_KEY_FILE_BYTES: usize = 1 << 10;
/// The confirmations a planned output needs when `--min-confirmations` is not given (`bmk after`'s
/// default).
const DEFAULT_MIN_CONFIRMATIONS: u64 = 6;

/// The exit codes, as the header of this file lists them.
const EXIT_USAGE: u8 = 2;
const EXIT_INPUT: u8 = 3;
const EXIT_OUTPUT: u8 = 5;
const EXIT_CHECKS: u8 = 7;

/// A refusal: the exit code and what to print.
struct Failure(u8, String);

fn usage(message: impl Into<String>) -> Failure {
    Failure(EXIT_USAGE, message.into())
}

fn input(message: impl Into<String>) -> Failure {
    Failure(EXIT_INPUT, message.into())
}

fn output(message: impl Into<String>) -> Failure {
    Failure(EXIT_OUTPUT, message.into())
}

/// The options each subcommand takes, as its usage line in this file's header names them; `None` for
/// a subcommand there is not.
fn options_of(subcommand: &str) -> Option<&'static [&'static str]> {
    match subcommand {
        "pubkey" => Some(&["secret-key-file"]),
        "approve" => Some(&["policy", "plan", "secret-key-file", "approvals"]),
        "check" => Some(&["policy", "approvals", "plan", "at", "log"]),
        "log-checkpoint" => Some(&["log", "policy", "secret-key-file"]),
        "log-verify" => Some(&["log", "policy"]),
        "export" => Some(&["plan", "before", "after", "min-confirmations", "policy", "log", "out-json", "out-csv"]),
        _ => None,
    }
}

/// The options `allowed`, as a sentence lists them: "--a", "--a and --b", "--a, --b and --c".
fn listed_options(allowed: &[&str]) -> String {
    let named: Vec<String> = allowed.iter().map(|option| format!("--{option}")).collect();
    match named.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, first)) => format!("{} and {last}", first.join(", ")),
    }
}

/// The options of a command line, each with its value.
struct Options(BTreeMap<String, String>);

impl Options {
    /// The value of `name`, which the subcommand requires.
    fn required(&self, name: &str) -> Result<&str, Failure> {
        self.0.get(name).map(String::as_str).ok_or_else(|| usage(format!("--{name} is required")))
    }

    /// The value of `name`, when it is given.
    fn optional(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

/// The options of `subcommand`'s command line `items`, each one of `allowed`: an option the
/// subcommand does not take is refused, never ignored (a misspelt `--log` would run a check that logs
/// nothing).
fn parse_options(subcommand: &str, allowed: &[&str], items: &[String]) -> Result<Options, Failure> {
    let mut options = BTreeMap::new();
    let mut position = 0;
    while position < items.len() {
        // An argument that cannot be used is named by its position on the command line (the
        // subcommand is argument 1), never repeated: it may be a secret typed in the wrong place
        // (an approver's key, a recovery phrase).
        let at = format!("argument {} of the command line, not repeated here", position + 2);
        let name = items[position]
            .strip_prefix("--")
            .ok_or_else(|| usage(format!("an argument must start with -- ({at})")))?;
        if !allowed.contains(&name) {
            return Err(usage(format!(
                "unknown option ({at}): bmk-custody {subcommand} takes {}",
                listed_options(allowed)
            )));
        }
        let value = items.get(position + 1).ok_or_else(|| usage(format!("an option needs a value ({at})")))?;
        if options.insert(name.to_string(), value.clone()).is_some() {
            return Err(usage(format!("an option is given twice ({at})")));
        }
        position += 2;
    }
    Ok(Options(options))
}

/// The options whose path a command writes, or makes when it is absent: the approvals `approve`
/// appends to, the log `check`, `log-checkpoint` and `export` append to, the files of the export.
/// The paths a command only reads are not among them.
fn written_paths(subcommand: &str) -> &'static [&'static str] {
    match subcommand {
        "approve" => &["approvals"],
        "check" | "log-checkpoint" => &["log"],
        "export" => &["log", "out-json", "out-csv"],
        _ => &[],
    }
}

/// Refuses a path the command would write or make, when one of its components looks like private
/// key material or a recovery phrase (`bmk_inputs::secrets::path_holds_secret`, the rule of `bmk`,
/// `bmk-api` and `bmk-facts`): such a text was typed where a path is expected, and no file takes
/// its name. Checked before anything is read; the option is named, the text never repeated.
fn no_secret_paths(subcommand: &str, options: &Options) -> Result<(), Failure> {
    for name in written_paths(subcommand) {
        let holds_secret = options.optional(name).is_some_and(|path| path_holds_secret(Path::new(path)));
        if holds_secret {
            return Err(usage(format!(
                "refused --{name}: its path looks like private key material or a recovery phrase; no file is made of \
                 that name, nothing was written, and the text is not repeated here"
            )));
        }
    }
    Ok(())
}

fn read(path: &str, what: &str) -> Result<Vec<u8>, Failure> {
    let file = std::fs::File::open(path).map_err(|error| input(format!("cannot read the {what}: {}", error.kind())))?;
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| input(format!("cannot read the {what}: {}", error.kind())))?;
    let is_too_large = u64::try_from(bytes.len()).map_or(true, |length| length > MAX_INPUT_FILE_BYTES);
    if is_too_large {
        return Err(input(format!("the {what} is larger than {} MiB", MAX_INPUT_FILE_BYTES >> 20)));
    }
    Ok(bytes)
}

fn text(path: &str, what: &str) -> Result<String, Failure> {
    String::from_utf8(read(path, what)?).map_err(|_| input(format!("the {what} is not UTF-8 text")))
}

/// Refuses a key file others than its owner can read or write.
#[cfg(unix)]
fn key_file_is_owners_alone(path: &str) -> Result<(), Failure> {
    use std::os::unix::fs::PermissionsExt;
    /// The permission bits of the group and of the others.
    const GROUP_AND_OTHERS: u32 = 0o077;
    let metadata = std::fs::metadata(path).map_err(|error| input(format!("the secret key file: {}", error.kind())))?;
    if metadata.permissions().mode() & GROUP_AND_OTHERS != 0 {
        return Err(input("the secret key file is readable by others than its owner (chmod 600)"));
    }
    Ok(())
}

/// An approver's secret key: 64 hex characters in a file only its owner can read. Never shown; the
/// file's bytes are read into a buffer sized once (no reallocation leaves a copy behind) and wiped,
/// and the key itself is wiped when dropped ([`ApproverKey`]).
fn secret_key(path: &str) -> Result<ApproverKey, Failure> {
    #[cfg(unix)]
    key_file_is_owners_alone(path)?;
    let file = std::fs::File::open(path)
        .map_err(|error| input(format!("cannot read the secret key file: {}", error.kind())))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1));
    let most_read = u64::try_from(MAX_KEY_FILE_BYTES + 1).unwrap_or(u64::MAX);
    file.take(most_read)
        .read_to_end(&mut bytes)
        .map_err(|error| input(format!("cannot read the secret key file: {}", error.kind())))?;
    if bytes.len() > MAX_KEY_FILE_BYTES {
        return Err(input(format!("the secret key file is larger than {MAX_KEY_FILE_BYTES} bytes: not a key")));
    }
    ApproverKey::from_hex(&bytes).map_err(|problem| input(format!("the secret key file: {problem}")))
}

fn load_policy(path: &str) -> Result<policy::Policy, Failure> {
    policy::parse(&read(path, "policy")?).map_err(input)
}

fn plan_value(path: &str) -> Result<Value, Failure> {
    json_value(&read(path, "plan")?, "plan")
}

/// A JSON file's value; refused when it is not JSON, or when an object of it names a member twice
/// (a reader keeps the last of the two, where a person reading the file sees the first).
fn json_value(bytes: &[u8], what: &str) -> Result<Value, Failure> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| input(format!("the {what} is not JSON")))?;
    let text = std::str::from_utf8(bytes).map_err(|_| input(format!("the {what} is not UTF-8 text")))?;
    if let Some((_, line)) = bmk_custody::member_written_twice(text) {
        return Err(input(format!("the {what} names a member twice in one object (line {line}): refused")));
    }
    Ok(value)
}

/// The Unix time now; a clock before 1970 is refused, never read as time 0.
fn unix_now() -> Result<u64, Failure> {
    bmk_custody::unix_time_now().map_err(input)
}

/// The text of an open log, at most [`log::MAX_LOG_BYTES`] bytes of UTF-8: the limit of every
/// program of the kit that reads the log.
fn log_text_of(file: &std::fs::File) -> Result<String, Failure> {
    log::read_text_up_to(file, log::MAX_LOG_BYTES).map_err(input)
}

/// Appends `line` and a line break to the approvals file at `path`, in one write and under the
/// file's lock: two approvers who append at once leave two whole lines.
fn append_approval(path: &str, line: &str) -> Result<(), Failure> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| output(format!("cannot open the approvals file: {error}")))?;
    file.lock().map_err(|error| output(format!("cannot lock the approvals file: {error}")))?;
    file.write_all(format!("{line}\n").as_bytes())
        .map_err(|error| output(format!("cannot write the approvals file: {error}")))
}

/// The audit log, held by one writer from its reading to its append: opened for both, made readable
/// by its owner only when it is new, and under an exclusive lock on the file until this is dropped.
/// `bmk`, `bmk-api` and the window take the same lock before they read the log to append to it, so
/// two programs that log at once chain their lines one after the other.
struct HeldLog {
    file: std::fs::File,
    text: String,
}

impl HeldLog {
    fn open(path: &str) -> Result<HeldLog, Failure> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(|error| output(format!("cannot open the log: {error}")))?;
        file.lock().map_err(|error| output(format!("cannot lock the log: {error}")))?;
        let text = log_text_of(&file)?;
        Ok(HeldLog { file, text })
    }

    /// Appends `line` and a line break, in one write.
    fn append(&mut self, line: &str) -> Result<(), Failure> {
        self.file
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|error| output(format!("cannot write the log: {error}")))
    }
}

/// The log's text, read under a shared lock, so that no line is read while it is being appended;
/// a log not made yet is empty.
fn log_text(path: &str) -> Result<String, Failure> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(error) => return Err(input(format!("cannot read the log: {}", error.kind()))),
    };
    file.lock_shared().map_err(|error| input(format!("cannot read the log: {}", error.kind())))?;
    log_text_of(&file)
}

/// The command's result on the standard output (a public key, an approval): a result that cannot
/// be written is a failure of the command, never a success that printed nothing.
fn print_result(line: &str) -> Result<(), Failure> {
    let mut standard_output = std::io::stdout().lock();
    writeln!(standard_output, "{line}")
        .and_then(|()| standard_output.flush())
        .map_err(|error| output(format!("cannot write to the standard output: {error}")))
}

/// The lines a subcommand prints for a person on the standard error: each check, the quorums, what
/// was appended. A line that cannot be written (the standard error closed) is not a failure of the
/// command: the exit code is the verdict and the audit log the record, both whatever the terminal
/// shows, and a refusal still exits with its own code. This is the one place where such an error is
/// left, on purpose.
fn say(line: &str) {
    let written = writeln!(std::io::stderr(), "{line}");
    drop(written);
}

/// Writes `bytes` at `path` whole or not at all: into a file beside it first, renamed over it once
/// written, so that a write cut short (a full disk, a size limit, the process stopped) leaves the
/// file that was there. A file there that cannot be written is not replaced, and the new one keeps
/// its permissions; a link is followed, and a device or a pipe is written to as before.
fn write_whole(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = std::path::Path::new(path);
    // A link is followed, as a plain write follows it: the file it names is the one replaced.
    let target = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => match std::fs::canonicalize(path) {
            Ok(linked) => linked,
            // A link to no file yet: written through, as before.
            Err(_) => return std::fs::write(path, bytes),
        },
        _ => path.to_path_buf(),
    };
    let kept_permissions = match std::fs::metadata(&target) {
        // A device or a pipe (`/dev/stdout`) is written to as before; a directory is refused by it.
        Ok(metadata) if !metadata.is_file() => return std::fs::write(&target, bytes),
        // A file there that cannot be written is not replaced; the new one keeps its permissions.
        Ok(metadata) => {
            std::fs::OpenOptions::new().write(true).open(&target)?;
            Some(metadata.permissions())
        }
        Err(_) => None,
    };
    let (beside, file) = new_file_beside(&target)?;
    let written = write_and_close(file, bytes)
        .and_then(|()| match kept_permissions {
            Some(permissions) => std::fs::set_permissions(&beside, permissions),
            None => Ok(()),
        })
        .and_then(|()| std::fs::rename(&beside, &target));
    if written.is_err() {
        // The write's own error is the one reported; a file beside that cannot be removed either is
        // left under its hidden name, which no reader of the kit takes for the target.
        let removed = std::fs::remove_file(&beside);
        drop(removed);
    }
    written
}

/// Tries at a new name beside a file, before giving up on finding one free.
const NEW_NAME_ATTEMPTS: u32 = 8;

/// A file made new beside `target` (`.NAME.<time>.tmp`), never a file or a link already there, and
/// its path.
fn new_file_beside(target: &Path) -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    let name = target.file_name().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // The time only tells names apart: a clock before 1970 gives 0, and the attempts that follow
    // give other names.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_nanos());
    let mut last_error = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
    for attempt in 0..NEW_NAME_ATTEMPTS {
        let mut hidden_name = std::ffi::OsString::from(".");
        hidden_name.push(name);
        hidden_name.push(format!(".{:x}.tmp", stamp.wrapping_add(u128::from(attempt))));
        let beside = target.with_file_name(hidden_name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&beside) {
            Ok(file) => return Ok((beside, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => last_error = error,
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

/// Writes `bytes` to `file`, then closes it: a file is closed before it is renamed.
fn write_and_close(mut file: std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    let written = file.write_all(bytes);
    drop(file);
    written
}

fn run(argv: &[String]) -> Result<(), Failure> {
    // Help, asked for the command or for one of its subcommands, on standard output.
    let asks_help = argv.iter().any(|argument| matches!(argument.as_str(), "--help" | "-h"))
        || argv.first().is_some_and(|argument| argument == "help");
    if asks_help {
        return print_result(HELP.trim_end_matches('\n'));
    }
    let subcommand = argv.first().ok_or_else(|| usage(USAGE))?;
    let allowed = options_of(subcommand).ok_or_else(|| usage(USAGE))?;
    let options = parse_options(subcommand, allowed, &argv[1..])?;
    no_secret_paths(subcommand, &options)?;
    match subcommand.as_str() {
        "pubkey" => run_pubkey(&options),
        "approve" => run_approve(&options),
        "check" => run_check(&options),
        "log-checkpoint" => run_log_checkpoint(&options),
        "log-verify" => run_log_verify(&options),
        "export" => run_export(&options),
        _ => Err(usage(USAGE)),
    }
}

fn run_pubkey(options: &Options) -> Result<(), Failure> {
    let key = secret_key(options.required("secret-key-file")?)?;
    print_result(&key.public_key().serialize().to_lower_hex_string())
}

fn run_approve(options: &Options) -> Result<(), Failure> {
    let subject = match (options.optional("policy"), options.optional("plan")) {
        (Some(policy_path), None) => Subject::Policy(load_policy(policy_path)?.digest),
        (None, Some(plan_path)) => {
            let digest = engine::plan_digest(&plan_value(plan_path)?)
                .map_err(|problem| input(format!("plan refused: {problem}")))?;
            Subject::Plan(digest)
        }
        _ => return Err(usage("give --policy FILE or --plan FILE")),
    };
    let key = secret_key(options.required("secret-key-file")?)?;
    let line = key.approve(subject).to_line();
    match options.optional("approvals") {
        Some(path) => append_approval(path, &line),
        None => print_result(&line),
    }
}

fn run_check(options: &Options) -> Result<(), Failure> {
    let policy = load_policy(options.required("policy")?)?;
    let approvals = parse_file(&text(options.required("approvals")?, "approvals file")?).map_err(input)?;
    let plan = plan_value(options.required("plan")?)?;
    let given_time = match options.optional("at") {
        Some(time_text) => Some(time_text.parse::<u64>().map_err(|_| usage("--at must be a Unix time"))?),
        None => None,
    };
    let at = match given_time {
        Some(time) => time,
        None => unix_now()?,
    };
    let evaluation = engine::evaluate(&policy, &approvals, &plan, at).map_err(input)?;
    for line in engine::check_lines(&evaluation) {
        say(&line);
    }
    if let Some(path) = options.optional("log") {
        let mut event = engine::checked_event(&evaluation, "check");
        // A check at a time given by --at says so: the log line's own time is now.
        if given_time.is_some() {
            event["at"] = json!(at);
        }
        let mut held = HeldLog::open(path)?;
        let line = log::next_line(&held.text, unix_now()?, &policy.digest, &event).map_err(input)?;
        held.append(&line)?;
    }
    if !evaluation.ok() {
        return Err(Failure(EXIT_CHECKS, format!("plan {}: not allowed by the policy", evaluation.plan_digest)));
    }
    say(&format!("plan {}: held to the policy {}", evaluation.plan_digest, policy.digest.to_lower_hex_string()));
    Ok(())
}

fn run_log_checkpoint(options: &Options) -> Result<(), Failure> {
    let path = options.required("log")?;
    let policy = load_policy(options.required("policy")?)?;
    let key = secret_key(options.required("secret-key-file")?)?;
    let public_key = key.public_key();
    let is_approver = policy.approvers.iter().any(|approver| approver.key == public_key);
    if !is_approver {
        return Err(input("this key is no approver's in the policy: its checkpoint would not count"));
    }
    // The checkpoint vouches for the log as it is when appended: read and appended under one lock.
    let mut held = HeldLog::open(path)?;
    let report = log::verify(&held.text, &policy.approvers);
    if let Some(first_problem) = report.problems.first() {
        return Err(Failure(EXIT_CHECKS, format!("the log does not hold, no checkpoint added: {first_problem}")));
    }
    let event = key.checkpoint(&report.head);
    let line = log::next_line(&held.text, unix_now()?, &policy.digest, &event).map_err(input)?;
    held.append(&line)?;
    say(&format!("checkpoint over {} entries, head {}", report.entries, report.head.to_lower_hex_string()));
    Ok(())
}

fn run_log_verify(options: &Options) -> Result<(), Failure> {
    let policy = load_policy(options.required("policy")?)?;
    let report = log::verify(&log_text(options.required("log")?)?, &policy.approvers);
    let last_checkpoint = match report.checkpoints.last() {
        Some((seq, approver)) => format!(", the last at entry {seq} by {approver}"),
        None => String::new(),
    };
    say(&format!(
        "{} entries, head {}, {} checkpoint(s) by approvers{last_checkpoint}",
        report.entries,
        report.head.to_lower_hex_string(),
        report.checkpoints.len(),
    ));
    for (seq, digest) in &report.policies {
        say(&format!("policy {digest} in force from entry {seq}"));
    }
    for problem in &report.problems {
        say(&format!("FAIL {problem}"));
    }
    if !report.ok() {
        return Err(Failure(EXIT_CHECKS, "the log does not hold".to_string()));
    }
    Ok(())
}

/// The report after and the confirmations each planned output needs, when `--after` is given; the
/// confirmations alone are refused, since only the report after is held to them.
fn after_and_confirmations(options: &Options) -> Result<Option<(Value, u64)>, Failure> {
    let min_confirmations = match options.optional("min-confirmations") {
        Some(count) => Some(count.parse::<u64>().map_err(|_| usage("--min-confirmations must be a number"))?),
        None => None,
    };
    let Some(after_path) = options.optional("after") else {
        if min_confirmations.is_some() {
            return Err(usage(
                "--min-confirmations goes with --after: the confirmations are counted on the report after",
            ));
        }
        return Ok(None);
    };
    let after = json_value(&read(after_path, "report after")?, "report after")?;
    Ok(Some((after, min_confirmations.unwrap_or(DEFAULT_MIN_CONFIRMATIONS))))
}

fn run_export(options: &Options) -> Result<(), Failure> {
    let policy = load_policy(options.required("policy")?)?;
    let log_path = options.required("log")?;
    let plan = plan_value(options.required("plan")?)?;
    let before = json_value(&read(options.required("before")?, "report before")?, "report before")?;
    let after = after_and_confirmations(options)?;
    let out_json = options.required("out-json")?;
    let out_csv = options.required("out-csv")?;
    // The export is tied to the log's head, and its event chained to it: one lock for both.
    let mut held = HeldLog::open(log_path)?;
    let time = unix_now()?;
    let exported = export::export(&export::ExportInput {
        plan: &plan,
        before: &before,
        after: after.as_ref().map(|(report, min_confirmations)| (report, *min_confirmations)),
        policy: &policy,
        log_text: &held.text,
        at: time,
    })
    .map_err(|problem| Failure(EXIT_CHECKS, problem))?;
    let digest = exported.json["digest"].as_str().unwrap_or_default().to_string();
    // The log line is made before any file is written: a line the log refuses (a clock set
    // back, a cut log) leaves no export that the log does not record.
    let event = json!({ "kind": "exported", "export": digest, "plan": exported.json["plan_digest"] });
    let line = log::next_line(&held.text, time, &policy.digest, &event).map_err(input)?;
    let mut json_text = serde_json::to_string_pretty(&exported.json)
        .map_err(|error| output(format!("cannot write the JSON export: {error}")))?;
    json_text.push('\n');
    write_whole(out_json, json_text.as_bytes())
        .map_err(|error| output(format!("cannot write the JSON export: {error}")))?;
    write_whole(out_csv, exported.csv.as_bytes())
        .map_err(|error| output(format!("cannot write the CSV export: {error}")))?;
    held.append(&line)?;
    let transaction_count = exported.json["transactions"].as_array().map_or(0, Vec::len);
    let kept_count = exported.json["kept"].as_array().map_or(0, Vec::len);
    let log_head = exported.json["log"]["head"].as_str().unwrap_or_default();
    say(&format!(
        "export {digest}: {transaction_count} transaction(s), {kept_count} kept, tied to the log's head {log_head}"
    ));
    Ok(())
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, message)) => {
            say(&format!("error: {message}"));
            ExitCode::from(code)
        }
    }
}

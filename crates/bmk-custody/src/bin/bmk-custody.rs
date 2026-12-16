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
//! codes: 0 done or held; 2 usage; 3 an input refused; 5 a file could not be written; 7 a check of
//! the policy, a quorum or the log failed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write as _;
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
  --min-confirmations N   the confirmations a planned output needs (default 6)
  --out-json FILE         where export writes its JSON (custody-export/1)
  --out-csv FILE          where export writes its CSV

Exit codes: 0 done or held; 2 usage; 3 an input refused; 5 a file could not be written; 7 a check
of the policy, a quorum or the log failed.
";
const MAX_FILE: u64 = 64 << 20;
/// A key file holds 64 hex characters and a line end: anything above this is no key.
const MAX_KEY_FILE: usize = 1 << 10;

struct Failure(u8, String);

fn usage(m: impl Into<String>) -> Failure {
    Failure(2, m.into())
}
fn input(m: impl Into<String>) -> Failure {
    Failure(3, m.into())
}

/// The options each subcommand takes, as its usage line in this file's header names them; `None` for
/// a subcommand there is not.
fn options_of(cmd: &str) -> Option<&'static [&'static str]> {
    match cmd {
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

/// The options of `cmd`'s command line `items`, each one of `allowed`: an option the subcommand does
/// not take is refused, never ignored (a misspelt `--log` would run a check that logs nothing).
fn args(cmd: &str, allowed: &[&str], items: &[String]) -> Result<BTreeMap<String, String>, Failure> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < items.len() {
        // An argument that cannot be used is named by its position on the command line (the
        // subcommand is argument 1), never repeated: it may be a secret typed in the wrong place
        // (an approver's key, a recovery phrase).
        let at = format!("argument {} of the command line, not repeated here", i + 2);
        let k = items[i].strip_prefix("--").ok_or_else(|| usage(format!("an argument must start with -- ({at})")))?;
        if !allowed.contains(&k) {
            return Err(usage(format!("unknown option ({at}): bmk-custody {cmd} takes {}", listed_options(allowed))));
        }
        let v = items.get(i + 1).ok_or_else(|| usage(format!("an option needs a value ({at})")))?;
        if out.insert(k.to_string(), v.clone()).is_some() {
            return Err(usage(format!("an option is given twice ({at})")));
        }
        i += 2;
    }
    Ok(out)
}

/// The options whose path a command writes, or makes when it is absent: the approvals `approve`
/// appends to, the log `check`, `log-checkpoint` and `export` append to, the files of the export.
/// The paths a command only reads are not among them.
fn written_paths(cmd: &str) -> &'static [&'static str] {
    match cmd {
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
fn no_secret_paths(cmd: &str, a: &BTreeMap<String, String>) -> Result<(), Failure> {
    for k in written_paths(cmd) {
        if a.get(*k).is_some_and(|p| path_holds_secret(Path::new(p))) {
            return Err(usage(format!(
                "refused --{k}: its path looks like private key material or a recovery phrase; no file is made of \
                 that name, nothing was written, and the text is not repeated here"
            )));
        }
    }
    Ok(())
}

fn get<'a>(a: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, Failure> {
    a.get(k).map(String::as_str).ok_or_else(|| usage(format!("--{k} is required")))
}

fn read(path: &str, what: &str) -> Result<Vec<u8>, Failure> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| input(format!("cannot read the {what}: {}", e.kind())))?;
    let mut bytes = Vec::new();
    f.take(MAX_FILE + 1).read_to_end(&mut bytes).map_err(|e| input(format!("cannot read the {what}: {}", e.kind())))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(input(format!("the {what} is larger than {} MiB", MAX_FILE >> 20)));
    }
    Ok(bytes)
}

fn text(path: &str, what: &str) -> Result<String, Failure> {
    String::from_utf8(read(path, what)?).map_err(|_| input(format!("the {what} is not UTF-8 text")))
}

/// An approver's secret key: 64 hex characters in a file only its owner can read. Never shown; the
/// file's bytes are read into a buffer sized once (no reallocation leaves a copy behind) and wiped,
/// and the key itself is wiped when dropped ([`ApproverKey`]).
fn secret_key(path: &str) -> Result<ApproverKey, Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| input(format!("the secret key file: {}", e.kind())))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(input("the secret key file is readable by others than its owner (chmod 600)"));
        }
    }
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| input(format!("cannot read the secret key file: {}", e.kind())))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE + 1));
    f.take(MAX_KEY_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| input(format!("cannot read the secret key file: {}", e.kind())))?;
    if bytes.len() > MAX_KEY_FILE {
        return Err(input(format!("the secret key file is larger than {MAX_KEY_FILE} bytes: not a key")));
    }
    ApproverKey::from_hex(&bytes).map_err(|e| input(format!("the secret key file: {e}")))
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

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The text of an open file, at most [`MAX_FILE`] bytes of UTF-8.
fn text_of(f: &std::fs::File, what: &str) -> Result<String, Failure> {
    use std::io::Read;
    let mut bytes = Vec::new();
    f.take(MAX_FILE + 1).read_to_end(&mut bytes).map_err(|e| input(format!("cannot read the {what}: {}", e.kind())))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(input(format!("the {what} is larger than {} MiB", MAX_FILE >> 20)));
    }
    String::from_utf8(bytes).map_err(|_| input(format!("the {what} is not UTF-8 text")))
}

/// Appends `line` and a line break to the approvals file at `path`, in one write and under the
/// file's lock: two approvers who append at once leave two whole lines.
fn append_approval(path: &str, line: &str) -> Result<(), Failure> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| Failure(5, format!("cannot open the approvals file: {e}")))?;
    f.lock().map_err(|e| Failure(5, format!("cannot lock the approvals file: {e}")))?;
    f.write_all(format!("{line}\n").as_bytes()).map_err(|e| Failure(5, format!("cannot write the approvals file: {e}")))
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
        let file = options.open(path).map_err(|e| Failure(5, format!("cannot open the log: {e}")))?;
        file.lock().map_err(|e| Failure(5, format!("cannot lock the log: {e}")))?;
        let text = text_of(&file, "log")?;
        Ok(HeldLog { file, text })
    }

    /// Appends `line` and a line break, in one write.
    fn append(&mut self, line: &str) -> Result<(), Failure> {
        self.file
            .write_all(format!("{line}\n").as_bytes())
            .map_err(|e| Failure(5, format!("cannot write the log: {e}")))
    }
}

/// The log's text, read under a shared lock, so that no line is read while it is being appended;
/// a log not made yet is empty.
fn log_text(path: &str) -> Result<String, Failure> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(input(format!("cannot read the log: {}", e.kind()))),
    };
    file.lock_shared().map_err(|e| input(format!("cannot read the log: {}", e.kind())))?;
    text_of(&file, "log")
}

/// Writes `bytes` at `path` whole or not at all: into a file beside it first, renamed over it once
/// written, so that a write cut short (a full disk, a size limit, the process stopped) leaves the
/// file that was there. A file there that cannot be written is not replaced, and the new one keeps
/// its permissions; a link is followed, and a device or a pipe is written to as before.
fn write_whole(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let path = std::path::Path::new(path);
    // A link is followed, as a plain write follows it: the file it names is the one replaced.
    let target = match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => match std::fs::canonicalize(path) {
            Ok(t) => t,
            // A link to no file yet: written through, as before.
            Err(_) => return std::fs::write(path, bytes),
        },
        _ => path.to_path_buf(),
    };
    let kept = match std::fs::metadata(&target) {
        // A device or a pipe (`/dev/stdout`) is written to as before; a directory is refused by it.
        Ok(m) if !m.is_file() => return std::fs::write(&target, bytes),
        // A file there that cannot be written is not replaced; the new one keeps its permissions.
        Ok(m) => {
            std::fs::OpenOptions::new().write(true).open(&target)?;
            Some(m.permissions())
        }
        Err(_) => None,
    };
    let name = target.file_name().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // A name of its own beside the file (`.NAME.<time>.tmp`), made new: never a file or a link
    // already there.
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let (mut tmp, mut file) = (target.clone(), Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)));
    for attempt in 0..8u32 {
        let mut beside = std::ffi::OsString::from(".");
        beside.push(name);
        beside.push(format!(".{:x}.tmp", stamp.wrapping_add(u128::from(attempt))));
        tmp = target.with_file_name(beside);
        file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp);
        if !matches!(&file, Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists) {
            break;
        }
    }
    let mut file = file?;
    let written = file.write_all(bytes);
    // Closed before it is renamed.
    drop(file);
    let written = written
        .and_then(|()| kept.map_or(Ok(()), |p| std::fs::set_permissions(&tmp, p)))
        .and_then(|()| std::fs::rename(&tmp, &target));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn run(argv: &[String]) -> Result<(), Failure> {
    // Help, asked for the command or for one of its subcommands, on standard output.
    if argv.iter().any(|x| matches!(x.as_str(), "--help" | "-h")) || argv.first().is_some_and(|x| x == "help") {
        print!("{HELP}");
        return Ok(());
    }
    let cmd = argv.first().ok_or_else(|| usage(USAGE))?;
    let allowed = options_of(cmd).ok_or_else(|| usage(USAGE))?;
    let a = args(cmd, allowed, &argv[1..])?;
    no_secret_paths(cmd, &a)?;
    let mut err = std::io::stderr();
    match cmd.as_str() {
        "pubkey" => {
            let sk = secret_key(get(&a, "secret-key-file")?)?;
            println!("{}", sk.public_key().serialize().to_lower_hex_string());
            Ok(())
        }
        "approve" => {
            let subject = match (a.get("policy"), a.get("plan")) {
                (Some(p), None) => Subject::Policy(load_policy(p)?.digest),
                (None, Some(p)) => Subject::Plan(
                    engine::plan_digest(&plan_value(p)?).map_err(|e| input(format!("plan refused: {e}")))?,
                ),
                _ => return Err(usage("give --policy FILE or --plan FILE")),
            };
            let sk = secret_key(get(&a, "secret-key-file")?)?;
            let line = sk.approve(subject).to_line();
            match a.get("approvals") {
                Some(path) => append_approval(path, &line)?,
                None => println!("{line}"),
            }
            Ok(())
        }
        "check" => {
            let policy_path = get(&a, "policy")?;
            let p = load_policy(policy_path)?;
            let approvals = parse_file(&text(get(&a, "approvals")?, "approvals file")?).map_err(input)?;
            let plan = plan_value(get(&a, "plan")?)?;
            let at = match a.get("at") {
                Some(t) => t.parse::<u64>().map_err(|_| usage("--at must be a Unix time"))?,
                None => now(),
            };
            let e = engine::evaluate(&p, &approvals, &plan, at).map_err(input)?;
            for c in &e.checks {
                let _ = writeln!(err, "{} {}: {}", if c.ok { "ok  " } else { "FAIL" }, c.name, c.detail);
            }
            for (what, q) in [("policy", &e.policy_quorum), ("plan", &e.plan_quorum)] {
                let _ = writeln!(
                    err,
                    "{} {what} approved by {} of {} needed{}{}: {}",
                    if q.met() { "ok  " } else { "FAIL" },
                    q.approved_by.len(),
                    q.needed,
                    if q.invalid > 0 {
                        format!(", {} signature(s) that do not hold", q.invalid)
                    } else {
                        String::new()
                    },
                    if q.unknown_keys > 0 {
                        format!(", {} by keys the policy does not list", q.unknown_keys)
                    } else {
                        String::new()
                    },
                    q.approved_by.join(", ")
                );
            }
            if let Some(path) = a.get("log") {
                let mut event = engine::checked_event(&e, "check");
                // A check at a time given by --at says so: the log line's own time is now.
                if a.contains_key("at") {
                    event["at"] = json!(at);
                }
                let mut held = HeldLog::open(path)?;
                let line = log::next_line(&held.text, now(), &p.digest, &event).map_err(input)?;
                held.append(&line)?;
            }
            if e.ok() {
                let _ = writeln!(err, "plan {}: held to the policy {}", e.plan_digest, p.digest.to_lower_hex_string());
                Ok(())
            } else {
                Err(Failure(7, format!("plan {}: not allowed by the policy", e.plan_digest)))
            }
        }
        "log-checkpoint" => {
            let path = get(&a, "log")?;
            let p = load_policy(get(&a, "policy")?)?;
            let sk = secret_key(get(&a, "secret-key-file")?)?;
            let key = sk.public_key();
            if !p.approvers.iter().any(|x| x.key == key) {
                return Err(input("this key is no approver's in the policy: its checkpoint would not count"));
            }
            // The checkpoint vouches for the log as it is when appended: read and appended under one lock.
            let mut held = HeldLog::open(path)?;
            let report = log::verify(&held.text, &p.approvers);
            if !report.ok() {
                return Err(Failure(7, format!("the log does not hold, no checkpoint added: {}", report.problems[0])));
            }
            let event = sk.checkpoint(&report.head);
            let line = log::next_line(&held.text, now(), &p.digest, &event).map_err(input)?;
            held.append(&line)?;
            let _ =
                writeln!(err, "checkpoint over {} entries, head {}", report.entries, report.head.to_lower_hex_string());
            Ok(())
        }
        "log-verify" => {
            let p = load_policy(get(&a, "policy")?)?;
            let report = log::verify(&log_text(get(&a, "log")?)?, &p.approvers);
            let _ = writeln!(
                err,
                "{} entries, head {}, {} checkpoint(s) by approvers{}",
                report.entries,
                report.head.to_lower_hex_string(),
                report.checkpoints.len(),
                report.checkpoints.last().map(|(s, n)| format!(", the last at entry {s} by {n}")).unwrap_or_default()
            );
            for (seq, d) in &report.policies {
                let _ = writeln!(err, "policy {d} in force from entry {seq}");
            }
            for problem in &report.problems {
                let _ = writeln!(err, "FAIL {problem}");
            }
            if report.ok() {
                Ok(())
            } else {
                Err(Failure(7, "the log does not hold".to_string()))
            }
        }
        "export" => {
            let p = load_policy(get(&a, "policy")?)?;
            let log_path = get(&a, "log")?;
            let plan = plan_value(get(&a, "plan")?)?;
            let before = json_value(&read(get(&a, "before")?, "report before")?, "report before")?;
            let after: Option<Value> = match a.get("after") {
                Some(path) => Some(json_value(&read(path, "report after")?, "report after")?),
                None => None,
            };
            let min = match a.get("min-confirmations") {
                Some(n) => n.parse::<u64>().map_err(|_| usage("--min-confirmations must be a number"))?,
                None => 6,
            };
            let (out_json, out_csv) = (get(&a, "out-json")?, get(&a, "out-csv")?);
            // The export is tied to the log's head, and its event chained to it: one lock for both.
            let mut held = HeldLog::open(log_path)?;
            let time = now();
            let e = export::export(&export::ExportInput {
                plan: &plan,
                before: &before,
                after: after.as_ref().map(|v| (v, min)),
                policy: &p,
                log_text: &held.text,
                at: time,
            })
            .map_err(|e| Failure(7, e))?;
            let digest = e.json["digest"].as_str().unwrap_or_default().to_string();
            // The log line is made before any file is written: a line the log refuses (a clock set
            // back, a cut log) leaves no export that the log does not record.
            let event = json!({ "kind": "exported", "export": digest, "plan": e.json["plan_digest"] });
            let line = log::next_line(&held.text, time, &p.digest, &event).map_err(input)?;
            let mut text = serde_json::to_string_pretty(&e.json).expect("an export always serializes");
            text.push('\n');
            write_whole(out_json, text.as_bytes())
                .map_err(|e| Failure(5, format!("cannot write the JSON export: {e}")))?;
            write_whole(out_csv, e.csv.as_bytes())
                .map_err(|e| Failure(5, format!("cannot write the CSV export: {e}")))?;
            held.append(&line)?;
            let _ = writeln!(
                err,
                "export {digest}: {} transaction(s), {} kept, tied to the log's head {}",
                e.json["transactions"].as_array().map_or(0, Vec::len),
                e.json["kept"].as_array().map_or(0, Vec::len),
                e.json["log"]["head"].as_str().unwrap_or_default()
            );
            Ok(())
        }
        _ => Err(usage(USAGE)),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, m)) => {
            eprintln!("error: {m}");
            ExitCode::from(code)
        }
    }
}

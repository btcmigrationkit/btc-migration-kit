//! The migration commands of milestone 2 and the custodian's gate: the files read and written, the
//! messages printed. The operations themselves are bmk-ops', shared with the local API.

use std::io::Write as _;
use std::path::PathBuf;

use bmk_ops::migrate::{PlanFile, PlanRequest};
use clap::Args;
use serde_json::{json, Value};

use crate::{
    fail, failure_of, no_secret_path, read_limited, read_text, shown, Failure, EXIT_FACTS, EXIT_INPUT, EXIT_OUTPUT,
    EXIT_USAGE, MAX_FACTS_BYTES, MAX_LIST_BYTES,
};

/// A check before broadcast (`bmk finalize`) or after it (`bmk after`) failed.
pub(crate) const EXIT_CHECKS: u8 = bmk_ops::EXIT_CHECKS;

fn json_of(path: &std::path::Path, limit: u64, what: &str, code: u8) -> Result<Value, Failure> {
    let (text, _) = read_text(path, limit, what, code)?;
    bmk_ops::json_text(&text, what, code).map_err(failure_of)
}

#[derive(Args)]
pub(crate) struct PlanArgs {
    /// The JSON report `bmk scan` wrote for the wallet (its digest is checked).
    #[arg(long, value_name = "PATH")]
    report: PathBuf,
    /// The chain facts that report was computed from (their SHA-256 is checked against the report's); a
    /// complete history proves a destination fresh.
    #[arg(long, value_name = "PATH")]
    facts: PathBuf,
    /// Accept facts with a partial history (bmk-facts light, esplora or wallet, with the neighbour
    /// scripts) as proof that the destination is fresh: the server's index says its address and the
    /// other forms of its key have no transaction, and its index is past the last one its chain used.
    /// A server can leave a transaction out: the destination is then fresh only as far as it knows.
    #[arg(long)]
    accept_partial_history: bool,
    /// Keep where they are the outputs at UNDETERMINED (every output of a script all of whose outputs
    /// are at that level), each listed among the kept with the reason undetermined: read from a
    /// server's partial history, an output whose spend no server showed reads so, those of the
    /// destination's own chain included. The outputs whose key the facts show (EXPOSED_AT_REST) move
    /// either way, as in the app by default.
    #[arg(long)]
    keep_undetermined: bool,
    /// Network: bitcoin, testnet, testnet4, signet or regtest.
    #[arg(long, value_name = "NETWORK")]
    network: String,
    /// A public descriptor of the wallet, as given to `bmk scan` (repeatable).
    #[arg(long = "descriptor", value_name = "DESCRIPTOR")]
    descriptors: Vec<String>,
    /// A file of the wallet's descriptors, as given to `bmk scan` and read as it reads it (repeatable):
    /// one descriptor per line, Bitcoin Core's listdescriptors export, a generic JSON export (Coldcard,
    /// Passport), or the parts of an account's ur:crypto-account code.
    #[arg(long = "descriptor-file", value_name = "PATH")]
    descriptor_files: Vec<PathBuf>,
    /// An extended public key of the wallet, as given to `bmk scan` and read as it reads it (repeatable):
    /// with an origin whose purpose names a script type (44h pkh, 49h sh(wpkh), 84h wpkh, 86h tr), that
    /// type, else every single-key type its version allows.
    #[arg(long = "xpub", value_name = "KEY")]
    xpubs: Vec<String>,
    /// The destination: a ranged, hash-committed descriptor (wpkh, sh(wpkh), wsh, sh(wsh), pkh) that
    /// the same scan derived, or the receive chain of one given as <0;1>: bmk scan writes each
    /// descriptor it read and each of its chains (lines read: and receive chain:), a device's export
    /// included. tr() is refused.
    #[arg(long, value_name = "DESCRIPTOR")]
    destination: String,
    /// The fee rate, in sat/vB: a whole number or a decimal of at most three places (4, 0.5), at
    /// least 0.1, the lowest rate a node relays by default (Bitcoin Core's minrelaytxfee since 29.1).
    #[arg(long, value_name = "SAT_PER_VB")]
    fee_rate: String,
    /// The most one transaction may pay, in sats.
    #[arg(long, value_name = "SATS")]
    max_fee: u64,
    /// One transaction per BIP 329 cluster, instead of one for every output.
    #[arg(long)]
    per_cluster: bool,
    /// Move outputs of 10,000 sats or less too (they may carry an inscription or a rune).
    #[arg(long)]
    include_small: bool,
    /// BIP 329 labels (JSON lines): the label of an address or of an output is its cluster.
    #[arg(long, value_name = "PATH")]
    labels: Option<PathBuf>,
    /// A plan of this migration made before, when it is made again once a transaction was sent (a fee
    /// bump, or the rest of a plan): every output on an address one of its transactions pays stays
    /// where it is (repeatable, one per earlier plan).
    #[arg(long = "earlier-plan", value_name = "PATH")]
    earlier_plans: Vec<PathBuf>,
    /// Where to write the plan (JSON).
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

pub(crate) fn run_plan(args: PlanArgs) -> Result<(), Failure> {
    no_secret_path(&args.out)?;
    let fee_rate = bmk_ops::migrate::fee_rate(&args.fee_rate).map_err(failure_of)?;
    let network = bmk_ops::migrate::precheck_plan(&args.network, fee_rate).map_err(failure_of)?;
    let report = json_of(&args.report, MAX_FACTS_BYTES, "report", EXIT_INPUT)?;
    let descriptors = plan_descriptors(&args, network, &report)?;
    // The facts' exact text: the plan holds it to the SHA-256 the report records.
    let (facts, _) = read_text(&args.facts, MAX_FACTS_BYTES, "facts file", EXIT_FACTS)?;
    let labels = match &args.labels {
        Some(path) => Some(read_text(path, MAX_LIST_BYTES, "labels file", EXIT_INPUT)?.0),
        None => None,
    };
    let earlier_plans = earlier_texts(&args.earlier_plans)?;
    let result = bmk_ops::migrate::plan_keeping(
        &PlanRequest {
            network: &args.network,
            report: &report,
            facts: &facts,
            descriptors: &descriptors,
            destination: &args.destination,
            fee_rate,
            max_fee: args.max_fee,
            per_cluster: args.per_cluster,
            include_small: args.include_small,
            labels: labels.as_deref(),
            accept_partial_history: args.accept_partial_history,
            earlier_plans: &earlier_plans,
        },
        args.keep_undetermined,
    )
    .map_err(failure_of)?;
    let mut text = serde_json::to_string_pretty(&result.value).expect("a plan always serializes");
    text.push('\n');
    bmk_inputs::files::write_whole(&args.out, text.as_bytes())
        .map_err(|error| fail(EXIT_OUTPUT, format!("cannot write the plan to {}: {error}", shown(&args.out))))?;
    let mut stderr = std::io::stderr();
    let _ = writeln!(
        stderr,
        "plan: {} transaction(s), {} output(s) moving, {} kept; digest {}",
        result.transactions,
        result.moving,
        result.kept,
        result.value["digest"].as_str().unwrap_or_default()
    );
    let _ = writeln!(stderr, "plan: the destination is fresh by the facts' {}", result.freshness);
    for warning in &result.warnings {
        let _ = writeln!(stderr, "warning: {warning}");
    }
    Ok(())
}

/// The wallet's descriptors for the plan: each `--descriptor` as given, then the descriptors of each
/// `--descriptor-file` and of each `--xpub`, read by the readers `bmk scan` reads them with, in the
/// public form the kit writes (the same descriptor, under the same checksum). A descriptor of a file or
/// of a key the report's scan was not given is refused by its file or its key. A key is read as `bmk
/// scan` reads it, by the purpose of its origin ([`bmk_inputs::xpub::parse_xpub`]); the report of a
/// scan of the kit before 0.1.4, which read a key whose version names no script type as the four
/// whatever its origin, records the four: those the report records stand for the key too, as they
/// stood for it in that scan.
fn plan_descriptors(args: &PlanArgs, network: bitcoin::Network, report: &Value) -> Result<Vec<String>, Failure> {
    let scanned: std::collections::BTreeSet<&str> = report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["descriptor_checksums"].as_array().into_iter().flatten())
        .filter_map(Value::as_str)
        .collect();
    let mut descriptors = args.descriptors.clone();
    for (file_index, path) in args.descriptor_files.iter().enumerate() {
        let (text, _) = read_text(path, MAX_LIST_BYTES, "descriptor file", EXIT_INPUT)?;
        let label = format!("descriptor file {}", file_index + 1);
        let file = bmk_inputs::descriptors::parse_descriptor_file_noting(&text, network, &label)
            .map_err(|refusal| fail(EXIT_INPUT, refusal.to_string()))?;
        for (i, descriptor) in file.descriptors.into_iter().enumerate() {
            if !scanned.contains(descriptor.checksum.as_str()) {
                return Err(fail(
                    EXIT_INPUT,
                    format!(
                        "{label}: its descriptor {} (checksum {}) is not one the report's scan derived: give bmk plan \
                         the descriptors and the files given to bmk scan",
                        i + 1,
                        descriptor.checksum
                    ),
                ));
            }
            descriptors.push(descriptor.text);
        }
    }
    for (key_index, key) in args.xpubs.iter().enumerate() {
        let label = format!("extended public key {}", key_index + 1);
        let read = bmk_inputs::xpub::parse_xpub(key, network, &label)
            .map_err(|refusal| fail(EXIT_INPUT, refusal.to_string()))?;
        for (name, descriptor) in &read.descriptors {
            if !scanned.contains(descriptor.checksum.as_str()) {
                return Err(fail(
                    EXIT_INPUT,
                    format!(
                        "{label}: its {name} descriptor (checksum {}) is not one the report's scan derived: give bmk \
                         plan the descriptors, the files and the keys given to bmk scan",
                        descriptor.checksum
                    ),
                ));
            }
        }
        let every = bmk_inputs::xpub::parse_xpub_every_type(key, network, &label)
            .map_err(|refusal| fail(EXIT_INPUT, refusal.to_string()))?;
        let scanned_descriptors = every
            .descriptors
            .into_iter()
            .filter(|(_, descriptor)| scanned.contains(descriptor.checksum.as_str()))
            .map(|(_, descriptor)| descriptor.text);
        descriptors.extend(scanned_descriptors);
    }
    Ok(descriptors)
}

fn read_plan(path: &std::path::Path) -> Result<PlanFile, Failure> {
    bmk_ops::migrate::read_plan(json_of(path, MAX_FACTS_BYTES, "plan", EXIT_INPUT)?).map_err(failure_of)
}

/// The custodian mode (lot M4): a policy the plan must hold to, approved by its quorum, before
/// anything is written; and the audit log the steps are appended to.
#[derive(Args)]
pub(crate) struct CustodyArgs {
    /// A custodian's policy (custody-policy/1): the plan must hold to it, the policy and the plan
    /// each approved by their quorum, before anything is written.
    #[arg(long, value_name = "PATH")]
    policy: Option<PathBuf>,
    /// The approvals of the policy and of the plan (lines written by bmk-custody approve).
    #[arg(long, value_name = "PATH")]
    approvals: Option<PathBuf>,
    /// The custodian's audit log: each check and each step is appended to it.
    #[arg(long, value_name = "PATH")]
    log: Option<PathBuf>,
}

/// The Unix time in seconds, by the clock every program of the kit reads (`bmk_custody::unix_time_now`,
/// BMK-SURF-11 and BMK-CUST-15): a clock before 1970 is refused, never read as time 0, and nothing
/// is checked or written.
fn now() -> Result<u64, Failure> {
    bmk_custody::unix_time_now().map_err(|refusal| fail(EXIT_INPUT, refusal))
}

/// Refuses a log path that looks like a secret ([`no_secret_path`]): the log is made when absent.
fn no_secret_log(custody: &CustodyArgs) -> Result<(), Failure> {
    custody.log.as_deref().map_or(Ok(()), no_secret_path)
}

/// Appends an event to the custodian's log, if one was given: read and appended under the log's
/// lock (`crate::files::HeldLog`), the log made readable by its owner only when it is new.
fn custody_log(custody: &CustodyArgs, policy: &bmk_custody::policy::Policy, event: Value) -> Result<(), Failure> {
    let Some(path) = &custody.log else { return Ok(()) };
    let mut held = crate::files::HeldLog::open(path).map_err(|error| {
        // A log too large or not text is an input refused, as before; one that cannot be opened is not
        // written.
        let code = if error.kind() == std::io::ErrorKind::InvalidData { EXIT_INPUT } else { EXIT_OUTPUT };
        fail(code, format!("cannot open the log {}: {error}", shown(path)))
    })?;
    let line = bmk_custody::log::next_line(&held.text, now()?, &policy.digest, &event)
        .map_err(|refusal| fail(EXIT_INPUT, refusal))?;
    held.append(&line).map_err(|error| fail(EXIT_OUTPUT, format!("cannot write the log {}: {error}", shown(path))))
}

/// Holds the plan to the custodian's policy, when one is given: every check, the policy's quorum
/// and the plan's. Refused, nothing is written (the refusal is logged).
fn custody_gate(
    custody: &CustodyArgs,
    plan: &Value,
    step: &str,
) -> Result<Option<bmk_custody::policy::Policy>, Failure> {
    let Some(policy_path) = &custody.policy else {
        if custody.approvals.is_some() || custody.log.is_some() {
            return Err(fail(EXIT_USAGE, "--approvals and --log go with --policy"));
        }
        return Ok(None);
    };
    let approvals_path = custody.approvals.as_ref().ok_or_else(|| fail(EXIT_USAGE, "--policy needs --approvals"))?;
    let bytes = read_limited(policy_path, MAX_LIST_BYTES, "policy", EXIT_INPUT)?;
    let approvals = read_text(approvals_path, MAX_LIST_BYTES, "approvals file", EXIT_INPUT)?.0;
    let (policy, evaluation) = bmk_ops::custody::check(&bytes, &approvals, plan, now()?).map_err(failure_of)?;
    let mut stderr = std::io::stderr();
    // Every check, held or not, as `bmk-custody check` prints them (THREAT-MODEL.md).
    for line in bmk_ops::custody::check_lines(&evaluation) {
        let _ = writeln!(stderr, "{line}");
    }
    custody_log(custody, &policy, bmk_ops::custody::checked_event(&evaluation, step))?;
    if !evaluation.ok() {
        return Err(fail(
            EXIT_CHECKS,
            format!("the plan is not allowed by the custodian's policy: nothing written ({step})"),
        ));
    }
    Ok(Some(policy))
}

#[derive(Args)]
pub(crate) struct PsbtArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// The full previous transactions of the plan's inputs, one hex transaction per line, read from
    /// the same public server as the facts (`https://mempool.space/api/tx/TXID/hex`, for one) or
    /// from a node of your own (`bitcoin-cli getrawtransaction TXID`). Every input but a Taproot one
    /// needs its own: a signer proves the amount of a segwit v0 input only with it.
    #[arg(long = "prev-txs", value_name = "PATH")]
    prev_txs: Option<PathBuf>,
    /// The chain facts the plan was made from: the previous transactions they list are taken from
    /// them (those of bmk-facts esplora, light or wallet list every one), each held to its txid.
    /// With --prev-txs too, both are read.
    #[arg(long, value_name = "PATH")]
    facts: Option<PathBuf>,
    /// The signer: coldcard-q, coldcard-mk4, keystone-3-pro, passport, jade, seedsigner, krux,
    /// ngrave-zero, sparrow, bitcoin-core or locker-vault. It decides the PSBT version and the QR code
    /// written.
    #[arg(long, value_name = "NAME")]
    signer: String,
    /// The directory to write tx-N.psbt (binary), tx-N.psbt.txt (base64) and the QR parts in.
    #[arg(long = "out-dir", value_name = "PATH")]
    out_dir: PathBuf,
    #[command(flatten)]
    custody: CustodyArgs,
}

pub(crate) fn run_psbt(args: PsbtArgs) -> Result<(), Failure> {
    no_secret_path(&args.out_dir)?;
    no_secret_log(&args.custody)?;
    let plan = read_plan(&args.plan)?;
    let custody = custody_gate(&args.custody, &plan.value, "psbt")?;
    let signer = bmk_ops::migrate::signer(&args.signer).map_err(failure_of)?;
    let file = match &args.prev_txs {
        Some(path) => Some(read_text(path, MAX_FACTS_BYTES, "previous transactions file", EXIT_INPUT)?.0),
        None => None,
    };
    let facts = match &args.facts {
        Some(path) => Some(read_text(path, MAX_FACTS_BYTES, "facts file", EXIT_FACTS)?.0),
        None => None,
    };
    let prevs = bmk_ops::migrate::previous_transactions(file.as_deref(), facts.as_deref()).map_err(failure_of)?;
    let written = bmk_ops::migrate::psbts(&plan, prevs.as_deref(), signer).map_err(failure_of)?;
    std::fs::create_dir_all(&args.out_dir)
        .map_err(|error| fail(EXIT_OUTPUT, format!("cannot create {}: {error}", shown(&args.out_dir))))?;
    let write = |name: String, bytes: &[u8]| {
        let path = args.out_dir.join(&name);
        bmk_inputs::files::write_whole(&path, bytes)
            .map_err(|error| fail(EXIT_OUTPUT, format!("cannot write {}: {error}", shown(&path))))
    };
    for (transaction_index, psbt) in written.iter().enumerate() {
        write(format!("tx-{transaction_index}.psbt"), &psbt.bytes)?;
        let base64_text = format!("{}\n", bmk_transport::to_base64(&psbt.bytes));
        write(format!("tx-{transaction_index}.psbt.txt"), base64_text.as_bytes())?;
        if let Some((kind, parts)) = &psbt.qr {
            write(format!("tx-{transaction_index}.{kind}.txt"), format!("{}\n", parts.join("\n")).as_bytes())?;
        }
        if let Some(note) = &psbt.qr_note {
            let _ = writeln!(std::io::stderr(), "warning: tx-{transaction_index}: {note}");
        }
        let _ = writeln!(
            std::io::stderr(),
            "tx-{transaction_index}: {} input(s), PSBT version 0 for {}, {} bytes",
            psbt.inputs,
            signer.name(),
            psbt.bytes.len()
        );
    }
    if let Some(policy) = &custody {
        let event = json!({
            "kind": "psbts-written",
            "plan": plan.value["digest"],
            "signer": signer.name(),
            "transactions": plan.txs.len(),
        });
        custody_log(&args.custody, policy, event)?;
    }
    Ok(())
}

/// A signer's answer, or the PSBT `bmk psbt` wrote, from a file: a PSBT in binary, base64 or hex,
/// the transaction the signer finalized in hex or binary, or the parts of a UR or BBQr code one per
/// line; always given back as a version 0 PSBT. `what` names the file in a refusal: "the PSBT" for
/// --psbt, "the answer" for --answer (0.1.2 called both the answer).
fn read_answer(path: &std::path::Path, what: &str) -> Result<bitcoin::psbt::Psbt, Failure> {
    let bytes = crate::read_limited(path, MAX_FACTS_BYTES, what, EXIT_INPUT)?;
    bmk_ops::migrate::answer(&bytes)
        .map_err(|refusal| fail(EXIT_INPUT, format!("{what} {} refused: {refusal}", shown(path))))
}

#[derive(Args)]
pub(crate) struct FinalizeArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// Which transaction of the plan (tx-N).
    #[arg(long, value_name = "N", default_value_t = 0)]
    transaction: usize,
    /// The PSBT `bmk psbt` wrote for it (tx-N.psbt).
    #[arg(long, value_name = "PATH")]
    psbt: PathBuf,
    /// A signer's answer (repeatable, one per cosigner): a PSBT file, base64 or hex, the transaction
    /// the signer finalized in hex or binary (a Coldcard's -final.txn), or UR or BBQr parts one per
    /// line.
    #[arg(long = "answer", value_name = "PATH")]
    answers: Vec<PathBuf>,
    /// Where to write the finalized transaction (hex), to broadcast through a public server or from
    /// a node of your own.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    #[command(flatten)]
    custody: CustodyArgs,
}

pub(crate) fn run_finalize(args: FinalizeArgs) -> Result<(), Failure> {
    no_secret_path(&args.out)?;
    no_secret_log(&args.custody)?;
    let plan = read_plan(&args.plan)?;
    if plan.txs.get(args.transaction).is_none() {
        return Err(fail(EXIT_USAGE, format!("the plan has no transaction {}", args.transaction)));
    }
    if args.answers.is_empty() {
        return Err(fail(EXIT_USAGE, "give at least one --answer"));
    }
    let custody = custody_gate(&args.custody, &plan.value, "finalize")?;
    let ours = read_answer(&args.psbt, "PSBT")?;
    let answers =
        args.answers.iter().map(|answer_path| read_answer(answer_path, "answer")).collect::<Result<Vec<_>, _>>()?;
    let mut stderr = std::io::stderr();
    let done = bmk_ops::migrate::finalize(&plan, args.transaction, &ours, &answers).map_err(failure_of)?;
    let hex = format!("{}\n", bitcoin::consensus::encode::serialize_hex(&done.tx));
    bmk_inputs::files::write_whole(&args.out, hex.as_bytes())
        .map_err(|error| fail(EXIT_OUTPUT, format!("cannot write {}: {error}", shown(&args.out))))?;
    let _ = writeln!(
        stderr,
        "finalized: txid {}, {} checks held, {} signature(s) kept",
        done.tx.compute_txid(),
        done.checks.len(),
        done.signed.len()
    );
    if let Some(policy) = &custody {
        custody_log(
            &args.custody,
            policy,
            json!({
                "kind": "finalized",
                "plan": plan.value["digest"],
                "transaction": args.transaction,
                "txid": done.tx.compute_txid().to_string(),
            }),
        )?;
    }
    for note in &done.ignored {
        let _ = writeln!(stderr, "ignored: {note}");
    }
    let written = Written { path: &args.out, transaction: args.transaction, transactions: plan.txs.len() };
    let _ = writeln!(stderr, "{}", next_broadcast(plan.network, &written));
    Ok(())
}

/// The file `bmk finalize` wrote, and which transaction of the plan it holds.
struct Written<'a> {
    /// The path given with `--out`, as given.
    path: &'a std::path::Path,
    /// The transaction's place in the plan (`tx-N`).
    transaction: usize,
    /// How many transactions the plan has.
    transactions: usize,
}

/// `text` as one word of a POSIX shell: as it is when it holds only characters no shell reads
/// apart, else between single quotes, each quote in it written `'\''`.
fn shell_word(text: &str) -> String {
    let is_plain = !text.is_empty()
        && text.chars().all(|character| character.is_ascii_alphanumeric() || "._/@%+=:,-".contains(character));
    if is_plain {
        return text.to_string();
    }
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The command that reads the file written, for a shell: `$(cat <path>)` with the path quoted; the
/// path is the one given with `--out`. A path that is no text is named by its option.
fn cat_command(path: &std::path::Path) -> String {
    match path.to_str() {
        Some(text) => format!("\"$(cat {})\"", shell_word(text)),
        None => "the hex of the file written with --out".to_string(),
    }
}

/// Where the finalized transaction goes, for the plan's network: a public server first, the normal
/// path, as for the facts (nobody is asked to run a node); a node of one's own is an option. The
/// command names the file written (BMK-BCAST-08) and the transaction when the plan has several, and
/// says that the answer must be the txid printed above (BMK-BCAST-09); every network is one the plan
/// was read with (BMK-BCAST-10).
fn next_broadcast(network: bitcoin::Network, written: &Written) -> String {
    let which = if written.transactions > 1 {
        format!("next (tx-{} of {} transactions)", written.transaction, written.transactions)
    } else {
        "next".to_string()
    };
    let compare = "it answers the txid printed above; any other answer, or none, means it was not sent";
    let server = match network {
        bitcoin::Network::Bitcoin => "https://mempool.space",
        bitcoin::Network::Testnet => "https://mempool.space/testnet",
        bitcoin::Network::Testnet4 => "https://mempool.space/testnet4",
        bitcoin::Network::Signet => "https://mempool.space/signet",
        bitcoin::Network::Regtest => {
            return format!(
                "{which}: regtest has no public server: broadcast it from your regtest node, bitcoin-cli \
                 testmempoolaccept, then sendrawtransaction {}; {compare}",
                cat_command(written.path)
            )
        }
    };
    // The file ends with a line break, which the server's decoder refuses ("TX decode failed"): the
    // hex is posted alone, as "$(cat ...)" gives it (found by the matrix on the main network). `-sS`
    // keeps curl quiet but for an error, so that a failed connection is not read as an empty answer.
    format!(
        "{which}: broadcast it through a public server: paste the hex on {server}/tx/push, or POST the hex \
         alone, without the file's line break: curl -sS --data {} {server}/api/tx; {compare}; or, from a node of \
         your own, bitcoin-cli testmempoolaccept, then sendrawtransaction",
        cat_command(written.path)
    )
}

#[derive(Args)]
pub(crate) struct AfterArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// The report `bmk scan` wrote before the migration (the one the plan was made from).
    #[arg(long, value_name = "PATH")]
    before: PathBuf,
    /// A report `bmk scan` wrote after the migration's transactions confirmed, of the same wallet:
    /// every descriptor, key and address list scanned before, and the destination.
    #[arg(long, value_name = "PATH")]
    after: PathBuf,
    /// The confirmations each planned output needs, from 1 to 10,000.
    #[arg(
        long = "min-confirmations",
        value_name = "N",
        default_value_t = 6,
        value_parser = clap::value_parser!(u64).range(1..=10_000)
    )]
    min_confirmations: u64,
    /// A plan this one was made again from (repeatable, newest first): the migration is then checked
    /// across its versions, each transaction counted in whichever version of it arrived.
    #[arg(long = "earlier-plan", value_name = "PATH")]
    earlier_plans: Vec<PathBuf>,
    /// A transaction `bmk finalize` wrote (repeatable): it fixes the txid of the planned transaction
    /// whose inputs it spends, which a transaction with a legacy input has no other way to know.
    #[arg(long = "finalized", value_name = "PATH")]
    finalized: Vec<PathBuf>,
    /// The chain facts the report after was computed from: the check then says, for a transaction
    /// still waiting, whether their server knows it in its mempool, and counts as arrived a planned
    /// transaction they show confirmed whose outputs were spent since.
    #[arg(long = "facts-after", value_name = "PATH")]
    facts_after: Option<PathBuf>,
    /// Write the check as JSON on the standard output, as the local API answers it.
    #[arg(long)]
    json: bool,
}

/// The texts of the earlier plans given, each read whole.
fn earlier_texts(paths: &[PathBuf]) -> Result<Vec<String>, Failure> {
    paths.iter().map(|path| Ok(read_text(path, MAX_FACTS_BYTES, "earlier plan", EXIT_INPUT)?.0)).collect()
}

/// The finalized transactions given, each the hex `bmk finalize` wrote.
fn finalized_transactions(paths: &[PathBuf]) -> Result<Vec<bitcoin::Transaction>, Failure> {
    let mut finalized = Vec::new();
    for path in paths {
        let (text, _) = read_text(path, MAX_FACTS_BYTES, "finalized transaction", EXIT_INPUT)?;
        let transaction = bitcoin::consensus::encode::deserialize_hex(text.trim()).map_err(|_| {
            fail(EXIT_INPUT, format!("{} refused: not a transaction in hex, as bmk finalize writes it", shown(path)))
        })?;
        finalized.push(transaction);
    }
    Ok(finalized)
}

/// The mark of a line of the check: held, or failed.
fn mark_of(ok: bool) -> &'static str {
    if ok {
        "ok  "
    } else {
        "FAIL"
    }
}

pub(crate) fn run_after(args: AfterArgs) -> Result<(), Failure> {
    let plan = read_plan(&args.plan)?;
    let earlier =
        bmk_ops::migrate::read_earlier(&earlier_texts(&args.earlier_plans)?, plan.network).map_err(failure_of)?;
    let before = json_of(&args.before, MAX_FACTS_BYTES, "report before", EXIT_INPUT)?;
    let after = json_of(&args.after, MAX_FACTS_BYTES, "report after", EXIT_INPUT)?;
    let finalized = finalized_transactions(&args.finalized)?;
    let facts_after = match &args.facts_after {
        Some(path) => Some(read_text(path, MAX_FACTS_BYTES, "facts after", EXIT_FACTS)?.0),
        None => None,
    };
    let verdict = bmk_ops::migrate::after_with(&bmk_ops::migrate::AfterRequest {
        plan: &plan,
        earlier: &earlier,
        before: &before,
        after: &after,
        min_confirmations: args.min_confirmations,
        finalized: &finalized,
        facts_after: facts_after.as_deref(),
    })
    .map_err(failure_of)?;
    if args.json {
        let text = serde_json::to_string_pretty(&bmk_ops::migrate::after_json(&verdict))
            .map_err(|error| fail(crate::EXIT_INTERNAL, format!("the check could not be written as JSON: {error}")))?;
        let _ = writeln!(std::io::stdout(), "{text}");
    }
    print_after(&verdict);
    if verdict.ok() {
        return Ok(());
    }
    if verdict.alert() {
        return Err(fail(
            bmk_ops::EXIT_ALERT,
            "ALERT: coins reached a migrated address, or left one by a transaction the plan did not make: act now",
        ));
    }
    Err(fail(EXIT_CHECKS, "the migration is not complete yet: run the check again later (a transaction waits)"))
}

/// The check, line by line, on the standard error: each check with its transaction (`tx-N`), the
/// levels, the alerts and the notes.
fn print_after(verdict: &bmk_plan::after::After) {
    let mut stderr = std::io::stderr();
    for check in &verdict.checks {
        let mark = mark_of(check.ok);
        match &check.transaction {
            Some(transaction) => {
                let _ = writeln!(stderr, "{mark} {transaction}: {}: {}", check.name, check.detail);
            }
            None => {
                let _ = writeln!(stderr, "{mark} {}: {}", check.name, check.detail);
            }
        }
    }
    for level in &verdict.levels {
        let _ = writeln!(
            stderr,
            "{}: {} output(s), {} sats before; {} output(s), {} sats after",
            level.level, level.before.0, level.before.1, level.after.0, level.after.1
        );
    }
    for deposit in &verdict.deposits_on_migrated_scripts {
        let _ = writeln!(
            stderr,
            "ALERT: {deposit} was paid to a script the plan migrated: its key is exposed, move it too"
        );
    }
    for spent in &verdict.spent_elsewhere {
        let _ = writeln!(stderr, "ALERT: {spent}");
    }
    for note in &verdict.notes {
        let _ = writeln!(stderr, "note: {note}");
    }
}

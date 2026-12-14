//! The local API of the migration kit (lot M4c, study of 2026-12-08, section 4.7, E3): JSON-RPC
//! 2.0 methods with the functions of the command line, on the texts the command line would read
//! from its files. This library answers one request at a time and performs no I/O, but in
//! [`local`], which reads and appends the custodian's audit log; the `bmk-api` command serves it on
//! this machine only (`schema/bmk-api-1.json` describes it), and the custodian's desktop window
//! (`desktop/`) calls it in its own process.
//!
//! Every method computes and returns; the only state the server changes is the custodian's audit
//! log, and only when it was started with one: a method that checks a plan against a policy then
//! returns the log event, which the server appends.

#![forbid(unsafe_code)]

pub mod local;

use bitcoin::hex::DisplayHex as _;
use bmk_ops::migrate::PlanRequest;
use bmk_ops::Failure;
use serde_json::{json, Map, Value};

/// The methods, as the schema lists them.
pub const METHODS: [&str; 10] = [
    "getinfo",
    "scan",
    "plan",
    "psbt",
    "finalize",
    "after",
    "custody_policy",
    "custody_check",
    "log_verify",
    "custody_export",
];

/// JSON-RPC error codes: the standard ones, and `-32000 - exit code` for a refusal of the kit
/// (input refused -32003, facts refused -32004, a check before or after the broadcast -32007).
pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
/// A call that stopped on a defect of the kit (a panic): it answers this, and nothing is written.
pub const INTERNAL_ERROR: i64 = -32603;

/// The result of `f`, or [`INTERNAL_ERROR`] when it panics: a defect of the kit stops the call, never
/// the program that answers it.
pub(crate) fn caught<T>(f: impl FnOnce() -> Result<T, RpcError>) -> Result<T, RpcError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        Err(RpcError {
            code: INTERNAL_ERROR,
            message: "internal error: the call stopped on a defect of the kit, and nothing was written".to_string(),
        })
    })
}

/// The connections a server reads at once, at most a number. A place is held by a [`Slot`] and given
/// back when the slot is dropped, whether the thread that holds it returns or unwinds: a call that
/// stops on a panic takes no place for good.
#[derive(Debug)]
pub struct Slots {
    open: std::sync::atomic::AtomicUsize,
    max: usize,
}

impl Slots {
    /// No place taken, `max` in all.
    pub fn new(max: usize) -> std::sync::Arc<Slots> {
        std::sync::Arc::new(Slots { open: std::sync::atomic::AtomicUsize::new(0), max })
    }

    /// A place, or none when `max` are taken.
    pub fn take(self: &std::sync::Arc<Self>) -> Option<Slot> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.open.fetch_add(1, SeqCst) >= self.max {
            self.open.fetch_sub(1, SeqCst);
            return None;
        }
        Some(Slot(std::sync::Arc::clone(self)))
    }

    /// How many places are taken.
    pub fn taken(&self) -> usize {
        self.open.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A place among [`Slots`], given back when dropped.
#[derive(Debug)]
pub struct Slot(std::sync::Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A JSON-RPC error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl From<Failure> for RpcError {
    fn from(f: Failure) -> Self {
        RpcError { code: -32000 - i64::from(f.code), message: f.message }
    }
}

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError { code: INVALID_PARAMS, message: message.into() }
}

/// The names of `names`, as a sentence lists them: "a", "a and b", "a, b and c".
fn listed(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [one] => one.to_string(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// The answer to a method the API does not have: the methods there are ([`METHODS`]), never the
/// name sent, which a program may have filled with any text, a secret included.
fn no_method() -> String {
    format!("no such method: the methods are {}; the name sent is not repeated here", listed(&METHODS))
}

/// The answer to a parameter a method does not take: the parameters it takes, never the name sent.
fn unknown_parameter(allowed: &[&str]) -> String {
    match allowed {
        [] => "unknown parameter: this method takes none; the name sent is not repeated here".to_string(),
        _ => format!("unknown parameter: this method takes {}; the name sent is not repeated here", listed(allowed)),
    }
}

/// What the server knows of itself, for `getinfo` and `log_verify`.
#[derive(Clone, Debug, Default)]
pub struct Server {
    /// Whether it may append to an audit log (started with one).
    pub writes_log: bool,
    /// The log's text, for `log_verify` (read by the server before the call).
    pub log_text: Option<String>,
    /// The Unix time now, for the custodian's hours.
    pub now: u64,
}

/// The policy in force and the events to append to the audit log, in order.
pub type LogEvents = Option<(bmk_custody::policy::Policy, Vec<Value>)>;

/// An answer, and the log events the server appends when it keeps a log (a refusal of the
/// custodian's gate is logged too).
pub struct Answer {
    pub result: Result<Value, RpcError>,
    pub log_event: LogEvents,
}

fn answer(result: Value) -> Answer {
    Answer { result: Ok(result), log_event: None }
}

/// The custodian's gate refused: the error, with the check to log.
struct Refused(RpcError, LogEvents);

/// The named parameters of a call: every member read must be expected, none may be left unread.
struct Params<'a> {
    map: &'a Map<String, Value>,
    allowed: &'static [&'static str],
}

impl<'a> Params<'a> {
    fn new(params: &'a Value, allowed: &'static [&'static str]) -> Result<Self, RpcError> {
        static EMPTY: std::sync::OnceLock<Map<String, Value>> = std::sync::OnceLock::new();
        let map = match params {
            Value::Object(m) => m,
            Value::Null => EMPTY.get_or_init(Map::new),
            _ => return Err(invalid("params must be an object of named parameters")),
        };
        if map.keys().any(|k| !allowed.contains(&k.as_str())) {
            return Err(invalid(unknown_parameter(allowed)));
        }
        Ok(Params { map, allowed })
    }
    fn text(&self, k: &str) -> Result<&'a str, RpcError> {
        debug_assert!(self.allowed.contains(&k));
        self.map.get(k).and_then(Value::as_str).ok_or_else(|| invalid(format!("{k} is required, as text")))
    }
    fn opt_text(&self, k: &str) -> Result<Option<&'a str>, RpcError> {
        match self.map.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            _ => Err(invalid(format!("{k} must be text"))),
        }
    }
    fn texts(&self, k: &str) -> Result<Vec<String>, RpcError> {
        match self.map.get(k) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| v.as_str().map(str::to_string).ok_or_else(|| invalid(format!("{k} must be a list of texts"))))
                .collect(),
            _ => Err(invalid(format!("{k} must be a list of texts"))),
        }
    }
    fn number(&self, k: &str, default: Option<u64>) -> Result<u64, RpcError> {
        match self.map.get(k) {
            None | Some(Value::Null) => default.ok_or_else(|| invalid(format!("{k} is required, as a number"))),
            Some(v) => v.as_u64().ok_or_else(|| invalid(format!("{k} must be a non-negative integer"))),
        }
    }
    /// A fee rate in sat/vB, a JSON number, whole or decimal: read as the command line reads its text.
    fn fee_rate(&self, k: &str) -> Result<bitcoin::FeeRate, RpcError> {
        match self.map.get(k) {
            Some(Value::Number(n)) => Ok(bmk_ops::migrate::fee_rate(&n.to_string())?),
            None | Some(Value::Null) => Err(invalid(format!("{k} is required, as a number"))),
            Some(_) => Err(invalid(format!("{k} must be a number of sat/vB"))),
        }
    }
    fn flag(&self, k: &str) -> Result<bool, RpcError> {
        match self.map.get(k) {
            None | Some(Value::Null) => Ok(false),
            Some(v) => v.as_bool().ok_or_else(|| invalid(format!("{k} must be true or false"))),
        }
    }
}

fn json_param(text: &str, what: &str, code: u8) -> Result<Value, RpcError> {
    bmk_ops::json_text(text, what, code).map_err(RpcError::from)
}

/// The custodian's gate of `psbt` and `finalize`, when the call gives a policy.
fn gate(p: &Params, plan: &Value, step: &str, server: &Server) -> Result<Result<LogEvents, Refused>, RpcError> {
    let Some(policy) = p.opt_text("policy")? else {
        if p.opt_text("approvals")?.is_some() {
            return Err(invalid("approvals go with policy"));
        }
        return Ok(Ok(None));
    };
    let approvals = p.text("approvals")?;
    let (policy, e) = bmk_ops::custody::check(policy.as_bytes(), approvals, plan, server.now)?;
    let event = bmk_ops::custody::checked_event(&e, step);
    if !e.ok() {
        let error = RpcError {
            code: -32000 - i64::from(bmk_ops::EXIT_CHECKS),
            message: format!(
                "the plan is not allowed by the custodian's policy: nothing returned ({step}): {}",
                bmk_ops::custody::report_lines(&e).join("; ")
            ),
        };
        return Ok(Err(Refused(error, Some((policy, vec![event])))));
    }
    Ok(Ok(Some((policy, vec![event]))))
}

/// Answers one call: its result or its error, and the events to log.
pub fn call(method: &str, params: &Value, server: &Server) -> Answer {
    match call_inner(method, params, server) {
        Ok(a) => a,
        Err(e) => Answer { result: Err(e), log_event: None },
    }
}

fn call_inner(method: &str, params: &Value, server: &Server) -> Result<Answer, RpcError> {
    match method {
        "getinfo" => {
            Params::new(params, &[])?;
            Ok(answer(json!({
                "name": "btc-migration-kit",
                "version": env!("CARGO_PKG_VERSION"),
                "bip362": bmk_core::BIP362_VERSION,
                "bip360": bmk_core::BIP360_VERSION,
                "methods": METHODS,
                "writes_log": server.writes_log,
            })))
        }
        "scan" => {
            let p = Params::new(
                params,
                &[
                    "network",
                    "descriptors",
                    "descriptor_files",
                    "xpubs",
                    "address_lists",
                    "gap_limit",
                    "disclosed_xpubs",
                    "signed_messages",
                    "facts",
                ],
            )?;
            let req = bmk_ops::scan::ScanRequest {
                network: p.text("network")?.to_string(),
                descriptors: p.texts("descriptors")?,
                descriptor_files: p.texts("descriptor_files")?,
                xpubs: p.texts("xpubs")?,
                address_lists: p.texts("address_lists")?,
                gap_limit: u32::try_from(p.number("gap_limit", Some(20))?)
                    .map_err(|_| invalid("gap_limit is too large"))?,
                disclosed_xpubs: p.texts("disclosed_xpubs")?,
                signed_messages: p.texts("signed_messages")?,
                facts: p.text("facts")?.as_bytes().to_vec(),
            };
            let report = bmk_ops::scan::run(&req)?;
            Ok(answer(json!({ "report": report.to_json_pretty() })))
        }
        "plan" => {
            let p = Params::new(
                params,
                &[
                    "network",
                    "report",
                    "facts",
                    "descriptors",
                    "destination",
                    "fee_rate",
                    "max_fee",
                    "per_cluster",
                    "include_small",
                    "labels",
                    "accept_partial_history",
                    "keep_undetermined",
                    "earlier_plans",
                ],
            )?;
            let network = p.text("network")?;
            let fee_rate = p.fee_rate("fee_rate")?;
            bmk_ops::migrate::precheck_plan(network, fee_rate)?;
            let report = json_param(p.text("report")?, "report", bmk_ops::EXIT_INPUT)?;
            let descriptors = p.texts("descriptors")?;
            let earlier_plans = p.texts("earlier_plans")?;
            let r = bmk_ops::migrate::plan_keeping(
                &PlanRequest {
                    network,
                    report: &report,
                    facts: p.text("facts")?,
                    descriptors: &descriptors,
                    destination: p.text("destination")?,
                    fee_rate,
                    max_fee: p.number("max_fee", None)?,
                    per_cluster: p.flag("per_cluster")?,
                    include_small: p.flag("include_small")?,
                    labels: p.opt_text("labels")?,
                    accept_partial_history: p.flag("accept_partial_history")?,
                    earlier_plans: &earlier_plans,
                },
                p.flag("keep_undetermined")?,
            )?;
            let mut text = serde_json::to_string_pretty(&r.value).expect("a plan always serializes");
            text.push('\n');
            Ok(answer(json!({
                "plan": text,
                "digest": r.value["digest"],
                "transactions": r.transactions,
                "moving": r.moving,
                "kept": r.kept,
                "warnings": r.warnings,
                "freshness": r.freshness,
            })))
        }
        "psbt" => {
            let p = Params::new(params, &["plan", "prev_txs", "facts", "signer", "policy", "approvals"])?;
            let plan = bmk_ops::migrate::read_plan(json_param(p.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?)?;
            let log_event = match gate(&p, &plan.value, "psbt", server)? {
                Ok(events) => events,
                Err(Refused(e, events)) => return Ok(Answer { result: Err(e), log_event: events }),
            };
            let signer = bmk_ops::migrate::signer(p.text("signer")?)?;
            let prevs = bmk_ops::migrate::previous_transactions(p.opt_text("prev_txs")?, p.opt_text("facts")?)?;
            let written = bmk_ops::migrate::psbts(&plan, prevs.as_deref(), signer)?;
            let psbts: Vec<Value> = written
                .iter()
                .map(|w| {
                    json!({
                        "base64": bmk_transport_base64(&w.bytes),
                        "inputs": w.inputs,
                        "qr": w.qr.as_ref().map(|(kind, parts)| json!({ "kind": kind, "parts": parts })),
                    })
                })
                .collect();
            let log_event = log_event.map(|(policy, mut events)| {
                events.push(json!({ "kind": "psbts-written", "plan": plan.value["digest"], "signer": signer.name(), "transactions": plan.txs.len() }));
                (policy, events)
            });
            Ok(Answer { result: Ok(json!({ "signer": signer.name(), "psbts": psbts })), log_event })
        }
        "finalize" => {
            let p = Params::new(params, &["plan", "transaction", "psbt", "answers", "policy", "approvals"])?;
            let plan = bmk_ops::migrate::read_plan(json_param(p.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?)?;
            let n =
                usize::try_from(p.number("transaction", Some(0))?).map_err(|_| invalid("transaction is too large"))?;
            let answers_text = p.texts("answers")?;
            if answers_text.is_empty() {
                return Err(invalid("give at least one answer"));
            }
            let log_event = match gate(&p, &plan.value, "finalize", server)? {
                Ok(events) => events,
                Err(Refused(e, events)) => return Ok(Answer { result: Err(e), log_event: events }),
            };
            let ours = bmk_ops::migrate::answer(p.text("psbt")?.as_bytes()).map_err(|e| {
                RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, format!("the plan's PSBT refused: {e}")))
            })?;
            let answers = answers_text
                .iter()
                .enumerate()
                .map(|(i, a)| {
                    bmk_ops::migrate::answer(a.as_bytes()).map_err(|e| {
                        RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, format!("answer {i} refused: {e}")))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let done = bmk_ops::migrate::finalize(&plan, n, &ours, &answers)?;
            let txid = done.tx.compute_txid().to_string();
            let result = json!({
                "txid": txid,
                "hex": bitcoin::consensus::encode::serialize_hex(&done.tx),
                "checks": done.checks.len(),
                "signatures": done.signed.len(),
                "ignored": done.ignored,
            });
            let log_event = log_event.map(|(policy, mut events)| {
                events
                    .push(json!({ "kind": "finalized", "plan": plan.value["digest"], "transaction": n, "txid": txid }));
                (policy, events)
            });
            Ok(Answer { result: Ok(result), log_event })
        }
        "after" => {
            let p = Params::new(params, &["plan", "before", "after", "min_confirmations", "earlier_plans"])?;
            let plan = bmk_ops::migrate::read_plan(json_param(p.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?)?;
            let network = plan.value["context"]["network"].as_str().unwrap_or_default().to_string();
            let earlier = bmk_ops::migrate::read_earlier(&p.texts("earlier_plans")?, &network)?;
            let before = json_param(p.text("before")?, "report before", bmk_ops::EXIT_INPUT)?;
            let after = json_param(p.text("after")?, "report after", bmk_ops::EXIT_INPUT)?;
            let v = bmk_ops::migrate::after_versions(
                &plan,
                &earlier,
                &before,
                &after,
                p.number("min_confirmations", Some(6))?,
            )?;
            Ok(answer(json!({
                "ok": v.ok(),
                "checks": v.checks.iter().map(|c| json!({ "name": c.name, "ok": c.ok, "detail": c.detail })).collect::<Vec<_>>(),
                "levels": v.levels.iter().map(|l| json!({
                    "level": l.level, "before": { "outputs": l.before.0, "sats": l.before.1 },
                    "after": { "outputs": l.after.0, "sats": l.after.1 },
                })).collect::<Vec<_>>(),
                "deposits_on_migrated_scripts": v.deposits_on_migrated_scripts,
            })))
        }
        "custody_policy" => {
            let p = Params::new(params, &["policy", "approvals"])?;
            let policy = bmk_custody::policy::parse(p.text("policy")?.as_bytes())
                .map_err(|e| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, e)))?;
            let approvals = match p.opt_text("approvals")? {
                Some(t) => bmk_custody::approval::parse_file(t)
                    .map_err(|e| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, e)))?,
                None => Vec::new(),
            };
            let q = bmk_custody::approval::quorum(
                &bmk_custody::approval::Subject::Policy(policy.digest),
                &approvals,
                &policy.approvers,
                policy.policy_quorum,
            );
            let l = &policy.limits;
            Ok(answer(json!({
                "digest": policy.digest.to_lower_hex_string(),
                "network": policy.network.to_string(),
                "limits": {
                    "max_sats_per_tx": l.max_sats_per_tx,
                    "max_sats_per_batch": l.max_sats_per_batch,
                    "max_feerate_sat_vb": l.max_feerate_sat_vb,
                    "max_fee_sats_per_tx": l.max_fee_sats_per_tx,
                    "windows_utc": l.windows.iter().map(bmk_custody::policy::window_text).collect::<Vec<_>>(),
                },
                "allowed_destinations": policy.allowed_destinations,
                "approvers": policy.approvers.iter().map(|a| json!({ "name": a.name, "key": a.key.serialize().to_lower_hex_string() })).collect::<Vec<_>>(),
                "policy_quorum": { "met": q.met(), "approved_by": q.approved_by, "needed": q.needed, "invalid": q.invalid, "unknown_keys": q.unknown_keys },
                "plan_quorum_needed": policy.plan_quorum,
            })))
        }
        "custody_check" => {
            let p = Params::new(params, &["policy", "approvals", "plan", "at"])?;
            let plan = json_param(p.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?;
            let at = p.number("at", Some(server.now))?;
            let (policy, e) = bmk_ops::custody::check(p.text("policy")?.as_bytes(), p.text("approvals")?, &plan, at)?;
            let quorum = |q: &bmk_custody::approval::Quorum| json!({ "met": q.met(), "approved_by": q.approved_by, "needed": q.needed, "invalid": q.invalid, "unknown_keys": q.unknown_keys });
            let result = json!({
                "ok": e.ok(),
                "plan_digest": e.plan_digest,
                "policy_digest": policy.digest.to_lower_hex_string(),
                "checks": e.checks.iter().map(|c| json!({ "name": c.name, "ok": c.ok, "detail": c.detail })).collect::<Vec<_>>(),
                "policy_quorum": quorum(&e.policy_quorum),
                "plan_quorum": quorum(&e.plan_quorum),
            });
            let mut event = bmk_ops::custody::checked_event(&e, "check");
            // A check at a time the caller chose says so: the log line's own time is the server's.
            if at != server.now {
                event["at"] = json!(at);
            }
            Ok(Answer { result: Ok(result), log_event: Some((policy, vec![event])) })
        }
        "log_verify" => {
            let p = Params::new(params, &["policy"])?;
            let policy = bmk_custody::policy::parse(p.text("policy")?.as_bytes())
                .map_err(|e| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, e)))?;
            let text = server
                .log_text
                .as_deref()
                .ok_or_else(|| invalid("this server keeps no log (started without --log)"))?;
            let r = bmk_custody::log::verify(text, &policy.approvers);
            // The entries as the log holds them, for a person to read; the chain is what `ok` says.
            let events: Vec<Value> = text
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .map(|v| json!({ "seq": v["seq"], "time": v["time"], "event": v["event"] }))
                .collect();
            Ok(answer(json!({
                "ok": r.ok(),
                "entries": r.entries,
                "events": events,
                "head": r.head.to_lower_hex_string(),
                "checkpoints": r.checkpoints.iter().map(|(s, n)| json!({ "entry": s, "approver": n })).collect::<Vec<_>>(),
                "policies": r.policies.iter().map(|(s, d)| json!({ "from_entry": s, "digest": d })).collect::<Vec<_>>(),
                "problems": r.problems,
            })))
        }
        "custody_export" => {
            let p = Params::new(params, &["plan", "before", "after", "min_confirmations", "policy"])?;
            let plan = json_param(p.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?;
            let before = json_param(p.text("before")?, "report before", bmk_ops::EXIT_INPUT)?;
            let after = match p.opt_text("after")? {
                Some(t) => Some(json_param(t, "report after", bmk_ops::EXIT_INPUT)?),
                None => None,
            };
            let min = p.number("min_confirmations", Some(6))?;
            let policy = bmk_custody::policy::parse(p.text("policy")?.as_bytes())
                .map_err(|e| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, e)))?;
            let text = server
                .log_text
                .as_deref()
                .ok_or_else(|| invalid("an export is tied to the audit log: start the server with --log"))?;
            let e = bmk_custody::export::export(&bmk_custody::export::ExportInput {
                plan: &plan,
                before: &before,
                after: after.as_ref().map(|v| (v, min)),
                policy: &policy,
                log_text: text,
                at: server.now,
            })
            .map_err(|e| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_CHECKS, e)))?;
            let mut json_text = serde_json::to_string_pretty(&e.json).expect("an export always serializes");
            json_text.push('\n');
            let event = json!({ "kind": "exported", "export": e.json["digest"], "plan": e.json["plan_digest"] });
            Ok(Answer {
                result: Ok(json!({ "json": json_text, "csv": e.csv, "digest": e.json["digest"] })),
                log_event: Some((policy, vec![event])),
            })
        }
        _ => Err(RpcError { code: METHOD_NOT_FOUND, message: no_method() }),
    }
}

/// The lines to append to the audit log whose text is `log_text`, for the events of a call, at the
/// Unix time `now`: each chained to the one before it. The server and the desktop application
/// append them as they are, and return nothing to the caller when they cannot, as `bmk` does.
pub fn log_lines(log_text: &str, now: u64, events: &LogEvents) -> Result<Vec<String>, String> {
    let Some((policy, events)) = events else { return Ok(Vec::new()) };
    if !log_text.is_empty() && !log_text.ends_with('\n') {
        return Err("the log's last line is not complete: the log was cut or edited".to_string());
    }
    let mut text = log_text.to_string();
    let mut lines = Vec::new();
    for event in events {
        let line = bmk_custody::log::next_line(&text, now, &policy.digest, event)?;
        text.push_str(&line);
        text.push('\n');
        lines.push(line);
    }
    Ok(lines)
}

/// The error a call answers when its events could not be appended to the audit log.
pub fn log_failure(message: &str) -> RpcError {
    RpcError {
        code: -32000 - i64::from(bmk_ops::EXIT_OUTPUT),
        message: format!("the audit log could not be written: nothing returned: {message}"),
    }
}

/// Whether an HTTP `Authorization` header gives `credential` (`__cookie__:<hex>`) by basic
/// authentication. The header is compared with what it must be in time that does not depend on
/// where they differ, as Bitcoin Core compares its RPC password: the time of a refusal tells a
/// client nothing of how much of the cookie it guessed.
pub fn authorized(header: Option<&str>, credential: &str) -> bool {
    let expected = format!("Basic {}", bmk_transport_base64(credential.as_bytes()));
    let given = header.unwrap_or_default().as_bytes();
    // The length is no secret: every cookie has the same.
    if given.len() != expected.len() {
        return false;
    }
    let difference = given.iter().zip(expected.as_bytes()).fold(0u8, |d, (a, b)| d | (a ^ b));
    std::hint::black_box(difference) == 0
}

fn bmk_transport_base64(bytes: &[u8]) -> String {
    bitcoin::base64::Engine::encode(&bitcoin::base64::engine::general_purpose::STANDARD, bytes)
}

/// Answers a JSON-RPC 2.0 request body: the envelope read here, the call made by `answer`
/// ([`local::call`] in the server). A call that panics answers [`INTERNAL_ERROR`].
pub fn handle(body: &[u8], answer: impl FnOnce(&str, &Value) -> Result<Value, RpcError>) -> Value {
    let error = |id: Value, e: RpcError| json!({ "jsonrpc": "2.0", "id": id, "error": { "code": e.code, "message": e.message } });
    let Ok(req) = serde_json::from_slice::<Value>(body) else {
        return error(Value::Null, RpcError { code: PARSE_ERROR, message: "not JSON".to_string() });
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = match (req.get("jsonrpc").and_then(Value::as_str), req.get("method").and_then(Value::as_str)) {
        (Some("2.0"), Some(m)) => m,
        _ => {
            let e = RpcError {
                code: INVALID_REQUEST,
                message: "a JSON-RPC 2.0 request has jsonrpc \"2.0\" and a method".to_string(),
            };
            return error(id, e);
        }
    };
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    match caught(|| answer(method, &params)) {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(e) => error(id, e),
    }
}

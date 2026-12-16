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

/// The result of `call`, or [`INTERNAL_ERROR`] when it panics: a defect of the kit stops the call,
/// never the program that answers it.
pub(crate) fn caught<T>(call: impl FnOnce() -> Result<T, RpcError>) -> Result<T, RpcError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).unwrap_or_else(|_| {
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
    #[must_use]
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
    fn from(refusal: Failure) -> Self {
        RpcError { code: -32000 - i64::from(refusal.code), message: refusal.message }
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
    /// Whether it may append to an audit log (started with one). Such a server holds every `psbt`
    /// and `finalize` to a policy, as `bmk psbt --log` needs `--policy`: the custodian's log records
    /// every plan whose PSBTs are written or whose transaction is finalized.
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
            Value::Object(members) => members,
            Value::Null => EMPTY.get_or_init(Map::new),
            _ => return Err(invalid("params must be an object of named parameters")),
        };
        let has_unknown = map.keys().any(|name| !allowed.contains(&name.as_str()));
        if has_unknown {
            return Err(invalid(unknown_parameter(allowed)));
        }
        Ok(Params { map, allowed })
    }

    /// The text `name`, which the call must give.
    fn text(&self, name: &str) -> Result<&'a str, RpcError> {
        debug_assert!(self.allowed.contains(&name));
        self.map.get(name).and_then(Value::as_str).ok_or_else(|| invalid(format!("{name} is required, as text")))
    }

    /// The text `name`, or `None` when the call does not give it (or gives `null`).
    fn opt_text(&self, name: &str) -> Result<Option<&'a str>, RpcError> {
        match self.map.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            _ => Err(invalid(format!("{name} must be text"))),
        }
    }

    /// The list of texts `name`; empty when the call does not give it.
    fn texts(&self, name: &str) -> Result<Vec<String>, RpcError> {
        let not_texts = || invalid(format!("{name} must be a list of texts"));
        match self.map.get(name) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => {
                items.iter().map(|item| item.as_str().map(str::to_string).ok_or_else(not_texts)).collect()
            }
            _ => Err(not_texts()),
        }
    }

    /// The whole number `name`, or `default` when the call does not give it (required without one).
    fn number(&self, name: &str, default: Option<u64>) -> Result<u64, RpcError> {
        match self.map.get(name) {
            None | Some(Value::Null) => default.ok_or_else(|| invalid(format!("{name} is required, as a number"))),
            Some(value) => value.as_u64().ok_or_else(|| invalid(format!("{name} must be a non-negative integer"))),
        }
    }

    /// A fee rate in sat/vB, a JSON number, whole or decimal: read as the command line reads its text.
    fn fee_rate(&self, name: &str) -> Result<bitcoin::FeeRate, RpcError> {
        match self.map.get(name) {
            Some(Value::Number(number)) => Ok(bmk_ops::migrate::fee_rate(&number.to_string())?),
            None | Some(Value::Null) => Err(invalid(format!("{name} is required, as a number"))),
            Some(_) => Err(invalid(format!("{name} must be a number of sat/vB"))),
        }
    }

    /// The flag `name`: false when the call does not give it.
    fn flag(&self, name: &str) -> Result<bool, RpcError> {
        match self.map.get(name) {
            None | Some(Value::Null) => Ok(false),
            Some(value) => value.as_bool().ok_or_else(|| invalid(format!("{name} must be true or false"))),
        }
    }
}

/// A refusal of the call as given (`-32002`, the usage code of `bmk`).
fn usage_refusal(message: impl Into<String>) -> RpcError {
    RpcError::from(bmk_ops::fail(bmk_ops::EXIT_USAGE, message))
}

/// The policy text a call is held to: the one it gives, or `servers_policy`, the one the server was
/// started with (`--policy`), when it gives none; `None` when neither. A call that gives another
/// policy than the server's is refused: the server's policy is the custodian's, not the caller's
/// choice.
fn call_policy<'a>(params: &Params<'a>, servers_policy: Option<&'a str>) -> Result<Option<&'a str>, RpcError> {
    let given = params.opt_text("policy")?;
    match (given, servers_policy) {
        (Some(given_text), Some(servers_text)) if given_text != servers_text => Err(usage_refusal(
            "this server holds every call to the policy it was started with (--policy): a call that gives \
             another policy is refused; nothing returned",
        )),
        (Some(given_text), _) => Ok(Some(given_text)),
        (None, servers_text) => Ok(servers_text),
    }
}

/// The policy text a method that needs one is held to ([`call_policy`]).
fn required_policy<'a>(params: &Params<'a>, servers_policy: Option<&'a str>) -> Result<&'a str, RpcError> {
    call_policy(params, servers_policy)?.ok_or_else(|| invalid("policy is required, as text"))
}

/// The custodian's gate of `psbt` and `finalize`, when the call is held to a policy
/// ([`call_policy`]): `Ok(None)` without one, the events to log when the plan holds to it, or the
/// refusal and the events to log. A server that keeps a log refuses the call without a policy, as
/// `bmk psbt --log` needs `--policy`: otherwise its PSBTs would be written with nothing logged.
fn gate(
    params: &Params,
    plan: &Value,
    step: &str,
    server: &Server,
    servers_policy: Option<&str>,
) -> Result<Result<LogEvents, Refused>, RpcError> {
    let Some(policy_text) = call_policy(params, servers_policy)? else {
        if params.opt_text("approvals")?.is_some() {
            return Err(invalid("approvals go with policy"));
        }
        if server.writes_log {
            return Err(usage_refusal(format!(
                "this server keeps the custodian's audit log: {step} is held to a policy, so give policy and \
                 approvals (as bmk {step} --log needs --policy); nothing returned"
            )));
        }
        return Ok(Ok(None));
    };
    let approvals = params.text("approvals")?;
    let (policy, evaluation) = bmk_ops::custody::check(policy_text.as_bytes(), approvals, plan, server.now)?;
    let event = bmk_ops::custody::checked_event(&evaluation, step);
    if !evaluation.ok() {
        let error = RpcError {
            code: -32000 - i64::from(bmk_ops::EXIT_CHECKS),
            message: format!(
                "the plan is not allowed by the custodian's policy: nothing returned ({step}): {}",
                bmk_ops::custody::report_lines(&evaluation).join("; ")
            ),
        };
        return Ok(Err(Refused(error, Some((policy, vec![event])))));
    }
    Ok(Ok(Some((policy, vec![event]))))
}

/// Answers one call: its result or its error, and the events to log.
#[must_use]
pub fn call(method: &str, params: &Value, server: &Server) -> Answer {
    call_held_to(method, params, server, None)
}

/// Answers one call on a server started with the policy whose file's text is `servers_policy`
/// (`bmk-api --policy FILE`): every call is held to it, a call that leaves `policy` out included,
/// and a call that gives another policy is refused. Without one, as [`call`].
#[must_use]
pub fn call_held_to(method: &str, params: &Value, server: &Server, servers_policy: Option<&str>) -> Answer {
    match call_inner(method, params, server, servers_policy) {
        Ok(answered) => answered,
        Err(error) => Answer { result: Err(error), log_event: None },
    }
}

fn call_inner(method: &str, params: &Value, server: &Server, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    match method {
        "getinfo" => answer_getinfo(params, server),
        "scan" => answer_scan(params),
        "plan" => answer_plan(params),
        "psbt" => answer_psbt(params, server, servers_policy),
        "finalize" => answer_finalize(params, server, servers_policy),
        "after" => answer_after(params),
        "custody_policy" => answer_custody_policy(params, servers_policy),
        "custody_check" => answer_custody_check(params, server, servers_policy),
        "log_verify" => answer_log_verify(params, server, servers_policy),
        "custody_export" => answer_custody_export(params, server, servers_policy),
        _ => Err(RpcError { code: METHOD_NOT_FOUND, message: no_method() }),
    }
}

/// The confirmations a planned output needs when the call does not say (`bmk after`'s default).
const DEFAULT_MIN_CONFIRMATIONS: u64 = 6;
/// The gap limit of a scan when the call does not say (`bmk scan`'s default).
const DEFAULT_GAP_LIMIT: u64 = 20;

/// `value` as the command line writes it to a file: pretty JSON and a line break.
fn pretty_text(value: &Value, what: &str) -> Result<String, RpcError> {
    let mut text = serde_json::to_string_pretty(value).map_err(|error| RpcError {
        code: INTERNAL_ERROR,
        message: format!("internal error: the {what} could not be written as JSON: {error}"),
    })?;
    text.push('\n');
    Ok(text)
}

/// A JSON text as a value: refused with `code` when it is not JSON or names a member twice.
fn json_param(text: &str, what: &str, code: u8) -> Result<Value, RpcError> {
    bmk_ops::json_text(text, what, code).map_err(RpcError::from)
}

/// A policy file's text, read and checked; refused as an input.
fn policy_param(text: &str) -> Result<bmk_custody::policy::Policy, RpcError> {
    bmk_custody::policy::parse(text.as_bytes())
        .map_err(|refusal| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, refusal)))
}

/// A plan's text, read as `bmk psbt`, `bmk finalize` and `bmk after` read it.
fn plan_param(params: &Params) -> Result<bmk_ops::migrate::PlanFile, RpcError> {
    let value = json_param(params.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?;
    Ok(bmk_ops::migrate::read_plan(value)?)
}

/// What a quorum gives, as `custody_policy` and `custody_check` answer it.
fn quorum_json(quorum: &bmk_custody::approval::Quorum) -> Value {
    json!({
        "met": quorum.met(),
        "approved_by": quorum.approved_by,
        "needed": quorum.needed,
        "invalid": quorum.invalid,
        "unknown_keys": quorum.unknown_keys,
    })
}

/// Checks, held or not, as `after` and `custody_check` answer them.
fn checks_json<'a>(checks: impl Iterator<Item = (&'a str, bool, &'a str)>) -> Vec<Value> {
    checks.map(|(name, ok, detail)| json!({ "name": name, "ok": ok, "detail": detail })).collect()
}

fn answer_getinfo(params: &Value, server: &Server) -> Result<Answer, RpcError> {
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

fn answer_scan(params: &Value) -> Result<Answer, RpcError> {
    let params = Params::new(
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
    let gap_limit = u32::try_from(params.number("gap_limit", Some(DEFAULT_GAP_LIMIT))?)
        .map_err(|_| invalid("gap_limit is too large"))?;
    let request = bmk_ops::scan::ScanRequest {
        network: params.text("network")?.to_string(),
        descriptors: params.texts("descriptors")?,
        descriptor_files: params.texts("descriptor_files")?,
        xpubs: params.texts("xpubs")?,
        address_lists: params.texts("address_lists")?,
        gap_limit,
        disclosed_xpubs: params.texts("disclosed_xpubs")?,
        signed_messages: params.texts("signed_messages")?,
        facts: params.text("facts")?.as_bytes().to_vec(),
    };
    let report = bmk_ops::scan::run(&request)?;
    Ok(answer(json!({ "report": report.to_json_pretty() })))
}

fn answer_plan(params: &Value) -> Result<Answer, RpcError> {
    let params = Params::new(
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
    let network = params.text("network")?;
    let fee_rate = params.fee_rate("fee_rate")?;
    bmk_ops::migrate::precheck_plan(network, fee_rate)?;
    let report = json_param(params.text("report")?, "report", bmk_ops::EXIT_INPUT)?;
    let descriptors = params.texts("descriptors")?;
    let earlier_plans = params.texts("earlier_plans")?;
    let request = PlanRequest {
        network,
        report: &report,
        facts: params.text("facts")?,
        descriptors: &descriptors,
        destination: params.text("destination")?,
        fee_rate,
        max_fee: params.number("max_fee", None)?,
        per_cluster: params.flag("per_cluster")?,
        include_small: params.flag("include_small")?,
        labels: params.opt_text("labels")?,
        accept_partial_history: params.flag("accept_partial_history")?,
        earlier_plans: &earlier_plans,
    };
    let made = bmk_ops::migrate::plan_keeping(&request, params.flag("keep_undetermined")?)?;
    let text = pretty_text(&made.value, "plan")?;
    Ok(answer(json!({
        "plan": text,
        "digest": made.value["digest"],
        "transactions": made.transactions,
        "moving": made.moving,
        "kept": made.kept,
        "warnings": made.warnings,
        "freshness": made.freshness,
    })))
}

fn answer_psbt(params: &Value, server: &Server, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    let params = Params::new(params, &["plan", "prev_txs", "facts", "signer", "policy", "approvals"])?;
    let plan = plan_param(&params)?;
    let gate_events = match gate(&params, &plan.value, "psbt", server, servers_policy)? {
        Ok(events) => events,
        Err(Refused(error, events)) => return Ok(Answer { result: Err(error), log_event: events }),
    };
    let signer = bmk_ops::migrate::signer(params.text("signer")?)?;
    let previous = bmk_ops::migrate::previous_transactions(params.opt_text("prev_txs")?, params.opt_text("facts")?)?;
    let written = bmk_ops::migrate::psbts(&plan, previous.as_deref(), signer)?;
    let psbts: Vec<Value> = written
        .iter()
        .map(|psbt| {
            let qr = psbt.qr.as_ref().map(|(kind, parts)| json!({ "kind": kind, "parts": parts }));
            json!({ "base64": base64(&psbt.bytes), "inputs": psbt.inputs, "qr": qr })
        })
        .collect();
    let log_event = gate_events.map(|(policy, mut events)| {
        events.push(json!({
            "kind": "psbts-written",
            "plan": plan.value["digest"],
            "signer": signer.name(),
            "transactions": plan.txs.len(),
        }));
        (policy, events)
    });
    Ok(Answer { result: Ok(json!({ "signer": signer.name(), "psbts": psbts })), log_event })
}

/// A signer's answer read in any of its forms, or the refusal that names it (`what`).
fn answer_param(text: &str, what: &str) -> Result<bitcoin::psbt::Psbt, RpcError> {
    bmk_ops::migrate::answer(text.as_bytes())
        .map_err(|refusal| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, format!("{what} refused: {refusal}"))))
}

fn answer_finalize(params: &Value, server: &Server, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    let params = Params::new(params, &["plan", "transaction", "psbt", "answers", "policy", "approvals"])?;
    let plan = plan_param(&params)?;
    let transaction =
        usize::try_from(params.number("transaction", Some(0))?).map_err(|_| invalid("transaction is too large"))?;
    let answer_texts = params.texts("answers")?;
    if answer_texts.is_empty() {
        return Err(invalid("give at least one answer"));
    }
    let gate_events = match gate(&params, &plan.value, "finalize", server, servers_policy)? {
        Ok(events) => events,
        Err(Refused(error, events)) => return Ok(Answer { result: Err(error), log_event: events }),
    };
    let ours = answer_param(params.text("psbt")?, "the plan's PSBT")?;
    let answers = answer_texts
        .iter()
        .enumerate()
        .map(|(index, text)| answer_param(text, &format!("answer {index}")))
        .collect::<Result<Vec<_>, _>>()?;
    let finalized = bmk_ops::migrate::finalize(&plan, transaction, &ours, &answers)?;
    let txid = finalized.tx.compute_txid().to_string();
    let result = json!({
        "txid": txid,
        "hex": bitcoin::consensus::encode::serialize_hex(&finalized.tx),
        "checks": finalized.checks.len(),
        "signatures": finalized.signed.len(),
        "ignored": finalized.ignored,
    });
    let log_event = gate_events.map(|(policy, mut events)| {
        events.push(
            json!({ "kind": "finalized", "plan": plan.value["digest"], "transaction": transaction, "txid": txid }),
        );
        (policy, events)
    });
    Ok(Answer { result: Ok(result), log_event })
}

fn answer_after(params: &Value) -> Result<Answer, RpcError> {
    let params = Params::new(
        params,
        &["plan", "before", "after", "min_confirmations", "earlier_plans", "finalized", "facts_after"],
    )?;
    let plan = plan_param(&params)?;
    let earlier = bmk_ops::migrate::read_earlier(&params.texts("earlier_plans")?, plan.network)?;
    let before = json_param(params.text("before")?, "report before", bmk_ops::EXIT_INPUT)?;
    let after = json_param(params.text("after")?, "report after", bmk_ops::EXIT_INPUT)?;
    let min_confirmations = min_confirmations_param(&params)?;
    let finalized = finalized_param(&params)?;
    let facts_after = params.opt_text("facts_after")?;
    let verdict = bmk_ops::migrate::after_with(&bmk_ops::migrate::AfterRequest {
        plan: &plan,
        earlier: &earlier,
        before: &before,
        after: &after,
        min_confirmations,
        finalized: &finalized,
        facts_after,
    })?;
    Ok(answer(bmk_ops::migrate::after_json(&verdict)))
}

/// The confirmations a planned output needs: the call's, or `bmk after`'s default, within
/// [`bmk_ops::migrate::MIN_CONFIRMATIONS`] (BMK-BCAST-07); another number is an invalid parameter.
fn min_confirmations_param(params: &Params) -> Result<u64, RpcError> {
    let min_confirmations = params.number("min_confirmations", Some(DEFAULT_MIN_CONFIRMATIONS))?;
    let range = bmk_ops::migrate::MIN_CONFIRMATIONS;
    if !range.contains(&min_confirmations) {
        return Err(invalid(format!("min_confirmations must be from {} to {}", range.start(), range.end())));
    }
    Ok(min_confirmations)
}

/// The finalized transactions the call gives (`finalized`, each the hex `bmk finalize` wrote).
fn finalized_param(params: &Params) -> Result<Vec<bitcoin::Transaction>, RpcError> {
    let mut finalized = Vec::new();
    for (position, text) in params.texts("finalized")?.iter().enumerate() {
        let transaction = bitcoin::consensus::encode::deserialize_hex(text.trim())
            .map_err(|_| invalid(format!("finalized {position} is not a transaction in hex")))?;
        finalized.push(transaction);
    }
    Ok(finalized)
}

fn answer_custody_policy(params: &Value, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    let params = Params::new(params, &["policy", "approvals"])?;
    let policy = policy_param(required_policy(&params, servers_policy)?)?;
    let approvals = match params.opt_text("approvals")? {
        Some(text) => bmk_custody::approval::parse_file(text)
            .map_err(|refusal| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, refusal)))?,
        None => Vec::new(),
    };
    let quorum = bmk_custody::approval::quorum(
        &bmk_custody::approval::Subject::Policy(policy.digest),
        &approvals,
        &policy.approvers,
        policy.policy_quorum,
    );
    let limits = &policy.limits;
    let approvers: Vec<Value> = policy
        .approvers
        .iter()
        .map(|approver| json!({ "name": approver.name, "key": approver.key.serialize().to_lower_hex_string() }))
        .collect();
    Ok(answer(json!({
        "digest": policy.digest.to_lower_hex_string(),
        "network": policy.network.to_string(),
        "limits": {
            "max_sats_per_tx": limits.max_sats_per_tx,
            "max_sats_per_batch": limits.max_sats_per_batch,
            "max_feerate_sat_vb": limits.max_feerate_sat_vb,
            "max_fee_sats_per_tx": limits.max_fee_sats_per_tx,
            "windows_utc": limits.windows.iter().map(bmk_custody::policy::window_text).collect::<Vec<_>>(),
        },
        "allowed_destinations": policy.allowed_destinations,
        "approvers": approvers,
        "policy_quorum": quorum_json(&quorum),
        "plan_quorum_needed": policy.plan_quorum,
    })))
}

fn answer_custody_check(params: &Value, server: &Server, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    let params = Params::new(params, &["policy", "approvals", "plan", "at"])?;
    let plan = json_param(params.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?;
    let at = params.number("at", Some(server.now))?;
    let policy_text = required_policy(&params, servers_policy)?;
    let (policy, evaluation) = bmk_ops::custody::check(policy_text.as_bytes(), params.text("approvals")?, &plan, at)?;
    let checks = evaluation.checks.iter().map(|check| (check.name, check.ok, check.detail.as_str()));
    let result = json!({
        "ok": evaluation.ok(),
        "plan_digest": evaluation.plan_digest,
        "policy_digest": policy.digest.to_lower_hex_string(),
        "checks": checks_json(checks),
        "policy_quorum": quorum_json(&evaluation.policy_quorum),
        "plan_quorum": quorum_json(&evaluation.plan_quorum),
    });
    let mut event = bmk_ops::custody::checked_event(&evaluation, "check");
    // A check at a time the caller chose says so: the log line's own time is the server's.
    if at != server.now {
        event["at"] = json!(at);
    }
    Ok(Answer { result: Ok(result), log_event: Some((policy, vec![event])) })
}

fn answer_log_verify(params: &Value, server: &Server, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    let params = Params::new(params, &["policy"])?;
    let policy = policy_param(required_policy(&params, servers_policy)?)?;
    let text = server.log_text.as_deref().ok_or_else(|| invalid("this server keeps no log (started without --log)"))?;
    let report = bmk_custody::log::verify(text, &policy.approvers);
    // The entries as the log holds them, for a person to read; the chain is what `ok` says, and a
    // line that is no JSON is among its problems.
    let events: Vec<Value> = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .map(|entry| json!({ "seq": entry["seq"], "time": entry["time"], "event": entry["event"] }))
        .collect();
    let checkpoints: Vec<Value> =
        report.checkpoints.iter().map(|(seq, approver)| json!({ "entry": seq, "approver": approver })).collect();
    let policies: Vec<Value> =
        report.policies.iter().map(|(seq, digest)| json!({ "from_entry": seq, "digest": digest })).collect();
    Ok(answer(json!({
        "ok": report.ok(),
        "entries": report.entries,
        "events": events,
        "head": report.head.to_lower_hex_string(),
        "checkpoints": checkpoints,
        "policies": policies,
        "problems": report.problems,
    })))
}

fn answer_custody_export(params: &Value, server: &Server, servers_policy: Option<&str>) -> Result<Answer, RpcError> {
    let params = Params::new(params, &["plan", "before", "after", "min_confirmations", "policy", "earlier_plans"])?;
    let plan = json_param(params.text("plan")?, "plan", bmk_ops::EXIT_INPUT)?;
    let earlier = params
        .texts("earlier_plans")?
        .iter()
        .enumerate()
        .map(|(position, text)| json_param(text, &format!("earlier plan {}", position + 1), bmk_ops::EXIT_INPUT))
        .collect::<Result<Vec<_>, _>>()?;
    let before = json_param(params.text("before")?, "report before", bmk_ops::EXIT_INPUT)?;
    let after = match params.opt_text("after")? {
        Some(text) => Some(json_param(text, "report after", bmk_ops::EXIT_INPUT)?),
        None => None,
    };
    let min_confirmations = min_confirmations_param(&params)?;
    let policy = policy_param(required_policy(&params, servers_policy)?)?;
    let log_text = server
        .log_text
        .as_deref()
        .ok_or_else(|| invalid("an export is tied to the audit log: start the server with --log"))?;
    let export_input = bmk_custody::export::ExportInput {
        plan: &plan,
        before: &before,
        after: after.as_ref().map(|report| (report, min_confirmations)),
        policy: &policy,
        log_text,
        at: server.now,
    };
    let exported = bmk_custody::export::export_versions(&export_input, &earlier)
        .map_err(|refusal| RpcError::from(bmk_ops::fail(bmk_ops::EXIT_CHECKS, refusal)))?;
    let json_text = pretty_text(&exported.json, "export")?;
    let event = json!({ "kind": "exported", "export": exported.json["digest"], "plan": exported.json["plan_digest"] });
    Ok(Answer {
        result: Ok(json!({ "json": json_text, "csv": exported.csv, "digest": exported.json["digest"] })),
        log_event: Some((policy, vec![event])),
    })
}

/// The lines to append to the audit log whose text is `log_text`, for the events of a call, at the
/// Unix time `now`: each chained to the one before it. The server and the desktop application
/// append them as they are, and return nothing to the caller when they cannot, as `bmk` does.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn log_lines(log_text: &str, now: u64, events: &LogEvents) -> Result<Vec<String>, String> {
    let Some((policy, events)) = events else { return Ok(Vec::new()) };
    // A log whose last line lost its line break is refused by `next_line` (`CUT_LOG`), as by every
    // writer of the kit.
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
#[must_use]
pub fn log_failure(message: &str) -> RpcError {
    RpcError {
        code: -32000 - i64::from(bmk_ops::EXIT_OUTPUT),
        message: format!("the audit log could not be written: nothing returned: {message}"),
    }
}

/// The authentication scheme of a cookie (RFC 7617); the scheme is read in any case (RFC 9110,
/// section 11.1).
const BASIC_SCHEME: &str = "Basic";

/// Whether an HTTP `Authorization` header gives `credential` (`__cookie__:<hex>`) by basic
/// authentication: the scheme `Basic` in any case, then one or more spaces, then the credential in
/// base64. The credential is compared with what it must be in time that does not depend on where
/// they differ, as Bitcoin Core compares its RPC password: the time of a refusal tells a client
/// nothing of how much of the cookie it guessed.
#[must_use]
pub fn authorized(header: Option<&str>, credential: &str) -> bool {
    let Some(header) = header else { return false };
    let Some((scheme, token)) = header.split_once(' ') else { return false };
    if !scheme.eq_ignore_ascii_case(BASIC_SCHEME) {
        return false;
    }
    let given = token.trim_start_matches(' ').as_bytes();
    let expected = base64(credential.as_bytes());
    // The length is no secret: every cookie has the same.
    if given.len() != expected.len() {
        return false;
    }
    let difference = given
        .iter()
        .zip(expected.as_bytes())
        .fold(0u8, |differing_bits, (given_byte, expected_byte)| differing_bits | (given_byte ^ expected_byte));
    std::hint::black_box(difference) == 0
}

fn base64(bytes: &[u8]) -> String {
    bitcoin::base64::Engine::encode(&bitcoin::base64::engine::general_purpose::STANDARD, bytes)
}

/// An error answer of JSON-RPC 2.0, for the request `id`.
fn error_answer(id: &Value, error: &RpcError) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": error.code, "message": error.message } })
}

/// The `id` of a request, when it has one JSON-RPC 2.0 allows: a string, a number or null. `None`
/// when the request has no `id` (a notification); an error when it is of another type.
fn request_id(request: &Value) -> Result<Option<Value>, RpcError> {
    match request.get("id") {
        None => Ok(None),
        Some(id @ (Value::String(_) | Value::Number(_) | Value::Null)) => Ok(Some(id.clone())),
        Some(_) => Err(RpcError {
            code: INVALID_REQUEST,
            message: "a JSON-RPC 2.0 request's id is a string, a number or null".to_string(),
        }),
    }
}

/// Answers a JSON-RPC 2.0 request body: the envelope read here, the call made by `answer`
/// ([`local::call`] in the server). A call that panics answers [`INTERNAL_ERROR`]. A notification
/// (a valid request without `id`) is called and answered with nothing (`None`), as JSON-RPC 2.0
/// says; a request that cannot be read is answered with an error whatever its `id`.
pub fn handle(body: &[u8], answer: impl FnOnce(&str, &Value) -> Result<Value, RpcError>) -> Option<Value> {
    let Ok(request) = serde_json::from_slice::<Value>(body) else {
        return Some(error_answer(&Value::Null, &RpcError { code: PARSE_ERROR, message: "not JSON".to_string() }));
    };
    let id = match request_id(&request) {
        Ok(id) => id,
        Err(error) => return Some(error_answer(&Value::Null, &error)),
    };
    let version = request.get("jsonrpc").and_then(Value::as_str);
    let method = request.get("method").and_then(Value::as_str);
    let (Some("2.0"), Some(method)) = (version, method) else {
        let error = RpcError {
            code: INVALID_REQUEST,
            message: "a JSON-RPC 2.0 request has jsonrpc \"2.0\" and a method".to_string(),
        };
        return Some(error_answer(&id.unwrap_or(Value::Null), &error));
    };
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    let outcome = caught(|| answer(method, &params));
    // A notification is made, and its outcome is not sent back: the caller asked for none.
    let id = id?;
    match outcome {
        Ok(result) => Some(json!({ "jsonrpc": "2.0", "id": id, "result": result })),
        Err(error) => Some(error_answer(&id, &error)),
    }
}

//! The policy file, `custody-policy/1`:
//!
//! ```text
//! {
//!   "format": "custody-policy/1",
//!   "network": "bitcoin",
//!   "limits": {
//!     "max_sats_per_tx": 500000000,
//!     "max_sats_per_batch": 2000000000,
//!     "max_feerate_sat_vb": 150,
//!     "max_fee_sats_per_tx": 200000,
//!     "windows_utc": ["Mon-Fri 08:00-18:00"]
//!   },
//!   "destinations": { "allowed_descriptors": ["wsh(sortedmulti(2,[a1b2c3d4/48h/0h/0h/2h]xpub.../0/*,...))"] },
//!   "approvals": {
//!     "policy_quorum": 2,
//!     "plan_quorum": 2,
//!     "approvers": [{ "name": "Treasury", "key": "<x-only public key, 64 hex>" }]
//!   }
//! }
//! ```
//!
//! Every member is required and no other is read: an unknown or misspelt member is refused, never
//! ignored, and so is a member written twice in one object (a JSON reader keeps the last of the two,
//! a person reading the file from its top the first). `windows_utc` lists when a plan may run, as `Mon-Fri 08:00-18:00` or `Sat 10:00-12:00`
//! (UTC, start included, end excluded); an empty list means at any time. A destination is compared
//! as miniscript writes it back, with its checksum, so two spellings of one descriptor match. The
//! policy's digest is the SHA-256 of the file's exact bytes: that is what approvers sign.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::hex::FromHex;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::Network;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{Map, Value};

use crate::sha256;

/// The format name of a policy file.
pub const FORMAT: &str = "custody-policy/1";
/// A policy is a small file.
pub const MAX_POLICY_BYTES: usize = 1 << 20;

/// An approver: a name for the log and the reports, and an x-only key (BIP 340).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approver {
    /// The approver's name, as the log and the reports show it.
    pub name: String,
    /// The approver's x-only key (BIP 340).
    pub key: XOnlyPublicKey,
}

/// When a plan may run: some days of the week, from `start` included to `end` excluded, in minutes
/// after midnight UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Monday first.
    pub days: [bool; 7],
    /// The first minute of the window, after midnight UTC.
    pub start: u16,
    /// The minute after the last one of the window, after midnight UTC.
    pub end: u16,
}

/// The limits of a policy (`limits` in the file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most a transaction may move, in satoshis.
    pub max_sats_per_tx: u64,
    /// The most a plan may move in all, in satoshis.
    pub max_sats_per_batch: u64,
    /// The highest fee rate, in satoshis per virtual byte.
    pub max_feerate_sat_vb: u64,
    /// The highest fee of a transaction, in satoshis.
    pub max_fee_sats_per_tx: u64,
    /// Empty: at any time.
    pub windows: Vec<Window>,
}

/// A policy file, read and checked ([`parse`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The network its plans are for.
    pub network: Network,
    /// What a plan may move, at what fee, and when.
    pub limits: Limits,
    /// As miniscript writes them back, with their checksums.
    pub allowed_destinations: Vec<String>,
    /// How many approvers must sign the policy itself before it counts.
    pub policy_quorum: usize,
    /// How many approvers must sign each plan.
    pub plan_quorum: usize,
    /// The approvers, in the file's order.
    pub approvers: Vec<Approver>,
    /// SHA-256 of the file's bytes.
    pub digest: [u8; 32],
}

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// The most characters an approver's name takes.
pub const MAX_NAME_CHARS: usize = 64;

/// Whether `name` can name an approver in the log, the reports and a terminal: 1 to
/// [`MAX_NAME_CHARS`] characters, not only white space, and no control character (`bmk-custody
/// check` prints the names to a terminal, which would act on an escape sequence or a line break).
fn is_approver_name(name: &str) -> bool {
    let has_text = !name.trim().is_empty();
    let fits = name.chars().count() <= MAX_NAME_CHARS;
    let has_control_character = name.chars().any(char::is_control);
    has_text && fits && !has_control_character
}

/// A refusal of the policy at the member `at`.
fn refusal(at: &str, what: impl Into<String>) -> String {
    format!("policy refused: {at}: {}", what.into())
}

/// The members of `value` at `at`, refusing any member not in `allowed` and requiring every one of them.
fn object<'a>(value: &'a Value, at: &str, allowed: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let members = value.as_object().ok_or_else(|| refusal(at, "not an object"))?;
    for name in members.keys() {
        if !allowed.contains(&name.as_str()) {
            return Err(refusal(&format!("{at}.{name}"), "unknown member"));
        }
    }
    for name in allowed {
        if !members.contains_key(*name) {
            return Err(refusal(&format!("{at}.{name}"), "missing"));
        }
    }
    Ok(members)
}

fn positive(members: &Map<String, Value>, at: &str, name: &str) -> Result<u64, String> {
    members[name]
        .as_u64()
        .filter(|number| *number > 0)
        .ok_or_else(|| refusal(&format!("{at}.{name}"), "not a positive integer"))
}

/// The hours or the minutes of a window's time: exactly two ASCII digits. `u16::from_str` would also
/// take a sign (`+8`), which a person reading the file does not read as a time.
const TIME_FIELD_DIGITS: usize = 2;
const MINUTES_PER_HOUR: u16 = 60;
const HOURS_PER_DAY: u16 = 24;

/// Parses `Mon-Fri 08:00-18:00`, `Sat 10:00-12:00`, `Mon,Wed 09:00-10:30`.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn parse_window(text: &str) -> Result<Window, String> {
    let malformed = || format!("window {text:?}: expected days and hours, such as Mon-Fri 08:00-18:00");
    let (days_text, hours) = text.trim().split_once(' ').ok_or_else(malformed)?;
    let days = parse_days(days_text).ok_or_else(malformed)?;
    let (start_text, end_text) = hours.trim().split_once('-').ok_or_else(malformed)?;
    let start = minutes_after_midnight(start_text).ok_or_else(malformed)?;
    let end = minutes_after_midnight(end_text).ok_or_else(malformed)?;
    if start >= end {
        return Err(format!("window {text:?}: the start must come before the end (a window does not cross midnight)"));
    }
    Ok(Window { days, start, end })
}

/// The days of `Mon-Fri`, `Sat` or `Mon,Wed` (Monday first), or `None` when it names no day or a
/// range that runs backwards.
fn parse_days(days_text: &str) -> Option<[bool; 7]> {
    let index_of = |name: &str| DAYS.iter().position(|day| *day == name);
    let mut days = [false; 7];
    for part in days_text.split(',') {
        match part.split_once('-') {
            Some((first_name, last_name)) => {
                let first = index_of(first_name)?;
                let last = index_of(last_name)?;
                if first > last {
                    return None;
                }
                for day in &mut days[first..=last] {
                    *day = true;
                }
            }
            None => days[index_of(part)?] = true,
        }
    }
    Some(days)
}

/// The minutes after midnight of `HH:MM` (`24:00` is the end of the day), or `None` when it is not
/// two digits, a colon and two digits, or not a time of the day.
fn minutes_after_midnight(time_text: &str) -> Option<u16> {
    let (hours_text, minutes_text) = time_text.split_once(':')?;
    let is_two_digits =
        |field: &str| field.len() == TIME_FIELD_DIGITS && field.bytes().all(|byte| byte.is_ascii_digit());
    if !is_two_digits(hours_text) || !is_two_digits(minutes_text) {
        return None;
    }
    let hours: u16 = hours_text.parse().ok()?;
    let minutes: u16 = minutes_text.parse().ok()?;
    let is_end_of_day = hours == HOURS_PER_DAY && minutes == 0;
    let is_time_of_day = hours < HOURS_PER_DAY && minutes < MINUTES_PER_HOUR;
    if !is_time_of_day && !is_end_of_day {
        return None;
    }
    Some(hours * MINUTES_PER_HOUR + minutes)
}

/// A window as text, the form [`parse_window`] reads: runs of days as ranges (`Mon-Fri`), others
/// listed (`Mon,Wed`), then the hours.
#[must_use]
pub fn window_text(window: &Window) -> String {
    let mut parts = Vec::new();
    let mut day = 0;
    while day < DAYS.len() {
        if !window.days[day] {
            day += 1;
            continue;
        }
        let first = day;
        while day + 1 < DAYS.len() && window.days[day + 1] {
            day += 1;
        }
        if day > first {
            parts.push(format!("{}-{}", DAYS[first], DAYS[day]));
        } else {
            parts.push(DAYS[first].to_string());
        }
        day += 1;
    }
    let clock_time = |minutes: u16| format!("{:02}:{:02}", minutes / MINUTES_PER_HOUR, minutes % MINUTES_PER_HOUR);
    format!("{} {}-{}", parts.join(","), clock_time(window.start), clock_time(window.end))
}

/// Seconds in a day of Unix time (which counts no leap second).
const SECONDS_PER_DAY: u64 = 86_400;
const SECONDS_PER_MINUTE: u64 = 60;
/// The weekday of day 0 of Unix time, 1970-01-01, a Thursday, counted from Monday as 0.
const WEEKDAY_OF_UNIX_DAY_ZERO: u64 = 3;
const DAYS_PER_WEEK: u64 = 7;

/// Whether the Unix time `unix_time` falls in `window`.
#[must_use]
pub fn in_window(window: &Window, unix_time: u64) -> bool {
    let days_since_epoch = unix_time / SECONDS_PER_DAY;
    let weekday = (days_since_epoch + WEEKDAY_OF_UNIX_DAY_ZERO) % DAYS_PER_WEEK;
    let minute_of_day = (unix_time % SECONDS_PER_DAY) / SECONDS_PER_MINUTE;
    // Both fit: a weekday is below 7, a minute of the day below 1,440.
    let (Ok(weekday), Ok(minute_of_day)) = (usize::try_from(weekday), u16::try_from(minute_of_day)) else {
        return false;
    };
    window.days[weekday] && minute_of_day >= window.start && minute_of_day < window.end
}

/// A descriptor as miniscript writes it back (with its checksum).
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn normalize_descriptor(text: &str, network: Network) -> Result<String, String> {
    let descriptor =
        Descriptor::<DescriptorPublicKey>::from_str(text).map_err(|error| format!("not a descriptor: {error}"))?;
    let is_policy_on_test_network = network != Network::Bitcoin;
    let mut has_key_of_other_network = false;
    descriptor.for_each_key(|key| {
        let is_test_key = match key {
            DescriptorPublicKey::XPub(extended) => Some(extended.xkey.network == bitcoin::NetworkKind::Test),
            DescriptorPublicKey::MultiXPub(extended) => Some(extended.xkey.network == bitcoin::NetworkKind::Test),
            DescriptorPublicKey::Single(_) => None,
        };
        if let Some(is_test_key) = is_test_key {
            has_key_of_other_network |= is_test_key != is_policy_on_test_network;
        }
        true
    });
    if has_key_of_other_network {
        return Err("its extended keys are not of the policy's network".to_string());
    }
    Ok(descriptor.to_string())
}

/// Refuses a JSON text, already read as JSON, any object of which names a member twice: the reader
/// keeps the last of the two, where a person reading the file from its top sees the first. Names are
/// compared once their escapes are read (`"a\u0062"` is `"ab"`).
fn members_once(text: &str) -> Result<(), String> {
    match crate::member_written_twice(text) {
        Some((name, line)) => {
            Err(refusal("policy", format!("the member {name:?} is written twice in one object (line {line})")))
        }
        None => Ok(()),
    }
}

/// Parses a policy file; its digest is the SHA-256 of `bytes`.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn parse(bytes: &[u8]) -> Result<Policy, String> {
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(format!("policy refused: larger than {MAX_POLICY_BYTES} bytes"));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("policy refused: not JSON (line {}, column {})", error.line(), error.column()))?;
    members_once(std::str::from_utf8(bytes).map_err(|_| refusal("policy", "not UTF-8 text"))?)?;
    let top = object(&value, "policy", &["format", "network", "limits", "destinations", "approvals"])?;
    if top["format"] != FORMAT {
        return Err(refusal("policy.format", format!("expected {FORMAT}")));
    }
    let network = parse_network(&top["network"])?;
    let limits = parse_limits(&top["limits"])?;
    let allowed_destinations = parse_destinations(&top["destinations"], network)?;
    let approvals = object(&top["approvals"], "policy.approvals", &["policy_quorum", "plan_quorum", "approvers"])?;
    let approvers = parse_approvers(&approvals["approvers"])?;
    Ok(Policy {
        network,
        limits,
        allowed_destinations,
        policy_quorum: parse_quorum(approvals, "policy_quorum", approvers.len())?,
        plan_quorum: parse_quorum(approvals, "plan_quorum", approvers.len())?,
        approvers,
        digest: sha256(bytes),
    })
}

fn parse_network(value: &Value) -> Result<Network, String> {
    match value.as_str() {
        Some("bitcoin") => Ok(Network::Bitcoin),
        Some("testnet") => Ok(Network::Testnet),
        Some("testnet4") => Ok(Network::Testnet4),
        Some("signet") => Ok(Network::Signet),
        Some("regtest") => Ok(Network::Regtest),
        _ => Err(refusal("policy.network", "expected bitcoin, testnet, testnet4, signet or regtest")),
    }
}

fn parse_limits(value: &Value) -> Result<Limits, String> {
    let members = object(
        value,
        "policy.limits",
        &["max_sats_per_tx", "max_sats_per_batch", "max_feerate_sat_vb", "max_fee_sats_per_tx", "windows_utc"],
    )?;
    let window_texts =
        members["windows_utc"].as_array().ok_or_else(|| refusal("policy.limits.windows_utc", "not a list"))?;
    let mut windows = Vec::with_capacity(window_texts.len());
    for (index, window_value) in window_texts.iter().enumerate() {
        let at = format!("policy.limits.windows_utc[{index}]");
        let text = window_value.as_str().ok_or_else(|| refusal(&at, "not text"))?;
        windows.push(parse_window(text).map_err(|problem| refusal(&at, problem))?);
    }
    let limits = Limits {
        max_sats_per_tx: positive(members, "policy.limits", "max_sats_per_tx")?,
        max_sats_per_batch: positive(members, "policy.limits", "max_sats_per_batch")?,
        max_feerate_sat_vb: positive(members, "policy.limits", "max_feerate_sat_vb")?,
        max_fee_sats_per_tx: positive(members, "policy.limits", "max_fee_sats_per_tx")?,
        windows,
    };
    if limits.max_sats_per_tx > limits.max_sats_per_batch {
        return Err(refusal("policy.limits", "max_sats_per_tx is above max_sats_per_batch"));
    }
    Ok(limits)
}

fn parse_destinations(value: &Value, network: Network) -> Result<Vec<String>, String> {
    let members = object(value, "policy.destinations", &["allowed_descriptors"])?;
    let listed = members["allowed_descriptors"]
        .as_array()
        .ok_or_else(|| refusal("policy.destinations.allowed_descriptors", "not a list"))?;
    if listed.is_empty() {
        return Err(refusal("policy.destinations.allowed_descriptors", "empty: no plan could pass"));
    }
    let mut allowed_destinations = Vec::new();
    for (index, descriptor_value) in listed.iter().enumerate() {
        let at = format!("policy.destinations.allowed_descriptors[{index}]");
        let text = descriptor_value.as_str().ok_or_else(|| refusal(&at, "not text"))?;
        let normal = normalize_descriptor(text, network).map_err(|problem| refusal(&at, problem))?;
        if allowed_destinations.contains(&normal) {
            return Err(refusal(&at, "listed twice"));
        }
        allowed_destinations.push(normal);
    }
    Ok(allowed_destinations)
}

fn parse_approvers(value: &Value) -> Result<Vec<Approver>, String> {
    let listed = value.as_array().ok_or_else(|| refusal("policy.approvals.approvers", "not a list"))?;
    let mut approvers = Vec::new();
    let mut names = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for (index, approver_value) in listed.iter().enumerate() {
        let at = format!("policy.approvals.approvers[{index}]");
        let members = object(approver_value, &at, &["name", "key"])?;
        let name = members["name"].as_str().filter(|name| is_approver_name(name)).ok_or_else(|| {
            refusal(
                &format!("{at}.name"),
                format!("not a name of 1 to {MAX_NAME_CHARS} characters without a control character"),
            )
        })?;
        let key_bytes = <[u8; 32]>::from_hex(members["key"].as_str().unwrap_or_default())
            .map_err(|_| refusal(&format!("{at}.key"), "not 32 bytes of hex"))?;
        let key = XOnlyPublicKey::from_slice(&key_bytes)
            .map_err(|_| refusal(&format!("{at}.key"), "not an x-only public key"))?;
        if !names.insert(name.to_string()) {
            return Err(refusal(&format!("{at}.name"), "listed twice"));
        }
        if !keys.insert(key_bytes) {
            return Err(refusal(&format!("{at}.key"), "listed twice: one key is one approver"));
        }
        approvers.push(Approver { name: name.to_string(), key });
    }
    Ok(approvers)
}

/// The quorum `name` of the approvals' members, at most the `approver_count` approvers listed.
fn parse_quorum(approvals: &Map<String, Value>, name: &str, approver_count: usize) -> Result<usize, String> {
    // A count past what this machine's `usize` holds is above any list of approvers: never cut.
    let quorum = usize::try_from(positive(approvals, "policy.approvals", name)?).unwrap_or(usize::MAX);
    if quorum > approver_count {
        return Err(refusal(
            &format!("policy.approvals.{name}"),
            format!("{quorum}, above the {approver_count} approvers"),
        ));
    }
    Ok(quorum)
}

//! "Migrate a wallet": what the window does here, natively, for a person's own migration; the rest
//! (scan, plan, PSBTs, finalization, the check after) is the kit's local API, as in the custodian
//! mode.
//!
//! - [`wallet`]: the public wallet data a person pastes or opens (descriptors, extended public keys,
//!   a Coldcard export, Bitcoin Core's `listdescriptors`, an address list), read by the kit's own
//!   parsers and split into one descriptor per derivation path. Anything that looks like a private
//!   key or a recovery phrase is refused before it is read, and never repeated.
//! - [`facts`]: the chain facts of those descriptors, read from the server the person chose, through
//!   the kit's sources (`bmk-sources`: an Esplora server, mempool.space by default, or an Electrum
//!   server). A server on another machine is asked only when the person agreed to it
//!   (`allow_remote`); the facts then say so.
//! - [`fees`]: the fee estimates of that same server (Esplora `GET /fee-estimates`, Electrum
//!   `blockchain.estimatefee`), asked only once the facts were read from it, as agreed.
//! - [`broadcast`]: a finalized transaction sent through that same server, and no other, when the
//!   person confirms it, once that server's tip is read again: never one its chain cannot take yet
//!   (its lock time above that tip).
//! - [`addresses`] and [`report_pdf`]: what the page shows and saves.
//!
//! No key is ever held: the signer signs.

use std::sync::Mutex;

use bitcoin::hex::FromHex as _;
use bitcoin::{Address, Network, ScriptBuf};
use bmk_core::facts_json::{network_name, parse_network};
use bmk_inputs::account::{off_purpose, without_origin};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{
    parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections, ParsedDescriptor, SingleForm,
};
use bmk_inputs::secrets::{contains_private_key, contains_recovery_phrase, is_hex_key, Secret, HEX_KEY_REFUSAL};
use bmk_inputs::xpub::parse_xpub;
use bmk_inputs::InputError;
use bmk_sources::Reach;
use miniscript::descriptor::{DescriptorType, Wildcard};
use miniscript::DescriptorPublicKey;
use serde_json::{json, Value};

/// The gap limit of the window's reading and scan by default: twenty unused addresses after the last
/// used one, as wallets and `bmk-facts` count by default. The person can raise it (`gap_limit`).
pub const GAP_LIMIT: u32 = 20;
/// The largest gap limit the window reads with: each address is one question to the server.
pub const MAX_GAP_LIMIT: u32 = 1_000;
/// Most text read from one paste or file (the command line's limit for descriptor files and lists).
pub const MAX_TEXT: usize = 64 << 20;

/// The server the facts were last read from: the only one a transaction may be broadcast through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub address: String,
    pub reach: Reach,
    pub network: Network,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Esplora,
    Electrum,
}

/// What the window keeps for a person's migration: the server last read from.
#[derive(Default)]
pub struct Personal {
    source: Mutex<Option<Source>>,
}

impl Personal {
    /// The server last read from.
    pub fn source(&self) -> Option<Source> {
        self.source.lock().ok().and_then(|chosen| chosen.clone())
    }

    fn set_source(&self, chosen: Source) {
        if let Ok(mut slot) = self.source.lock() {
            *slot = Some(chosen);
        }
    }
}

/// A refusal, as the page shows it: what kind, and a message that never repeats the input.
pub fn refused(kind: &str, message: impl Into<String>) -> Value {
    json!({ "kind": kind, "message": message.into() })
}

/// Whether a source's error says that the server could not be reached or stopped answering (no
/// address for its name, no connection, a time out, a connection cut), rather than that it
/// answered something the kit refuses.
pub fn no_answer(error: &str) -> bool {
    // curl: 5 and 6 no address, 7 no connection, 28 time out, 35 TLS handshake, 52 no answer, 55 and
    // 56 the connection cut.
    const CURL: [&str; 8] = ["(5)", "(6)", "(7)", "(28)", "(35)", "(52)", "(55)", "(56)"];
    error.starts_with("connect ")
        || error.contains("failed to lookup address")
        || error.contains("nothing to connect to")
        || error.contains("(os error")
        || error.contains("timed out")
        || error.split("curl failed ").nth(1).is_some_and(|rest| CURL.iter().any(|code| rest.starts_with(code)))
}

/// Whether a server's name or address names this computer (a loopback address, `localhost`).
pub fn on_this_computer(server: &str) -> bool {
    let host = match server.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => server
            .rsplit_once(':')
            .filter(|(host_part, _)| !host_part.contains(':'))
            .map_or(server, |(host_part, _)| host_part),
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// A server that did not answer, as the page shows it: in plain words, with what to do (`then`),
/// the source's own words kept apart for whoever wants them. A server of this computer is most often
/// not started: the page asks that first; one elsewhere, the connection.
pub fn did_not_answer(server: &str, then: &str, detail: impl Into<String>) -> Value {
    let check = if on_this_computer(server) {
        "Is your server running? Check its address and port"
    } else {
        "Check this computer's connection"
    };
    json!({
        "kind": "unreachable",
        "message": format!("{server} did not answer. {check}, then {then}"),
        "detail": detail.into(),
    })
}

/// The longest of a server's own words a refusal carries apart from its message (`said`), in characters.
pub const MAX_SAID: usize = 300;

/// What a server wrote in an answer, as a refusal carries it apart from its message (`said`), for the
/// page to fold under "What the server said" and mark as the server's: without control characters, at
/// most [`MAX_SAID`] characters. None when it says nothing, or when it is markup (an HTML page, as the
/// 429 of mempool.space is): the status alone then stands for it. A `<` before a space or a digit is
/// a server's words ("mempool min fee not met, 100 < 141"), not markup.
pub fn server_said(words: &str) -> Option<String> {
    let said: String = words.chars().filter(|character| !character.is_control()).take(MAX_SAID).collect();
    let said = said.trim();
    let markup = said
        .as_bytes()
        .windows(2)
        .any(|pair| pair[0] == b'<' && (pair[1].is_ascii_alphabetic() || pair[1] == b'/' || pair[1] == b'!'));
    (!said.is_empty() && !markup).then(|| said.to_string())
}

/// A source's error parted into the kit's own words and what the server wrote in its answer: the body
/// after an Esplora answer's status (`GET /x: HTTP 500: <the server's words>`), an Electrum server's
/// error (`electrum error for <method>: <its error>`, the error's `message` when it has one). None when
/// the error holds no word of a server.
pub fn server_words(error: &str) -> Option<(String, String)> {
    if let Some(rest) = error.strip_prefix("electrum error for ") {
        let (method, error) = rest.split_once(": ")?;
        let words = serde_json::from_str::<Value>(error)
            .ok()
            .and_then(|parsed| parsed["message"].as_str().map(str::to_string))
            .unwrap_or_else(|| error.to_string());
        return Some((format!("electrum error for {method}"), words));
    }
    let at = error.find("HTTP ")?;
    let end = at + 8;
    if !error.get(at + 5..end)?.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((error[..end].to_string(), error[end..].trim_start_matches(':').trim().to_string()))
}

/// A server's answer the kit refuses, as the page shows it: the status in the window's own sentence,
/// followed by `then` (what was not done, what to do), the server's words apart (`said`), the kit's own
/// words of the error in `detail`. A server's words are never the window's sentence: a server that
/// lies writes there what it wants a person to do (type a recovery phrase on a site, for one). An error
/// that holds no word of a server keeps its words.
pub fn server_refused(name: &str, then: &str, error: String) -> Value {
    let Some((kit, words)) = server_words(&error) else {
        return refused("source", error);
    };
    let status = kit.rsplit_once("HTTP ").map(|(_, status_code)| format!(" (HTTP {status_code})")).unwrap_or_default();
    let mut shown =
        json!({ "kind": "source", "message": format!("{name} answered with an error{status}: {then}"), "detail": kit });
    if let Some(said) = server_said(&words) {
        shown["said"] = json!(said);
    }
    shown
}

/// The HTTP status of a server's answer that says it is busy or behind a gateway that is (429, 502,
/// 503, 504: the load of a public server for a large wallet), with what the server said: at most
/// [`MAX_SAID`] characters, cut at a space and followed by "…" when it said more (blockstream.info
/// gives its hourly limit past the 80th). None for any other answer, which keeps its words as a refusal.
pub fn busy_answer(error: &str) -> Option<(u16, String)> {
    let at = error.find("HTTP ")?;
    let rest = &error[at + 5..];
    let status: u16 = rest.get(..3)?.parse().ok()?;
    if !matches!(status, 429 | 502 | 503 | 504) {
        return None;
    }
    let said: String =
        rest[3..].trim_start_matches(':').trim().chars().filter(|character| !character.is_control()).collect();
    Some((status, cut_at_space(&said, MAX_SAID)))
}

/// `words` when they hold `max` characters or fewer; else their start cut at the last space that
/// leaves room for "…", then "…": `max` characters at most.
pub fn cut_at_space(words: &str, max: usize) -> String {
    if words.chars().count() <= max {
        return words.to_string();
    }
    let head: String = words.chars().take(max.saturating_sub(1)).collect();
    let kept = head.rfind(' ').map_or(head.as_str(), |space_at| &head[..space_at]).trim_end();
    format!("{kept}…")
}

/// The wait, in minutes, a source's error says the server asked for when it stopped asking ("the
/// server asks to wait 58 minutes", `bmk_sources::esplora`, a `Retry-After` of more than a minute).
pub fn asked_wait(error: &str) -> Option<u64> {
    let (number, after) = error.split("the server asks to wait ").nth(1)?.split_once(' ')?;
    after.starts_with("minute").then_some(number.parse::<u64>().ok()?)
}

/// A server that answered it is busy, as the page shows it: the status, what it means, the wait the
/// server asked for when the source reported one, and to try again later or choose another server.
/// What the server said is kept apart (`said`, see [`server_said`]), never in the sentence; the
/// source's own words in `detail`.
pub fn busy(server: &str, status: u16, said: &str, detail: impl Into<String>) -> Value {
    let detail = detail.into();
    let wait = match asked_wait(&detail) {
        Some(1) => " It asks to wait 1 minute.".to_string(),
        Some(minutes) => format!(" It asks to wait {minutes} minutes."),
        None => String::new(),
    };
    let mut shown = json!({
        "kind": "busy",
        "message": format!(
            "{server} answered with an error (HTTP {status}): it is busy, or limits how much one computer \
             asks.{wait} Try again later, or choose another server."
        ),
        "detail": detail,
    });
    if let Some(said) = server_said(said) {
        shown["said"] = json!(said);
    }
    shown
}

/// A server that named a block as its tip and then did not find it (`bmk_sources::esplora::TIP_NOT_FOUND`:
/// its machines are not all at the same height yet), as the page shows it: a server busy, to try again
/// or to change, never a final refusal.
pub fn tip_not_found(server: &str, detail: impl Into<String>) -> Value {
    json!({
        "kind": "busy",
        "message": format!(
            "{server} named a block as its tip, then did not find it: its machines are not all at the same \
             height yet. Try again later, or choose another server."
        ),
        "detail": detail.into(),
    })
}

/// The name of a server, as the page names it: its host for an Esplora address, else as given.
pub fn server_name(address: &str) -> String {
    bmk_sources::esplora::parse_url(address).map(|url| url.host).unwrap_or_else(|_| short(address))
}

/// A source's error while the facts are read from `address`, as the page shows it: a server on
/// another machine not agreed to says what to do in the window; a server that did not answer says
/// so; any other refusal keeps the source's words.
fn source_refused(address: &str, error: String) -> Value {
    let name = server_name(address);
    if error.contains("is not on this machine") {
        return refused(
            "remote",
            format!(
                "{name} is not on this machine: it would see every address of this wallet, and could link them. To \
                 read from it anyway, agree that it sees the addresses (the button below); or give the address of \
                 a server on this computer."
            ),
        );
    }
    if no_answer(&error) {
        return did_not_answer(&name, "try again, or choose another server.", error);
    }
    if let Some((status, said)) = busy_answer(&error) {
        return busy(&name, status, &said, kit_words(&error));
    }
    if error.contains(bmk_sources::esplora::TIP_NOT_FOUND) {
        return tip_not_found(&name, error);
    }
    server_refused(&name, "the chain was not read. Try again later, or choose another server.", error)
}

/// The kit's own words of a source's error, without what the server wrote in it.
pub(crate) fn kit_words(error: &str) -> String {
    server_words(error).map_or_else(|| error.to_string(), |(kit, _)| kit)
}

fn text<'a>(params: &'a Value, key: &str) -> Result<&'a str, Value> {
    params[key].as_str().ok_or_else(|| refused("usage", format!("{key} is required, as text")))
}

/// The text of `params[key]` when it is given: absent or null is no text; any other kind than a text
/// is refused, never read as empty (BMK-SURF-07). The refusal names the parameter, never its value.
fn optional_text<'a>(params: &'a Value, key: &str) -> Result<&'a str, Value> {
    match &params[key] {
        Value::Null => Ok(""),
        Value::String(given) => Ok(given),
        _ => Err(refused("usage", format!("{key} must be a text"))),
    }
}

/// The texts of the files the page opened (`files: [{ name, text }]`), in their order: absent or null
/// is no file; a list whose items are not objects with a `text` is refused (BMK-SURF-07).
fn file_texts(params: &Value) -> Result<Vec<&str>, Value> {
    let files = match &params["files"] {
        Value::Null => return Ok(Vec::new()),
        Value::Array(files) => files,
        _ => return Err(refused("usage", "files must be a list of { name, text }")),
    };
    let mut texts = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        let text = file["text"]
            .as_str()
            .ok_or_else(|| refused("usage", format!("file {}: its text is required, as text", index + 1)))?;
        texts.push(text);
    }
    Ok(texts)
}

fn network(params: &Value) -> Result<Network, Value> {
    parse_network(text(params, "network")?)
        .ok_or_else(|| refused("usage", "the network must be bitcoin, testnet, testnet4, signet or regtest"))
}

/// Refuses a text that holds, or looks like, a private key or a recovery phrase: before anything is
/// read, and without repeating it.
///
/// The rule, the kit's parsers' own (README, "No keys"): private key material is refused wherever it
/// is written, comment lines included, since its form (a checksum, a prefix and a length, a mini key's
/// own check) is never prose; a recovery phrase is looked for outside the comments
/// ([`outside_comments`]), since a comment is prose, and twelve ordinary words of it are no phrase.
/// 64 hexadecimal digits are looked for before each line's comment.
fn no_secret(what: &str, text: &str) -> Result<(), Value> {
    if text.len() > MAX_TEXT {
        return Err(refused("input", format!("the {what} is larger than 64 MiB; refused")));
    }
    let secret = |refusal: &str| {
        Err(refused("secret", format!("The {what} was not read: it {refusal}. Nothing of it was kept.")))
    };
    if contains_private_key(text) {
        return secret(Secret::PrivateKey.refusal());
    }
    if contains_recovery_phrase(&outside_comments(text)) {
        return secret(Secret::RecoveryPhrase.refusal());
    }
    // 64 hexadecimal digits on a line, before its comment: the form of a private key, which no
    // wallet's public data has on a line of its own (inside a descriptor they are a key).
    if text.lines().any(|line| is_hex_key(line.split('#').next().unwrap_or(line))) {
        return secret(HEX_KEY_REFUSAL);
    }
    Ok(())
}

/// Whether `character` is white space as the kit's parsers read it: a byte order mark is (a text
/// copied from a file starts with one).
fn is_blank(character: char) -> bool {
    character.is_whitespace() || character == '\u{feff}'
}

/// `text` without its comments: where [`no_secret`] looks for a recovery phrase, what the kit's parsers
/// read as content. A JSON document (a wallet export) has no comment and is kept whole. A text read
/// line by line (descriptors, extended keys, an address list, a Coldcard setup file) loses the lines
/// whose first character, white space and a byte order mark aside, is `#`, and on the other lines
/// what follows a `#` written after a space or a tab (an address list's `# comment`; a descriptor's
/// checksum, `)#abcdefgh`, follows no space and stays). A `#` followed by a digit numbers what
/// follows it (`#1 abandon`, as the kit's reader of a Coldcard setup file takes it) and starts no
/// comment. The lines that stay keep their order, so that a phrase written across them is still one.
pub fn outside_comments(text: &str) -> String {
    if text.trim_start_matches(is_blank).starts_with('{') {
        return text.to_string();
    }
    let opens = |rest: &str| rest.starts_with('#') && !rest[1..].starts_with(|next: char| next.is_ascii_digit());
    let mut content = String::with_capacity(text.len());
    for line in text.lines() {
        let line = line.trim_start_matches(is_blank);
        if opens(line) {
            continue;
        }
        let comment = line.char_indices().find(|&(at, _)| opens(&line[at..]) && line[..at].ends_with([' ', '\t']));
        content.push_str(comment.map_or(line, |(at, _)| &line[..at]));
        content.push('\n');
    }
    content
}

/// Whether a refusal of one of the kit's parsers is the refusal of a secret: their fixed words for
/// private key material, a recovery phrase, 64 hexadecimal digits.
fn refuses_a_secret(refusal: &InputError) -> bool {
    [Secret::PrivateKey.refusal(), Secret::RecoveryPhrase.refusal(), HEX_KEY_REFUSAL]
        .contains(&refusal.message.as_str())
}

/// A refusal of one of the kit's parsers, as the page shows it. A secret's is of the kind `secret`,
/// as [`no_secret`]'s are, so that the page empties the field and the files: the parsers look where
/// `no_secret` leaves them to (every character of a descriptor's line, a Coldcard file read by its own
/// rules). Any other keeps the kind `input` and the parser's fixed words.
fn parser_refused(refusal: InputError) -> Value {
    if refuses_a_secret(&refusal) {
        refused(
            "secret",
            format!("The {} was not read: it {}. Nothing of it was kept.", refusal.input, refusal.message),
        )
    } else {
        refused("input", refusal.to_string())
    }
}

/// Why an extended key without its origin is refused when the wallet is read, in plain words.
pub fn no_origin(from: &str) -> String {
    format!(
        "{from}: this extended public key comes without its origin, the [fingerprint/path] your wallet writes \
         before it (as in [d34db33f/84h/0h/0h]zpub...). A signer that holds your recovery phrase finds its keys by \
         that origin: without it, it would not recognize the transaction as yours and would sign nothing. Paste \
         your wallet's descriptor instead, which carries it: Sparrow shows it in the wallet's settings, Bitcoin \
         Core gives it with listdescriptors, a Coldcard writes it from its export menu. Or write the origin before \
         the key yourself."
    )
}

/// One descriptor of the wallet, with one derivation path, as the scan and the plan take it.
fn singles_of(parsed: &ParsedDescriptor, network: Network, from: &str, out: &mut Vec<Value>) -> Result<(), Value> {
    for single in &parsed.singles {
        // A key a signer could not find in the PSBT: refused now, before the chain is read.
        if single.keys().iter().any(without_origin) {
            return Err(refused("input", no_origin(from)));
        }
        // A descriptor of another type than its account's path names: the path and its type.
        let off_path = match &single.form {
            SingleForm::Miniscript(miniscript) => off_purpose(miniscript),
            _ => None,
        };
        let (descriptor, kind, destination) = match &single.form {
            SingleForm::Miniscript(miniscript) => {
                let descriptor_type = miniscript.desc_type();
                let kind = match descriptor_type {
                    DescriptorType::Bare => "bare",
                    DescriptorType::Sh => "sh",
                    DescriptorType::Pkh => "pkh",
                    DescriptorType::Wpkh => "wpkh",
                    DescriptorType::Wsh => "wsh",
                    DescriptorType::ShWsh => "sh-wsh",
                    DescriptorType::ShWpkh => "sh-wpkh",
                    DescriptorType::ShSortedMulti => "sh-sortedmulti",
                    DescriptorType::WshSortedMulti => "wsh-sortedmulti",
                    DescriptorType::ShWshSortedMulti => "sh-wsh-sortedmulti",
                    DescriptorType::Tr => "tr",
                };
                // The plan's destinations: ranged and committed to by hash (tr() shows its key once paid),
                // of the script type their account's path names (BIP 44, 49, 84): a wallet and a restore
                // of the seed look for no other type there.
                let committed = !matches!(descriptor_type, DescriptorType::Bare | DescriptorType::Tr);
                (miniscript.to_string(), kind, single.ranged && committed && off_path.is_none())
            }
            SingleForm::Script(script) => match Address::from_script(script, network) {
                Ok(address) => (format!("addr({address})"), "address", false),
                Err(_) => (format!("raw({})", script.to_hex_string()), "raw", false),
            },
            SingleForm::RawTr(key) => (format!("rawtr({key})"), "rawtr", false),
            _ => return Err(refused("input", format!("{from}: a form of descriptor this window does not read yet"))),
        };
        // Read again on its own: the checksum the report will name it by.
        let again = parse_descriptor(&descriptor, network, "descriptor")
            .map_err(|refusal| refused("input", format!("{from}: {refusal}")))?;
        if out.iter().any(|kept| kept["checksum"] == again.checksum.as_str()) {
            continue;
        }
        out.push(json!({
            "descriptor": descriptor,
            "checksum": again.checksum,
            "type": kind,
            "ranged": single.ranged,
            "path": path_of(single),
            "fingerprints": parsed.fingerprints,
            "destination": destination,
            "off_path": off_path.as_ref().map(|(path, _)| path.clone()),
            "path_type": off_path.as_ref().map(|(_, path_type)| *path_type),
            "from": from,
        }));
    }
    Ok(())
}

/// "receive" or "change" for a key's last step before its wildcard (0 or 1), when it has one.
fn path_of(single: &bmk_inputs::descriptors::SingleDescriptor) -> Option<&'static str> {
    let step = single.keys().into_iter().find_map(|key| match key {
        DescriptorPublicKey::XPub(xpub) if xpub.wildcard != Wildcard::None => {
            xpub.derivation_path.into_iter().last().copied()
        }
        _ => None,
    })?;
    match u32::from(step) {
        0 => Some("receive"),
        1 => Some("change"),
        _ => None,
    }
}

/// The names of the networks, as the page's buttons give them.
fn network_label(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "Bitcoin",
        Network::Testnet4 => "Testnet4",
        Network::Testnet => "Testnet3",
        Network::Signet => "Signet",
        _ => "Regtest",
    }
}

/// The longest key or address a hint repeats whole, in characters; a longer one is shown by its
/// first [`SHOWN_TOKEN_HEAD_CHARS`] and last [`SHOWN_TOKEN_TAIL_CHARS`] characters.
const SHOWN_TOKEN_MAX_CHARS: usize = 21;
const SHOWN_TOKEN_HEAD_CHARS: usize = 10;
const SHOWN_TOKEN_TAIL_CHARS: usize = 8;

/// When `text` holds an extended public key or an address of another network than `network`, or an
/// address of another chain, what it is and which network to choose above, in plain words; none when
/// every key and address found is of `network`. Read only once the kit's parsers refused the text:
/// it says why in the person's words.
pub fn other_network(text: &str, network: Network) -> Option<String> {
    let mainnet_keys = ["xpub", "ypub", "zpub", "Ypub", "Zpub"];
    let test_keys = ["tpub", "upub", "vpub", "Upub", "Vpub"];
    let shown = |token: &str| {
        if token.len() > SHOWN_TOKEN_MAX_CHARS {
            format!("{}...{}", &token[..SHOWN_TOKEN_HEAD_CHARS], &token[token.len() - SHOWN_TOKEN_TAIL_CHARS..])
        } else {
            token.to_string()
        }
    };
    let separators = |character: char| character.is_whitespace() || "()[]{},;:\"'/<>#=".contains(character);
    for token in text.split(separators).filter(|token| !token.is_empty()) {
        let prefix = token.get(..4).unwrap_or_default();
        // By its first letters: a key whose checksum fails is still named by them, and the network
        // chosen then says what is wrong with it.
        let key = (100..=120).contains(&token.len()) && bitcoin::base58::decode(token).is_ok();
        if key && mainnet_keys.contains(&prefix) && network != Network::Bitcoin {
            return Some(format!(
                "This key is for Bitcoin, the real network ({prefix}): choose Bitcoin above, or give a key of {}.",
                network_label(network)
            ));
        }
        if key && test_keys.contains(&prefix) && network == Network::Bitcoin {
            return Some(format!(
                "This key is for a test network ({prefix}): choose Testnet4, Testnet3, Signet or Regtest above."
            ));
        }
        if token.len() == 42 && token.starts_with("0x") && token[2..].chars().all(|digit| digit.is_ascii_hexdigit()) {
            return Some(format!(
                "{} is an address of another network (Ethereum/EVM), not a Bitcoin address: the kit reads Bitcoin \
                 wallets only.",
                shown(token)
            ));
        }
        let Ok(address) = token.parse::<Address<bitcoin::address::NetworkUnchecked>>() else { continue };
        if address.is_valid_for_network(network) {
            continue;
        }
        let here = network_label(network);
        let hint = if address.is_valid_for_network(Network::Bitcoin) {
            format!(
                "This address ({}) is for Bitcoin, the real network: choose Bitcoin above, or give an address of \
                 {here}.",
                shown(token)
            )
        } else if address.is_valid_for_network(Network::Regtest) && !address.is_valid_for_network(Network::Testnet) {
            format!(
                "This address ({}) is for Regtest: choose Regtest above, or give an address of {here}.",
                shown(token)
            )
        } else if network == Network::Bitcoin {
            format!(
                "This address ({}) is for a test network (Testnet4, Testnet3 or Signet): choose it above.",
                shown(token)
            )
        } else {
            format!("This address ({}) is for Testnet4, Testnet3 or Signet: choose it above.", shown(token))
        };
        return Some(hint);
    }
    None
}

fn is_extended_key(token: &str) -> bool {
    let key_text = token.trim_start_matches(|character| character != ']').trim_start_matches(']');
    let key_text = if token.starts_with('[') { key_text } else { token };
    ["xpub", "ypub", "zpub", "tpub", "upub", "vpub", "Ypub", "Zpub", "Upub", "Vpub"]
        .iter()
        .any(|prefix| key_text.starts_with(prefix))
}

/// The wallet a person gives, read by the kit's parsers: `{ network, text, files: [{ name, text }] }`.
/// Returns its descriptors, one per derivation path, and notes.
pub fn wallet(params: &Value) -> Result<Value, Value> {
    let network = network(params)?;
    let pasted = optional_text(params, "text")?;
    no_secret("pasted text", pasted)?;
    let files = file_texts(params)?;
    for (index, file_text) in files.iter().enumerate() {
        no_secret(&format!("file {}", index + 1), file_text)?;
    }
    if pasted.trim().is_empty() && files.is_empty() {
        return Err(refused("input", "Paste your wallet's public data, or open a file, first."));
    }
    let mut descriptors = Vec::new();
    let mut notes = Vec::new();
    let input = parser_refused;
    // A refusal of a key or an address of another network names the network to choose; a secret's
    // names nothing more.
    let hinted = |refusal: InputError, text: &str| match other_network(text, network) {
        Some(hint) if !refuses_a_secret(&refusal) => refused("input", hint),
        _ => parser_refused(refusal),
    };

    let mut addresses = String::new();
    let trimmed = pasted.trim_start();
    let mut documents: Vec<(String, String)> = Vec::new();
    // A JSON export, a Coldcard multisig setup file or the parts of a `ur:crypto-account` code
    // (Locker Vault's watch-only export, an NGRAVE ZERO's) is read whole, as a file is.
    if trimmed.starts_with('{')
        || bmk_inputs::coldcard_multisig::is_coldcard_multisig(trimmed)
        || bmk_inputs::ur_account::is_account_code(trimmed)
    {
        documents.push(("pasted text".to_string(), pasted.to_string()));
    } else {
        for (line_index, line) in pasted.lines().enumerate() {
            let line = line.trim_matches(is_blank);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let label = format!("pasted line {}", line_index + 1);
            if line.contains('(') {
                let parsed = parse_descriptor(line, network, &label).map_err(|refusal| hinted(refusal, line))?;
                singles_of(&parsed, network, &label, &mut descriptors)?;
            } else if is_extended_key(line) {
                let xpub_read = parse_xpub(line, network, &label).map_err(|refusal| hinted(refusal, line))?;
                for (_, parsed) in &xpub_read.descriptors {
                    singles_of(parsed, network, &label, &mut descriptors)?;
                }
            } else {
                addresses.push_str(line);
                addresses.push('\n');
            }
        }
    }
    for (i, file_text) in files.iter().copied().enumerate() {
        let looks_like_list = !file_text.contains('(')
            && !file_text.trim_start().starts_with('{')
            && !bmk_inputs::coldcard_multisig::is_coldcard_multisig(file_text.trim_start())
            && !bmk_inputs::ur_account::is_account_code(file_text);
        if looks_like_list {
            // A file of lines without a descriptor: an extended public key with its origin is read on its
            // line as a pasted one is (the guide says to paste or open it, find-your-public-data.md); the
            // other lines are an address list.
            for (line_index, line) in file_text.lines().enumerate() {
                let key = line.trim_matches(is_blank);
                if is_extended_key(key) {
                    let label = format!("file {}, line {}", i + 1, line_index + 1);
                    let xpub_read = parse_xpub(key, network, &label).map_err(|refusal| hinted(refusal, key))?;
                    for (_, parsed) in &xpub_read.descriptors {
                        singles_of(parsed, network, &label, &mut descriptors)?;
                    }
                } else {
                    addresses.push_str(line);
                    addresses.push('\n');
                }
            }
        } else {
            documents.push((format!("file {}", i + 1), file_text.to_string()));
        }
    }
    let mut parsed_files = Vec::new();
    let mut labels = Vec::new();
    for (label, file_text) in &documents {
        parsed_files.push(
            parse_descriptor_file_noting(file_text, network, label).map_err(|refusal| hinted(refusal, file_text))?,
        );
        labels.push(label.clone());
    }
    let uncovered = resolve_cosigner_sections(&parsed_files, &labels).map_err(input)?;
    for ((file, label), left_out) in parsed_files.iter().zip(&labels).zip(uncovered) {
        if !left_out.is_empty() {
            notes.push(format!(
                "{label}: the multisig section(s) {} of the generic JSON export (Coldcard's format, which a \
                 Passport writes too) were not read: give the wallet's multisig setup file or its descriptor",
                left_out.join(", ")
            ));
        }
        for parsed in &file.descriptors {
            singles_of(parsed, network, label, &mut descriptors)?;
        }
    }
    if !addresses.trim().is_empty() {
        let entries =
            parse_address_list(&addresses, network, "address list").map_err(|refusal| hinted(refusal, &addresses))?;
        for entry in entries {
            let one_address =
                parse_descriptor(&format!("addr({})", entry.address), network, "address list").map_err(input)?;
            singles_of(&one_address, network, "address list", &mut descriptors)?;
        }
    }
    if descriptors.is_empty() {
        return Err(refused("input", "no descriptor, extended public key or address was found"));
    }
    Ok(json!({ "network": network_name(network), "descriptors": descriptors, "notes": notes }))
}

/// The gap limit of a reading: `gap_limit`, from 1 to [`MAX_GAP_LIMIT`]; [`GAP_LIMIT`] when not given.
fn gap_limit(params: &Value) -> Result<u32, Value> {
    match &params["gap_limit"] {
        Value::Null => Ok(GAP_LIMIT),
        given => given
            .as_u64()
            .filter(|limit| (1..=u64::from(MAX_GAP_LIMIT)).contains(limit))
            .map(|limit| limit as u32)
            .ok_or_else(|| refused("usage", format!("the gap limit must be a whole number from 1 to {MAX_GAP_LIMIT}"))),
    }
}

/// The chain facts of `descriptors`, read from `source` (`{ kind: "esplora" | "electrum", address }`),
/// a server on another machine only with `allow_remote`; the server is kept for [`broadcast`].
pub fn facts(personal: &Personal, params: &Value) -> Result<Value, Value> {
    let network = network(params)?;
    let mut parsed = Vec::new();
    for (i, descriptor) in params["descriptors"].as_array().into_iter().flatten().enumerate() {
        let descriptor_text =
            descriptor.as_str().ok_or_else(|| refused("usage", "descriptors must be a list of texts"))?;
        parsed.push(
            parse_descriptor(descriptor_text, network, &format!("descriptor {}", i + 1))
                .map_err(|error| refused("input", error.to_string()))?,
        );
    }
    if parsed.is_empty() {
        return Err(refused("usage", "read the wallet first"));
    }
    let reach = if params["allow_remote"] == true { Reach::AllowRemote } else { Reach::LocalOnly };
    let gap_limit = gap_limit(params)?;
    let kind = match params["source"]["kind"].as_str() {
        Some("esplora") => SourceKind::Esplora,
        Some("electrum") => SourceKind::Electrum,
        _ => return Err(refused("usage", "the source must be an Esplora or an Electrum server")),
    };
    let address = params["source"]["address"].as_str().unwrap_or_default().trim().to_string();
    if address.is_empty() {
        return Err(refused(
            "usage",
            match kind {
                SourceKind::Esplora => "Type your server's address, such as http://127.0.0.1:3002.",
                SourceKind::Electrum => "Type your server's host and port, such as 127.0.0.1:50001.",
            },
        ));
    }
    let (value, summary) = match kind {
        SourceKind::Esplora => bmk_sources::esplora::facts(
            &parsed,
            &bmk_sources::esplora::EsploraOptions {
                esplora: address.clone(),
                reach,
                network,
                gap_limit,
                neighbours: true,
                transport: None,
            },
        ),
        SourceKind::Electrum => bmk_sources::light::facts(
            &parsed,
            &bmk_sources::light::LightOptions {
                electrum: address.clone(),
                reach,
                network,
                gap_limit,
                neighbours: true,
                wait_tip: None,
                request_interval: None,
                batch_size: None,
                max_prevout_fetches: None,
            },
        ),
    }
    .map_err(|error| source_refused(&address, error))?;
    personal.set_source(Source { kind, address, reach, network });
    let mut facts = serde_json::to_string_pretty(&value).map_err(|error| refused("source", error.to_string()))?;
    facts.push('\n');
    Ok(json!({ "facts": facts, "summary": summary, "remote": value["provenance"]["remote"] }))
}

/// The confirmation targets the window proposes, in blocks: the next blocks, about an hour, about a day.
pub const FEE_TARGETS: [(&str, u32); 3] = [("fast", 1), ("normal", 6), ("slow", 144)];

/// The server's estimate for `target` blocks, from estimates sorted by target: the one of the largest
/// target not above it (a server that gives no 6 gives its 5), else the smallest target's.
pub fn estimate_for(estimates: &[(u32, f64)], target: u32) -> Option<(u32, f64)> {
    estimates
        .iter()
        .rev()
        .find(|(estimate_target, _)| *estimate_target <= target)
        .or_else(|| estimates.first())
        .copied()
}

/// The fee estimates of the server the facts were last read from, and of no other: Esplora's
/// `GET /fee-estimates`, Electrum's `blockchain.estimatefee`, in sat/vB, for the targets of
/// [`FEE_TARGETS`]. `{ server, fast, normal, slow }`, each `{ blocks, sat_vb }` or null when the
/// server gives none (a regtest server). An estimate is the server's guess: the person chooses.
pub fn fees(personal: &Personal) -> Result<Value, Value> {
    let source = personal.source().ok_or_else(|| refused("usage", "read the chain from a server first"))?;
    let name = server_name(&source.address);
    let reached = |error: String| {
        if no_answer(&error) {
            did_not_answer(&name, "try again.", error)
        } else if let Some((status, said)) = busy_answer(&error) {
            busy(&name, status, &said, kit_words(&error))
        } else {
            server_refused(&name, "its fee estimates were not read.", error)
        }
    };
    let estimates: Vec<(u32, f64)> = match source.kind {
        SourceKind::Esplora => bmk_sources::esplora::Esplora::new(&source.address, source.reach, None)
            .and_then(|mut esplora| esplora.fee_estimates())
            .map_err(reached)?,
        SourceKind::Electrum => {
            let mut electrum =
                bmk_sources::electrum::Electrum::connect(&source.address, source.reach).map_err(reached)?;
            let mut found = Vec::new();
            for (_, target) in FEE_TARGETS {
                // BTC per 1,000 virtual bytes; -1 when the server cannot tell.
                let btc_kvb = electrum.call("blockchain.estimatefee", json!([target])).map_err(reached)?.as_f64();
                if let Some(rate) = btc_kvb.filter(|candidate| candidate.is_finite() && *candidate > 0.0) {
                    found.push((target, rate * 100_000.0));
                }
            }
            found
        }
    };
    let mut answer = json!({ "server": name });
    for (speed, target) in FEE_TARGETS {
        answer[speed] = match estimate_for(&estimates, target) {
            Some((blocks, rate)) => json!({ "blocks": blocks, "sat_vb": rate }),
            None => Value::Null,
        };
    }
    Ok(answer)
}

/// The addresses of output scripts (hex), for `network`; a script without one gets null.
pub fn addresses(params: &Value) -> Result<Value, Value> {
    let network = network(params)?;
    let mut named = Vec::new();
    let not_hex = || refused("usage", "scripts must be hex texts");
    let scripts: &[Value] = match &params["scripts"] {
        Value::Null => &[],
        Value::Array(scripts) => scripts,
        _ => return Err(not_hex()),
    };
    for script in scripts {
        // A script that is not a text is refused, never read as the empty script (BMK-SURF-07).
        let script_hex = script.as_str().ok_or_else(not_hex)?;
        let bytes = Vec::<u8>::from_hex(script_hex).map_err(|_| not_hex())?;
        let address = Address::from_script(&ScriptBuf::from_bytes(bytes), network).ok();
        named.push(address.map(|address| address.to_string()));
    }
    Ok(json!(named))
}

/// The PDF of a report (`bmk report-pdf`), in base64.
pub fn report_pdf(params: &Value) -> Result<Value, Value> {
    let report: Value = serde_json::from_str(text(params, "report")?).map_err(|error| {
        refused("input", format!("the report is not JSON (line {}, column {})", error.line(), error.column()))
    })?;
    let pdf =
        bmk_scan::pdf::report_pdf(&report).map_err(|error| refused("input", format!("report refused: {error}")))?;
    Ok(json!({ "base64": bitcoin::base64::Engine::encode(&bitcoin::base64::engine::general_purpose::STANDARD, pdf) }))
}

/// Sends a finalized transaction (`{ hex, confirmed: true }`) through the server the facts were
/// read from, and no other; returns its txid as that server gives it, checked against the
/// transaction's own. The server's tip is read again first, on the same road: a transaction whose
/// lock time is above it is not sent ([`crate::broadcast::ready`]).
pub fn broadcast(personal: &Personal, params: &Value) -> Result<Value, Value> {
    if params["confirmed"] != true {
        return Err(refused("usage", "a transaction is broadcast only once the person confirms it"));
    }
    let hex = text(params, "hex")?.trim();
    let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(hex)
        .map_err(|_| refused("input", "not a finalized transaction"))?;
    let txid = tx.compute_txid().to_string();
    let source = personal.source().ok_or_else(|| {
        refused(
            "source",
            "No server was read from in this window: save the transaction, then paste it on a public server's \
             broadcast page (mempool.space/tx/push, for one), or send it from a node of your own (bitcoin-cli \
             sendrawtransaction).",
        )
    })?;
    // A server that says a block already holds the transaction did not refuse it: it was sent before,
    // from here or from elsewhere, and the check after finds it.
    let known = json!({ "txid": txid, "server": source.address, "known": "block" });
    let given = match source.kind {
        SourceKind::Esplora => {
            let tip = bmk_sources::esplora::Esplora::new(&source.address, source.reach, None)
                .and_then(|mut esplora| esplora.tip());
            crate::broadcast::ready(&tx, tip, &server_name(&source.address))?;
            match crate::broadcast::esplora(&source.address, source.reach, hex) {
                Err(refusal) if refusal["kind"] == "known" => return Ok(known),
                answer => answer?,
            }
        }
        SourceKind::Electrum => {
            let mut electrum =
                bmk_sources::electrum::Electrum::connect(&source.address, source.reach).map_err(|error| {
                    if no_answer(&error) {
                        did_not_answer(&source.address, crate::broadcast::AGAIN, error)
                    } else {
                        server_refused(
                        &source.address,
                        "the transaction was not sent. Try again later, or save it and paste it on another server's \
                         broadcast page.",
                        error,
                    )
                    }
                })?;
            let tip = electrum.tip();
            crate::broadcast::ready(&tx, tip, &source.address)?;
            match electrum.call("blockchain.transaction.broadcast", json!([hex])) {
                Ok(answer_value) => answer_value.as_str().unwrap_or_default().to_string(),
                Err(error) => match server_words(&error) {
                    Some((_, words)) if crate::broadcast::in_chain(&words) => return Ok(known),
                    Some((kit, words)) => {
                        return Err(crate::broadcast::refusal(
                            "the server refused the transaction".to_string(),
                            kit,
                            &words,
                        ));
                    }
                    None => return Err(refused("source", format!("the server refused the transaction: {error}"))),
                },
            }
        }
    };
    if given.trim() != txid {
        return Err(refused(
            "source",
            format!("the server answered {}, not the transaction's txid", short(given.trim())),
        ));
    }
    Ok(json!({ "txid": txid, "server": source.address }))
}

/// The most of a server's answer, or of a command's name, a refusal repeats, in bytes: cut on a
/// character boundary.
const SHORT_MAX_BYTES: usize = 200;

/// `text` as a refusal repeats it, by the kit's one rule for a server's words
/// ([`bmk_sources::server_text`]: each control character made a space, the ends trimmed, at most
/// [`SHORT_MAX_BYTES`]); "nothing" for a text that holds none.
fn short(text: &str) -> String {
    let printable = bmk_sources::server_text(text, SHORT_MAX_BYTES);
    if printable.is_empty() {
        "nothing".to_string()
    } else {
        printable
    }
}

/// The page's personal commands, by name: their answer, or their refusal.
pub fn call(personal: &Personal, command: &str, params: &Value) -> Result<Value, Value> {
    match command {
        "wallet" => wallet(params),
        "facts" => facts(personal, params),
        "addresses" => addresses(params),
        "fees" => fees(personal),
        "report_pdf" => report_pdf(params),
        "broadcast" => broadcast(personal, params),
        _ => Err(refused("usage", format!("no command {}", short(command)))),
    }
}

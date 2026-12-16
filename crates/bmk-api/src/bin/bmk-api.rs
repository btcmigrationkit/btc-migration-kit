//! `bmk-api`: serves the kit's local API (lot M4c) on this machine.
//!
//!   bmk-api --listen 127.0.0.1:PORT --cookie-file PATH [--log PATH]
//!   bmk-api --socket PATH --cookie-file PATH [--log PATH]        (Unix)
//!
//! JSON-RPC 2.0 over HTTP/1.1 POST to `/`, one request per connection, with HTTP basic
//! authentication by the cookie, as Bitcoin Core's RPC: at start the server writes
//! `__cookie__:<64 hex>` (32 random bytes) into the cookie file, readable by its owner only, and a
//! client sends it as `Authorization: Basic base64(__cookie__:<hex>)`. On a system without
//! `/dev/urandom` the cookie file must exist and is read instead. Only a loopback address is
//! accepted for `--listen` (port 0 picks a free one); the address bound is printed as
//! `listening on <address>` on the standard output. Each connection is read in a thread of its own
//! (at most 32 at once, each given 60 seconds in all to send its whole request, however slowly it
//! sends it), so a connection that sends nothing holds no other; the calls themselves are answered
//! one at a time. The cookie is checked from the headers, before the body is read, and compared in
//! time that does not depend on where it differs. `bmk-api -h` prints the options.
//!
//! Read-only unless `--log` is given: the server then appends the custodian's events to that
//! audit log, and only to it; a call whose events cannot be appended returns nothing (error
//! -32005), as `bmk` writes nothing then. It connects nowhere and runs no program. Methods and
//! parameters: `schema/bmk-api-1.json`. Exit codes: 2 usage, 3 the cookie could not be made, 5 the
//! address or the socket could not be bound, or the log cannot be read.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hex::DisplayHex as _;

use bmk_api::{authorized, handle};

/// The largest request body: a facts file of 256 MiB as JSON text, and the rest of the call.
const MAX_BODY: usize = 300 << 20;
const MAX_HEADER: usize = 16 << 10;
/// Connections read at once; one more is closed at once, unanswered.
const MAX_CONNECTIONS: usize = 32;
/// How long a connection may take to send its whole request, and the server to write its answer.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// The body of a request refused for its cookie is read and dropped up to this size, so that the
/// client reads the 401 rather than a reset connection; a larger one is not read at all.
const MAX_REFUSED_BODY: usize = 64 << 10;

const HELP: &str = "bmk-api: the kit's local API (JSON-RPC 2.0 over HTTP), on this machine only.

usage:
  bmk-api --listen 127.0.0.1:PORT --cookie-file PATH [--log PATH]
  bmk-api --socket PATH --cookie-file PATH [--log PATH]        (Unix)

options:
  --listen ADDRESS     a loopback address and a port (127.0.0.1 or ::1; port 0 picks a free one);
                       the address bound is printed as `listening on <address>`
  --socket PATH        a Unix socket, readable by its owner only, instead of --listen; its path
                       takes at most 103 bytes on macOS, 107 on Linux
  --cookie-file PATH   where to write the cookie (`__cookie__:<64 hex>`, a new one at each start,
                       readable by its owner only); clients send it by HTTP basic authentication
  --log PATH           the custodian's audit log: the events of the calls are appended to it
  -h, --help           this text

Methods and parameters: schema/bmk-api-1.json, docs/API.md. Exit codes: 2 usage, 3 the cookie
could not be made, 5 the address or the socket could not be bound, or the log cannot be read.
";

struct Failure(u8, String);

/// The options the server takes, each with a value.
const OPTIONS: [&str; 4] = ["listen", "socket", "cookie-file", "log"];

/// The command line's options. An argument the server cannot use is named by its position, never
/// repeated: it may be a secret typed in the wrong place. Only the names of its own options are
/// written.
fn args(items: &[String]) -> Result<BTreeMap<String, String>, Failure> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < items.len() {
        let at = format!("argument {} of the command line, not repeated here", i + 1);
        let k = match items[i].strip_prefix("--") {
            Some(k) if OPTIONS.contains(&k) => k,
            Some(_) => {
                return Err(Failure(
                    2,
                    format!("unknown argument ({at}): the options are --listen, --socket, --cookie-file and --log"),
                ))
            }
            None => return Err(Failure(2, format!("an argument must start with -- ({at})"))),
        };
        let v = items.get(i + 1).ok_or_else(|| Failure(2, format!("--{k} needs a value")))?;
        if out.insert(k.to_string(), v.clone()).is_some() {
            return Err(Failure(2, format!("--{k} is given twice")));
        }
        i += 2;
    }
    // The files the server makes (the cookie, the socket, the log when absent): none takes a name
    // that looks like a secret.
    for k in ["cookie-file", "socket", "log"] {
        if out.get(k).is_some_and(|v| bmk_ops::path_holds_secret(Path::new(v))) {
            return Err(Failure(
                2,
                format!(
                    "refused --{k}: its path looks like private key material or a recovery phrase; no file is made \
                     of that name, and the text is not repeated here"
                ),
            ));
        }
    }
    Ok(out)
}

/// Refuses, before the cookie is written, a socket path longer than this system takes: binding it
/// would fail with "path must be shorter than SUN_LEN", which names neither the option nor the
/// limit. The path itself is not repeated, as for the other refusals of a path.
#[cfg(unix)]
fn socket_path_fits(path: &str) -> Result<(), Failure> {
    if std::os::unix::net::SocketAddr::from_pathname(path).is_ok() {
        return Ok(());
    }
    Err(Failure(
        2,
        format!(
            "refused --socket: its path is {} bytes long, more than this system takes for a Unix socket \
             (at most {SOCKET_PATH_MAX} bytes here); give a shorter path, such as one under /tmp",
            path.len()
        ),
    ))
}

/// The longest path of a Unix socket, in bytes: the size of `sun_path` less its final NUL byte
/// (104 bytes on macOS and the BSDs, 108 on Linux).
#[cfg(unix)]
const SOCKET_PATH_MAX: usize =
    if cfg!(any(target_os = "linux", target_os = "android", target_os = "solaris", target_os = "illumos")) {
        107
    } else {
        103
    };

/// Writes a new cookie (or, without /dev/urandom, reads the one the file holds) and returns the
/// credential `__cookie__:<hex>`.
fn cookie(path: &str) -> Result<String, Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut random = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|e| Failure(3, format!("cannot read /dev/urandom: {e}")))?;
        let credential = format!("__cookie__:{}", random.to_lower_hex_string());
        let _ = std::fs::remove_file(path);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| Failure(3, format!("cannot write the cookie file: {e}")))?;
        writeln!(f, "{credential}").map_err(|e| Failure(3, format!("cannot write the cookie file: {e}")))?;
        Ok(credential)
    }
    #[cfg(not(unix))]
    {
        let text =
            std::fs::read_to_string(path).map_err(|e| Failure(3, format!("cannot read the cookie file: {e}")))?;
        credential_of_cookie_text(&text)
    }
}

/// The fewest characters of the secret of a cookie file the user makes (`user:secret`), where the
/// server cannot make one: as many as the hexadecimal digits of 16 random bytes.
#[cfg(any(not(unix), test))]
const MIN_SECRET_CHARS: usize = 32;

/// The credential of a cookie file the user made: its first line, `user:secret`, whose secret (the
/// part after the first colon) has [`MIN_SECRET_CHARS`] characters at least. The text is never
/// repeated.
#[cfg(any(not(unix), test))]
fn credential_of_cookie_text(text: &str) -> Result<String, Failure> {
    let credential = text.lines().next().unwrap_or_default().trim();
    let secret_chars = credential.split_once(':').map(|(_, secret)| secret.chars().count());
    match secret_chars {
        Some(count) if count >= MIN_SECRET_CHARS => Ok(credential.to_string()),
        _ => Err(Failure(
            3,
            format!("the cookie file must hold user:secret, a secret of {MIN_SECRET_CHARS} characters at least"),
        )),
    }
}

/// An HTTP status and its reason.
type Status = (u16, &'static str);

/// How a request reached the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    /// A loopback address, which a page in a browser of this machine can reach.
    Loopback,
    /// A Unix socket, which no browser reaches.
    #[cfg(unix)]
    UnixSocket,
}

/// A connection whose reads and writes the server bounds in time.
trait Connection: Read + Write {
    /// How its requests reach the server.
    const TRANSPORT: Transport;
    fn bound(&self, read: Option<Duration>, write: Option<Duration>) -> std::io::Result<()>;
}

impl Connection for TcpStream {
    const TRANSPORT: Transport = Transport::Loopback;
    fn bound(&self, read: Option<Duration>, write: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }
}

#[cfg(unix)]
impl Connection for std::os::unix::net::UnixStream {
    const TRANSPORT: Transport = Transport::UnixSocket;
    fn bound(&self, read: Option<Duration>, write: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }
}

/// The reads of one request, all of them before one deadline: each read waits for the time left
/// only, so a client that sends a byte now and then cannot keep its connection past it.
struct Deadline<'a, S: Connection> {
    stream: &'a mut S,
    until: Instant,
}

impl<S: Connection> Read for Deadline<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.bound(Some(left), Some(READ_TIMEOUT))?;
        self.stream.read(buf)
    }
}

const BAD_REQUEST: Status = (400, "Bad Request");
const UNAUTHORIZED: Status = (401, "Unauthorized");
const FORBIDDEN: Status = (403, "Forbidden");
const NOT_FOUND: Status = (404, "Not Found");
const METHOD_NOT_ALLOWED: Status = (405, "Method Not Allowed");
const LENGTH_REQUIRED: Status = (411, "Length Required");
const PAYLOAD_TOO_LARGE: Status = (413, "Payload Too Large");
const HEADERS_TOO_LARGE: Status = (431, "Request Header Fields Too Large");

/// The names a request over TCP may give in its `Host`: this machine's loopback names. A page that a
/// DNS rebinding sends to 127.0.0.1 gives its own name there.
const LOOPBACK_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// A `Host` value's name and port: `[::1]:8339` is `[::1]` and `8339`, `localhost` has no port.
/// `None` when a bracketed name is not closed, or is followed by anything but a port.
fn host_and_port(host: &str) -> Option<(&str, Option<&str>)> {
    if !host.starts_with('[') {
        return Some(match host.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (host, None),
        });
    }
    let closing = host.find(']')?;
    let (name, after) = host.split_at(closing + 1);
    if after.is_empty() {
        return Some((name, None));
    }
    after.strip_prefix(':').map(|port| (name, Some(port)))
}

/// Whether the `Host` of a request over TCP names this machine: one of [`LOOPBACK_HOSTS`] (the
/// name `localhost` in any case), with or without a port of digits.
fn is_loopback_host(host: &str) -> bool {
    let Some((name, port)) = host_and_port(host) else { return false };
    let port_is_digits = port.is_none_or(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let names_this_machine = LOOPBACK_HOSTS.iter().any(|loopback| name.eq_ignore_ascii_case(loopback));
    port_is_digits && names_this_machine
}

/// Why a request that gives the cookie is refused for what a browser adds to it, or `None`: an
/// `Origin` (only a page sends one, and no page is a client of this API) or, over TCP, a `Host`
/// that is no loopback name. A request without `Host` is taken (HTTP/1.0); a browser always sends one.
fn browser_refusal(headers: &BTreeMap<String, String>, transport: Transport) -> Option<Status> {
    if headers.contains_key("origin") {
        return Some(FORBIDDEN);
    }
    let host_is_foreign = headers.get("host").is_some_and(|host| !is_loopback_host(host));
    if transport == Transport::Loopback && host_is_foreign {
        return Some(FORBIDDEN);
    }
    None
}

/// Refuses a request with `status` once its body is read and dropped, when it is at most
/// [`MAX_REFUSED_BODY`] bytes, so that the client reads the refusal rather than a reset connection;
/// a larger body is not read at all.
fn refused_after_its_body(reader: &mut impl BufRead, length: usize, status: Status) -> Status {
    if length <= MAX_REFUSED_BODY {
        // The body is dropped unread whatever happens: a client that stops sending gets the refusal.
        let _ = std::io::copy(&mut (&mut *reader).take(length as u64), &mut std::io::sink());
    }
    status
}

/// One HTTP request's body, once its headers are read, give the cookie and are not a browser's
/// ([`browser_refusal`]); or the status to answer. A body is read only for a client that gives the
/// cookie.
fn read_request(reader: &mut impl BufRead, credential: &str, transport: Transport) -> Result<Vec<u8>, Status> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = (&mut *reader).take(MAX_HEADER as u64).read_until(b'\n', &mut line).map_err(|_| BAD_REQUEST)?;
        if n == 0 {
            return Err(BAD_REQUEST);
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEADER {
            return Err(HEADERS_TOO_LARGE);
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let text = String::from_utf8(head).map_err(|_| BAD_REQUEST)?;
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
    if method != "POST" {
        return Err(METHOD_NOT_ALLOWED);
    }
    if path != "/" {
        return Err(NOT_FOUND);
    }
    let mut headers = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let length: usize = headers.get("content-length").and_then(|v| v.parse().ok()).ok_or(LENGTH_REQUIRED)?;
    if length > MAX_BODY {
        return Err(PAYLOAD_TOO_LARGE);
    }
    if !authorized(headers.get("authorization").map(String::as_str), credential) {
        return Err(refused_after_its_body(reader, length, UNAUTHORIZED));
    }
    if let Some(status) = browser_refusal(&headers, transport) {
        return Err(refused_after_its_body(reader, length, status));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|_| BAD_REQUEST)?;
    Ok(body)
}

fn respond(stream: &mut dyn Write, status: u16, reason: &str, body: &[u8]) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What every connection's thread shares: the credential, the log, the lock that makes the calls
/// one at a time, and the places of the connections being read.
struct Shared {
    credential: String,
    log: Option<String>,
    calls: Mutex<()>,
    slots: Arc<bmk_api::Slots>,
}

/// Serves one connection: read and authenticated in its own thread, within [`READ_TIMEOUT`], the
/// call made under the lock.
fn serve<S: Connection>(stream: &mut S, shared: &Shared) {
    let request = {
        let mut reader = BufReader::new(Deadline { stream: &mut *stream, until: Instant::now() + READ_TIMEOUT });
        read_request(&mut reader, &shared.credential, S::TRANSPORT)
    };
    let body = match request {
        Ok(body) => body,
        Err((status, reason)) => return respond(stream, status, reason, b""),
    };
    let response = {
        let _one_at_a_time = shared.calls.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        handle(&body, |method, params| {
            bmk_api::local::call_at(method, params, shared.log.as_deref().map(Path::new), now)
        })
    };
    respond(stream, 200, "OK", response.to_string().as_bytes());
}

/// Hands a connection to a thread of its own, unless MAX_CONNECTIONS are already being read: then it
/// is closed at once. The thread holds its place until it ends, by returning or by a panic (the place
/// is given back when it is dropped); a thread that could not be made gives it back with it.
fn dispatch<S: Connection + Send + 'static>(mut stream: S, shared: &Arc<Shared>) {
    let Some(slot) = shared.slots.take() else { return };
    let mine = Arc::clone(shared);
    let _ = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        serve(&mut stream, &mine);
    });
}

fn run(argv: &[String]) -> Result<(), Failure> {
    if argv.iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return Ok(());
    }
    let a = args(argv)?;
    let cookie_path = a.get("cookie-file").ok_or_else(|| Failure(2, "--cookie-file is required".into()))?;
    let log = a.get("log").map(String::as_str);
    if let Some(path) = log {
        // The log is read at every call that needs it: a path that cannot be read is refused now.
        bmk_api::local::read_log(Path::new(path))
            .map_err(|e| Failure(5, format!("{e} (the path of --log, not repeated here)")))?;
    }
    match (a.get("listen"), a.get("socket")) {
        (Some(addr), None) => {
            let sock: SocketAddr = addr
                .parse()
                .map_err(|_| Failure(2, "--listen takes an IP address and a port, such as 127.0.0.1:8339".into()))?;
            if !sock.ip().is_loopback() {
                return Err(Failure(
                    2,
                    "--listen takes a loopback address only (127.0.0.1 or ::1): the API serves this machine".into(),
                ));
            }
            // Bound before the cookie is written: a second server on the address of a running one
            // stops here, and leaves the running one's cookie to its clients.
            let listener = TcpListener::bind(sock).map_err(|e| Failure(5, format!("cannot listen on {sock}: {e}")))?;
            let bound = listener.local_addr().map_err(|e| Failure(5, e.to_string()))?;
            let shared = Arc::new(Shared {
                credential: cookie(cookie_path)?,
                log: log.map(str::to_string),
                calls: Mutex::new(()),
                slots: bmk_api::Slots::new(MAX_CONNECTIONS),
            });
            println!("listening on {bound}");
            let _ = std::io::stdout().flush();
            for stream in listener.incoming() {
                let Ok(s) = stream else { continue };
                if !s.peer_addr().is_ok_and(|p| p.ip().is_loopback()) {
                    continue;
                }
                dispatch(s, &shared);
            }
            Ok(())
        }
        (None, Some(path)) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                use std::os::unix::net::UnixListener;
                socket_path_fits(path)?;
                // Bound before the cookie is written, as on an address: a second server on the
                // socket of a running one stops here.
                let listener =
                    UnixListener::bind(path).map_err(|e| Failure(5, format!("cannot bind the socket: {e}")))?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| Failure(5, format!("cannot restrict the socket to its owner: {e}")))?;
                let credential = cookie(cookie_path).inspect_err(|_| {
                    // No socket is left behind that would stop the next start; its removal can
                    // only fail if it is gone already.
                    let _ = std::fs::remove_file(path);
                })?;
                let shared = Arc::new(Shared {
                    credential,
                    log: log.map(str::to_string),
                    calls: Mutex::new(()),
                    slots: bmk_api::Slots::new(MAX_CONNECTIONS),
                });
                println!("listening on {path}");
                let _ = std::io::stdout().flush();
                for stream in listener.incoming() {
                    let Ok(s) = stream else { continue };
                    dispatch(s, &shared);
                }
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(Failure(2, "--socket is for Unix systems; use --listen 127.0.0.1:PORT".into()))
            }
        }
        _ => Err(Failure(2, "give --listen 127.0.0.1:PORT or --socket PATH (one of them)".into())),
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

#[cfg(test)]
mod tests {
    use super::{credential_of_cookie_text, is_loopback_host, MIN_SECRET_CHARS};

    #[test]
    fn breaking_a_cookie_whose_secret_is_short_is_refused_however_long_its_user() {
        // BMK-CUST-08: the length of the whole line was counted, the user's name with the secret.
        let long_user = format!("{}:b", "a".repeat(40));
        assert!(credential_of_cookie_text(&long_user).is_err());
        assert!(credential_of_cookie_text("no colon at all, however long this line is").is_err());
        assert!(credential_of_cookie_text("").is_err());
    }

    #[test]
    fn passing_a_secret_of_the_fewest_characters_is_taken_with_any_user() {
        let secret = "s".repeat(MIN_SECRET_CHARS);
        assert_eq!(credential_of_cookie_text(&format!("u:{secret}\n")).ok(), Some(format!("u:{secret}")));
        assert_eq!(credential_of_cookie_text(&format!(":{secret}")).ok(), Some(format!(":{secret}")));
    }

    #[test]
    fn neutral_the_refusal_repeats_nothing_of_the_file() {
        let Err(refused) = credential_of_cookie_text("alice:hunter2") else { panic!("taken") };
        assert!(!refused.1.contains("hunter2") && !refused.1.contains("alice"), "{}", refused.1);
    }

    #[test]
    fn inverse_a_secret_is_counted_in_characters_not_bytes() {
        let accented = format!("u:{}", "é".repeat(MIN_SECRET_CHARS - 1));
        assert!(accented.len() > MIN_SECRET_CHARS + 2);
        assert!(credential_of_cookie_text(&accented).is_err());
    }

    #[test]
    fn derived_only_this_machine_s_names_are_loopback_hosts() {
        for host in ["localhost", "LOCALHOST:1", "127.0.0.1:8339", "[::1]", "[::1]:8339"] {
            assert!(is_loopback_host(host), "{host}");
        }
        let foreign = ["", "x", "localhost:", "localhost:80a", "127.0.0.1.evil", "[::1]x", "[::1", "evil:127.0.0.1"];
        for host in foreign {
            assert!(!is_loopback_host(host), "{host:?}");
        }
    }
}

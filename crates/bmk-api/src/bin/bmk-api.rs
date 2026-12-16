//! `bmk-api`: serves the kit's local API (lot M4c) on this machine.
//!
//!   bmk-api --listen 127.0.0.1:PORT --cookie-file PATH [--log PATH] [--policy PATH]
//!   bmk-api --socket PATH --cookie-file PATH [--log PATH] [--policy PATH]        (Unix)
//!
//! JSON-RPC 2.0 over HTTP/1.1 POST to `/`, one request per connection, with HTTP basic
//! authentication by the cookie, as Bitcoin Core's RPC: at start the server writes
//! `__cookie__:<64 hex>` (32 random bytes) into the cookie file, readable by its owner only, and a
//! client sends it as `Authorization: Basic base64(__cookie__:<hex>)` (the scheme in any case). On a
//! system without `/dev/urandom` the cookie file must exist and is read instead. The cookie file is
//! left when the server is stopped: it opens nothing once the server is gone, and the next start
//! writes a new one (Bitcoin Core removes its own at the end; that needs a signal handler, which
//! this program, written without `unsafe` code and with no such dependency, does not have). Only a
//! loopback address is accepted for `--listen` (port 0 picks a free one); the address bound is
//! printed as `listening on <address>` on the standard output. A Unix socket is its owner's alone
//! from the moment its path exists. Each connection is read in a thread of its own (at most 32 at
//! once, each given 60 seconds in all to send its whole request, however slowly it sends it), so a
//! connection that sends nothing holds no other; the calls themselves are answered one at a time.
//! The cookie is checked from the headers, before the body is read, and compared in time that does
//! not depend on where it differs; a request that gives `Content-Length`, `Authorization`, `Host` or
//! `Origin` twice, or a length that is not digits, is refused (400). A notification (a request
//! without `id`) is called and answered `204 No Content`. `bmk-api -h` prints the options.
//!
//! Read-only unless `--log` is given: the server then appends the custodian's events to that
//! audit log, and only to it; a call whose events cannot be appended returns nothing (error
//! -32005), as `bmk` writes nothing then, and `psbt` and `finalize` are held to a policy, as `bmk
//! psbt --log` needs `--policy` (refused -32002 without one). With `--policy`, every call is held to
//! that policy, and a call that gives another one is refused (-32002). It connects nowhere and runs
//! no program. Methods and parameters: `schema/bmk-api-1.json`. Exit codes: 2 usage (a policy file
//! refused among them), 3 the cookie could not be made, 5 the address or the socket could not be
//! bound, or the log cannot be read.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hex::DisplayHex as _;

use bmk_api::local::Setup;
use bmk_api::{authorized, handle};

/// The largest request body: a facts file of 256 MiB as JSON text, and the rest of the call.
const MAX_BODY_BYTES: usize = 300 << 20;
/// The largest request head, its request line and headers.
const MAX_HEADER_BYTES: usize = 16 << 10;
/// Connections read at once; one more is closed at once, unanswered.
const MAX_CONNECTIONS: usize = 32;
/// How long a connection may take to send its whole request, and the server to write its answer.
const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// The body of a request refused for its cookie is read and dropped up to this size, so that the
/// client reads the 401 rather than a reset connection; a larger one is not read at all.
const MAX_REFUSED_BODY_BYTES: usize = 64 << 10;
/// The most memory a body is given ahead of the bytes that arrived, in bytes: a body grows with
/// what its client sends, never by what it declares.
const BODY_READ_SLICE_BYTES: usize = 1 << 20;

const HELP: &str = "bmk-api: the kit's local API (JSON-RPC 2.0 over HTTP), on this machine only.

usage:
  bmk-api --listen 127.0.0.1:PORT --cookie-file PATH [--log PATH] [--policy PATH]
  bmk-api --socket PATH --cookie-file PATH [--log PATH] [--policy PATH]        (Unix)

options:
  --listen ADDRESS     a loopback address and a port (127.0.0.1 or ::1; port 0 picks a free one);
                       the address bound is printed as `listening on <address>`
  --socket PATH        a Unix socket, readable by its owner only, instead of --listen; its path
                       takes at most 103 bytes on macOS, 107 on Linux
  --cookie-file PATH   where to write the cookie (`__cookie__:<64 hex>`, a new one at each start,
                       readable by its owner only); clients send it by HTTP basic authentication.
                       The file is left when the server stops: it opens nothing then
  --log PATH           the custodian's audit log: the events of the calls are appended to it, and
                       psbt and finalize are held to a policy
  --policy PATH        the custodian's policy: every call is held to it, and a call that gives
                       another policy is refused
  -h, --help           this text

Methods and parameters: schema/bmk-api-1.json, docs/API.md. Exit codes: 2 usage (a policy file
refused among them), 3 the cookie could not be made, 5 the address or the socket could not be
bound, or the log cannot be read.
";

/// The exit codes, as the header of this file lists them.
const EXIT_USAGE: u8 = 2;
const EXIT_COOKIE: u8 = 3;
const EXIT_LISTEN: u8 = 5;

/// A refusal at start: the exit code and what to print.
struct Failure(u8, String);

/// The options the server takes, each with a value.
const OPTIONS: [&str; 5] = ["listen", "socket", "cookie-file", "log", "policy"];

/// The command line's options. An argument the server cannot use is named by its position, never
/// repeated: it may be a secret typed in the wrong place. Only the names of its own options are
/// written.
fn parse_options(items: &[String]) -> Result<BTreeMap<String, String>, Failure> {
    let mut options = BTreeMap::new();
    let mut position = 0;
    while position < items.len() {
        let at = format!("argument {} of the command line, not repeated here", position + 1);
        let name = match items[position].strip_prefix("--") {
            Some(name) if OPTIONS.contains(&name) => name,
            Some(_) => {
                return Err(Failure(
                    EXIT_USAGE,
                    format!(
                        "unknown argument ({at}): the options are --listen, --socket, --cookie-file, --log and --policy"
                    ),
                ))
            }
            None => return Err(Failure(EXIT_USAGE, format!("an argument must start with -- ({at})"))),
        };
        let value = items.get(position + 1).ok_or_else(|| Failure(EXIT_USAGE, format!("--{name} needs a value")))?;
        if options.insert(name.to_string(), value.clone()).is_some() {
            return Err(Failure(EXIT_USAGE, format!("--{name} is given twice")));
        }
        position += 2;
    }
    // The files the server makes (the cookie, the socket, the log when absent): none takes a name
    // that looks like a secret.
    for name in ["cookie-file", "socket", "log"] {
        let holds_secret = options.get(name).is_some_and(|path| bmk_ops::path_holds_secret(Path::new(path)));
        if holds_secret {
            return Err(Failure(
                EXIT_USAGE,
                format!(
                    "refused --{name}: its path looks like private key material or a recovery phrase; no file is \
                     made of that name, and the text is not repeated here"
                ),
            ));
        }
    }
    Ok(options)
}

/// The policy file's text the server holds every call to: read once at start, at most a policy's
/// size, and refused unless it is a policy (`bmk_custody::policy::parse`). Its path is not repeated.
fn read_policy(path: &str) -> Result<String, Failure> {
    let refused = |problem: String| Failure(EXIT_USAGE, format!("refused --policy: {problem}"));
    let file =
        std::fs::File::open(path).map_err(|error| refused(format!("cannot read the policy file: {}", error.kind())))?;
    let most_read = u64::try_from(bmk_custody::policy::MAX_POLICY_BYTES + 1).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    file.take(most_read)
        .read_to_end(&mut bytes)
        .map_err(|error| refused(format!("cannot read the policy file: {}", error.kind())))?;
    bmk_custody::policy::parse(&bytes).map_err(refused)?;
    String::from_utf8(bytes).map_err(|_| refused("the policy file is not UTF-8 text".to_string()))
}

/// Refuses, before the cookie is written, a socket path longer than this system takes: binding it
/// would fail with "path must be shorter than `SUN_LEN`", which names neither the option nor the
/// limit. The path itself is not repeated, as for the other refusals of a path.
#[cfg(unix)]
fn socket_path_fits(path: &str) -> Result<(), Failure> {
    if std::os::unix::net::SocketAddr::from_pathname(path).is_ok() {
        return Ok(());
    }
    Err(Failure(
        EXIT_USAGE,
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

/// The name of the socket inside the private folder it is bound in, before it is linked at its path.
#[cfg(unix)]
const SOCKET_NAME_IN_FOLDER: &str = "s";
/// Tries at a new name for the private folder, before giving up on finding one free.
#[cfg(unix)]
const FOLDER_NAME_ATTEMPTS: u32 = 8;

/// Binds a Unix socket at `path` that no one but its owner can reach from the moment the path
/// exists. `bind` makes the socket with the mode the umask leaves (0755 under 022), and restricting
/// it afterwards would leave a moment when another user can connect; the process's umask cannot be
/// set without `unsafe` code. So the socket is bound in a new folder beside the path that only its
/// owner can enter (0700), restricted to 0600 there, then linked at `path`: a hard link, which,
/// unlike a rename, fails when the path is taken, as `bind` does (a second server on the socket of a
/// running one stops here). The folder is then removed.
#[cfg(unix)]
fn bind_owner_only(path: &str) -> Result<std::os::unix::net::UnixListener, Failure> {
    let target = Path::new(path);
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let folder = new_private_folder(parent)?;
    let inside = folder.join(SOCKET_NAME_IN_FOLDER);
    let bound = bind_inside_then_link(&inside, target);
    // The link at `path` holds the socket: its first name and the folder are no longer needed. A
    // removal that fails leaves an empty hidden folder of the owner's, which no one else can enter.
    let removed_name = std::fs::remove_file(&inside);
    let removed_folder = std::fs::remove_dir(&folder);
    drop((removed_name, removed_folder));
    bound
}

/// A new folder in `parent` (`.<6 hex>`), its owner's alone (0700).
#[cfg(unix)]
fn new_private_folder(parent: &Path) -> Result<std::path::PathBuf, Failure> {
    use std::os::unix::fs::DirBuilderExt as _;
    /// The bits of the hexadecimal name of the folder: six digits.
    const NAME_BITS: u32 = 0x00ff_ffff;
    // The time only tells names apart: a clock before 1970 gives 0, and the process number and the
    // attempts that follow give other names.
    let nanoseconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.subsec_nanos());
    let seed = nanoseconds ^ std::process::id();
    let cannot_make = |error: std::io::Error| {
        Failure(EXIT_LISTEN, format!("cannot bind the socket: cannot make a folder beside it: {error}"))
    };
    for attempt in 0..FOLDER_NAME_ATTEMPTS {
        let folder = parent.join(format!(".{:06x}", seed.wrapping_add(attempt) & NAME_BITS));
        match std::fs::DirBuilder::new().mode(0o700).create(&folder) {
            Ok(()) => return Ok(folder),
            // Taken: the next attempt tries another name.
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(cannot_make(error)),
        }
    }
    Err(cannot_make(std::io::Error::from(std::io::ErrorKind::AlreadyExists)))
}

#[cfg(unix)]
fn bind_inside_then_link(inside: &Path, target: &Path) -> Result<std::os::unix::net::UnixListener, Failure> {
    use std::os::unix::fs::PermissionsExt as _;
    if std::os::unix::net::SocketAddr::from_pathname(inside).is_err() {
        return Err(Failure(
            EXIT_USAGE,
            format!(
                "refused --socket: the socket is bound in a folder beside its path before it is linked there, and \
                 that path would be {} bytes long, more than this system takes ({SOCKET_PATH_MAX}); give a path a \
                 few bytes shorter",
                inside.as_os_str().len()
            ),
        ));
    }
    let listener = std::os::unix::net::UnixListener::bind(inside)
        .map_err(|error| Failure(EXIT_LISTEN, format!("cannot bind the socket: {error}")))?;
    std::fs::set_permissions(inside, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| Failure(EXIT_LISTEN, format!("cannot restrict the socket to its owner: {error}")))?;
    std::fs::hard_link(inside, target)
        .map_err(|error| Failure(EXIT_LISTEN, format!("cannot bind the socket: {error}")))?;
    Ok(listener)
}

/// The size of a cookie's secret, in random bytes.
const COOKIE_SECRET_BYTES: usize = 32;

/// Writes a new cookie (or, without /dev/urandom, reads the one the file holds) and returns the
/// credential `__cookie__:<hex>`.
fn cookie(path: &str) -> Result<String, Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut random = [0u8; COOKIE_SECRET_BYTES];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|error| Failure(EXIT_COOKIE, format!("cannot read /dev/urandom: {error}")))?;
        let credential = format!("__cookie__:{}", random.to_lower_hex_string());
        // Whatever is at the path (an earlier cookie, a link) is replaced, never written through.
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(Failure(EXIT_COOKIE, format!("cannot replace the cookie file: {error}"))),
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| Failure(EXIT_COOKIE, format!("cannot write the cookie file: {error}")))?;
        writeln!(file, "{credential}")
            .map_err(|error| Failure(EXIT_COOKIE, format!("cannot write the cookie file: {error}")))?;
        Ok(credential)
    }
    #[cfg(not(unix))]
    {
        let text = std::fs::read_to_string(path)
            .map_err(|error| Failure(EXIT_COOKIE, format!("cannot read the cookie file: {error}")))?;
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
            EXIT_COOKIE,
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
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let time_left = self.until.saturating_duration_since(Instant::now());
        if time_left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.bound(Some(time_left), Some(READ_TIMEOUT))?;
        self.stream.read(buffer)
    }
}

const NO_CONTENT: Status = (204, "No Content");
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

/// Whether `text` is one or more ASCII digits, as a port or a `Content-Length` is written.
fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether the `Host` of a request over TCP names this machine: one of [`LOOPBACK_HOSTS`] (the
/// name `localhost` in any case), with or without a port of digits.
fn is_loopback_host(host: &str) -> bool {
    let Some((name, port)) = host_and_port(host) else { return false };
    let is_port_digits = port.is_none_or(is_digits);
    let names_this_machine = LOOPBACK_HOSTS.iter().any(|loopback| name.eq_ignore_ascii_case(loopback));
    is_port_digits && names_this_machine
}

/// Why a request that gives the cookie is refused for what a browser adds to it, or `None`: an
/// `Origin` (only a page sends one, and no page is a client of this API) or, over TCP, a `Host`
/// that is no loopback name. A request without `Host` is taken (HTTP/1.0); a browser always sends one.
fn browser_refusal(headers: &BTreeMap<String, String>, transport: Transport) -> Option<Status> {
    if headers.contains_key("origin") {
        return Some(FORBIDDEN);
    }
    let is_host_foreign = headers.get("host").is_some_and(|host| !is_loopback_host(host));
    if transport == Transport::Loopback && is_host_foreign {
        return Some(FORBIDDEN);
    }
    None
}

/// Refuses a request with `status` once its body is read and dropped, when it is at most
/// [`MAX_REFUSED_BODY_BYTES`] bytes, so that the client reads the refusal rather than a reset
/// connection; a larger body is not read at all.
fn refused_after_its_body(reader: &mut impl BufRead, length: usize, status: Status) -> Status {
    if length <= MAX_REFUSED_BODY_BYTES {
        let most_read = u64::try_from(length).unwrap_or(u64::MAX);
        // The body is dropped unread whatever happens: a client that stops sending gets the refusal.
        let dropped = std::io::copy(&mut (&mut *reader).take(most_read), &mut std::io::sink());
        drop(dropped);
    }
    status
}

/// The headers the server reads, which a request may give once only: a second one, with the same
/// value or another, is refused (RFC 9110 section 8.6 for `Content-Length`, RFC 9112 section 3.2 for
/// `Host`), so that no header is read in one sense by the server and in another by a proxy.
const HEADERS_READ_ONCE: [&str; 4] = ["content-length", "authorization", "host", "origin"];

/// The head of a request, up to its blank line: at most [`MAX_HEADER_BYTES`] of UTF-8.
fn read_head(reader: &mut impl BufRead) -> Result<String, Status> {
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let most_read = u64::try_from(MAX_HEADER_BYTES).unwrap_or(u64::MAX);
        let read = (&mut *reader).take(most_read).read_until(b'\n', &mut line).map_err(|_| BAD_REQUEST)?;
        if read == 0 {
            return Err(BAD_REQUEST);
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEADER_BYTES {
            return Err(HEADERS_TOO_LARGE);
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    String::from_utf8(head).map_err(|_| BAD_REQUEST)
}

/// The headers of a request's head (after its request line), their names in lower case; a header the
/// server reads given twice is refused ([`HEADERS_READ_ONCE`]).
fn parse_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Result<BTreeMap<String, String>, Status> {
    let mut headers = BTreeMap::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        let name = name.trim().to_ascii_lowercase();
        let is_read_once = HEADERS_READ_ONCE.contains(&name.as_str());
        let previous = headers.insert(name, value.trim().to_string());
        if is_read_once && previous.is_some() {
            return Err(BAD_REQUEST);
        }
    }
    Ok(headers)
}

/// The length a request declares: digits only (`+5` is no length), at most [`MAX_BODY_BYTES`].
fn content_length(headers: &BTreeMap<String, String>) -> Result<usize, Status> {
    let declared = headers.get("content-length").ok_or(LENGTH_REQUIRED)?;
    if !is_digits(declared) {
        return Err(BAD_REQUEST);
    }
    // Digits that do not fit this machine's `usize` are above any body it takes.
    let length = declared.parse::<usize>().map_err(|_| PAYLOAD_TOO_LARGE)?;
    if length > MAX_BODY_BYTES {
        return Err(PAYLOAD_TOO_LARGE);
    }
    Ok(length)
}

/// The body of a request, `length` bytes as declared, read as they arrive: the memory it is given
/// grows with what arrived, at most [`BODY_READ_SLICE_BYTES`] ahead of it and never past `length`,
/// so that a client that declares a large body and sends a few bytes holds a few bytes of memory.
/// A body that ends before `length` is refused (400).
fn read_body(reader: &mut impl Read, length: usize) -> Result<Vec<u8>, Status> {
    let mut body = Vec::new();
    while body.len() < length {
        let received = body.len();
        let slice = (length - received).min(BODY_READ_SLICE_BYTES);
        body.resize(received + slice, 0);
        match reader.read(&mut body[received..]) {
            Ok(0) => return Err(BAD_REQUEST),
            Ok(read) => body.truncate(received + read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => body.truncate(received),
            Err(_) => return Err(BAD_REQUEST),
        }
    }
    Ok(body)
}

/// One HTTP request's body, once its headers are read, give the cookie and are not a browser's
/// ([`browser_refusal`]); or the status to answer. A body is read only for a client that gives the
/// cookie.
fn read_request(reader: &mut impl BufRead, credential: &str, transport: Transport) -> Result<Vec<u8>, Status> {
    let head = read_head(reader)?;
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    if method != "POST" {
        return Err(METHOD_NOT_ALLOWED);
    }
    if target != "/" {
        return Err(NOT_FOUND);
    }
    let headers = parse_headers(lines)?;
    let length = content_length(&headers)?;
    if !authorized(headers.get("authorization").map(String::as_str), credential) {
        return Err(refused_after_its_body(reader, length, UNAUTHORIZED));
    }
    if let Some(status) = browser_refusal(&headers, transport) {
        return Err(refused_after_its_body(reader, length, status));
    }
    read_body(reader, length)
}

/// Answers a request with `status` and, but for `204 No Content`, a JSON body. A client that left
/// before its answer cannot be told anything more: an answer that cannot be written ends the
/// connection, and the server goes on with the others.
fn respond(stream: &mut dyn Write, status: Status, body: Option<&[u8]>) {
    let (code, reason) = status;
    let head = match body {
        Some(json) => format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            json.len()
        ),
        None => format!("HTTP/1.1 {code} {reason}\r\nConnection: close\r\n\r\n"),
    };
    let written = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body.unwrap_or_default()))
        .and_then(|()| stream.flush());
    drop(written);
}

/// What every connection's thread shares: the credential, the log and the policy, the lock that
/// makes the calls one at a time, and the places of the connections being read.
struct Shared {
    credential: String,
    log: Option<String>,
    policy_text: Option<String>,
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
        Err(status) => return respond(stream, status, Some(b"")),
    };
    let setup = Setup { log: shared.log.as_deref().map(Path::new), policy_text: shared.policy_text.as_deref() };
    let answer = {
        let _one_at_a_time = shared.calls.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        handle(&body, |method, params| bmk_api::local::call_with(method, params, &setup, bmk_custody::unix_time_now))
    };
    match answer {
        Some(answer) => respond(stream, (200, "OK"), Some(answer.to_string().as_bytes())),
        None => respond(stream, NO_CONTENT, None),
    }
}

/// Hands a connection to a thread of its own, unless [`MAX_CONNECTIONS`] are already being read: then it
/// is closed at once. The thread holds its place until it ends, by returning or by a panic (the place
/// is given back when it is dropped).
fn dispatch<S: Connection + Send + 'static>(mut stream: S, shared: &Arc<Shared>) {
    let Some(slot) = shared.slots.take() else { return };
    let mine = Arc::clone(shared);
    let spawned = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        serve(&mut stream, &mine);
    });
    // A thread that could not be made drops what it was given: the connection is closed unanswered
    // and its place given back, as when `MAX_CONNECTIONS` are taken.
    drop(spawned);
}

/// Prints the address the server listens on, for the caller that started it. A caller that closed
/// the standard output did not ask for it: the server serves all the same.
fn announce(listening_on: &str) {
    let mut standard_output = std::io::stdout().lock();
    let written = writeln!(standard_output, "listening on {listening_on}").and_then(|()| standard_output.flush());
    drop(written);
}

/// What the server is started with, read from its options before it binds.
struct Start {
    cookie_path: String,
    log: Option<String>,
    policy_text: Option<String>,
}

impl Start {
    /// The shared state of the connections, once the cookie is written.
    fn shared(&self, credential: String) -> Arc<Shared> {
        Arc::new(Shared {
            credential,
            log: self.log.clone(),
            policy_text: self.policy_text.clone(),
            calls: Mutex::new(()),
            slots: bmk_api::Slots::new(MAX_CONNECTIONS),
        })
    }
}

fn run(argv: &[String]) -> Result<(), Failure> {
    let asks_help = argv.iter().any(|argument| argument == "--help" || argument == "-h");
    if asks_help {
        let mut standard_output = std::io::stdout().lock();
        return write!(standard_output, "{HELP}")
            .map_err(|error| Failure(EXIT_USAGE, format!("cannot write the help: {error}")));
    }
    let options = parse_options(argv)?;
    let cookie_path =
        options.get("cookie-file").ok_or_else(|| Failure(EXIT_USAGE, "--cookie-file is required".into()))?;
    let log = options.get("log");
    if let Some(path) = log {
        // The log is read at every call that needs it: a path that cannot be read is refused now.
        bmk_api::local::read_log(Path::new(path))
            .map_err(|problem| Failure(EXIT_LISTEN, format!("{problem} (the path of --log, not repeated here)")))?;
    }
    let policy_text = match options.get("policy") {
        Some(path) => Some(read_policy(path)?),
        None => None,
    };
    let start = Start { cookie_path: cookie_path.clone(), log: log.cloned(), policy_text };
    match (options.get("listen"), options.get("socket")) {
        (Some(address), None) => serve_on_address(address, &start),
        (None, Some(path)) => serve_on_socket(path, &start),
        _ => Err(Failure(EXIT_USAGE, "give --listen 127.0.0.1:PORT or --socket PATH (one of them)".into())),
    }
}

fn serve_on_address(address: &str, start: &Start) -> Result<(), Failure> {
    let socket_address: SocketAddr = address
        .parse()
        .map_err(|_| Failure(EXIT_USAGE, "--listen takes an IP address and a port, such as 127.0.0.1:8339".into()))?;
    if !socket_address.ip().is_loopback() {
        return Err(Failure(
            EXIT_USAGE,
            "--listen takes a loopback address only (127.0.0.1 or ::1): the API serves this machine".into(),
        ));
    }
    // Bound before the cookie is written: a second server on the address of a running one
    // stops here, and leaves the running one's cookie to its clients.
    let listener = TcpListener::bind(socket_address)
        .map_err(|error| Failure(EXIT_LISTEN, format!("cannot listen on {socket_address}: {error}")))?;
    let bound = listener.local_addr().map_err(|error| Failure(EXIT_LISTEN, error.to_string()))?;
    let shared = start.shared(cookie(&start.cookie_path)?);
    announce(&bound.to_string());
    for incoming in listener.incoming() {
        // A connection that failed before it was accepted has no one to answer.
        let Ok(stream) = incoming else { continue };
        let is_from_this_machine = stream.peer_addr().is_ok_and(|peer| peer.ip().is_loopback());
        if !is_from_this_machine {
            continue;
        }
        dispatch(stream, &shared);
    }
    Ok(())
}

#[cfg(unix)]
fn serve_on_socket(path: &str, start: &Start) -> Result<(), Failure> {
    socket_path_fits(path)?;
    // Bound before the cookie is written, as on an address: a second server on the socket of a
    // running one stops here.
    let listener = bind_owner_only(path)?;
    let credential = match cookie(&start.cookie_path) {
        Ok(credential) => credential,
        Err(failure) => {
            // No socket is left behind that would stop the next start; its removal can only fail if
            // it is gone already.
            let removed = std::fs::remove_file(path);
            drop(removed);
            return Err(failure);
        }
    };
    let shared = start.shared(credential);
    announce(path);
    for incoming in listener.incoming() {
        // A connection that failed before it was accepted has no one to answer.
        let Ok(stream) = incoming else { continue };
        dispatch(stream, &shared);
    }
    Ok(())
}

#[cfg(not(unix))]
fn serve_on_socket(_path: &str, _start: &Start) -> Result<(), Failure> {
    Err(Failure(EXIT_USAGE, "--socket is for Unix systems; use --listen 127.0.0.1:PORT".into()))
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, message)) => {
            // The exit code says the refusal whether or not its words can be written.
            let written = writeln!(std::io::stderr(), "error: {message}");
            drop(written);
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io::{BufReader, Read};

    use super::{
        content_length, credential_of_cookie_text, is_loopback_host, parse_headers, read_body, BAD_REQUEST,
        BODY_READ_SLICE_BYTES, LENGTH_REQUIRED, MIN_SECRET_CHARS, PAYLOAD_TOO_LARGE,
    };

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

    // BMK-CUST-12: a body is given memory as it arrives.

    /// A reader that gives `data` in pieces of at most `piece` bytes, then the end, and notes the
    /// largest buffer it was offered; it is interrupted once first when `interrupt_first`.
    struct Recording<'a> {
        data: &'a [u8],
        piece: usize,
        largest_offer: &'a Cell<usize>,
        interrupt_first: Cell<bool>,
    }

    impl Read for Recording<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.largest_offer.set(self.largest_offer.get().max(buffer.len()));
            if self.interrupt_first.replace(false) {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            let given = self.data.len().min(buffer.len()).min(self.piece);
            buffer[..given].copy_from_slice(&self.data[..given]);
            self.data = &self.data[given..];
            Ok(given)
        }
    }

    fn recording<'a>(data: &'a [u8], largest_offer: &'a Cell<usize>) -> Recording<'a> {
        Recording { data, piece: 64 << 10, largest_offer, interrupt_first: Cell::new(false) }
    }

    /// The buffer of the server's reader, as `BufReader` makes it.
    const SERVER_BUFFER_BYTES: usize = 8 << 10;

    #[test]
    fn breaking_a_body_is_never_offered_a_buffer_larger_than_what_arrived() {
        let largest_offer = Cell::new(0);
        let declared = 200 << 20;
        let mut reader = BufReader::with_capacity(SERVER_BUFFER_BYTES, recording(b"0123456789", &largest_offer));
        assert_eq!(read_body(&mut reader, declared), Err(BAD_REQUEST));
        assert!(largest_offer.get() <= BODY_READ_SLICE_BYTES, "{} bytes offered", largest_offer.get());
    }

    #[test]
    fn passing_a_whole_body_of_one_mib_is_read_as_sent() {
        let body: Vec<u8> = (0..1u32 << 20).map(|index| index.to_le_bytes()[0]).collect();
        let largest_offer = Cell::new(0);
        let mut reader = BufReader::with_capacity(SERVER_BUFFER_BYTES, recording(&body, &largest_offer));
        assert_eq!(read_body(&mut reader, body.len()).as_deref(), Ok(&body[..]));
    }

    #[test]
    fn neutral_a_body_of_no_byte_reads_nothing() {
        let largest_offer = Cell::new(0);
        let mut reader = recording(b"unread", &largest_offer);
        assert_eq!(read_body(&mut reader, 0), Ok(Vec::new()));
        assert_eq!(largest_offer.get(), 0, "the reader was not read");
    }

    #[test]
    fn inverse_a_client_that_sends_more_than_it_declares_gives_only_what_it_declared() {
        let largest_offer = Cell::new(0);
        let mut reader = recording(b"declared|more", &largest_offer);
        assert_eq!(read_body(&mut reader, 8).as_deref(), Ok(&b"declared"[..]));
        let mut left = Vec::new();
        reader.read_to_end(&mut left).expect("the rest");
        assert_eq!(left, b"|more");
    }

    #[test]
    fn derived_an_interrupted_read_is_read_again() {
        let largest_offer = Cell::new(0);
        let mut reader = recording(b"body", &largest_offer);
        reader.interrupt_first.set(true);
        assert_eq!(read_body(&mut reader, 4).as_deref(), Ok(&b"body"[..]));
    }

    // BMK-CUST-19: the headers the server reads are given once, a length in digits.

    fn headers_of(lines: &[&str]) -> Result<std::collections::BTreeMap<String, String>, (u16, &'static str)> {
        parse_headers(lines.iter().copied())
    }

    #[test]
    fn breaking_two_content_lengths_or_a_signed_one_are_refused() {
        assert_eq!(headers_of(&["Content-Length: 5", "Content-Length: 5"]), Err(BAD_REQUEST));
        assert_eq!(headers_of(&["Content-Length: 5", "content-length: 7"]), Err(BAD_REQUEST));
        for signed in ["+5", "-5", "5 5", "0x5", ""] {
            let headers = headers_of(&[&format!("Content-Length: {signed}")]).expect("one header");
            assert_eq!(content_length(&headers), Err(BAD_REQUEST), "{signed:?}");
        }
    }

    #[test]
    fn passing_one_length_of_digits_is_read() {
        let headers = headers_of(&["Host: 127.0.0.1", "Content-Length:  42 "]).expect("headers");
        assert_eq!(content_length(&headers), Ok(42));
    }

    #[test]
    fn neutral_a_header_the_server_does_not_read_may_come_twice() {
        let headers = headers_of(&["Accept: a", "Accept: b", "Content-Length: 1"]).expect("headers");
        assert_eq!(content_length(&headers), Ok(1));
    }

    #[test]
    fn inverse_a_host_an_authorization_or_an_origin_given_twice_is_refused_too() {
        for name in ["Host", "Authorization", "Origin"] {
            assert_eq!(headers_of(&[&format!("{name}: a"), &format!("{name}: a")]), Err(BAD_REQUEST), "{name}");
        }
    }

    #[test]
    fn derived_a_missing_length_is_required_and_a_length_past_any_body_is_too_large() {
        assert_eq!(content_length(&headers_of(&["Host: x"]).expect("headers")), Err(LENGTH_REQUIRED));
        let huge = headers_of(&["Content-Length: 99999999999999999999999999"]).expect("headers");
        assert_eq!(content_length(&huge), Err(PAYLOAD_TOO_LARGE));
        let above = headers_of(&[&format!("Content-Length: {}", (300 << 20) + 1)]).expect("headers");
        assert_eq!(content_length(&above), Err(PAYLOAD_TOO_LARGE));
    }

    // BMK-CUST-13: the socket is its owner's alone from the moment its path exists.

    #[cfg(unix)]
    mod socket {
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        use super::super::{bind_owner_only, EXIT_LISTEN, EXIT_USAGE, SOCKET_PATH_MAX};

        /// A new folder under /tmp, whose paths stay short enough for a socket.
        fn short_folder(tag: &str) -> PathBuf {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let folder = PathBuf::from(format!(
                "/tmp/bmk-unit-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir(&folder).expect("folder");
            folder
        }

        fn mode(path: &std::path::Path) -> Option<u32> {
            std::fs::symlink_metadata(path).ok().map(|metadata| metadata.permissions().mode() & 0o777)
        }

        /// How many sockets the observer watches being made.
        const CREATIONS: usize = 500;

        #[test]
        fn breaking_no_one_sees_the_socket_with_another_mode_than_0600() {
            let folder = short_folder("mode");
            let path = folder.join("api.sock");
            let done = Arc::new(AtomicBool::new(false));
            let observer = {
                let (path, done) = (path.clone(), Arc::clone(&done));
                std::thread::spawn(move || {
                    let mut modes_seen = Vec::new();
                    while !done.load(Ordering::SeqCst) {
                        if let Some(seen) = mode(&path) {
                            if seen != 0o600 {
                                modes_seen.push(seen);
                            }
                        }
                    }
                    modes_seen
                })
            };
            for _ in 0..CREATIONS {
                let listener =
                    bind_owner_only(&path.display().to_string()).unwrap_or_else(|failure| panic!("{}", failure.1));
                drop(listener);
                std::fs::remove_file(&path).expect("remove the socket");
            }
            done.store(true, Ordering::SeqCst);
            let modes_seen = observer.join().expect("observer");
            assert!(modes_seen.is_empty(), "modes seen: {modes_seen:?}");
            std::fs::remove_dir_all(&folder).expect("clean");
        }

        /// The server's sources never connect (crates/bmk-cli/tests/no_network.rs): that the socket
        /// answers at its path is tested from outside, in tests/api.rs.
        #[test]
        fn passing_the_socket_is_bound_at_its_path_for_its_owner_only() {
            let folder = short_folder("answer");
            let path = folder.join("api.sock");
            let listener =
                bind_owner_only(&path.display().to_string()).unwrap_or_else(|failure| panic!("{}", failure.1));
            let file_at_path = std::fs::symlink_metadata(&path).expect("a file at the path");
            assert!(std::os::unix::fs::FileTypeExt::is_socket(&file_at_path.file_type()), "{file_at_path:?}");
            assert_eq!(mode(&path), Some(0o600));
            drop(listener);
            std::fs::remove_dir_all(&folder).expect("clean");
        }

        #[test]
        fn neutral_no_folder_is_left_beside_the_socket() {
            let folder = short_folder("left");
            let path = folder.join("api.sock");
            let listener =
                bind_owner_only(&path.display().to_string()).unwrap_or_else(|failure| panic!("{}", failure.1));
            let entries: Vec<_> =
                std::fs::read_dir(&folder).expect("list").map(|entry| entry.expect("entry").file_name()).collect();
            assert_eq!(entries, ["api.sock"]);
            drop(listener);
            std::fs::remove_dir_all(&folder).expect("clean");
        }

        #[test]
        fn inverse_a_path_already_taken_is_refused_and_left_as_it_was() {
            let folder = short_folder("taken");
            let path = folder.join("api.sock");
            std::fs::write(&path, "NOT A SOCKET").expect("a file");
            let Err(failure) = bind_owner_only(&path.display().to_string()) else { panic!("a taken path was bound") };
            assert_eq!(failure.0, EXIT_LISTEN, "{}", failure.1);
            assert_eq!(std::fs::read_to_string(&path).expect("file"), "NOT A SOCKET");
            let entries = std::fs::read_dir(&folder).expect("list").count();
            assert_eq!(entries, 1, "no folder left beside it");
            std::fs::remove_dir_all(&folder).expect("clean");
        }

        #[test]
        fn derived_a_path_whose_folder_beside_it_would_be_too_long_is_refused_plainly() {
            let folder = short_folder("long");
            // A folder whose path leaves room for a two-byte name only: the socket fits at its path,
            // not in a folder beside it.
            let room = SOCKET_PATH_MAX - folder.as_os_str().len() - 1;
            let deep = folder.join("d".repeat(room - 3));
            std::fs::create_dir(&deep).expect("deep folder");
            let path = deep.join("s");
            assert!(path.as_os_str().len() <= SOCKET_PATH_MAX);
            let Err(failure) = bind_owner_only(&path.display().to_string()) else { panic!("bound") };
            assert_eq!(failure.0, EXIT_USAGE, "{}", failure.1);
            assert!(failure.1.contains("give a path a few bytes shorter"), "{}", failure.1);
            assert_eq!(std::fs::read_dir(&deep).expect("list").count(), 0, "nothing left");
            std::fs::remove_dir_all(&folder).expect("clean");
        }
    }
}

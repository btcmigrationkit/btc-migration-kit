//! How long a reading waits for a server, what it tries again, and what it says meanwhile.
//!
//! A request that timed out or failed in passing (no whole answer in time, a connection cut or
//! refused by a server that had been answering, a gateway's error) is tried again
//! [`MAX_FAILURE_RETRIES`] times, the waits doubling from the caller's retry delay up to
//! [`MAX_BACKOFF`]; an answer the kit refuses is never asked again. This is apart from the refusals
//! for load (HTTP 429 and 503), which keep their own count and rules ([`crate::esplora`]).
//!
//! A long reading says where it is, on the error output, every [`PROGRESS_EVERY`] ([`Progress`]):
//! what was answered, and what is left of the step under way. A reading from a server by script
//! stops after [`TIME_LIMIT`] unless the caller sets another limit.

use std::io::{self, Read};
use std::net::TcpStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Times a request that timed out or failed in passing is tried again.
pub const MAX_FAILURE_RETRIES: u32 = 4;
/// The longest wait before such a request is tried again.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// The longest a reading from a server by script (Esplora, Electrum) lasts, unless set otherwise.
pub const TIME_LIMIT: Duration = Duration::from_secs(4 * 3600);
/// The longest wait for a connection to a server of this machine's own choosing (Electrum, Bitcoin
/// Core's REST and RPC interfaces).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest a request may take to be written to a server.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// How often a long reading says where it is.
pub const PROGRESS_EVERY: Duration = Duration::from_secs(15);
/// The most times a wait is doubled: past it the wait is [`MAX_BACKOFF`] anyway, and the shift stays
/// far from overflowing.
const MAX_DOUBLINGS: u32 = 16;
/// The shortest spacing of progress lines, so that a zero given by a caller cannot make them spin.
const SHORTEST_PROGRESS_EVERY: Duration = Duration::from_millis(1);
/// What the lines of a progress outside a reading are led by: the program's name.
const PROGRAM_NAME: &str = "bmk-facts";
/// Default longest silence of an Electrum server before a call fails.
const DEFAULT_IDLE: Duration = Duration::from_secs(60);
/// Default longest whole Electrum reply.
const DEFAULT_REPLY: Duration = Duration::from_secs(600);
/// Default first wait before a call that failed in passing is sent again.
const DEFAULT_RETRY_DELAY: Duration = Duration::from_secs(1);
const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3600;

/// The wait before the try after the `failures`th one (from 1): `first`, doubled each time, at most
/// [`MAX_BACKOFF`].
#[must_use]
pub fn backoff(first: Duration, failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(MAX_DOUBLINGS);
    let factor: u32 = 1 << doublings;
    first.saturating_mul(factor).min(MAX_BACKOFF)
}

/// The error of a request that failed in passing on every one of its `tries`: its own words, then
/// what to do. The words come after, so that what the error starts with stays.
pub(crate) fn gave_up(message: &str, tries: u32) -> String {
    format!("{message}: tried {tries} times; run again, or read from another server")
}

/// A span of time in words: "200 ms", "45 s", "2 min 5 s", "1 h 3 min".
#[must_use]
pub fn span(duration: Duration) -> String {
    let total_seconds = duration.as_secs();
    let hours = total_seconds / SECONDS_PER_HOUR;
    let minutes = total_seconds % SECONDS_PER_HOUR / SECONDS_PER_MINUTE;
    let seconds = total_seconds % SECONDS_PER_MINUTE;
    match (hours, minutes, seconds) {
        (0, 0, 0) => format!("{} ms", duration.as_millis()),
        (0, 0, _) => format!("{seconds} s"),
        (0, _, 0) => format!("{minutes} min"),
        (0, _, _) => format!("{minutes} min {seconds} s"),
        (_, 0, _) => format!("{hours} h"),
        (_, _, _) => format!("{hours} h {minutes} min"),
    }
}

/// How long a reading waits for an Electrum server.
#[derive(Clone)]
pub struct Waits {
    /// Longest silence of the server before a call fails (60 s).
    pub idle: Duration,
    /// Longest a whole reply may take, however steadily its bytes come (10 min).
    pub reply: Duration,
    /// The first wait before a call that failed in passing is sent again (1 s).
    pub retry_delay: Duration,
    /// Longest the whole reading may last ([`TIME_LIMIT`]); `None`: no limit.
    pub time_limit: Option<Duration>,
    /// What the reading says meanwhile.
    pub progress: Progress,
}

impl Default for Waits {
    fn default() -> Self {
        Waits {
            idle: DEFAULT_IDLE,
            reply: DEFAULT_REPLY,
            retry_delay: DEFAULT_RETRY_DELAY,
            time_limit: Some(TIME_LIMIT),
            progress: Progress::default(),
        }
    }
}

type Say = Arc<dyn Fn(&str) + Send + Sync>;

/// Where a reading is.
#[derive(Default)]
struct State {
    /// The reading's name ("esplora"), empty outside a reading.
    who: &'static str,
    /// What is counted as answered ("request", "call"), empty when nothing is asked.
    unit: &'static str,
    answered: u64,
    retried: u64,
    /// The step under way, and how far it is when it has a count (`total` above 0).
    step: String,
    verb: &'static str,
    done: usize,
    total: usize,
}

/// What a long reading says: a line every `every` from its start, on the error output by default,
/// never on the output. A reading shorter than that says nothing. Clones share the same reading.
#[derive(Clone)]
pub struct Progress {
    every: Duration,
    say: Say,
    state: Arc<Mutex<State>>,
}

impl Default for Progress {
    fn default() -> Self {
        Progress::new(PROGRESS_EVERY, |line| eprintln!("{line}"))
    }
}

impl Progress {
    /// A progress that says its lines through `say`, one every `every`.
    #[must_use]
    pub fn new(every: Duration, say: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Progress { every: every.max(SHORTEST_PROGRESS_EVERY), say: Arc::new(say), state: Arc::default() }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A panic while the state was held leaves counts, still good to say.
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts a reading named `who`, counting answered `unit`s: until the value returned is dropped,
    /// a line says where it is every `every`, from a thread of its own, so that one long wait for a
    /// server is said too.
    #[must_use = "the progress lines stop when the heartbeat is dropped"]
    pub fn begin(&self, who: &'static str, unit: &'static str) -> Heartbeat {
        *self.state() = State { who, unit, ..State::default() };
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let progress = self.clone();
        let stop_seen_by_thread = stop.clone();
        let started = Instant::now();
        let thread = std::thread::Builder::new().spawn(move || {
            let (lock, wake) = &*stop_seen_by_thread;
            let mut is_over = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            loop {
                let (guard, _timeout) = wake
                    .wait_timeout_while(is_over, progress.every, |is_over| !*is_over)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                is_over = guard;
                if *is_over {
                    return;
                }
                (progress.say)(&format!(
                    "{who}: still reading after {}: {}",
                    span(started.elapsed()),
                    progress.where_it_is()
                ));
            }
        });
        // A system that gives no thread reads all the same, in silence.
        Heartbeat { stop, thread: thread.ok() }
    }

    /// The step under way: `total` things to do, each then counted by [`Progress::advance`] and said
    /// as `verb` ("read", "checked"); `total` 0 for a step without a count.
    pub fn step(&self, step: impl Into<String>, verb: &'static str, total: usize) {
        let mut state = self.state();
        state.step = step.into();
        state.verb = verb;
        state.done = 0;
        state.total = total;
    }

    /// `count` things of the step are done.
    pub fn advance(&self, count: usize) {
        let mut state = self.state();
        state.done = state.done.saturating_add(count);
    }

    /// `count` requests or calls were answered.
    pub fn answered(&self, count: u64) {
        self.state().answered += count;
    }

    /// The name that leads a line: the reading's, or the program's outside a reading.
    fn speaker(&self) -> &'static str {
        let who = self.state().who;
        if who.is_empty() {
            return PROGRAM_NAME;
        }
        who
    }

    /// Says at once that something failed and is tried again after `wait`, for the `failures`th time.
    pub fn retried(&self, what: &str, wait: Duration, failures: u32) {
        self.state().retried += 1;
        let who = self.speaker();
        (self.say)(&format!(
            "{who}: {what}; trying again in {}, try {} of {}",
            span(wait),
            failures + 1,
            MAX_FAILURE_RETRIES + 1
        ));
    }

    /// Says `what` at once, led by the reading's name.
    pub fn note(&self, what: &str) {
        let who = self.speaker();
        (self.say)(&format!("{who}: {what}"));
    }

    /// What was answered, and what is left of the step under way.
    #[must_use]
    pub fn where_it_is(&self) -> String {
        let state = self.state();
        let mut said = Vec::new();
        if !state.unit.is_empty() {
            let plural = if state.answered == 1 { "" } else { "s" };
            let mut answered = format!("{} {}{plural} answered", state.answered, state.unit);
            if state.retried > 0 {
                let retried = format!(", {} tried again after a failure", state.retried);
                answered.push_str(&retried);
            }
            said.push(answered);
        }
        if !state.step.is_empty() {
            let mut step = state.step.clone();
            if state.total > 0 {
                let left = state.total.saturating_sub(state.done);
                let count = format!(": {} of {} {}, {left} left", state.done, state.total, state.verb);
                step.push_str(&count);
            }
            said.push(step);
        }
        said.join("; ")
    }

    /// Refuses to go on once a reading started at `started` has lasted `limit`: its error says how far
    /// it got.
    pub(crate) fn within(&self, started: Option<Instant>, limit: Option<Duration>) -> Result<(), String> {
        match (started, limit) {
            (Some(started), Some(limit)) if started.elapsed() >= limit => Err(format!(
                "{TIME_LIMIT_PASSED} of {} ({}): nothing is written; run again, or read from another server",
                span(limit),
                self.where_it_is()
            )),
            _ => Ok(()),
        }
    }
}

/// What the error of a reading that lasted its whole time limit says first (a caller may lead it with
/// what it was doing).
pub const TIME_LIMIT_PASSED: &str = "the reading passed its time limit";

/// The thread of a reading's progress lines, stopped when this is dropped.
pub struct Heartbeat {
    stop: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        let (lock, wake) = &*self.stop;
        *lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        wake.notify_all();
        if let Some(thread) = self.thread.take() {
            // An error here is a panic of the progress thread, which only ever said lines: the
            // reading it watched is not changed by it, so the drop goes on.
            let _panicked = thread.join();
        }
    }
}

/// A connection whose answer has a deadline, each wait for bytes bounded too: a server that sends a
/// byte now and then cannot keep a request open for ever.
pub(crate) struct Bounded {
    stream: TcpStream,
    idle: Duration,
    whole: Duration,
    until: Instant,
}

impl Bounded {
    /// `whole`: longest one answer may take, from [`Bounded::restart`] or now; `idle`: longest wait for
    /// the next bytes.
    pub(crate) fn new(stream: TcpStream, idle: Duration, whole: Duration) -> Self {
        Bounded { stream, idle, whole, until: Instant::now() + whole }
    }

    /// The next answer starts now.
    pub(crate) fn restart(&mut self) {
        self.until = Instant::now() + self.whole;
    }

    /// Which wait ran out, `left` being what the answer still had: a socket's own words for a time out
    /// ("Resource temporarily unavailable") do not say it.
    fn timed_out(&self, left: Duration) -> io::Error {
        let what = if left <= self.idle {
            format!("no whole answer within {}", span(self.whole))
        } else {
            format!("nothing received for {}", span(self.idle))
        };
        io::Error::new(io::ErrorKind::TimedOut, format!("timed out: {what}"))
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(self.timed_out(left));
        }
        self.stream.set_read_timeout(Some(left.min(self.idle)))?;
        match self.stream.read(buf) {
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                Err(self.timed_out(left))
            }
            read => read,
        }
    }
}

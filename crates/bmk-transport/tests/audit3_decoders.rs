//! Audit 3 (decoders): what the transport's decoders keep of what they cannot use, and the real
//! forms the fuzzing run of the audit starts from.
//!
//!   PASSING   every form of a PSBT and of a finalized transaction the kit reads (binary, base64,
//!             hex, UR `psbt` / `crypto-psbt` / `bytes`, BBQr `P` / `T` in its three encodings)
//!             decodes back to its bytes; with `AUDIT3_SEED_DIR` set they are written as seeds
//!   BREAKING  UR frames none of whose fragments is known are kept without bound (RED); a BBQr
//!             code that inflates past its limit is refused
//!   NEUTRAL   a BBQr code that inflates to a PSBT above the transport's limit is refused by size
//!   INVERSE   the same unusable frames after the message is complete cost nothing more
//!   DERIVED   the time of a frame does not grow with the frames kept before it (RED, same cause)

use std::time::Instant;

use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bmk_transport::{
    bbqr_encode, read_answer, read_psbt, to_base64, ur_encode, Answer, BbqrDecoder, BbqrEncoding, Progress,
    TransportError, UrDecoder, UrType, MAX_PSBT_BYTES, UR_MAX_PARTS,
};

fn vectors() -> String {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    std::fs::read_to_string(path).expect("vectors")
}

/// Every text of the vectors that follows `"<member>": "`, in the order of the file.
fn members(member: &str) -> Vec<String> {
    let text = vectors();
    text.split(&format!("\"{member}\": \"")).skip(1).filter_map(|s| s.split('"').next().map(str::to_string)).collect()
}

fn psbts() -> Vec<Vec<u8>> {
    use bitcoin::base64::Engine as _;
    members("base64")
        .iter()
        .map(|t| bitcoin::base64::engine::general_purpose::STANDARD.decode(t).expect("base64"))
        .collect()
}

fn transactions() -> Vec<Vec<u8>> {
    members("hex").iter().filter_map(|h| Vec::from_hex(h).ok()).collect()
}

fn cbor_bytes(payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = match n {
        0..=23 => vec![0x40 | n as u8],
        24..=0xff => vec![0x58, n as u8],
        0x100..=0xffff => {
            let mut v = vec![0x59];
            v.extend_from_slice(&(n as u16).to_be_bytes());
            v
        }
        _ => {
            let mut v = vec![0x5a];
            v.extend_from_slice(&(n as u32).to_be_bytes());
            v
        }
    };
    out.extend_from_slice(payload);
    out
}

fn ur_bytes(payload: &[u8], fragment: Option<usize>) -> Vec<String> {
    let cbor = cbor_bytes(payload);
    match fragment {
        None => vec![ur::ur::encode(&cbor, &ur::Type::Bytes)],
        Some(len) => {
            let mut e = ur::Encoder::new(&cbor, len, "bytes").expect("encoder");
            (0..e.fragment_count() + 3).map(|_| e.next_part().expect("part")).collect()
        }
    }
}

fn bbqr_transaction(tx: &[u8], encoding: bbqr::encode::Encoding) -> Vec<String> {
    let options = bbqr::split::SplitOptions {
        encoding,
        max_version: bbqr::qr::Version::try_from(12).expect("version"),
        ..bbqr::split::SplitOptions::default()
    };
    bbqr::split::Split::try_from_data(tx, bbqr::file_type::FileType::Transaction, options).expect("split").parts
}

fn ur_answer(frames: &[String]) -> Answer {
    let mut d = UrDecoder::for_answers();
    for f in frames {
        d.receive(f).expect("frame");
    }
    d.answer().expect("answer").expect("complete")
}

fn bbqr_answer(parts: &[String]) -> Answer {
    let mut d = BbqrDecoder::for_answers();
    for p in parts {
        d.receive(p).expect("part");
    }
    d.answer().expect("complete").clone()
}

#[test]
fn passing_every_real_form_of_the_vectors_decodes_back_to_its_bytes_and_seeds_the_fuzzing() {
    let (psbts, transactions) = (psbts(), transactions());
    assert!(psbts.len() >= 8 && transactions.len() >= 6, "{} PSBTs, {} transactions", psbts.len(), transactions.len());
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    for (n, psbt) in psbts.iter().enumerate() {
        let hex = psbt.to_lower_hex_string();
        for (form, bytes) in [("bin", psbt.clone()), ("b64", to_base64(psbt).into_bytes()), ("hex", hex.into_bytes())] {
            assert_eq!(&read_psbt(&bytes).expect("psbt"), psbt);
            assert_eq!(read_answer(&bytes).expect("answer"), Answer::Psbt(psbt.clone()));
            seeds.push((format!("psbt-{n}-{form}"), bytes));
        }
        for ur_type in [UrType::Psbt, UrType::CryptoPsbt] {
            let frames = ur_encode(psbt, ur_type, 60, 4).expect("ur");
            // The mixed frames alone, then the pure ones: any order completes.
            let mut d = UrDecoder::new();
            for f in frames.iter().rev() {
                d.receive(f).expect("frame");
            }
            assert_eq!(d.message().expect("message").as_ref(), Some(psbt));
            seeds.push((format!("psbt-{n}-ur-{}", ur_type.as_str()), frames.join("\n").into_bytes()));
        }
        for (name, encoding) in [("z", BbqrEncoding::Zlib), ("2", BbqrEncoding::Base32), ("h", BbqrEncoding::Hex)] {
            let parts = bbqr_encode(psbt, encoding, 8).expect("bbqr");
            let mut d = BbqrDecoder::new();
            let mut last = Progress::InProgress { received: 0, expected: 0 };
            for p in parts.iter().rev() {
                last = d.receive(p).expect("part");
            }
            assert_eq!(last, Progress::Complete);
            assert_eq!(d.message(), Some(psbt.as_slice()));
            seeds.push((format!("psbt-{n}-bbqr-{name}"), parts.join("\n").into_bytes()));
        }
    }
    for (n, tx) in transactions.iter().enumerate() {
        let hex = tx.to_lower_hex_string();
        for (form, bytes) in [("bin", tx.clone()), ("hex", hex.into_bytes())] {
            assert_eq!(read_answer(&bytes).expect("answer"), Answer::Transaction(tx.clone()));
            seeds.push((format!("tx-{n}-{form}"), bytes));
        }
        for (form, frames) in [("one", ur_bytes(tx, None)), ("many", ur_bytes(tx, Some(50)))] {
            assert_eq!(ur_answer(&frames), Answer::Transaction(tx.clone()));
            seeds.push((format!("tx-{n}-ur-bytes-{form}"), frames.join("\n").into_bytes()));
        }
        for (name, encoding) in [
            ("z", bbqr::encode::Encoding::Zlib),
            ("2", bbqr::encode::Encoding::Base32),
            ("h", bbqr::encode::Encoding::Hex),
        ] {
            let parts = bbqr_transaction(tx, encoding);
            assert_eq!(bbqr_answer(&parts), Answer::Transaction(tx.clone()));
            seeds.push((format!("tx-{n}-bbqr-{name}"), parts.join("\n").into_bytes()));
        }
    }
    if let Ok(dir) = std::env::var("AUDIT3_SEED_DIR") {
        std::fs::create_dir_all(&dir).expect("seed directory");
        for (name, bytes) in &seeds {
            std::fs::write(std::path::Path::new(&dir).join(name), bytes).expect("seed");
        }
    }
}

/// The frame of the fountain part `sequence` of a message of `count` fragments of one byte, whose
/// checksum is `checksum` and whose data is `byte`: what a camera or a file gives the decoder.
fn frame(sequence: u32, count: u32, checksum: u32, byte: u8) -> String {
    fn uint(out: &mut Vec<u8>, n: u32) {
        match n {
            0..=23 => out.push(n as u8),
            24..=0xff => out.extend_from_slice(&[0x18, n as u8]),
            0x100..=0xffff => {
                out.push(0x19);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                out.push(0x1a);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }
    let mut cbor = vec![0x85];
    for n in [sequence, count, count, checksum] {
        uint(&mut cbor, n);
    }
    cbor.extend_from_slice(&[0x41, byte]);
    format!("ur:psbt/{sequence}-{count}/{}", ur::bytewords::encode(&cbor, ur::bytewords::Style::Minimal))
}

/// The resident memory of this process, in bytes, as the system reports it.
fn resident() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps reports the resident memory");
    String::from_utf8_lossy(&out.stdout).trim().parse::<u64>().expect("a number of KiB") * 1024
}

/// Whether this process is the one a test started to take `what` measure alone.
fn measuring(what: &str) -> bool {
    std::env::var("AUDIT3_MEASURE").as_deref() == Ok(what)
}

/// The numbers the test `test` prints (`name=value`) when it runs alone in a process of its own
/// with `AUDIT3_MEASURE=what`: the tests of one binary share their process, and its memory.
fn measured_alone(test: &str, what: &str) -> std::collections::BTreeMap<String, u64> {
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([test, "--exact", "--nocapture", "--test-threads", "1"])
        .env("AUDIT3_MEASURE", what)
        .output()
        .expect("the test binary runs again");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let at = text.find("audit3-measure ").unwrap_or_else(|| panic!("no measure: {text}"));
    let line = text[at..].lines().next().expect("the measure's line");
    line.split_whitespace()
        .filter_map(|w| w.split_once('='))
        .map(|(k, v)| (k.to_string(), v.parse().expect("a number")))
        .collect()
}

// RED: the UR decoder keeps every mixed frame it cannot reduce to one fragment, twice (the set of
// the indexes it combines in `seen`, and again as the key of `mixed`), with no bound on their
// number. A frame of about 60 characters that announces the 10,000 fragments the decoder accepts
// (UR_MAX_PARTS) combines about a thousand of them on average (ur 0.5.2, fountain.rs
// `choose_fragments`, degree drawn with weights 1/d), so each frame makes the decoder keep about
// 16 KB: two thousand frames, 120 KB of text, hold tens of megabytes, and an answer file of the
// 256 MiB `bmk finalize --answer` reads (bmk-cli main.rs MAX_FACTS_BYTES) holds what no machine
// has. The crate's documentation says "Every decoder is bounded before it allocates".
// Severity: MEDIUM (the tool that reads a signer's or a cosigner's answer is killed for its
// memory; no fund or secret at stake).
// Proposed fix, the smallest that holds: refuse a frame once the decoder holds more unreduced
// mixed frames than the message has fragments (a fountain code needs about `count` of them), and
// do not compute a frame's indexes once the message is complete.
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged (bmk-transport
// gains one error variant, its enum is already non-exhaustive or gains the attribute).
#[test]
fn breaking_frames_no_fragment_of_which_is_known_are_not_kept_without_bound() {
    if measuring("unusable") {
        let count = UR_MAX_PARTS as u32;
        let frames: Vec<String> = (0..2_000).map(|i| frame(count + 1 + i, count, 0x1234_5678, i as u8)).collect();
        let received: usize = frames.iter().map(String::len).sum();
        let mut d = UrDecoder::new();
        let before = resident();
        let accepted = frames.iter().take_while(|f| d.receive(f).is_ok()).count();
        let kept = resident().saturating_sub(before);
        println!("\naudit3-measure frames={} accepted={accepted} received={received} kept={kept}", frames.len());
        return;
    }
    let m = measured_alone("breaking_frames_no_fragment_of_which_is_known_are_not_kept_without_bound", "unusable");
    assert!(
        m["accepted"] < m["frames"] || m["kept"] <= 8 << 20,
        "{} frames, {} bytes of text in all, none refused: the decoder's memory grew by {} bytes ({} times what \
         it read)",
        m["frames"],
        m["received"],
        m["kept"],
        m["kept"] / m["received"],
    );
}

// RED: same cause as the test above, seen by the clock. Each pure fragment that arrives is looked
// for in every mixed frame kept (`Fountain::solve`: `self.mixed.keys().filter(|k| k.contains(&i))`),
// so the time of a frame grows with the number of frames kept before it: after 1,500 unusable
// frames, the first hundred pure fragments take many times what they take alone.
// Severity: LOW (time only; the memory is the MEDIUM above). Same fix. Vectors and API: unchanged.
#[test]
fn derived_the_time_of_a_frame_does_not_grow_with_the_frames_kept_before_it() {
    let count = UR_MAX_PARTS as u32;
    let pure = |d: &mut UrDecoder| {
        let start = Instant::now();
        for s in 1..=100 {
            d.receive(&frame(s, count, 0x1234_5678, 0)).expect("a pure fragment");
        }
        start.elapsed()
    };
    let mut alone = UrDecoder::new();
    let alone_time = pure(&mut alone);
    let mut loaded = UrDecoder::new();
    for i in 0..1_500 {
        loaded.receive(&frame(count + 1 + i, count, 0x1234_5678, i as u8)).expect("a mixed frame");
    }
    let loaded_time = pure(&mut loaded);
    assert!(
        loaded_time <= alone_time * 20 + std::time::Duration::from_millis(50),
        "100 pure fragments: {alone_time:?} alone, {loaded_time:?} after 1,500 frames the decoder could not use"
    );
}

#[test]
fn inverse_unusable_frames_after_the_message_is_complete_are_not_kept() {
    // A message of 24 fragments of one byte, complete: 3,000 more mixed frames change nothing the
    // decoder gives, and it holds no more than before (they return before anything is kept).
    let payload = cbor_bytes(&[0x5a; 23]);
    assert_eq!(payload.len(), 24);
    let checksum = crc32(&payload);
    let mut d = UrDecoder::for_answers();
    for (i, byte) in payload.iter().enumerate() {
        let f = frame(i as u32 + 1, 24, checksum, *byte).replace("ur:psbt/", "ur:bytes/");
        d.receive(&f).expect("a pure fragment");
    }
    let before = resident();
    for i in 0..3_000u32 {
        let f = frame(25 + i, 24, checksum, i as u8).replace("ur:psbt/", "ur:bytes/");
        assert_eq!(d.receive(&f).expect("a frame after the end"), Progress::Complete);
    }
    let kept = resident().saturating_sub(before);
    // What the 23 bytes are is refused by its cause: neither a PSBT nor a transaction.
    assert_eq!(d.answer(), Err(TransportError::NotAnAnswer));
    if measuring("after-the-end") {
        println!("\naudit3-measure kept={kept}");
        return;
    }
    let m = measured_alone("inverse_unusable_frames_after_the_message_is_complete_are_not_kept", "after-the-end");
    assert!(m["kept"] <= 2 << 20, "3,000 frames after the end: the decoder's memory grew by {} bytes", m["kept"]);
}

/// CRC-32 (ISO HDLC), the checksum of a fountain message, bit by bit.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Bits as DEFLATE packs them (RFC 1951, section 3.1.1): from the lowest bit of each byte.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    used: u8,
}

impl Bits {
    fn bit(&mut self, b: bool) {
        if self.used == 0 {
            self.bytes.push(0);
        }
        if b {
            *self.bytes.last_mut().expect("a byte") |= 1 << self.used;
        }
        self.used = (self.used + 1) % 8;
    }
    /// A Huffman code of `len` bits, its highest bit first.
    fn code(&mut self, code: u16, len: u8) {
        for i in (0..len).rev() {
            self.bit(code >> i & 1 == 1);
        }
    }
    /// A literal byte in the fixed code (RFC 1951, section 3.2.6).
    fn literal(&mut self, b: u8) {
        if b < 144 {
            self.code(0x30 + u16::from(b), 8);
        } else {
            self.code(0x190 + u16::from(b) - 144, 9);
        }
    }
}

/// A raw DEFLATE stream of one fixed block that inflates to `head`, one zero, then `matches` runs
/// of 258 zeros (length code 285, distance code 0: 13 bits each).
fn deflate_of_zeros(head: &[u8], matches: usize) -> Vec<u8> {
    let mut b = Bits::default();
    b.bit(true); // BFINAL
    b.bit(true); // BTYPE 01, lowest bit first
    b.bit(false);
    for h in head {
        b.literal(*h);
    }
    b.literal(0);
    for _ in 0..matches {
        b.code(0xc5, 8);
        b.code(0, 5);
    }
    b.code(0, 7); // end of block
    b.bytes
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for b in bytes {
        acc = acc << 8 | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[(acc >> bits & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[(acc << (5 - bits) & 31) as usize]));
    }
    out
}

#[test]
fn breaking_a_bbqr_code_of_a_few_kilobytes_that_inflates_past_sixteen_mebibytes_is_refused() {
    // 17 MiB of zeros in 112 KB of DEFLATE: one part, file type P, encoding Z.
    let matches = (17 << 20) / 258 + 1;
    let part = format!("B$ZP0100{}", base32(&deflate_of_zeros(b"psbt\xff", matches)));
    assert!(part.len() < 200_000, "{}", part.len());
    for mut d in [BbqrDecoder::new(), BbqrDecoder::for_answers()] {
        match d.receive(&part) {
            Err(TransportError::Bbqr(e)) => assert!(e.contains("16777216"), "{e}"),
            other => panic!("a code inflating to 17 MiB: {other:?}"),
        }
        assert_eq!(d.answer(), None);
    }
}

#[test]
fn neutral_a_bbqr_code_that_inflates_to_a_psbt_above_the_transport_s_limit_is_refused_by_its_size() {
    // Under the 16 MiB the BBQr library inflates, above the 4 MB of a PSBT: refused by the kit's own
    // limit, with the size found; just under it, the same code is read.
    let over = (MAX_PSBT_BYTES + 1_000) / 258 + 1;
    let part = format!("B$ZP0100{}", base32(&deflate_of_zeros(b"psbt\xff", over)));
    let len = 5 + 1 + over * 258;
    assert_eq!(BbqrDecoder::new().receive(&part), Err(TransportError::TooLarge { len, limit: MAX_PSBT_BYTES }));
    let under = (MAX_PSBT_BYTES - 1_000) / 258;
    let part = format!("B$ZP0100{}", base32(&deflate_of_zeros(b"psbt\xff", under)));
    let mut d = BbqrDecoder::new();
    assert_eq!(d.receive(&part), Ok(Progress::Complete));
    assert_eq!(d.message().map(<[u8]>::len), Some(5 + 1 + under * 258));
}

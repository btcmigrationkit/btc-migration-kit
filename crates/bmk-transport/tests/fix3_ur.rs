//! Correction of audit 3 (decoders), n° 6 and 7: what the UR decoder keeps of the mixed frames is
//! bounded (they weigh at most four times the message they announce, 4 MiB at least, each combining
//! at most 1,024 fragments not yet known), its time grows little with them, and a frame read once
//! the message is complete costs its header only. The audit's own tests are in
//! `audit3_decoders.rs`.
//!
//!   PASSING   a PSBT of the vectors read from its mixed frames only is read back, byte for byte
//!   BREAKING  frames that combine many unknown fragments are not kept, and frames past four times
//!             the message's weight are set aside: the decoder's memory stays bounded
//!   NEUTRAL   frames in any order, with repeats, give the same PSBT
//!   INVERSE   once the message is complete, a frame costs its header only
//!   DERIVED   the bounds never stop a real code: a message of 1,501 fragments, more than a frame may
//!             combine unknown, completes from its mixed frames only

use std::time::{Duration, Instant};

use bitcoin::hex::FromHex as _;
use bmk_transport::{ur_encode, Progress, UrDecoder, UrType, UR_MAX_PARTS};

/// The first PSBT of the vectors, in bytes: the first text that follows `"base64": "` there.
fn psbt() -> Vec<u8> {
    use bitcoin::base64::Engine as _;
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    let text = std::fs::read_to_string(p).expect("vectors");
    let first = text.split("\"base64\": \"").nth(1).and_then(|s| s.split('"').next()).expect("a PSBT");
    bitcoin::base64::engine::general_purpose::STANDARD.decode(first).expect("base64")
}

/// The frame of the fountain part `sequence` of a message of `count` fragments of `data`'s length,
/// whose checksum is `checksum`: what a camera or a file gives the decoder.
fn frame(sequence: u32, count: u32, checksum: u32, data: &[u8]) -> String {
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
    for n in [sequence, count, count * data.len() as u32, checksum] {
        uint(&mut cbor, n);
    }
    match data.len() {
        n @ 0..=23 => cbor.push(0x40 | n as u8),
        n @ 24..=0xff => cbor.extend_from_slice(&[0x58, n as u8]),
        n => {
            cbor.push(0x59);
            cbor.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    cbor.extend_from_slice(data);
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

/// The numbers the test `test` prints (`fix3-measure name=value`) when it runs alone in a process of
/// its own with `FIX3_MEASURE=what`: the tests of one binary share their process, and its memory.
fn measured_alone(test: &str, what: &str) -> std::collections::BTreeMap<String, u64> {
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([test, "--exact", "--nocapture", "--test-threads", "1"])
        .env("FIX3_MEASURE", what)
        .output()
        .expect("the test binary runs again");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let at = text.find("fix3-measure ").unwrap_or_else(|| panic!("no measure: {text}"));
    text[at..]
        .lines()
        .next()
        .expect("the measure's line")
        .split_whitespace()
        .filter_map(|w| w.split_once('='))
        .map(|(k, v)| (k.to_string(), v.parse().expect("a number")))
        .collect()
}

/// Reads `frames` until the message is complete: the frames it took, and the PSBT.
fn read(frames: &[String]) -> (usize, Vec<u8>) {
    let mut d = UrDecoder::new();
    for (n, f) in frames.iter().enumerate() {
        if d.receive(f).expect("a frame") == Progress::Complete {
            return (n + 1, d.message().expect("the message").expect("complete"));
        }
    }
    panic!("{} frames read, the message is not complete", frames.len());
}

#[test]
fn passing_a_psbt_of_the_vectors_read_from_its_mixed_frames_only_is_read_back() {
    let psbt = psbt();
    for fragment in [10, 30, 120] {
        let count = ur_encode(&psbt, UrType::CryptoPsbt, fragment, 0).expect("frames").len();
        let frames = ur_encode(&psbt, UrType::CryptoPsbt, fragment, 20 * count).expect("frames");
        let (_, back) = read(&frames[count..]);
        assert_eq!(back, psbt, "fragments of {fragment} bytes");
    }
}

/// The frames from the sequence number `count + 1` on, of `count` fragments of `size` bytes, whose
/// fragments (as the `ur` crate chooses them) `wanted` takes: a sender picks the frames it sends.
fn frames_where(count: u32, size: usize, wanted: impl Fn(&[usize]) -> bool) -> impl Iterator<Item = String> {
    let data = vec![0x5a; size];
    (count + 1..).map(move |s| frame(s, count, 0x1234_5678, &data)).filter(move |f| {
        let (_, payload) = ur::decode(f).expect("a frame");
        wanted(&minicbor::decode::<ur::fountain::Part>(&payload).expect("a fountain part").indexes())
    })
}

// What is measured is the resident memory of a process of its own, so the frames resolve nothing:
// the allocator keeps what it frees, and in a stream whose fragments resolve as they come (frames of
// every degree, as in `audit3_decoders.rs`) the resident memory creeps up with the frames while the
// decoder's own count stays at its bound. Read on 14/12/2026 with a probe never committed, 20,000
// such frames of 10,000 fragments: the decoder kept 4,194,081 bytes by its count, at most its 4 MiB,
// for 8.5 to 8.8 MB resident; 40,000 frames, 0 bytes kept (the message complete), 10.5 to 10.9 MB
// resident. Here nothing resolves, and the resident memory follows what the decoder keeps.
#[test]
fn breaking_frames_that_combine_many_unknown_fragments_or_weigh_past_the_bound_leave_memory_bounded() {
    if let Ok(what) = std::env::var("FIX3_MEASURE") {
        let mut d = UrDecoder::new();
        let before = resident();
        if what == "wide" {
            // Frames of 10,000 fragments, each combining more than the 1,024 unknown a frame kept may.
            for f in frames_where(UR_MAX_PARTS as u32, 1, |ix| ix.len() > 1_024).take(3_000) {
                d.receive(&f).expect("a frame is read");
            }
            println!("\nfix3-measure kept={}", resident().saturating_sub(before));
        } else {
            // Frames of 1,000 fragments of 2 KiB, each combining two or more, none fragment 0: none
            // resolves, and they weigh 2.4 KB each kept, past the bound (8.2 MB) by 4,000 of them.
            let mut frames = frames_where(1_000, 2_048, |ix| ix.len() >= 2 && !ix.contains(&0));
            for f in frames.by_ref().take(4_000) {
                d.receive(&f).expect("a frame is read");
            }
            let at_bound = resident().saturating_sub(before);
            for f in frames.take(4_000) {
                d.receive(&f).expect("a frame is read");
            }
            let after = resident().saturating_sub(before);
            println!("\nfix3-measure at_bound={at_bound} after={after}");
        }
        return;
    }
    let test = "breaking_frames_that_combine_many_unknown_fragments_or_weigh_past_the_bound_leave_memory_bounded";
    // None of the 3,000 is kept: what grows is the decoder's table of 10,000 fragments and the work of
    // a frame (2.2 MB measured). Kept, they would fill the 4 MiB the decoder allows; before
    // 0.1.3, each one kept two lists of its indexes, of 64 bits each.
    let wide = measured_alone(test, "wide");
    assert!(
        wide["kept"] <= 4 << 20,
        "3,000 frames each combining more than 1,024 unknown: {} bytes kept",
        wide["kept"]
    );
    // Kept up to four times the message (9.5 to 9.6 MB resident measured at the bound), then not one
    // more: 4,000 frames more added 0.15 MB or less, where at the 2.4 MB a thousand of them added below
    // the bound (measured) they would add about 9.7 MB without it.
    let low = measured_alone(test, "low");
    assert!(low["at_bound"] <= 16 << 20, "4,000 frames of 2 KiB: {} bytes kept", low["at_bound"]);
    assert!(
        low["after"].saturating_sub(low["at_bound"]) <= 1 << 20,
        "4,000 frames more past the bound: {} bytes kept, {} before them",
        low["after"],
        low["at_bound"]
    );
}

#[test]
fn neutral_frames_in_any_order_with_repeats_give_the_same_psbt() {
    let psbt = psbt();
    let frames = ur_encode(&psbt, UrType::Psbt, 30, 40).expect("frames");
    // A shuffle of the frames, each given twice, by a fixed generator.
    let mut order: Vec<String> = frames.iter().chain(frames.iter()).cloned().collect();
    let mut x: u64 = 0x5eed;
    for i in (1..order.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        order.swap(i, (x % (i as u64 + 1)) as usize);
    }
    let mut d = UrDecoder::new();
    for f in &order {
        d.receive(f).expect("a frame");
    }
    assert_eq!(d.message().expect("message"), Some(psbt));
}

#[test]
fn inverse_once_the_message_is_complete_a_frame_costs_its_header_only() {
    // A message of 10,000 fragments of one byte, complete; its checksum is read only at the end.
    let count = UR_MAX_PARTS as u32;
    let pure: Vec<String> = (1..=count).map(|s| frame(s, count, 7, &[s as u8])).collect();
    let after: Vec<String> = (0..count).map(|i| frame(count + 1 + i, count, 7, &[i as u8])).collect();
    let mut d = UrDecoder::new();
    let start = Instant::now();
    for f in &pure {
        d.receive(f).expect("a pure fragment");
    }
    let complete = start.elapsed();
    let start = Instant::now();
    for f in &after {
        assert_eq!(d.receive(f).expect("a frame after the end"), Progress::Complete);
    }
    let past = start.elapsed();
    assert!(
        past <= complete * 4 + Duration::from_millis(50),
        "10,000 frames after the end took {past:?}, the 10,000 that completed the message {complete:?}"
    );
}

#[test]
fn derived_a_message_of_more_fragments_than_a_frame_may_combine_unknown_completes_from_its_mixed_frames() {
    // A PSBT of 15,000 bytes (its magic and filler: the transport reads the magic and the size only)
    // in fragments of 10 bytes: 1,501 fragments, more than the 1,024 unknown ones a frame kept may
    // combine, read from mixed frames only.
    let mut big = Vec::from_hex("70736274ff").expect("magic");
    big.extend((0..14_995u32).map(|i| (i * 7 % 251) as u8));
    let count = ur_encode(&big, UrType::CryptoPsbt, 10, 0).expect("frames").len();
    assert!(count > 1_024, "{count} fragments");
    let frames = ur_encode(&big, UrType::CryptoPsbt, 10, 10 * count).expect("frames");
    let (_, back) = read(&frames[count..]);
    assert_eq!(back, big);
}

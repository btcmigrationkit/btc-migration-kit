//! Correction of audit 3 (decoders), n° 6 and 7: what the UR decoder keeps of the mixed frames is
//! bounded (they weigh at most four times the message they announce, 4 MiB at least, each combining
//! at most 1,024 fragments not yet known), its time grows little with them, and a frame read once
//! the message is complete costs its header only. The audit's own tests are in
//! `audit3_decoders.rs`.
//!
//!   PASSING   a PSBT of the vectors read from its mixed frames only is read back, byte for byte
//!   BREAKING  frames that combine many unknown fragments, and frames past four times the message's
//!             weight, are set aside: the decoder's memory stays bounded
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

#[test]
fn breaking_frames_that_combine_many_unknown_fragments_or_weigh_past_the_bound_leave_memory_bounded() {
    if let Ok(what) = std::env::var("FIX3_MEASURE") {
        // Frames that announce `count` fragments of `size` bytes, from the sequence number `count + 1`
        // on: none of their fragments is known, and the fountain code makes most of them combine
        // many (the 10,000 of the first measure) or few (the 1,000 of the second).
        let (count, size, frames) =
            if what == "many" { (UR_MAX_PARTS as u32, 1, 20_000) } else { (1_000, 2_048, 8_000) };
        let data = vec![0x5a; size];
        let mut d = UrDecoder::new();
        let before = resident();
        for i in 0..frames {
            d.receive(&frame(count + 1 + i, count, 0x1234_5678, &data)).expect("a frame is read");
        }
        let kept = resident().saturating_sub(before);
        println!("\nfix3-measure frames={frames} kept={kept}");
        return;
    }
    let test = "breaking_frames_that_combine_many_unknown_fragments_or_weigh_past_the_bound_leave_memory_bounded";
    // 20,000 frames of 10,000 fragments of one byte: about 600 MB kept before 0.1.3; at most 4 MiB
    // now (the message weighs 10,000 bytes), those combining more than 1,024 unknown set aside.
    let many = measured_alone(test, "many");
    assert!(many["kept"] <= 8 << 20, "{} frames combining many fragments: {} bytes kept", many["frames"], many["kept"]);
    // 8,000 frames of 1,000 fragments of 2 KiB, none combining more than 1,024: about 16 MB without
    // the bound on what they weigh; at most four times the message, 8.2 MB, with it.
    let low = measured_alone(test, "low");
    assert!(low["kept"] <= 12 << 20, "{} frames combining few fragments: {} bytes kept", low["frames"], low["kept"]);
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

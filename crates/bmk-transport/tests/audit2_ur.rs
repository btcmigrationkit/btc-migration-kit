//! Security audit of 2026-12-13 (second): the UR decoder, as a signer's answer or a pasted text
//! reaches it. Five test classes.
//!
//! The decoder of the `ur` crate assembles a message by concatenating its fragments one after the
//! other, each time into a new buffer: the time grows with the square of the fragment count, up to
//! 10,000 fragments. It also took any fragment size and any message length a frame announced,
//! checked against the PSBT limit only once the whole message was assembled. Was RED on 0.1.1
//! (bmk-transport), fixed: each frame is held to what an encoder writes before anything of it is
//! kept, and the message is assembled once.

use std::time::{Duration, Instant};

use bmk_transport::{ur_encode, Progress, TransportError, UrDecoder, UrType, MAX_PSBT_BYTES, PSBT_MAGIC, UR_MAX_PARTS};

/// A PSBT of `len` bytes for the transport, which checks its magic and its size only.
fn psbt_of(len: usize) -> Vec<u8> {
    let mut p = PSBT_MAGIC.to_vec();
    let mut x: u32 = 0x9e37_79b9;
    while p.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        p.push(x as u8);
    }
    p
}

/// The CBOR head of major type `major` and argument `n`.
fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        _ => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
    }
}

/// A frame of an animated code whose fountain part is `[seq, count, length, checksum, data]`, as a
/// hostile file or QR code could write it.
fn crafted(seq: u32, count: u32, length: u32, checksum: u32, data: &[u8]) -> String {
    let mut cbor = vec![0x85];
    for n in [seq, count, length, checksum] {
        cbor.extend(head(0, u64::from(n)));
    }
    cbor.extend(head(2, data.len() as u64));
    cbor.extend_from_slice(data);
    format!("ur:psbt/{seq}-{count}/{}", ur::bytewords::encode(&cbor, ur::bytewords::Style::Minimal))
}

fn decode_all(frames: &[String]) -> Result<Vec<u8>, TransportError> {
    let mut d = UrDecoder::new();
    for f in frames {
        d.receive(f)?;
    }
    Ok(d.message()?.expect("complete"))
}

#[test]
fn breaking_a_frame_announcing_a_message_above_the_psbt_limit_is_refused_at_that_frame() {
    // 10,000 fragments of 500 bytes: a message of 5 MB, above the 4 MB of a PSBT. On 0.1.1 the frame
    // was taken, and the decoder would have kept fragments until the whole 5 MB was assembled.
    let frame = crafted(1, UR_MAX_PARTS as u32, 5_000_000, 7, &[0x5a; 500]);
    assert_eq!(
        UrDecoder::new().receive(&frame),
        Err(TransportError::TooLarge { len: 5_000_000, limit: MAX_PSBT_BYTES })
    );
}

#[test]
fn breaking_a_frame_whose_fragments_outgrow_the_message_it_announces_is_refused() {
    // A message of 100 bytes announced, in 10,000 fragments of 1,000 bytes: 10 MB of padding.
    let frame = crafted(1, UR_MAX_PARTS as u32, 100, 7, &[0; 1_000]);
    let r = UrDecoder::new().receive(&frame);
    assert!(matches!(&r, Err(TransportError::Ur(m)) if m.contains("fragments that do not split the message")), "{r:?}");
    // Fragments longer than the message, or shorter than its split, are refused alike.
    assert!(UrDecoder::new().receive(&crafted(1, 1, 10, 7, &[0; 11])).is_err());
    assert!(UrDecoder::new().receive(&crafted(1, 3, 100, 7, &[0; 33])).is_err());
}

#[test]
fn derived_the_message_of_ten_thousand_fragments_is_assembled_in_linear_time() {
    // The largest code the decoder takes: about 4 MB in 9,976 fragments of 400 bytes. Assembled by
    // successive concatenations it copies about 20 GB: 301 ms on the audit's machine (release
    // build), where the assembly in one buffer takes 9 ms (16 ms in a debug build). The bound below
    // leaves the one ten times its time and fails the other by three.
    let p = psbt_of(3_990_000);
    let frames = ur_encode(&p, UrType::Psbt, 400, 0).unwrap();
    assert!(frames.len() > 9_900 && frames.len() <= UR_MAX_PARTS, "{}", frames.len());
    let mut d = UrDecoder::new();
    for f in &frames {
        d.receive(f).unwrap();
    }
    let t = Instant::now();
    let message = d.message().unwrap().expect("complete");
    let took = t.elapsed();
    assert_eq!(message, p);
    assert!(took < Duration::from_millis(100), "assembling {} fragments took {took:?}", frames.len());
}

#[test]
fn passing_mixed_frames_alone_rebuild_the_fragments_that_were_lost() {
    let p = psbt_of(30_000);
    let frames = ur_encode(&p, UrType::CryptoPsbt, 200, 400).unwrap();
    let pure = frames.len() - 400;
    // One pure frame in three lost: the mixed frames give them back.
    let kept: Vec<String> =
        frames.iter().enumerate().filter(|(i, _)| *i >= pure || i % 3 != 0).map(|(_, f)| f.clone()).collect();
    assert_eq!(decode_all(&kept).unwrap(), p);
}

#[test]
fn neutral_the_decoder_gives_what_the_ur_crate_s_own_decoder_gives() {
    // The same frames, losses and order, through both decoders: the same message, byte for byte.
    let mut completed = 0;
    for (len, fragment, extra, drop_every) in
        [(5, 10, 3, 0), (999, 60, 30, 4), (12_345, 120, 80, 5), (70_001, 400, 200, 7), (40_000, 100, 1_200, 3)]
    {
        let p = psbt_of(len);
        let frames = ur_encode(&p, UrType::Psbt, fragment, extra).unwrap();
        let pure = frames.len() - extra;
        let kept: Vec<String> = frames
            .iter()
            .enumerate()
            .filter(|(i, _)| drop_every == 0 || *i >= pure || i % drop_every != 1)
            .rev()
            .map(|(_, f)| f.to_lowercase())
            .collect();
        let mut theirs = ur::Decoder::default();
        let mut ours = UrDecoder::new();
        let (mut theirs_at, mut ours_at) = (None, None);
        for (n, f) in kept.iter().enumerate() {
            if theirs_at.is_none() {
                theirs.receive(f).unwrap();
                if theirs.complete() {
                    theirs_at = Some(n);
                }
            }
            if ours.receive(f).unwrap() == Progress::Complete && ours_at.is_none() {
                ours_at = Some(n);
            }
        }
        // The `ur` crate leaves a fragment a mixed frame gives unused until the next pure frame
        // arrives; this decoder uses it at once. It completes at the same frame or before, never
        // after, and with the same message.
        if let Some(at) = theirs_at {
            completed += 1;
            assert!(ours_at.is_some_and(|o| o <= at), "{len}: ours at {ours_at:?}, theirs at {at}");
            assert!(theirs.message().unwrap().unwrap().ends_with(&p), "{len}");
        }
        assert!(ours_at.is_some(), "{len}: the frames kept hold the message, and this decoder did not complete");
        assert_eq!(ours.message().unwrap().unwrap(), p, "{len}");
    }
    // The `ur` crate's own decoder, which waits for a pure frame, does not complete every one.
    assert!(completed >= 2, "the ur crate's decoder completed {completed} of 5 codes");
}

#[test]
fn inverse_a_frame_of_another_message_or_a_header_that_lies_is_refused() {
    let p = psbt_of(1_000);
    let frames = ur_encode(&p, UrType::Psbt, 100, 0).unwrap();
    let mut d = UrDecoder::new();
    assert!(matches!(d.receive(&frames[0]), Ok(Progress::InProgress { .. })));
    // Same count, length and fragment size (1,003 bytes of CBOR in fragments of 92), another
    // checksum: another message.
    let other = crafted(2, frames.len() as u32, 1_003, 0xdead_beef, &[0; 92]);
    assert!(d.receive(&other).is_err());
    // A header that names another sequence than the part it carries.
    let cbor_frame = &frames[2];
    let lying = cbor_frame.replacen(&format!("/3-{}/", frames.len()), &format!("/4-{}/", frames.len()), 1);
    assert_ne!(&lying, cbor_frame);
    assert!(d.receive(&lying.to_lowercase()).is_err());
    // The rest of the frames still complete the message.
    for f in &frames[1..] {
        d.receive(f).unwrap();
    }
    assert_eq!(d.message().unwrap().unwrap(), p);
}

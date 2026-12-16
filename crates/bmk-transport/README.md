# bmk-transport

Moving a PSBT between a wallet and a signer: a file or a pasted text (binary, base64 or hex), an
animated UR QR code (`ur:psbt`, and the deprecated `ur:crypto-psbt` many signers still use), or an
animated BBQr QR code. Every decoder is bounded before it allocates: a UR frame longer than the
largest message is refused before it is decoded, a UR frame that announces more than 10,000
fragments is refused, the mixed UR frames a decoder keeps are bounded (four times the message they
announce, 4 MiB at least, each combining at most 1,024 fragments not yet known), BBQr decompression
is capped, and a PSBT is held to 4 MB. A decoder that has read a message refuses a frame of another
one, and a frame it refuses changes nothing. The transport checks a PSBT's magic and size only;
reading it is the job of [`bmk-psbt`](https://crates.io/crates/bmk-psbt). No I/O. Part of
[btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit).

A signer's answer comes back the same ways, as a PSBT or as the transaction the signer finalized once
its signatures were complete, as a Coldcard gives it: hex or binary (`read_answer`), a BBQr code of
type `T` (`BbqrDecoder::for_answers`), `ur:bytes` (`UrDecoder::for_answers`). A transaction is held
to 4,000,000 bytes and must decode as one whole transaction; holding it to the plan is the job of
[`bmk-finalize`](https://crates.io/crates/bmk-finalize).

## Example

<!-- snippet: crates/bmk-transport/examples/qr_parts.rs -->
```rust
// To a signer that reads UR codes: fragments of at most 120 bytes, then 2 more frames mixed by
// the fountain code, for a camera that misses one.
let ur_frames = ur_encode(&psbt, UrType::CryptoPsbt, 120, 2)?;
// To a signer that reads BBQr (a Coldcard Q): zlib, then base32, each part fitting a QR code of
// version 12 at most.
let bbqr_parts = bbqr_encode(&psbt, BbqrEncoding::Zlib, 12)?;
println!("{} bytes: {} UR frames, {} BBQr parts", psbt.len(), ur_frames.len(), bbqr_parts.len());

// The signer's frames come back in any order; each decoder says when it holds the whole PSBT.
let mut ur = UrDecoder::new();
for frame in ur_frames.iter().rev() {
    if ur.receive(frame)? == Progress::Complete {
        break;
    }
}
let from_ur = ur.message()?.ok_or("the UR frames are incomplete")?;
let mut bbqr = BbqrDecoder::new();
for part in bbqr_parts.iter().rev() {
    bbqr.receive(part)?;
}
let from_bbqr = bbqr.message().ok_or("the BBQr parts are incomplete")?;
```

The whole example: `cargo run -p bmk-transport --example qr_parts` in a checkout of the repository.

This crate makes no promise of stability yet: a `0.y` release may change its interface ([API
stability](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/API-STABILITY.md)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

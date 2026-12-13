#![no_main]
// Every transport decoder on arbitrary input, a PSBT's and a signer's answer's (a PSBT, or the
// transaction it finalized, by text, UR `bytes` or BBQr `T`): refuse or accept, never panic, never
// allocate by an announced count beyond its bound.
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = bmk_transport::read_psbt(data);
    let _ = bmk_transport::read_answer(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let mut ur = bmk_transport::UrDecoder::new();
        let mut bbqr = bmk_transport::BbqrDecoder::new();
        let mut ur_answer = bmk_transport::UrDecoder::for_answers();
        let mut bbqr_answer = bmk_transport::BbqrDecoder::for_answers();
        for frame in text.lines() {
            let _ = ur.receive(frame);
            let _ = bbqr.receive(frame);
            let _ = ur_answer.receive(frame);
            let _ = bbqr_answer.receive(frame);
        }
        let _ = ur.message();
        let _ = ur_answer.answer();
    }
});

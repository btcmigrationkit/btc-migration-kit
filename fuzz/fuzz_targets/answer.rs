#![no_main]
// A signer's answer on arbitrary input, read as `bmk finalize` reads it (a PSBT, the transaction the
// signer finalized, UR or BBQr parts), then held to a plan of the migration vectors, its signatures
// taken out and verified: refuse or accept, never panic. Seeds that reach the checks: the vectors'
// answers and finalized transactions, as hex or binary.
use std::sync::OnceLock;

use bmk_ops::migrate::{answer, finalize, read_plan, PlanFile};

struct Case {
    plan: PlanFile,
    ours: bitcoin::psbt::Psbt,
}

fn cases() -> &'static Vec<Case> {
    static CASES: OnceLock<Vec<Case>> = OnceLock::new();
    CASES.get_or_init(|| {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../vectors/migration/migration-vectors-1.json")).expect("vectors");
        v["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .filter(|c| c["psbts"].is_array())
            .map(|c| {
                let plan = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("json");
                Case {
                    plan: read_plan(plan).expect("plan"),
                    ours: answer(c["psbts"][0]["base64"].as_str().expect("psbt").as_bytes()).expect("psbt"),
                }
            })
            .collect()
    })
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(a) = answer(data) {
        for c in cases() {
            let _ = finalize(&c.plan, 0, &c.ours, std::slice::from_ref(&a));
        }
    }
});

//! The Windows version resource of bmk-facts.exe (../bmk-custody/windows-resource.rs): written for a
//! Windows target linked by link.exe, nothing for any other.

include!("../bmk-custody/windows-resource.rs");

fn main() {
    build_script(
        "bmk-facts",
        "BTC Migration Kit, chain facts reader (bmk-facts)",
        "../bmk-custody/windows-resource.rs",
    );
}

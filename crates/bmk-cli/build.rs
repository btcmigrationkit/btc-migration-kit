//! The Windows version resource of bmk.exe (../bmk-custody/windows-resource.rs): written for a
//! Windows target linked by link.exe, nothing for any other.

include!("../bmk-custody/windows-resource.rs");

fn main() {
    build_script("bmk", "BTC Migration Kit, command line (bmk)", "../bmk-custody/windows-resource.rs");
}

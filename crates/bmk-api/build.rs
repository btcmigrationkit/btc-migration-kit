//! The Windows version resource of bmk-api.exe (../bmk-custody/windows-resource.rs): written for a
//! Windows target linked by link.exe, nothing for any other.

include!("../bmk-custody/windows-resource.rs");

fn main() {
    build_script("bmk-api", "BTC Migration Kit, local API (bmk-api)", "../bmk-custody/windows-resource.rs");
}

//! The Windows version resource of bmk-custody.exe (windows-resource.rs): written for a Windows
//! target linked by link.exe, nothing for any other.

include!("windows-resource.rs");

fn main() {
    build_script("bmk-custody", "BTC Migration Kit, custodian mode (bmk-custody)", "windows-resource.rs");
}

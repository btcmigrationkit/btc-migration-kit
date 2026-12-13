//! Proofs of the Windows version resource of the four command-line programs
//! (crates/bmk-custody/windows-resource.rs, included by the build script of bmk-cli, bmk-sources,
//! bmk-custody and bmk-api). Five classes.
//!
//! The fixtures of tests/data/windows-resource/ were compiled by LLVM's resource compiler, the
//! `.res` from the `.rc` beside it (LLVM 23.1.2: `llvm-rc /C 65001 /FO bmk.res -- bmk.rc`); the
//! `.res` written here is the same, byte for byte. A `.res` of this file was also linked by lld-link
//! into a PE that llvm-readobj reads as VERSIONINFO 1, language 1033.

include!("../windows-resource.rs");

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const BMK: VersionInfo =
    VersionInfo { exe: "bmk", description: "BTC Migration Kit, command line (bmk)", version: "0.1.2" };
/// The programs of the release, as .github/workflows/release.yml builds and checks them.
const PROGRAMS: [(&str, &str); 4] =
    [("bmk-cli", "bmk"), ("bmk-sources", "bmk-facts"), ("bmk-custody", "bmk-custody"), ("bmk-api", "bmk-api")];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// What a `.res` file says, read back: the type, name and language of its version resource, its four
/// file and product version numbers, its block of strings and its translation.
#[derive(Debug, PartialEq)]
struct Read {
    kind: u16,
    name: u16,
    language: u16,
    file_version: [u16; 4],
    product_version: [u16; 4],
    block: String,
    strings: BTreeMap<String, String>,
    translation: (u16, u16),
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}
fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}
fn up4(at: usize) -> usize {
    (at + 3) & !3
}
/// A UTF-16 string ending with a NUL at `at`, and where it ends.
fn text_at(b: &[u8], at: usize) -> (String, usize) {
    let mut units = Vec::new();
    let mut k = at;
    while u16_at(b, k) != 0 {
        units.push(u16_at(b, k));
        k += 2;
    }
    (String::from_utf16(&units).expect("UTF-16"), k + 2)
}
/// A node at `at`: (its end, its key, where its value starts, its value's length field, its children).
fn node_at(b: &[u8], at: usize) -> (usize, String, usize, u16, Vec<usize>) {
    let end = at + usize::from(u16_at(b, at));
    let value_length = u16_at(b, at + 2);
    let (key, after) = text_at(b, at + 6);
    let value = up4(after);
    let value_bytes = if u16_at(b, at + 4) == 1 { 2 * usize::from(value_length) } else { usize::from(value_length) };
    let mut children = Vec::new();
    let mut k = up4(value + value_bytes);
    while k < end {
        children.push(k);
        k = up4(k + usize::from(u16_at(b, k)));
    }
    (end, key, value, value_length, children)
}

fn read_res(b: &[u8]) -> Read {
    // The empty resource first, then one resource whose header is 32 bytes.
    assert_eq!(
        &b[..32],
        &[0, 0, 0, 0, 32, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let size = u32_at(b, 32) as usize;
    assert_eq!(u32_at(b, 36), 32);
    assert_eq!((u16_at(b, 40), u16_at(b, 44)), (0xFFFF, 0xFFFF), "type and name are ordinals");
    let data = &b[64..64 + size];
    assert_eq!(b.len(), up4(64 + size), "nothing after the resource but its padding");
    let (end, key, value, value_length, children) = node_at(data, 0);
    assert_eq!((end, key.as_str(), value_length), (size, "VS_VERSION_INFO", 52));
    assert_eq!(u32_at(data, value), 0xFEEF_04BD, "the fixed information's signature");
    let pair = |at: usize| [u16_at(data, at + 2), u16_at(data, at), u16_at(data, at + 6), u16_at(data, at + 4)];
    let mut out = Read {
        kind: u16_at(b, 42),
        name: u16_at(b, 46),
        language: u16_at(b, 54),
        file_version: pair(value + 8),
        product_version: pair(value + 16),
        block: String::new(),
        strings: BTreeMap::new(),
        translation: (0, 0),
    };
    for child in children {
        let (_, key, _, _, grandchildren) = node_at(data, child);
        for g in grandchildren {
            let (_, block, value, _, strings) = node_at(data, g);
            if key == "StringFileInfo" {
                out.block = block;
                for s in strings {
                    let (_, name, value, length, _) = node_at(data, s);
                    let (text, _) = text_at(data, value);
                    assert_eq!(
                        usize::from(length),
                        text.encode_utf16().count() + 1,
                        "{name}: its length counts its NUL"
                    );
                    out.strings.insert(name, text);
                }
            } else {
                assert_eq!((key.as_str(), block.as_str()), ("VarFileInfo", "Translation"));
                out.translation = (u16_at(data, value), u16_at(data, value + 2));
            }
        }
    }
    out
}

/// A build script's call: (the program, its description, the included file it names).
fn build_call(text: &str) -> (String, String, String) {
    let call = text.split("build_script(").nth(1).expect("build_script(...)");
    let args: Vec<String> =
        call.split(");").next().expect("args").split('"').skip(1).step_by(2).map(str::to_string).collect();
    assert_eq!(args.len(), 3, "{call}");
    (args[0].clone(), args[1].clone(), args[2].clone())
}

// ---- PASSING

#[test]
fn passing_the_resource_of_bmk_is_byte_for_byte_the_one_llvm_rc_compiles_from_its_rc() {
    assert_eq!(resource_file(&BMK).expect("resource"), include_bytes!("data/windows-resource/bmk.res").to_vec());
}

#[test]
fn passing_text_beyond_ascii_and_strings_of_odd_length_are_laid_out_as_llvm_rc_lays_them_out() {
    let info = VersionInfo { exe: "x", description: "Kit \u{e9} \u{fc} \u{4e2d}", version: "1.2.3" };
    assert_eq!(resource_file(&info).expect("resource"), include_bytes!("data/windows-resource/unicode.res").to_vec());
    assert!(include_str!("data/windows-resource/unicode.rc").contains("\"Kit \u{e9} \u{fc} \u{4e2d}\""));
}

#[test]
fn passing_a_version_gives_its_four_numbers() {
    assert_eq!(version_numbers("0.1.2"), Ok([0, 1, 2, 0]));
    assert_eq!(version_numbers("65535.0.10"), Ok([65535, 0, 10, 0]));
}

// ---- BREAKING

#[test]
fn breaking_a_version_that_is_not_major_minor_patch_or_has_a_number_above_65535_is_refused() {
    for bad in ["0.1", "0.1.2.3", "1.2.3-rc.1", "1.2.3+build", "", "a.b.c", "1..2", "+1.2.3", "65536.0.0"] {
        let refused = resource_file(&VersionInfo { version: bad, ..BMK });
        assert!(refused.is_err(), "{bad:?} accepted");
        let said = refused.err().unwrap_or_default();
        assert!(said.contains("MAJOR.MINOR.PATCH") || said.contains("above 65535"), "{bad:?}: {said}");
    }
}

#[test]
fn breaking_an_empty_string_or_one_holding_a_nul_is_refused() {
    for (exe, description) in [("bmk", ""), ("", "a program"), ("bmk", "a\0b")] {
        let refused = resource_file(&VersionInfo { exe, description, version: "0.1.2" });
        assert!(
            refused.as_ref().is_err_and(|e| e.contains("is empty or holds a NUL")),
            "{exe:?} {description:?}: {refused:?}"
        );
    }
}

// ---- NEUTRAL

#[test]
fn neutral_only_a_windows_target_linked_by_link_exe_receives_the_resource() {
    assert!(embeds("windows", "msvc"));
    for (os, env) in [
        ("macos", ""),
        ("linux", "gnu"),
        ("linux", "musl"),
        ("windows", "gnu"),
        ("windows", "gnullvm"),
        ("ios", ""),
        ("unknown", ""),
    ] {
        assert!(!embeds(os, env), "{os} {env}");
    }
    // Without a Windows target (a test has no CARGO_CFG_TARGET_OS), the build script writes nothing.
    build_script("neutral-probe", "a probe", "windows-resource.rs");
    assert!(!Path::new("neutral-probe.res").exists());
}

#[test]
fn neutral_the_program_built_here_holds_a_version_resource_only_on_windows_with_link_exe() {
    let program = std::fs::read(env!("CARGO_BIN_EXE_bmk-custody")).expect("the built bmk-custody");
    let utf16 = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let holds = |needle: &[u8]| program.windows(needle.len()).any(|w| w == needle);
    let expected = cfg!(all(target_os = "windows", target_env = "msvc"));
    assert_eq!(holds(&utf16("VS_VERSION_INFO")), expected);
    assert_eq!(holds(&utf16("BTC Migration Kit, custodian mode (bmk-custody)")), expected);
}

// ---- INVERSE

#[test]
fn inverse_each_program_s_resource_read_back_gives_what_was_written() {
    for (krate, exe) in PROGRAMS {
        let (called, description, _) = build_call(&read(&format!("crates/{krate}/build.rs")));
        assert_eq!(called, exe);
        let info = VersionInfo { exe, description: &description, version: env!("CARGO_PKG_VERSION") };
        let back = read_res(&resource_file(&info).expect("resource"));
        let numbers = version_numbers(env!("CARGO_PKG_VERSION")).expect("version");
        assert_eq!((back.kind, back.name, back.language), (16, 1, LANGUAGE), "{exe}: RT_VERSION 1, U.S. English");
        assert_eq!((back.file_version, back.product_version), (numbers, numbers));
        assert_eq!(back.block, "040904b0");
        assert_eq!(back.translation, (LANGUAGE, CODE_PAGE));
        let written: BTreeMap<String, String> = strings(&info).into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        assert_eq!(back.strings, written, "{exe}");
        assert_eq!(back.strings["OriginalFilename"], format!("{exe}.exe"));
        assert_eq!(back.strings["ProductVersion"], env!("CARGO_PKG_VERSION"));
    }
    // And the fixture llvm-rc compiled reads back as its .rc says.
    let fixture = read_res(include_bytes!("data/windows-resource/bmk.res"));
    assert_eq!(fixture.strings["ProductName"], "BTC Migration Kit");
    assert_eq!(fixture.file_version, [0, 1, 2, 0]);
}

// ---- DERIVED

#[test]
fn derived_the_four_programs_are_those_the_release_builds_and_each_names_itself_and_this_file() {
    let workflow = read(".github/workflows/release.yml");
    assert!(workflow.contains("for b in bmk bmk-facts bmk-custody bmk-api; do cp"));
    for (krate, exe) in PROGRAMS {
        let manifest = read(&format!("crates/{krate}/Cargo.toml"));
        assert!(manifest.contains(&format!("[[bin]]\nname = \"{exe}\"")), "{krate} builds {exe}");
        let script = read(&format!("crates/{krate}/build.rs"));
        let shared = if krate == "bmk-custody" { "windows-resource.rs" } else { "../bmk-custody/windows-resource.rs" };
        assert!(script.contains(&format!("include!(\"{shared}\");")), "{krate} includes the shared file");
        let (called, description, named) = build_call(&script);
        assert_eq!((called.as_str(), named.as_str()), (exe, shared));
        assert!(
            description.starts_with("BTC Migration Kit, ") && description.ends_with(&format!("({exe})")),
            "{description}"
        );
    }
    // The published crate carries its build script and the file it includes.
    let custody = read("crates/bmk-custody/Cargo.toml");
    assert!(custody.contains("\"/build.rs\", \"/windows-resource.rs\""));
}

#[test]
fn derived_the_names_are_the_window_s_and_the_ones_the_release_checks_and_signpath_is_told() {
    let tauri = read("desktop/src-tauri/tauri.conf.json");
    for (key, value) in [("productName", PRODUCT_NAME), ("publisher", COMPANY_NAME), ("copyright", LEGAL_COPYRIGHT)] {
        assert!(tauri.contains(&format!("\"{key}\": \"{value}\"")), "tauri.conf.json {key}");
    }
    let workflow = read(".github/workflows/release.yml");
    assert!(
        workflow.contains(&format!("$v.ProductName -ne '{PRODUCT_NAME}'")),
        "the release reads the product name back"
    );
    assert!(workflow.contains(&format!("$v.CompanyName -ne '{COMPANY_NAME}'")), "and the publisher");
    let releasing = read("docs/RELEASING.md");
    for (_, exe) in PROGRAMS {
        assert!(
            releasing.contains(&format!(
                "<pe-file path=\"{exe}.exe\" product-name=\"{PRODUCT_NAME}\" product-version=\"${{version}}\">"
            )),
            "RELEASING.md gives SignPath {exe}.exe"
        );
    }
}

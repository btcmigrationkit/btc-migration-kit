// The Windows version resource of the kit's four command-line programs (bmk.exe, bmk-facts.exe,
// bmk-custody.exe, bmk-api.exe): the product name, the version, the publisher and a description,
// which Windows shows in a file's properties and SignPath checks before it signs a file.
//
// Included by the build script of each program's crate (`include!`), and by the proofs of
// crates/bmk-custody/tests/windows_resource.rs. It lives in bmk-custody, the only one of the four
// crates published on crates.io, because a published crate's build script may read only its own
// files.
//
// Only for a Windows target linked by Microsoft's linker (target_env msvc), the build script writes
// the resource, already compiled (the `.res` format a resource compiler writes), into OUT_DIR and
// hands it to the linker of that one program (`cargo:rustc-link-arg-bin`); link.exe reads a `.res`
// as it reads an object. No resource compiler, no crate and no program is run: the bytes are written
// here. For every other target the build script writes nothing and gives the linker nothing.

/// The product every program belongs to: the name SignPath holds the files it signs to.
pub const PRODUCT_NAME: &str = "BTC Migration Kit";
/// The publisher, as the window's installer names it (desktop/src-tauri/tauri.conf.json).
pub const COMPANY_NAME: &str = "The btc-migration-kit contributors";
/// The copyright and licence, as the window states them.
pub const LEGAL_COPYRIGHT: &str = "The btc-migration-kit contributors, MIT or Apache-2.0";
/// The language of the strings: U.S. English (0x0409), in Unicode (code page 1200).
pub const LANGUAGE: u16 = 0x0409;
/// The code page of the strings: UTF-16 (1200).
pub const CODE_PAGE: u16 = 1200;

/// What a program's resource says of it.
pub struct VersionInfo<'a> {
    /// The program's name without `.exe`: `bmk`.
    pub exe: &'a str,
    /// What Windows shows as the file's description.
    pub description: &'a str,
    /// The crate's version, `MAJOR.MINOR.PATCH` (a pre-release or build suffix is refused).
    pub version: &'a str,
}

/// Whether a target receives the resource: Windows, linked by Microsoft's linker.
pub fn embeds(target_os: &str, target_env: &str) -> bool {
    target_os == "windows" && target_env == "msvc"
}

/// The four numbers of a version: `0.1.2` is `[0, 1, 2, 0]`.
pub fn version_numbers(version: &str) -> Result<[u16; 4], String> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 {
        return Err(format!("the version {version:?} is not MAJOR.MINOR.PATCH"));
    }
    let mut numbers = [0u16; 4];
    for (index, part) in parts.iter().enumerate() {
        let is_number = !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
        if !is_number {
            return Err(format!("the version {version:?} is not MAJOR.MINOR.PATCH"));
        }
        numbers[index] = part.parse().map_err(|_| format!("the version {version:?} has a number above 65535"))?;
    }
    Ok(numbers)
}

/// The strings of the resource, in the order it holds them.
pub fn strings(info: &VersionInfo) -> Vec<(&'static str, String)> {
    vec![
        ("CompanyName", COMPANY_NAME.to_string()),
        ("FileDescription", info.description.to_string()),
        ("FileVersion", info.version.to_string()),
        ("InternalName", info.exe.to_string()),
        ("LegalCopyright", LEGAL_COPYRIGHT.to_string()),
        ("OriginalFilename", format!("{}.exe", info.exe)),
        ("ProductName", PRODUCT_NAME.to_string()),
        ("ProductVersion", info.version.to_string()),
    ]
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

fn pad(bytes: &mut Vec<u8>) {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
}

/// One node of a version resource: its length, its value's length, its type (0 binary, 1 text), its
/// key, then its value and its children, each on a 4-byte boundary.
fn node(key: &str, kind: u16, value: &[u8], value_length: u16, children: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let mut out = vec![0, 0];
    out.extend(value_length.to_le_bytes());
    out.extend(kind.to_le_bytes());
    out.extend(utf16(key));
    pad(&mut out);
    out.extend(value);
    for child in children {
        pad(&mut out);
        out.extend(child);
    }
    let length = u16::try_from(out.len()).map_err(|_| format!("the block {key} is above 65535 bytes"))?;
    out[..2].copy_from_slice(&length.to_le_bytes());
    Ok(out)
}

/// The `.res` file of a program: the empty resource every `.res` starts with, then VS_VERSIONINFO
/// (type 16, name 1) in U.S. English.
pub fn resource_file(info: &VersionInfo) -> Result<Vec<u8>, String> {
    let [major, minor, patch, build] = version_numbers(info.version)?;
    for (key, value) in strings(info) {
        if value.is_empty() || value.contains('\0') {
            return Err(format!("the string {key} is empty or holds a NUL"));
        }
    }
    let ms = (u32::from(major) << 16) | u32::from(minor);
    let ls = (u32::from(patch) << 16) | u32::from(build);
    // VS_FIXEDFILEINFO: signature, structure version, file and product versions, flags mask (0x3f),
    // flags (none), OS (VOS_NT_WINDOWS32), type (VFT_APP), subtype, date (none).
    let fixed: Vec<u8> = [0xFEEF_04BD, 0x0001_0000, ms, ls, ms, ls, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0]
        .iter()
        .flat_map(|v: &u32| v.to_le_bytes())
        .collect();
    let mut table = Vec::new();
    for (key, value) in strings(info) {
        let units = u16::try_from(value.encode_utf16().count() + 1).map_err(|_| format!("the string {key} is too long"))?;
        table.push(node(key, 1, &utf16(&value), units, &[])?);
    }
    let block = format!("{LANGUAGE:04x}{CODE_PAGE:04x}");
    let string_file_info = node("StringFileInfo", 1, &[], 0, &[node(&block, 1, &[], 0, &table)?])?;
    let translation = [LANGUAGE.to_le_bytes(), CODE_PAGE.to_le_bytes()].concat();
    let var_file_info = node("VarFileInfo", 1, &[], 0, &[node("Translation", 0, &translation, 4, &[])?])?;
    let data = node("VS_VERSION_INFO", 0, &fixed, 52, &[string_file_info, var_file_info])?;

    let mut out = Vec::new();
    // The empty resource: no data, a header of 32 bytes, type 0 and name 0 as ordinals.
    out.extend(0u32.to_le_bytes());
    out.extend(32u32.to_le_bytes());
    out.extend([0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0]);
    out.extend([0u8; 16]);
    // VS_VERSIONINFO: its size, a header of 32 bytes, type RT_VERSION (16) and name 1 as ordinals,
    // data version 0, memory flags MOVEABLE | PURE (0x30), its language, version and
    // characteristics 0.
    out.extend(u32::try_from(data.len()).map_err(|_| "the resource is too long".to_string())?.to_le_bytes());
    out.extend(32u32.to_le_bytes());
    out.extend([0xFF, 0xFF, 16, 0, 0xFF, 0xFF, 1, 0]);
    out.extend(0u32.to_le_bytes());
    out.extend(0x30u16.to_le_bytes());
    out.extend(LANGUAGE.to_le_bytes());
    out.extend([0u8; 8]);
    out.extend(data);
    pad(&mut out);
    Ok(out)
}

/// The build script of a program: for a Windows target linked by link.exe, the resource written into
/// OUT_DIR and given to the linker of `info.exe`; for any other, nothing. `shared` is this file's path
/// from the crate, for cargo to run the script again when it changes.
pub fn build_script(exe: &str, description: &str, shared: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={shared}");
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    if !embeds(&var("CARGO_CFG_TARGET_OS"), &var("CARGO_CFG_TARGET_ENV")) {
        return;
    }
    let version = var("CARGO_PKG_VERSION");
    let bytes = resource_file(&VersionInfo { exe, description, version: &version })
        .unwrap_or_else(|e| panic!("the Windows version resource of {exe}: {e}"));
    let path = std::path::Path::new(&var("OUT_DIR")).join(format!("{exe}.res"));
    std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    println!("cargo:rustc-link-arg-bin={exe}={}", path.display());
}

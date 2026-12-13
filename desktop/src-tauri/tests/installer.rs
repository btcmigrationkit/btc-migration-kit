//! The window's installers, five test classes: the configuration Tauri builds each system's bundle
//! from, read by Tauri's own reader (`tauri::utils::config::parse`, which merges
//! tauri.windows.conf.json into tauri.conf.json for Windows alone, as Tauri's command line does).
//! The Windows installer shows the licence and the privacy policy on its licence page, before
//! anything is installed; the macOS and Linux bundles are built from the configuration they had.

use std::path::{Path, PathBuf};

use tauri::utils::config::parse::read_from;
use tauri::utils::config::{Config, NSISInstallerMode};
use tauri::utils::platform::Target;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The configuration a bundle for `target` is built from: tauri.conf.json, with the platform's own
/// file merged in, as Tauri's command line reads it.
fn config(target: Target) -> Config {
    let (merged, _) = read_from(target, &dir()).expect("the window's configuration");
    serde_json::from_value(merged).expect("a configuration Tauri reads")
}

/// One paragraph of PRIVACY.md as the installer's text writes it: its lines joined, no Markdown marks.
fn plain(paragraph: &str) -> String {
    paragraph.split_whitespace().collect::<Vec<_>>().join(" ").replace('`', "").replace("**", "")
}

#[test]
fn passing_the_windows_installer_shows_the_licence_and_the_privacy_policy_before_it_installs() {
    let windows = config(Target::Windows);
    let file = windows.bundle.license_file.clone().expect("Windows: bundle > licenseFile");
    assert_eq!(file, PathBuf::from("installer/license-and-privacy.txt"));
    let text = read(&dir().join(&file));
    assert!(text
        .starts_with("BTC MIGRATION KIT\n\nPlease read the licence and the privacy policy below before installing."));
    for part in [
        "\nLICENCE\n",
        "\nMIT License\n",
        "LICENSE-APACHE",
        "\nPRIVACY POLICY\n",
        "\nWHAT IS SENT, AND TO WHOM\n",
        "\nREMOVING EVERYTHING\n",
    ] {
        assert!(text.contains(part), "the installer's text holds {part:?}");
    }
    // The installer stays a per-user one, with its uninstaller.
    assert!(matches!(
        windows.bundle.windows.nsis.as_ref().map(|n| &n.install_mode),
        Some(NSISInstallerMode::CurrentUser)
    ));
}

#[test]
fn breaking_a_platform_file_tauri_cannot_read_stops_the_bundle_instead_of_leaving_the_page_out() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("installer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("dir");
    std::fs::copy(dir().join("tauri.conf.json"), tmp.join("tauri.conf.json")).expect("copy");
    std::fs::write(tmp.join("tauri.windows.conf.json"), "{ \"bundle\": { \"licenseFile\": ").expect("write");
    assert!(read_from(Target::Windows, &tmp).is_err(), "a broken platform file is refused, not skipped");
    // Read for another system, the broken Windows file is not even opened.
    assert!(read_from(Target::Linux, &tmp).is_ok());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn passing_the_installer_s_text_is_plain_text_its_page_shows_as_written() {
    let file = dir().join(config(Target::Windows).bundle.license_file.expect("licenseFile"));
    let bytes = std::fs::read(&file).expect("the licence file exists: Tauri's bundler refuses a missing one");
    assert!(
        bytes.iter().all(|b| b.is_ascii() && (*b >= 0x20 || *b == b'\n')),
        "plain ASCII text, no control character"
    );
    let text = String::from_utf8(bytes).expect("UTF-8");
    for mark in ["**", "](", "\n# ", "\n## ", "`"] {
        assert!(!text.contains(mark), "no Markdown left: {mark:?}");
    }
}

#[test]
fn neutral_the_macos_and_linux_bundles_are_built_from_the_configuration_they_had() {
    for target in [Target::MacOS, Target::Linux] {
        let (merged, paths) = read_from(target, &dir()).expect("configuration");
        assert_eq!(paths, vec![dir().join("tauri.conf.json")], "{target}: no platform file merged");
        let (base, _) = read_from(Target::MacOS, &dir()).expect("configuration");
        assert_eq!(merged, base);
        assert!(
            config(target).bundle.license_file.is_none(),
            "{target}: no licence page (the disk image would show it when opened)"
        );
    }
}

#[test]
fn inverse_windows_alone_reads_the_platform_file_and_it_changes_nothing_but_the_licence_file() {
    let (windows, paths) = read_from(Target::Windows, &dir()).expect("configuration");
    assert_eq!(paths, vec![dir().join("tauri.conf.json"), dir().join("tauri.windows.conf.json")]);
    let (mut base, _) = read_from(Target::Linux, &dir()).expect("configuration");
    base["bundle"]["licenseFile"] = serde_json::Value::String("installer/license-and-privacy.txt".into());
    assert_eq!(windows, base, "the platform file adds the licence file and nothing else");
}

#[test]
fn derived_the_installer_s_text_carries_the_privacy_policy_paragraph_by_paragraph() {
    let text = read(&dir().join("installer/license-and-privacy.txt"));
    let policy = read(&dir().join("../../PRIVACY.md"));
    let mut checked = 0;
    for paragraph in
        policy.split("\n\n").map(str::trim).filter(|p| !p.starts_with('#') && !p.starts_with("* ") && !p.contains("]("))
    {
        assert!(text.contains(&plain(paragraph)), "the installer shows: {paragraph}");
        checked += 1;
    }
    assert!(checked >= 5, "{checked} paragraphs");
    assert!(text.contains("this program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it"));
}

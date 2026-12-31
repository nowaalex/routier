use proptest::prelude::*;

use routier::probe::metadata::{
    clean_homebrew_version, parse_cargo_crates2, parse_dpkg_status, parse_pacman_dirname,
    parse_scoop_manifest, strip_distro_epoch_and_rel,
};

#[test]
fn cargo_crates2_parses_unix_and_windows_exe_bins() {
    let sample = r#"{
        "installs": {
            "ripgrep 14.1.1 (registry+https://github.com/rust-lang/crates.io-index)": {
                "bins": ["rg", "rg.exe"]
            },
            "cargo-nextest 0.9.154 (registry+https://github.com/rust-lang/crates.io-index)": {
                "bins": ["cargo-nextest"]
            },
            "malformed-entry-no-version": {
                "bins": ["ignored"]
            }
        }
    }"#;

    let map = parse_cargo_crates2(sample);
    assert_eq!(map.get("rg").map(String::as_str), Some("14.1.1"));
    assert_eq!(
        map.get("cargo-nextest").map(String::as_str),
        Some("0.9.154")
    );
    assert!(!map.contains_key("ignored"));
}

#[test]
fn pacman_dirname_handles_multi_hyphen_names_epochs_and_git_versions() {
    assert_eq!(
        parse_pacman_dirname("cargo-nextest-0.9.154-1"),
        Some(("cargo-nextest", "0.9.154".to_owned()))
    );
    assert_eq!(
        parse_pacman_dirname("clang-1:23.1.7-2"),
        Some(("clang", "23.1.7".to_owned()))
    );
    assert_eq!(
        parse_pacman_dirname("fd-10.2.0+dfsg-1"),
        Some(("fd", "10.2.0".to_owned()))
    );
    assert_eq!(parse_pacman_dirname("nohyphens"), None);
    assert_eq!(parse_pacman_dirname("-1.0-1"), None);
}

#[test]
fn dpkg_status_only_returns_installed_packages_and_handles_missing_trailing_newline() {
    let sample = "\
Package: ripgrep
Status: install ok installed
Version: 14.1.1-1ubuntu1

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0.0-1

Package: git
Status: install ok installed
Version: 1:2.49.0+ds-1";

    let map = parse_dpkg_status(sample);
    assert_eq!(map.get("ripgrep").map(String::as_str), Some("14.1.1"));
    assert_eq!(map.get("git").map(String::as_str), Some("2.49.0"));
    assert!(!map.contains_key("removed-pkg"));

    let crlf = sample.replace('\n', "\r\n");
    assert_eq!(parse_dpkg_status(&crlf), map);
}

#[test]
fn scoop_and_homebrew_helpers_parse_cleanly() {
    assert_eq!(
        parse_scoop_manifest(r#"{"version": "1.2.3", "bin": "rg.exe"}"#),
        Some("1.2.3".to_owned())
    );
    assert_eq!(parse_scoop_manifest(r#"{"version": "   "}"#), None);
    assert_eq!(parse_scoop_manifest("not json"), None);

    assert_eq!(clean_homebrew_version("14.1.1_2"), "14.1.1");
    assert_eq!(
        strip_distro_epoch_and_rel("2:3.14.10+dfsg-1ubuntu2"),
        "3.14.10"
    );
}

proptest! {
    #[test]
    fn metadata_parsers_never_panic_on_arbitrary_input(s in ".*") {
        let _ = parse_cargo_crates2(&s);
        let _ = parse_pacman_dirname(&s);
        let _ = parse_dpkg_status(&s);
        let _ = parse_scoop_manifest(&s);
        let _ = clean_homebrew_version(&s);
        let _ = strip_distro_epoch_and_rel(&s);
    }
}

use super::{check_path, is_snake_case};
use std::path::Path;

#[test]
fn snake_case_rejects_junk_drawer_separator_patterns() {
    assert!(is_snake_case("packet_admission"));
    assert!(is_snake_case("ipv6_packet"));
    assert!(!is_snake_case("packet__admission"));
    assert!(!is_snake_case("packet_admission_"));
    assert!(!is_snake_case("_packet_admission"));
}

#[test]
fn only_the_root_quality_manifest_uses_the_hyphenated_convention() {
    let mut violations = String::new();
    check_path(Path::new("verified-quality.toml"), &mut violations);
    assert!(violations.is_empty());
    for path in [
        "nested/verified-quality.toml",
        "verified-quality.toml/child.rs",
        "verified-quality.rs",
        "other-config.toml",
        "src/packet-admission.rs",
    ] {
        violations.clear();
        check_path(Path::new(path), &mut violations);
        assert!(!violations.is_empty(), "unexpectedly accepted {path}");
    }
}

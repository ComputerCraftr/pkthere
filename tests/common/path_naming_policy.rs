use super::source_layout_policy;
use crate::common::policy::repository_root;
use std::path::Component;

pub fn assert_source_paths_follow_naming_policy() {
    let repo_root = repository_root();
    let mut violations = String::new();
    for absolute in source_layout_policy::governed_source_paths(None) {
        let relative = if absolute.is_absolute() {
            absolute
                .strip_prefix(&repo_root)
                .unwrap_or(absolute.as_path())
        } else {
            absolute.as_path()
        };
        for component in relative.components() {
            let Component::Normal(component) = component else {
                continue;
            };
            let name = component
                .to_str()
                .expect("repository path components must be valid UTF-8");
            if name.starts_with('.') {
                continue;
            }
            if name == "Dockerfile" {
                continue;
            }
            let stem = std::path::Path::new(name)
                .file_stem()
                .and_then(|value| value.to_str())
                .expect("source path component stem");
            if stem.starts_with("__") && stem.ends_with("__") {
                continue;
            }
            if !is_snake_case(stem) {
                violations.push_str(&format!(
                    "\n{}: component '{name}' must use snake_case",
                    relative.display()
                ));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "internal source paths must use snake_case; conventional ecosystem names are allowlisted:{violations}"
    );
}

fn is_snake_case(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && !value.as_bytes().windows(2).any(|pair| pair == b"__")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::is_snake_case;

    #[test]
    fn snake_case_rejects_junk_drawer_separator_patterns() {
        assert!(is_snake_case("packet_admission"));
        assert!(is_snake_case("ipv6_packet"));
        assert!(!is_snake_case("packet__admission"));
        assert!(!is_snake_case("packet_admission_"));
        assert!(!is_snake_case("_packet_admission"));
    }
}

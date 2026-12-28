use super::bounded_output;
use std::fs;
use std::path::Path;

const MODULES: &str = "[submodule \"verified_tooling\"]\n\tpath = verified_tooling\n\turl = https://github.com/ComputerCraftr/verified-tooling.git\n";

fn matches_pin(header: &str, revision: &[u8]) -> bool {
    let mut fields = header.split_ascii_whitespace();
    matches!(
        (fields.next(), fields.next(), fields.next(), fields.next()),
        (Some("160000"), Some(oid), Some("0"), None)
            if !oid.is_empty() && revision.strip_suffix(b"\n") == Some(oid.as_bytes())
    )
}

pub(super) fn approved(root: &Path, path: &Path, header: Option<&str>) -> bool {
    if path != Path::new("verified_tooling") {
        return false;
    }
    let checkout = root.join(path);
    let declaration = root.join(".gitmodules");
    if declaration.is_symlink()
        || checkout.is_symlink()
        || !checkout.join(".git").exists()
        || !fs::read_to_string(declaration).is_ok_and(|s| s.replace("\r\n", "\n") == MODULES)
    {
        return false;
    }
    let revision = bounded_output(
        &checkout,
        "tooling revision",
        &[
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "HEAD^{commit}",
        ],
    );
    header.is_some_and(|value| matches_pin(value, &revision))
        && bounded_output(
            &checkout,
            "tooling checkout",
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--ignore-submodules=none",
            ],
        )
        .is_empty()
}

#[test]
fn tooling_requires_an_unambiguous_matching_index_entry() {
    assert!(matches_pin("160000 abcdef 0", b"abcdef\n"));
    assert!(!matches_pin("160000 abcdef 1", b"abcdef\n"));
    assert!(!matches_pin("160000 abcdef 0", b"abcdee\n"));
    assert!(!matches_pin("160000 abcdef 0 extra", b"abcdef\n"));
    assert!(!approved(Path::new("."), Path::new("other"), None));
}

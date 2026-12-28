use super::{RawTreeEntry, bounded_git_output, parse_tree_records, read_blobs_batch, violation};
use crate::InventoryViolation;
use std::path::Path;

pub(crate) const VERIFIED_TOOLING_PATH: &str = "verified_tooling";
pub(super) const VERIFIED_TOOLING_COMMIT: &str = "42a4e226ba6ca01f67ec0b609f6b96301fd21280";
const MODULES: &[u8] = b"[submodule \"verified_tooling\"]\n\tpath = verified_tooling\n\turl = https://github.com/ComputerCraftr/verified-tooling.git\n";

/// Validate the actual Git blobs before materializing a candidate. The donor
/// cannot inject an update command, alternate URL or another nested module.
pub(super) fn validate_tooling_link(
    entries: &[RawTreeEntry],
    blobs: &[Vec<u8>],
) -> Result<bool, String> {
    let mut link = false;
    let mut modules = false;
    let mut contents = blobs.iter();
    for entry in entries {
        if entry.mode == 0o160000 {
            if link
                || entry.relative != Path::new(VERIFIED_TOOLING_PATH)
                || entry.oid != VERIFIED_TOOLING_COMMIT
            {
                return Err("unapproved submodule path or commit".into());
            }
            link = true;
            continue;
        }
        let blob = contents.next().ok_or("missing candidate blob")?;
        if entry.relative == Path::new(".gitmodules") {
            if modules || entry.mode != 0o100644 || blob != MODULES {
                return Err("unapproved .gitmodules configuration".into());
            }
            modules = true;
        } else if entry.relative.starts_with(VERIFIED_TOOLING_PATH) {
            return Err("tooling must be an exact gitlink".into());
        }
    }
    if link != modules || contents.next().is_some() {
        return Err("candidate submodule and blob identities disagree".into());
    }
    Ok(link)
}

/// Resolve imports against the pinned tree. Populate only the isolated parent's
/// object database so subset archives can carry the selected donor blobs.
pub(super) fn expand_dependency(
    root: &Path,
    entries: &mut Vec<RawTreeEntry>,
    blobs: &mut Vec<Vec<u8>>,
    violations: &mut Vec<InventoryViolation>,
) {
    let donor = root.join(VERIFIED_TOOLING_PATH);
    let listing = bounded_git_output(
        &donor,
        "list pinned dependency",
        &["ls-tree", "-rz", "--full-tree", VERIFIED_TOOLING_COMMIT],
    );
    let mut nested = parse_tree_records(&listing, violations);
    let mut paths = vec!["hash-object", "--no-filters", "-w", "--"];
    for entry in &mut nested {
        if !matches!(entry.mode, 0o100644 | 0o100755) {
            violations.push(violation(
                &entry.relative,
                "unexpected nested dependency mode",
            ));
            return;
        }
        entry.relative = Path::new(VERIFIED_TOOLING_PATH).join(&entry.relative);
        let Some(path) = entry.relative.to_str() else {
            violations.push(violation(&entry.relative, "dependency path must be UTF-8"));
            return;
        };
        paths.push(path);
    }
    let output = bounded_git_output(root, "import pinned dependency blobs", &paths);
    let oids = nested
        .iter()
        .map(|entry| entry.oid.clone())
        .collect::<Vec<_>>();
    if !output
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|oid| !oid.is_empty())
        .eq(oids.iter().map(|oid| oid.as_bytes()))
    {
        violations.push(violation(
            Path::new(VERIFIED_TOOLING_PATH),
            "dependency blob batch differs from pin",
        ));
        return;
    }
    blobs.extend(read_blobs_batch(root, &oids, violations));
    entries.extend(nested);
}

#[cfg(test)]
mod tests {
    use super::{
        MODULES, RawTreeEntry, VERIFIED_TOOLING_COMMIT, VERIFIED_TOOLING_PATH,
        validate_tooling_link,
    };

    use crate::{PythonSemanticIndex, discover_git_candidate};
    use std::path::Path;

    #[test]
    fn pinned_runtime_closure_uses_isolated_blobs_and_rejects_dirty_dependency() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let candidate = discover_git_candidate(&root).unwrap();
        let isolated = candidate.analysis_root();
        assert_ne!(root, isolated);
        let python = PythonSemanticIndex::from_candidate(&candidate).unwrap();
        let paths = python
            .runtime_source_paths(&candidate, "docker.alpine.harness")
            .unwrap();
        for path in [
            "verified_tooling/source_ast/__init__.py",
            "verified_tooling/source_ast/python_source.py",
            "verified_tooling/source_ast/shared_provenance.py",
            "verified_tooling/process/python_process.py",
        ] {
            assert!(paths.iter().any(|item| item == path), "missing {path}");
        }
        assert!(
            !paths
                .iter()
                .any(|path| path.starts_with("verified_tooling/tests/"))
        );
        assert!(!candidate.write_subset_tree(&paths).unwrap().is_empty());
        std::fs::write(
            isolated
                .join(VERIFIED_TOOLING_PATH)
                .join("process/python_process.py"),
            "raise RuntimeError",
        )
        .unwrap();
        assert!(candidate.require_unchanged_checkout(&root).is_err());
    }

    #[test]
    fn only_the_reviewed_link_and_configuration_are_accepted_together() {
        let mut entries = [
            RawTreeEntry {
                relative: ".gitmodules".into(),
                mode: 0o100644,
                oid: "blob".into(),
            },
            RawTreeEntry {
                relative: VERIFIED_TOOLING_PATH.into(),
                mode: 0o160000,
                oid: VERIFIED_TOOLING_COMMIT.into(),
            },
        ];
        let blobs = [MODULES.to_vec()];
        assert_eq!(validate_tooling_link(&entries, &blobs), Ok(true));
        assert!(validate_tooling_link(&entries[..1], &blobs).is_err());
        assert!(validate_tooling_link(&entries[1..], &[]).is_err());
        assert!(validate_tooling_link(&entries, &[b"url = file:///tmp/decoy".to_vec()]).is_err());
        entries[1].oid = "wrong".into();
        assert!(validate_tooling_link(&entries, &blobs).is_err());
        entries[1].oid = VERIFIED_TOOLING_COMMIT.into();
        entries[1].relative = "nested/decoy".into();
        assert!(validate_tooling_link(&entries, &blobs).is_err());
    }
}

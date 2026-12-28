//! Diagnostic two-tree AST comparison; equality is not behavioral certification.
use crate::function_logic::{collect_function_records, qualified_function_name};
use crate::{CanonicalRustInventory, RustSemanticIndex, discover_git_tree};
use quote::ToTokens as _;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Serialize)]
pub struct RelocationDiff {
    pub before_tree: String,
    pub after_tree: String,
    pub unchanged_functions: usize,
    pub exact_body_relocations: usize,
    pub differences: Vec<FunctionDifference>,
}

#[derive(Serialize)]
pub struct FunctionDifference {
    pub before: Vec<String>,
    pub after: Vec<String>,
    pub reasons: BTreeSet<String>,
}

struct Function {
    identity: String,
    target: String,
    signature: String,
    body: String,
    implementation: String,
    bindings: String,
    attributes: String,
    source: String,
}

impl Function {
    fn executable_syntax(&self) -> (&str, &str, &str, &str) {
        (
            &self.target,
            &self.signature,
            &self.body,
            &self.implementation,
        )
    }
}

/// Loads both exact Git archives with canonical Cargo discovery. The returned
/// report contains differences only, never a complete source/body/hash inventory.
pub fn relocation_diff(root: &Path, before: &str, after: &str) -> Result<RelocationDiff, String> {
    let read = |tree| {
        let candidate =
            discover_git_tree(root, tree).map_err(crate::format_inventory_violations)?;
        let inventory =
            CanonicalRustInventory::from_candidate(candidate.analysis_root(), &candidate)
                .map_err(crate::format_inventory_violations)?;
        Ok::<_, String>(functions(&RustSemanticIndex::from_inventory(inventory)))
    };
    let mut report = compare(read(before)?, read(after)?);
    report.before_tree = before.into();
    report.after_tree = after.into();
    Ok(report)
}

fn functions(index: &RustSemanticIndex) -> Vec<Function> {
    let mut result = Vec::new();
    for source in index.sources() {
        // Empty path yields source-local identities; the Cargo traversal supplies
        // the actual module prefix, including external files and inline parents.
        let records = collect_function_records("", source.syntax(), !source.is_production());
        for context in source.module_contexts() {
            let target = format!(
                "{}::{:?}::{}",
                context.target.package, context.target.kinds, context.target.name
            );
            let dependencies = context
                .target
                .resolved_dependencies
                .iter()
                .map(|dependency| {
                    (
                        &dependency.alias,
                        &dependency.package,
                        &dependency.version,
                        &dependency.source,
                    )
                })
                .collect::<Vec<_>>();
            for record in &records {
                let local = qualified_function_name(record)
                    .trim_start_matches("::")
                    .to_owned();
                let module = context.module.join("::");
                let identity = if module.is_empty() {
                    format!("{target}::{local}")
                } else {
                    format!("{target}::{module}::{local}")
                };
                let attributes = context
                    .attributes
                    .iter()
                    .chain(&record.context_attributes)
                    .chain(&record.attributes)
                    .map(|attribute| attribute.to_token_stream().to_string())
                    .collect::<Vec<_>>();
                result.push(Function {
                    identity,
                    target: target.clone(),
                    signature: record.signature.to_token_stream().to_string(),
                    body: record.syntax.to_token_stream().to_string(),
                    implementation: record.implementation_header.to_token_stream().to_string(),
                    bindings: format!(
                        "{};features={:?};dependencies={:?}",
                        record.review_binding_context(),
                        context.target.required_features,
                        dependencies
                    ),
                    attributes: format!("{attributes:?}"),
                    source: source.relative().to_string_lossy().into_owned(),
                });
            }
        }
    }
    result
}

fn compare(before: Vec<Function>, after: Vec<Function>) -> RelocationDiff {
    let mut report = RelocationDiff {
        before_tree: String::new(),
        after_tree: String::new(),
        unchanged_functions: 0,
        exact_body_relocations: 0,
        differences: Vec::new(),
    };
    let mut left = (0..before.len()).collect::<BTreeSet<_>>();
    let mut right = (0..after.len()).collect::<BTreeSet<_>>();
    let mut identities = BTreeMap::<&str, (Vec<usize>, Vec<usize>)>::new();
    for (index, function) in before.iter().enumerate() {
        identities
            .entry(&function.identity)
            .or_default()
            .0
            .push(index);
    }
    for (index, function) in after.iter().enumerate() {
        identities
            .entry(&function.identity)
            .or_default()
            .1
            .push(index);
    }
    for (old, new) in identities.values() {
        if let ([old], [new]) = (old.as_slice(), new.as_slice()) {
            compare_pair(&before[*old], &after[*new], &mut report);
            left.remove(old);
            right.remove(new);
        }
    }
    // Match a relocation only when its exact executable syntax is unique on
    // both sides. Shared bodies never authorize a guessed source association.
    let mut syntax = BTreeMap::new();
    for index in &left {
        syntax
            .entry(before[*index].executable_syntax())
            .or_insert_with(|| (Vec::new(), Vec::new()))
            .0
            .push(*index);
    }
    for index in &right {
        syntax
            .entry(after[*index].executable_syntax())
            .or_insert_with(|| (Vec::new(), Vec::new()))
            .1
            .push(*index);
    }
    for (old, new) in syntax.values() {
        if let ([old], [new]) = (old.as_slice(), new.as_slice()) {
            report.exact_body_relocations += 1;
            compare_pair(&before[*old], &after[*new], &mut report);
            left.remove(old);
            right.remove(new);
        } else if !old.is_empty() && !new.is_empty() {
            report.differences.push(FunctionDifference {
                before: old
                    .iter()
                    .map(|index| before[*index].identity.clone())
                    .collect(),
                after: new
                    .iter()
                    .map(|index| after[*index].identity.clone())
                    .collect(),
                reasons: BTreeSet::from([
                    "ambiguous exact syntax; no relocation correspondence proven".into(),
                ]),
            });
            for index in old {
                left.remove(index);
            }
            for index in new {
                right.remove(index);
            }
        }
    }
    for index in left {
        report.differences.push(FunctionDifference {
            before: vec![before[index].identity.clone()],
            after: Vec::new(),
            reasons: BTreeSet::from(["unmatched before function".into()]),
        });
    }
    for index in right {
        report.differences.push(FunctionDifference {
            before: Vec::new(),
            after: vec![after[index].identity.clone()],
            reasons: BTreeSet::from(["unmatched after function".into()]),
        });
    }
    report
}

fn compare_pair(before: &Function, after: &Function, report: &mut RelocationDiff) {
    let mut reasons = BTreeSet::new();
    for (changed, reason) in [
        (before.signature != after.signature, "signature changed"),
        (before.body != after.body, "body changed"),
        (
            before.implementation != after.implementation,
            "implementation declaration changed",
        ),
        (
            before.bindings != after.bindings,
            "import/alias/dependency binding context changed",
        ),
        (
            before.attributes != after.attributes,
            "attributes/cfg context changed",
        ),
        (
            before.identity != after.identity,
            "semantic identity changed; binding equivalence requires review",
        ),
        (
            before.source != after.source,
            "source location changed; location-sensitive macros require review",
        ),
    ] {
        if changed {
            reasons.insert(reason.into());
        }
    }
    if reasons.is_empty() {
        report.unchanged_functions += 1;
    } else {
        report.differences.push(FunctionDifference {
            before: vec![before.identity.clone()],
            after: vec![after.identity.clone()],
            reasons,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{Function, compare, relocation_diff};
    use std::process::Command;

    #[test]
    fn isolated_external_and_inline_module_contexts_bind_real_cargo_identity() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "relocation-context-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&root).expect("exclusively claim fixture");
        #[must_use]
        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).expect("retire owned fixture");
            }
        }
        let fixture = Fixture(root);
        let root = &fixture.0;
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname=\"relocation-context\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[package.metadata.repository-policy]\nsource-domain=\"runtime\"\n").unwrap();
        std::fs::write(
            root.join("Cargo.lock"),
            "version = 4\n[[package]]\nname = \"relocation-context\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "#[path=\"renamed.rs\"] mod actual;",
        )
        .unwrap();
        std::fs::write(
            root.join("src/renamed.rs"),
            "mod deep { fn run() -> u64 { 731 } }",
        )
        .unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec!["add", "-A"],
            vec![
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "base",
            ],
        ] {
            assert!(
                Command::new("git")
                    .args(args)
                    .current_dir(root)
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let index = std::fs::read(root.join(".git/index")).unwrap();
        let before = crate::discover_git_candidate(root).unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "mod actual { mod deep { fn run() -> u64 { 731 } } }",
        )
        .unwrap();
        std::fs::remove_file(root.join("src/renamed.rs")).unwrap();
        let after = crate::discover_git_candidate(root).unwrap();
        // Mutable checkout is no longer either candidate and must not supply ASTs.
        std::fs::write(root.join("src/lib.rs"), "not valid Rust").unwrap();
        let report = relocation_diff(root, before.tree_oid(), after.tree_oid()).unwrap();
        assert_eq!(report.differences.len(), 1);
        assert_eq!(report.differences[0].before, report.differences[0].after);
        assert!(report.differences[0].before[0].ends_with("::actual::deep::run"));
        assert!(!report.differences[0].reasons.contains("body changed"));
        assert!(
            report.differences[0]
                .reasons
                .iter()
                .any(|reason| reason.contains("source location"))
        );
        assert_eq!(std::fs::read(root.join(".git/index")).unwrap(), index);
    }
    fn function(identity: &str, body: &str) -> Function {
        Function {
            identity: identity.into(),
            target: "renamed::bin::fixture".into(),
            signature: "fn execute ()".into(),
            body: body.into(),
            implementation: String::new(),
            bindings: String::new(),
            attributes: String::new(),
            source: "src/a.rs".into(),
        }
    }
    #[test]
    fn exact_unique_relocation_does_not_certify_new_bindings() {
        let report = compare(
            vec![function("deep::old::execute", "{ actual () }")],
            vec![function("deep::new::execute", "{ actual () }")],
        );
        assert_eq!(report.exact_body_relocations, 1);
        assert_eq!(report.differences.len(), 1);
        assert!(
            report.differences[0]
                .reasons
                .iter()
                .any(|reason| reason.contains("binding equivalence"))
        );
    }
    #[test]
    fn signature_import_and_cfg_edits_are_not_body_parity() {
        let old = function("deep::execute", "{ actual () }");
        let mut new = function("deep::execute", "{ actual () }");
        new.signature = "fn execute (claim : bool)".into();
        new.bindings = "use decoy::actual".into();
        new.attributes = "cfg(test)".into();
        let report = compare(vec![old], vec![new]);
        assert_eq!(report.unchanged_functions, 0);
        assert_eq!(report.differences[0].reasons.len(), 3);
    }
    #[test]
    fn duplicate_bodies_and_removed_operations_never_get_guessed_matches() {
        let report = compare(
            vec![
                function("a", "{ same () }"),
                function("b", "{ same () }"),
                function("removed", "{ old () }"),
            ],
            vec![function("c", "{ same () }"), function("d", "{ same () }")],
        );
        assert_eq!(report.exact_body_relocations, 0);
        assert_eq!(report.differences.len(), 2);
        assert!(
            report
                .differences
                .iter()
                .any(|difference| difference.before == ["removed"])
        );
    }
}

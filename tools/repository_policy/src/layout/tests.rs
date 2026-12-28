use super::{LayoutConfig, RepositoryPolicyReport};
use crate::inventory::{CanonicalRustInventory, RustSemanticIndex};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn negative_fixtures_cover_every_layout_and_import_rule() {
    let repository = FixtureRepository::new();
    repository.write(
        "src/main.rs",
        "mod one;\nmod two_segment;\nmacro_rules! renamed_codegen_v9 { ($name:ident) => { renamed_nested_v9!($name); } }\nrenamed_codegen_v9! { RenamedGeneratedV9 }\nfn main() {}\n",
    );
    repository.write(
        "src/two_segment.rs",
        "use crate::one::renamed_item;\nuse crate::one::renamed_item as RenamedImportdeadbeef;\nuse crate::one::two as UnneededTwoAliasV9;\nfn accepted() { renamed_item(); }\n",
    );
    repository.write("build.rs", "mod build_support;\nfn main() {}\n");
    repository.write("build_support.rs", "pub fn emit() {}\n");
    repository.write("src/one.rs", "mod two;\n");
    repository.write("src/one/two.rs", "mod three;\n");
    repository.write("src/one/two/three.rs", "mod four;\n");
    repository.write(
        "src/one/two/three/four.rs",
        "use super::super::RenamedAncestorV9;\nfn oversized() {\n    use crate::one::two;\n    let _ = crate::one::renamed_item;\n    super::child::renamed_call_v9();\n}\n",
    );
    for index in 0..25 {
        repository.write(&format!("tests/case_{index}.rs"), "#[test]\nfn case() {}\n");
    }
    repository.finish();
    let inventory = CanonicalRustInventory::discover(repository.path())
        .expect("fixture inventory must be reachable");
    let index = RustSemanticIndex::from_inventory(inventory);
    let report = RepositoryPolicyReport::evaluate(
        &index,
        LayoutConfig {
            maximum_file_lines: 3,
            maximum_function_lines: 2,
            maximum_child_directories: 0,
            ..LayoutConfig::default()
        },
    );
    let rules = report
        .violations()
        .iter()
        .map(|violation| violation.rule)
        .collect::<BTreeSet<_>>();
    for expected in [
        "layout-directory-depth",
        "layout-direct-file-fanout",
        "layout-child-directory-fanout",
        "layout-file-lines",
        "layout-function-lines",
        "layout-tiny-fragment",
        "imports-module-scope",
        "imports-no-long-inline-crate-path",
        "imports-no-generated-alias",
        "imports-no-redundant-alias",
        "imports-no-ancestor-climb",
        "imports-super-immediate-only",
        "semantic-item-macro-expansion",
    ] {
        assert!(
            rules.contains(expected),
            "missing negative fixture for {expected}"
        );
    }
}

#[test]
fn external_item_macros_require_protocol_derived_output_identities() {
    let repository = FixtureRepository::new();
    repository.write(
        "src/lib.rs",
        r#"
std::thread_local! { static RENAMED_SLOT_V73: std::cell::Cell<u64> = const { std::cell::Cell::new(0) }; }
criterion_group!(renamed_benches_v73, renamed_case_v73);
criterion_main!(renamed_benches_v73);
compile_error!("this builtin emits no item");
"#,
    );
    repository.finish();
    let inventory = CanonicalRustInventory::discover(repository.path()).unwrap();
    let index = RustSemanticIndex::from_inventory(inventory);
    let report = RepositoryPolicyReport::evaluate(
        &index,
        LayoutConfig {
            minimum_non_facade_code_lines: 0,
            ..LayoutConfig::default()
        },
    );
    assert!(
        report
            .violations()
            .iter()
            .all(|violation| violation.rule != "semantic-item-macro-expansion"),
        "known external protocols must be structurally indexed: {:?}",
        report.violations()
    );
    assert_eq!(report.macro_expansions().len(), 3);
    assert!(report.macro_expansions().iter().any(|record| {
        record.macro_identity == "external::thread_local"
            && record
                .generated_signatures
                .iter()
                .any(|signature| signature.contains("RENAMED_SLOT_V73"))
    }));
    assert!(report.macro_expansions().iter().any(|record| {
        record.macro_identity == "external::criterion_group"
            && record.generated_signatures == ["fn renamed_benches_v73"]
    }));
    assert!(report.macro_expansions().iter().any(|record| {
        record.macro_identity == "external::criterion_main"
            && record.generated_signatures == ["fn main"]
    }));
}

#[test]
fn external_item_looking_input_and_marker_spoof_cannot_earn_expansion_credit() {
    let repository = FixtureRepository::new();
    repository.write(
        "src/lib.rs",
        r#"
#[doc = "pkthere-generated-item|SpoofedV94|struct SpoofedV94"]
renamed_external_v94! { struct SpoofedV94; }
"#,
    );
    repository.finish();
    let inventory = CanonicalRustInventory::discover(repository.path()).unwrap();
    let index = RustSemanticIndex::from_inventory(inventory);
    let report = RepositoryPolicyReport::evaluate(
        &index,
        LayoutConfig {
            minimum_non_facade_code_lines: 0,
            ..LayoutConfig::default()
        },
    );
    let expansion_violations = report
        .violations()
        .iter()
        .filter(|violation| violation.rule == "semantic-item-macro-expansion")
        .collect::<Vec<_>>();
    assert_eq!(expansion_violations.len(), 1);
    assert!(
        expansion_violations[0]
            .detail
            .contains("renamed_external_v94")
    );
    assert!(report.macro_expansions().is_empty());
}

#[test]
fn unowned_tracked_rust_source_fails_closed() {
    let repository = FixtureRepository::new();
    repository.write("src/main.rs", "fn main() {}\n");
    repository.write("src/forgotten/deep/hidden.rs", "struct RenamedHidden;\n");
    repository.finish();
    let violations =
        CanonicalRustInventory::discover(repository.path()).expect_err("unowned source must fail");
    assert!(violations.iter().any(|violation| {
        violation.path.ends_with("hidden.rs")
            && violation
                .detail
                .contains("not reachable from any Cargo target")
    }));
}

#[test]
fn declared_repository_tooling_target_is_never_a_production_hot_path() {
    let repository = FixtureRepository::new();
    repository.write(
        "Cargo.toml",
        "[package]\nname='renamed-tool-v41'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='repository-tooling'\n",
    );
    repository.write("src/lib.rs", "pub fn load() {}\n");
    repository.finish();
    let inventory = CanonicalRustInventory::discover(repository.path()).unwrap();
    assert_eq!(inventory.sources().len(), 1);
    assert!(!inventory.sources()[0].is_production());
}

#[test]
fn declared_test_support_target_is_never_a_production_hot_path() {
    let repository = FixtureRepository::new();
    repository.write(
        "Cargo.toml",
        "[package]\nname='renamed-fixture-runtime-v82'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='test-support'\n",
    );
    repository.write("src/lib.rs", "pub fn renamed_socket_fixture_v82() {}\n");
    repository.finish();
    let inventory = CanonicalRustInventory::discover(repository.path()).unwrap();
    assert_eq!(inventory.sources().len(), 1);
    assert!(!inventory.sources()[0].is_production());
}

#[test]
fn cfg_test_module_is_owned_but_not_production_reachable() {
    let repository = FixtureRepository::new();
    repository.write(
        "src/lib.rs",
        "pub fn serving() {}\n#[cfg(test)] mod renamed_deep_fixture_v19;\n",
    );
    repository.write(
        "src/renamed_deep_fixture_v19.rs",
        "pub struct ModeledOwnerV19;\n",
    );
    repository.finish();
    let inventory = CanonicalRustInventory::discover(repository.path()).unwrap();
    let test_source = inventory
        .sources()
        .iter()
        .find(|source| source.relative().ends_with("renamed_deep_fixture_v19.rs"))
        .expect("cfg(test) fixture source");
    assert!(!test_source.is_production());
    assert!(!test_source.owners().is_empty());
}

#[test]
fn missing_package_source_domain_fails_closed() {
    let repository = FixtureRepository::new();
    repository.write(
        "Cargo.toml",
        "[package]\nname='renamed-unclassified-v61'\nversion='0.0.0'\nedition='2024'\n",
    );
    repository.write("src/lib.rs", "pub fn renamed_entry_v61() {}\n");
    repository.finish();
    let violations = CanonicalRustInventory::discover(repository.path())
        .expect_err("unclassified package domain must fail");
    assert!(violations.iter().any(|violation| {
        violation
            .detail
            .contains("missing repository-policy source-domain classification")
    }));
}

#[must_use]
struct FixtureRepository {
    root: PathBuf,
}

impl FixtureRepository {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "pkthere-repository-policy-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("create fixture repository");
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.0.0'\nedition='2024'\n[package.metadata.repository-policy]\nsource-domain='runtime'\n",
        )
        .expect("write fixture manifest");
        let status = Command::new("git")
            .current_dir(&root)
            .args(["init", "--quiet"])
            .status()
            .expect("initialize fixture Git repository");
        assert!(status.success());
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, relative: &str, source: &str) {
        let path = self.root.join(relative);
        std::fs::create_dir_all(path.parent().expect("fixture source parent"))
            .expect("create fixture source directory");
        std::fs::write(path, source).expect("write fixture source");
    }

    fn finish(&self) {
        let status = Command::new("cargo")
            .current_dir(&self.root)
            .arg("generate-lockfile")
            .status()
            .expect("generate fixture lockfile");
        assert!(status.success());
    }
}

impl Drop for FixtureRepository {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.root));
    }
}

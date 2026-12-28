use super::{PolicyFinding, WorkspaceAnalysis, WorkspaceInventory};
use crate::common::canonical_rust_index;
use pkthere_test_support::test_paths;
use proc_macro2::Span;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;

pub(super) fn workspace_analysis() -> Rc<WorkspaceAnalysis> {
    thread_local! {
        static ANALYSIS: OnceCell<Rc<WorkspaceAnalysis>> = const { OnceCell::new() };
    }
    ANALYSIS.with(|analysis| Rc::clone(analysis.get_or_init(|| Rc::new(build_analysis()))))
}

pub(super) fn policy_findings() -> Cow<'static, [PolicyFinding]> {
    static FINDINGS: OnceLock<(String, Vec<PolicyFinding>)> = OnceLock::new();
    cached_owned(&FINDINGS, candidate_cache_identity(), || {
        workspace_analysis()
            .parsed
            .values()
            .flat_map(|parsed| parsed.findings.iter().cloned())
            .collect()
    })
}

fn cached_owned<'cache, T: Clone>(
    cache: &'cache OnceLock<(String, Vec<T>)>,
    identity: Option<String>,
    build: impl FnOnce() -> Vec<T>,
) -> Cow<'cache, [T]> {
    let Some(identity) = identity else {
        return Cow::Owned(build());
    };
    let cached = cache.get_or_init(|| (identity.clone(), build()));
    assert_eq!(
        cached.0, identity,
        "one policy process cannot reuse results across candidate identities"
    );
    Cow::Borrowed(&cached.1)
}

fn candidate_cache_identity() -> Option<String> {
    static VERIFIED: OnceLock<(PathBuf, String)> = OnceLock::new();
    let configured = env::var_os("PKTHERE_CANDIDATE_PLAN")?;
    let path = PathBuf::from(configured)
        .canonicalize()
        .expect("configured candidate plan must be canonicalizable");
    let configured_bytes = fs::read(&path).expect("configured candidate plan must be readable");
    let plan: serde_json::Value = serde_json::from_slice(&configured_bytes)
        .expect("configured candidate plan must contain JSON");
    let object_format = plan["object_format"]
        .as_str()
        .expect("configured candidate plan must identify its Git object format");
    let tree = plan["candidate_tree"]
        .as_str()
        .expect("configured candidate plan must identify its candidate tree");
    let identity = format!(
        "{}\0{}",
        path.display(),
        String::from_utf8_lossy(&configured_bytes)
    );
    let verified = VERIFIED.get_or_init(|| {
        pkthere_repository_policy::require_candidate_execution_tree(
            &repo_root(),
            object_format,
            tree,
        )
        .expect("policy cache requires an exact isolated candidate root");
        (path.clone(), identity.clone())
    });
    assert_eq!(
        verified,
        &(path, identity.clone()),
        "one policy process cannot switch configured candidate identity"
    );
    Some(identity)
}

fn build_analysis() -> WorkspaceAnalysis {
    let index = canonical_rust_index::index();
    let repository = index.repository();
    let rust = repository.rust();
    let inventory = WorkspaceInventory {
        repo_root: repository.root().to_path_buf(),
        manifests: repository
            .candidate()
            .entries()
            .iter()
            .map(|entry| entry.relative())
            .filter(|path| path.file_name().is_some_and(|name| name == "Cargo.toml"))
            .map(|path| repository.root().join(path))
            .collect(),
        has_custom_build_target: rust.sources().iter().any(|source| {
            source
                .owners()
                .iter()
                .any(|owner| owner.kinds.contains("custom-build"))
        }),
    };
    let parsed = rust
        .sources()
        .iter()
        .map(|source| {
            (
                source.absolute().to_path_buf(),
                super::analyze_classified_rust_syntax(
                    &source.relative().to_string_lossy(),
                    source.syntax(),
                    source.is_production(),
                ),
            )
        })
        .collect();
    WorkspaceAnalysis { inventory, parsed }
}

pub(super) fn parse_file(path: &str, source: &str) -> syn::File {
    syn::parse_file(source).unwrap_or_else(|error| panic!("failed to parse {path}: {error}"))
}

pub(super) fn source_line(span: Span) -> usize {
    span.start().line
}

pub(super) fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .expect("canonical repository root")
}

pub(super) fn relative(root: &Path, path: &Path) -> String {
    test_paths::render_repo_relative_path(root, path)
}

pub(super) fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::cached_owned;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, OnceLock};
    use std::thread;

    #[test]
    fn owned_policy_results_are_built_once_across_fresh_test_threads() {
        let cache = Arc::new(OnceLock::new());
        let builds = Arc::new(AtomicUsize::new(0));
        let threads = (0..4)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let builds = Arc::clone(&builds);
                thread::spawn(move || {
                    let findings = cached_owned(&cache, Some("candidate-v83".into()), || {
                        builds.fetch_add(1, Ordering::SeqCst);
                        vec!["renamed-family-v83"]
                    });
                    assert_eq!(findings.as_ref(), ["renamed-family-v83"]);
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            thread.join().expect("policy result reader");
        }
        assert_eq!(builds.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn mutable_or_changed_candidate_results_are_never_shared() {
        static CACHE: OnceLock<(String, Vec<&'static str>)> = OnceLock::new();
        let first = cached_owned(&CACHE, Some("candidate-first".into()), || vec!["first"]);
        assert_eq!(first.as_ref(), ["first"]);
        assert!(
            std::panic::catch_unwind(|| {
                let _ = cached_owned(&CACHE, Some("candidate-second".into()), || vec!["second"]);
            })
            .is_err()
        );

        static MUTABLE: OnceLock<(String, Vec<&'static str>)> = OnceLock::new();
        assert_eq!(
            cached_owned(&MUTABLE, None, || vec!["fresh-a"]).as_ref(),
            ["fresh-a"]
        );
        assert_eq!(
            cached_owned(&MUTABLE, None, || vec!["fresh-b"]).as_ref(),
            ["fresh-b"]
        );
        assert!(MUTABLE.get().is_none());
    }
}

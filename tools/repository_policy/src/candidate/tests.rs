use super::source::{classify_regular_source, shebang_kind};
use super::{
    CandidateSourceKind, candidate_execution_root, discover_git_candidate, discover_git_tree,
    discover_persistent_git_candidate, parse_tree_records, require_candidate_execution_tree,
    source_kind_from_extension,
};
use crate::{CanonicalRustInventory, RustSemanticIndex};
use std::io::Cursor;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStringExt;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::rc::Rc;

pub(super) fn initialize_fixture(fixture: &Path) {
    let status = Command::new("git")
        .args(["init", "--quiet"])
        .current_dir(fixture)
        .status()
        .expect("initialize fixture repository");
    assert!(status.success());
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=Candidate Fixture",
            "-c",
            "user.email=candidate@example.invalid",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "base",
        ])
        .current_dir(fixture)
        .status()
        .expect("commit fixture base");
    assert!(status.success());
}

pub(super) fn commit_all(fixture: &Path, message: &str) {
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(fixture)
            .status()
            .expect("stage fixture")
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Candidate Fixture",
                "-c",
                "user.email=candidate@example.invalid",
                "commit",
                "--quiet",
                "-m",
                message
            ])
            .current_dir(fixture)
            .status()
            .expect("commit fixture")
            .success()
    );
}

pub(super) fn fixture_path(label: &str) -> PathBuf {
    super::temporary_path(label)
}

#[test]
fn restored_git_modes_cannot_hide_changed_or_missing_archive_bytes() {
    let root = fixture_path("candidate-executable-modes");
    let source = root.join("source");
    let extracted = root.join("extracted");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(&extracted).unwrap();
    initialize_fixture(&source);
    initialize_fixture(&extracted);
    let relative = "script with space.sh";
    let content = b"#!/bin/sh\nexit 0\n";
    std::fs::write(source.join(relative), content).unwrap();
    std::fs::write(extracted.join(relative), content).unwrap();
    for repository in [&source, &extracted] {
        assert!(
            Command::new("git")
                .current_dir(repository)
                .args(["add", "--", relative])
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("git")
            .current_dir(&source)
            .args(["update-index", "--chmod=+x", "--", relative])
            .status()
            .unwrap()
            .success()
    );
    let expected = super::git_string(&source, "expected mode tree", &["write-tree"]);
    assert!(
        Command::new("git")
            .current_dir(&extracted)
            .args(["update-index", "--chmod=-x", "--", relative])
            .status()
            .unwrap()
            .success()
    );
    let context = super::GitCaptureContext::new(&extracted).unwrap();
    super::restore_expected_executable_modes(&source, &expected, &context, &extracted).unwrap();
    assert_eq!(
        super::git_string(&extracted, "restored mode tree", &["write-tree"]),
        expected
    );
    std::fs::write(extracted.join(relative), b"changed bytes\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(&extracted)
            .args(["add", "--", relative])
            .status()
            .unwrap()
            .success()
    );
    super::restore_expected_executable_modes(&source, &expected, &context, &extracted).unwrap();
    assert_ne!(
        super::git_string(&extracted, "changed mode tree", &["write-tree"]),
        expected
    );
    std::fs::remove_file(extracted.join(relative)).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&extracted)
            .args(["add", "-u", "--", relative])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        super::restore_expected_executable_modes(&source, &expected, &context, &extracted).is_err()
    );
    drop(context);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn blob_batch_protocol_requires_exact_identity_size_and_delimiters() {
    let mut input = Cursor::new(b"opaque-id blob 5\n\0a\nb\xff\nanother-opaque-id blob 0\n\n");
    assert_eq!(
        super::read_blob_response(&mut input, "opaque-id").unwrap(),
        b"\0a\nb\xff"
    );
    assert!(
        super::read_blob_response(&mut input, "another-opaque-id")
            .unwrap()
            .is_empty()
    );
    assert_eq!(input.position() as usize, input.get_ref().len());
    let malformed: &[&[u8]] = &[
        b"",
        b"other-id blob 0\n\n",
        b"opaque-id tree 0\n\n",
        b"opaque-id blob\n\n",
        b"opaque-id blob invalid\n\n",
        b"opaque-id blob +0\n\n",
        b"opaque-id blob -1\n\n",
        b"opaque-id blob 184467440737095516150\n\n",
        b"opaque-id blob 0 extra\n\n",
        b"opaque-id  blob 0\n\n",
        b"opaque-id blob 0",
        b"opaque-id blob 2\nx",
        b"opaque-id blob 1\nx",
        b"opaque-id blob 1\nxy",
        b"opaque-id blob 0\r\n\n",
        b"\xff blob 0\n\n",
    ];
    for payload in malformed {
        assert!(
            super::read_blob_response(&mut Cursor::new(payload), "opaque-id").is_err(),
            "invalid batch frame: {payload:?}"
        );
    }
}

#[test]
fn whole_tree_attribute_exchange_drains_both_protocol_pipes() {
    let fixture = fixture_path("large-attribute-protocol-fixture");
    std::fs::create_dir(&fixture).unwrap();
    initialize_fixture(&fixture);
    // Synthetic query paths exercise Git's lexical protocol, not a repository
    // ownership inventory. Both the request and response exceed pipe capacity.
    let entries = (0..8192)
        .map(|ordinal| super::RawTreeEntry {
            relative: PathBuf::from(format!(
                "renamed/nested/domain/long-enough-to-exceed-pipe-capacity/source-{ordinal}.rs"
            )),
            mode: 0o100644,
            oid: "not-read-by-attribute-protocol".to_owned(),
        })
        .collect::<Vec<_>>();
    let mut violations = Vec::new();
    super::validate_candidate_attributes(
        &super::GitCaptureContext::new(&fixture).unwrap(),
        &fixture.join(".git/index"),
        &entries,
        &mut violations,
    );
    assert!(violations.is_empty(), "{violations:?}");
    std::fs::remove_dir_all(&fixture).unwrap();
}

#[test]
fn temporary_index_claim_preserves_foreign_paths_and_retires_all_owned_files() {
    let fixture = fixture_path("temporary-index-ownership-fixture");
    std::fs::create_dir(&fixture).unwrap();
    let foreign = fixture.join("foreign");
    std::fs::create_dir(&foreign).unwrap();
    let marker = foreign.join("index");
    std::fs::write(&marker, "original index bytes").unwrap();
    for path in [&foreign, &marker] {
        assert!(super::archive::TemporaryIndex::claim(path.to_path_buf()).is_err());
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "original index bytes"
        );
    }
    #[cfg(unix)]
    {
        let alias = fixture.join("foreign-alias");
        symlink(&foreign, &alias).unwrap();
        assert!(super::archive::TemporaryIndex::claim(alias.clone()).is_err());
        assert!(alias.is_symlink());
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap(),
            "original index bytes"
        );
    }
    let private = fixture.join("owned");
    let owner = super::archive::TemporaryIndex::claim(private.clone()).unwrap();
    std::fs::write(owner.path(), "temporary index bytes").unwrap();
    std::fs::write(private.join("index.lock"), "unfinished Git write").unwrap();
    std::fs::write(private.join("sharedindex.fixture"), "owned split index").unwrap();
    drop(owner);
    assert!(!private.exists());
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "original index bytes"
    );
    std::fs::remove_dir_all(&fixture).unwrap();
}

#[test]
fn exact_tree_analysis_never_substitutes_head_index_or_worktree() {
    let fixture = fixture_path("explicit-tree-analysis-fixture");
    std::fs::create_dir_all(&fixture).unwrap();
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("original.rs"), "fn original() {}\n").unwrap();
    commit_all(&fixture, "first tree");
    let old_tree = super::git_string(
        &fixture,
        "first fixture tree",
        &["rev-parse", "HEAD^{tree}"],
    );
    std::fs::rename(fixture.join("original.rs"), fixture.join("renamed.rs")).unwrap();
    commit_all(&fixture, "renamed tree");
    std::fs::write(fixture.join("renamed.rs"), "fn staged() {}\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(&fixture)
            .args(["add", "-A"])
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(fixture.join("renamed.rs"), "fn unstaged() {}\n").unwrap();
    std::fs::write(fixture.join("new.rs"), "fn untracked() {}\n").unwrap();
    let real_index = std::fs::read(fixture.join(".git/index")).unwrap();
    let head = super::git_string(&fixture, "fixture HEAD", &["rev-parse", "HEAD"]);
    let old = discover_git_tree(&fixture, &old_tree).expect("analyze existing exact tree");
    assert_eq!(old.tree_oid(), old_tree);
    assert!(old.differs_from_head());
    assert_eq!(old.sources().len(), 1);
    assert_eq!(old.sources()[0].relative(), Path::new("original.rs"));
    assert_eq!(old.sources()[0].text(), "fn original() {}\n");
    assert!(!old.analysis_root().join("renamed.rs").exists());
    assert!(!old.analysis_root().join("new.rs").exists());
    for invalid in [
        "HEAD",
        "HEAD^{tree}",
        head.as_str(),
        &old_tree[..8],
        "--help",
        "missing",
    ] {
        assert!(
            discover_git_tree(&fixture, invalid).is_err(),
            "not an exact tree: {invalid}"
        );
    }
    assert_eq!(
        std::fs::read(fixture.join(".git/index")).unwrap(),
        real_index
    );
    assert_eq!(
        super::git_string(&fixture, "unchanged fixture HEAD", &["rev-parse", "HEAD"]),
        head
    );
    assert_eq!(
        std::fs::read_to_string(fixture.join("renamed.rs")).unwrap(),
        "fn unstaged() {}\n"
    );
    drop(old);
    std::fs::remove_dir_all(&fixture).unwrap();
}

#[test]
fn archive_materialization_refuses_preexisting_destination_without_cleanup() {
    let fixture = fixture_path("archive-exclusive-destination-fixture");
    std::fs::create_dir_all(&fixture).unwrap();
    initialize_fixture(&fixture);
    let tree = super::git_string(&fixture, "fixture tree", &["rev-parse", "HEAD^{tree}"]);
    let format = super::git_string(
        &fixture,
        "fixture object format",
        &["rev-parse", "--show-object-format"],
    );
    let serial = super::TEMPORARY_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let destination = fixture.parent().unwrap().join(format!(
        ".pkthere-candidate-root-{}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir(&destination).unwrap();
    let marker = destination.join("foreign-input.rs");
    std::fs::write(&marker, "must not merge or remove").unwrap();
    let result = super::archive::materialize_candidate(&fixture, &format, &tree, serial);
    assert!(result.is_err());
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap(),
        "must not merge or remove"
    );
    assert!(!destination.join(".git").exists());
    std::fs::remove_dir_all(&destination).unwrap();
    std::fs::remove_dir_all(&fixture).unwrap();
}

#[test]
fn archive_outputs_preserve_foreign_files_and_retire_failed_materialization() {
    let fixture = fixture_path("archive-output-ownership-fixture");
    std::fs::create_dir(&fixture).unwrap();
    initialize_fixture(&fixture);
    let tree = super::git_string(&fixture, "fixture tree", &["rev-parse", "HEAD^{tree}"]);
    let format = super::git_string(
        &fixture,
        "fixture object format",
        &["rev-parse", "--show-object-format"],
    );
    let serial = super::TEMPORARY_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let destination = fixture.parent().unwrap().join(format!(
        ".pkthere-candidate-root-{}-{serial}",
        std::process::id(),
    ));
    let archive = destination.with_extension("tar");
    std::fs::write(&archive, b"foreign archive bytes").unwrap();
    assert!(super::archive::materialize_candidate(&fixture, &format, &tree, serial).is_err());
    assert!(
        !destination.exists(),
        "failed extraction workspace must retire"
    );
    assert_eq!(std::fs::read(&archive).unwrap(), b"foreign archive bytes");
    std::fs::remove_file(&archive).unwrap();
    let foreign = fixture.join("foreign.tar");
    std::fs::write(&foreign, b"existing published archive").unwrap();
    #[cfg(unix)]
    {
        symlink(&foreign, &archive).unwrap();
        assert!(super::archive::materialize_candidate(&fixture, &format, &tree, serial).is_err());
        assert!(!destination.exists());
        assert_eq!(
            std::fs::read(&foreign).unwrap(),
            b"existing published archive"
        );
        assert!(archive.is_symlink());
        std::fs::remove_file(&archive).unwrap();
    }
    let temporary = fixture.join(format!(
        ".candidate-archive-{}-{serial}.tmp",
        std::process::id(),
    ));
    std::fs::write(&temporary, b"foreign in-progress output").unwrap();
    assert!(super::archive::publish_tree_archive(&fixture, &tree, &foreign, serial).is_err());
    assert_eq!(
        std::fs::read(&temporary).unwrap(),
        b"foreign in-progress output"
    );
    assert_eq!(
        std::fs::read(&foreign).unwrap(),
        b"existing published archive"
    );
    std::fs::remove_dir_all(&fixture).unwrap();
}

#[test]
fn isolated_archive_outlives_capture_and_every_shared_analysis_owner() {
    let fixture = fixture_path("candidate-analysis-lifetime-fixture");
    std::fs::create_dir_all(fixture.join("src")).expect("create source fixture");
    std::fs::create_dir_all(fixture.join("ci/policy")).expect("create review fixture");
    initialize_fixture(&fixture);
    std::fs::write(
        fixture.join("Cargo.toml"),
        "[package]\nname = \"archive-lifetime-fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[package.metadata.repository-policy]\nsource-domain = \"runtime\"\n",
    )
    .expect("write Cargo fixture");
    std::fs::write(
        fixture.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"archive-lifetime-fixture\"\nversion = \"0.1.0\"\n",
    )
    .expect("write locked Cargo fixture");
    std::fs::write(
        fixture.join("src/lib.rs"),
        "pub fn candidate_value() -> u64 { 7 }\n",
    )
    .expect("write candidate source");
    std::fs::write(
        fixture.join("ci/policy/reviewed_facts.json"),
        r#"{"schema":2,"unsafe_reviews":{},"transition_reviews":{}}"#,
    )
    .expect("write review facts");
    commit_all(&fixture, "archive lifetime fixture");
    let real_index = std::fs::read(fixture.join(".git/index")).expect("read fixture real index");
    let candidate = discover_git_candidate(&fixture).expect("capture exact candidate");
    let isolated = candidate.analysis_root().to_path_buf();
    let mismatched = CanonicalRustInventory::from_candidate(&fixture, &candidate)
        .expect_err("live checkout is not the candidate analysis root");
    assert!(
        mismatched[0]
            .detail
            .contains("does not belong to the captured candidate")
    );
    let index = Rc::new(RustSemanticIndex::from_inventory(
        CanonicalRustInventory::from_candidate(&isolated, &candidate).expect("candidate analysis"),
    ));
    let shared = Rc::clone(&index);
    drop(candidate);
    assert!(
        isolated.is_dir(),
        "capture drop must not retire live analysis bytes"
    );
    std::fs::write(
        fixture.join("ci/policy/reviewed_facts.json"),
        "invalid live checkout review",
    )
    .expect("mutate checkout after capture");
    let reviewed = crate::reviewed_facts::read(index.root())
        .expect("load isolated review bytes after capture drop");
    assert!(reviewed.unsafe_reviews.is_empty());
    assert!(reviewed.transition_reviews.is_empty());
    drop(index);
    assert!(shared.root().join("src/lib.rs").is_file());
    drop(shared);
    assert!(
        !isolated.exists(),
        "last analysis owner retires temporary archive"
    );

    std::fs::write(
        fixture.join("ci/policy/reviewed_facts.json"),
        r#"{"schema":2,"unsafe_reviews":{},"transition_reviews":{}}"#,
    )
    .expect("restore fixture review");
    let discovered =
        crate::load(&fixture).expect("ordinary discovery retains capture ownership internally");
    let discovered_root = discovered.root().to_path_buf();
    crate::reviewed_facts::read(&discovered_root).expect("late policy reads exact captured review");
    drop(discovered);
    assert!(!discovered_root.exists());
    assert_eq!(
        std::fs::read(fixture.join(".git/index")).expect("read preserved index"),
        real_index
    );
    std::fs::remove_dir_all(&fixture).expect("remove lifetime fixture");
}

#[test]
fn source_kinds_distinguish_stubs_and_renamed_deep_scripts() {
    assert_eq!(
        source_kind_from_extension(Path::new("deep/renamed/hidden_owner.pyi")),
        Some(CandidateSourceKind::PythonStub)
    );
    assert_eq!(
        shebang_kind(b"#!/usr/bin/env -S python3 -u\n"),
        Some(CandidateSourceKind::Python)
    );
    assert_eq!(
        shebang_kind(b"#!/bin/dash\n"),
        Some(CandidateSourceKind::Shell)
    );
    assert_eq!(
        source_kind_from_extension(Path::new("deep/harness/Dockerfile")),
        Some(CandidateSourceKind::Dockerfile)
    );
}

#[test]
fn git_tree_protocol_never_silently_discards_malformed_membership() {
    let valid = b"100644 blob opaque-variable-length-oid\tnested/renamed/source.rs\0";
    let malformed: &[&[u8]] = &[
        b"",
        b"no-tab",
        b"100644\tfile",
        b"invalid blob oid\tfile",
        b"100644 blob\tfile",
        b"100644 blob \tfile",
        b"100644  blob oid\tfile",
        b"100644 blob oid extra\tfile",
        b"100644 blob oid\t",
        b"100644 commit oid\tfile",
        b"160000 blob oid\tfile",
        b"040000 tree oid\tfile",
        b"100644 blob \xff\tfile",
    ];
    for record in malformed {
        let mut output = valid.to_vec();
        output.extend_from_slice(record);
        output.push(0);
        let mut violations = Vec::new();
        parse_tree_records(&output, &mut violations);
        assert_eq!(
            violations.len(),
            1,
            "malformed membership record {record:?}"
        );
    }
    let mut violations = Vec::new();
    assert!(parse_tree_records(&valid[..valid.len() - 1], &mut violations).is_empty());
    assert_eq!(
        violations.len(),
        1,
        "a missing final NUL cannot truncate source scope"
    );
    violations.clear();
    let mut duplicate = valid.to_vec();
    duplicate.extend_from_slice(valid);
    parse_tree_records(&duplicate, &mut violations);
    assert_eq!(
        violations.len(),
        1,
        "duplicate source membership cannot be collapsed"
    );
    violations.clear();
    assert!(parse_tree_records(b"", &mut violations).is_empty());
    assert!(violations.is_empty(), "an empty Git tree is valid protocol");
}

#[test]
fn git_tree_protocol_preserves_opaque_identity_and_path_separators() {
    let mut violations = Vec::new();
    let entries = parse_tree_records(
        b"100755 blob opaque-identity\tdeep/renamed\tline\r\n.py\0\
          120000 blob another-opaque-identity\tlink\0\
          160000 commit short\tsubmodule\0",
        &mut violations,
    );
    assert!(violations.is_empty(), "{violations:?}");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].relative, Path::new("deep/renamed\tline\r\n.py"));
    assert_eq!(entries[0].oid, "opaque-identity");
    assert_eq!(entries[0].mode, 0o100755);
    // The consumer rejects gitlinks/governed symlinks; discovery must never
    // erase them first and produce a false source-universe equality.
    assert_eq!(entries[1].mode, 0o120000);
    assert_eq!(entries[2].mode, 0o160000);
}

#[test]
fn prohibited_filter_is_rejected_without_running_its_driver() {
    for setting in ["clean", "process"] {
        let fixture = fixture_path("candidate-filter-fixture");
        std::fs::create_dir_all(fixture.join("nested/domain")).expect("create fixture");
        initialize_fixture(&fixture);
        let index_before = std::fs::read(fixture.join(".git/index")).expect("real index");
        for (key, value) in [
            (
                format!("filter.RenamedDriver.{setting}"),
                "printf invoked > .git/filter-invoked; cat",
            ),
            ("filter.RenamedDriver.required".to_owned(), "true"),
        ] {
            assert!(
                Command::new("git")
                    .args(["config", &key, value])
                    .current_dir(&fixture)
                    .status()
                    .expect("configure fixture filter")
                    .success()
            );
        }
        std::fs::write(
            fixture.join(".gitattributes"),
            "*.rs filter=RenamedDriver\n",
        )
        .expect("write active filter attribute");
        std::fs::write(
            fixture.join("nested/domain/renamed.rs"),
            "pub fn source() {}\n",
        )
        .expect("write governed source");
        let violations = discover_git_candidate(&fixture).expect_err("active filter is forbidden");
        assert!(
            violations
                .iter()
                .any(|entry| entry.detail.contains("filter=RenamedDriver"))
        );
        assert!(
            !fixture.join(".git/filter-invoked").exists(),
            "rejected {setting} driver executed"
        );
        assert_eq!(
            std::fs::read(fixture.join(".git/index")).expect("real index after"),
            index_before
        );
        std::fs::remove_file(fixture.join(".gitattributes")).expect("remove active attribute");
        let candidate = discover_git_candidate(&fixture).expect("inactive filter has no effect");
        assert!(!fixture.join(".git/filter-invoked").exists());
        drop(candidate);
        std::fs::remove_dir_all(&fixture).expect("remove fixture");
    }
}

#[test]
fn new_filter_after_configuration_capture_cannot_execute() {
    let fixture = fixture_path("racing-filter-configuration");
    std::fs::create_dir(&fixture).unwrap();
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("source.rs"), "fn original() {}\n").unwrap();
    commit_all(&fixture, "original source");
    let real_index = std::fs::read(fixture.join(".git/index")).unwrap();
    let context = super::GitCaptureContext::new(&fixture).unwrap();
    let index = super::archive::TemporaryIndex::new().unwrap();
    let mut initialize = context.command();
    initialize
        .env("GIT_INDEX_FILE", index.path())
        .args(["read-tree", "HEAD"]);
    super::run_checked(&mut initialize, "initialize frozen configuration fixture").unwrap();
    // Prepare the real capture command first. The old enumerate-and-disable
    // implementation did not know this new driver and executed it at this point.
    let mut add = context.command();
    add.env("GIT_INDEX_FILE", index.path())
        .args(["add", "-A", "--", ":/"]);
    for (key, value) in [
        (
            "filter.AfterFreeze.clean",
            "printf invoked > filter-invoked; cat",
        ),
        ("filter.AfterFreeze.required", "true"),
    ] {
        assert!(
            Command::new("git")
                .current_dir(&fixture)
                .args(["config", key, value])
                .status()
                .unwrap()
                .success()
        );
    }
    std::fs::write(fixture.join(".gitattributes"), "*.rs filter=AfterFreeze\n").unwrap();
    std::fs::write(fixture.join("source.rs"), "fn changed() {}\n").unwrap();
    super::run_checked(&mut add, "capture after racing driver installation").unwrap();
    assert!(!fixture.join("filter-invoked").exists());
    assert_eq!(
        std::fs::read(fixture.join(".git/index")).unwrap(),
        real_index
    );
    let mut read = context.command();
    read.env("GIT_INDEX_FILE", index.path())
        .args(["show", ":source.rs"]);
    assert_eq!(
        super::run_checked(&mut read, "read unfiltered candidate source").unwrap(),
        b"fn changed() {}\n"
    );
    assert!(
        discover_git_candidate(&fixture)
            .unwrap_err()
            .iter()
            .any(|entry| entry.detail.contains("filter=AfterFreeze"))
    );
    assert!(!fixture.join("filter-invoked").exists());
    drop((context, index));
    std::fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn frozen_capture_preserves_worktree_and_split_index_configuration() {
    let fixture = fixture_path("frozen-worktree-configuration");
    let checkout = fixture_path("frozen-linked-checkout");
    std::fs::create_dir(&fixture).unwrap();
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("source.rs"), "fn original() {}\n").unwrap();
    commit_all(&fixture, "original source");
    assert!(
        Command::new("git")
            .current_dir(&fixture)
            .args(["worktree", "add", "--quiet", "--detach"])
            .arg(&checkout)
            .status()
            .unwrap()
            .success()
    );
    for arguments in [
        ["config", "extensions.worktreeConfig", "true"].as_slice(),
        ["config", "--worktree", "core.autocrlf", "false"].as_slice(),
        ["update-index", "--split-index"].as_slice(),
    ] {
        assert!(
            Command::new("git")
                .current_dir(&checkout)
                .args(arguments)
                .status()
                .unwrap()
                .success()
        );
    }
    let index = super::git_string(
        &checkout,
        "fixture worktree index",
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    );
    let original_index = std::fs::read(&index).unwrap();
    std::fs::write(checkout.join("source.rs"), "fn linked_worktree() {}\n").unwrap();
    std::fs::write(checkout.join(".gitignore"), "ignored.bin\n").unwrap();
    std::fs::write(checkout.join("ignored.bin"), "not candidate data").unwrap();
    let candidate = discover_git_candidate(&checkout).unwrap();
    assert_eq!(std::fs::read(&index).unwrap(), original_index);
    assert_eq!(candidate.sources()[0].text(), "fn linked_worktree() {}\n");
    assert!(
        !candidate
            .entries()
            .iter()
            .any(|entry| entry.relative() == Path::new("ignored.bin"))
    );
    drop(candidate);
    assert!(
        Command::new("git")
            .current_dir(&fixture)
            .args(["worktree", "remove", "--force"])
            .arg(&checkout)
            .status()
            .unwrap()
            .success()
    );
    std::fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn frozen_configuration_preserves_repository_object_format() {
    let fixture = fixture_path("frozen-sha256-configuration");
    std::fs::create_dir(&fixture).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&fixture)
            .args(["init", "--quiet", "--object-format=sha256"])
            .status()
            .unwrap()
            .success()
    );
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("source.rs"), "fn opaque_object_format() {}\n").unwrap();
    let candidate = discover_git_candidate(&fixture).unwrap();
    assert_eq!(candidate.object_format(), "sha256");
    assert_eq!(
        candidate.sources()[0].text(),
        "fn opaque_object_format() {}\n"
    );
    candidate.require_unchanged_checkout(&fixture).unwrap();
    drop(candidate);
    std::fs::remove_dir_all(fixture).unwrap();
}

#[test]
fn deep_renamed_lfs_source_is_rejected_without_a_path_list() {
    let fixture = fixture_path("candidate-lfs-fixture");
    if let Err(error) = std::fs::remove_dir_all(&fixture)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        panic!("remove prior fixture: {error}");
    }
    std::fs::create_dir_all(fixture.join("deep/renamed")).expect("create fixture");
    initialize_fixture(&fixture);
    std::fs::write(
        fixture.join("deep/renamed/hidden_owner.pyi"),
        b"version https://git-lfs.github.com/spec/v1\n",
    )
    .expect("write deep fixture");
    let violations = discover_git_candidate(&fixture).expect_err("LFS source must fail");
    assert!(violations.iter().any(|entry| entry.path
        == Path::new("deep/renamed/hidden_owner.pyi")
        && entry.detail.contains("LFS")));
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[test]
fn capture_uses_unstaged_worktree_bytes_and_preserves_the_real_index() {
    let fixture = fixture_path("candidate-index-fixture");
    std::fs::create_dir_all(&fixture).expect("create fixture");
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("tracked.txt"), b"base\n").expect("write base");
    commit_all(&fixture, "tracked base");
    std::fs::write(fixture.join("tracked.txt"), b"staged\n").expect("write staged");
    assert!(
        Command::new("git")
            .args(["add", "tracked.txt"])
            .current_dir(&fixture)
            .status()
            .expect("stage intermediate bytes")
            .success()
    );
    std::fs::write(fixture.join("tracked.txt"), b"worktree\n").expect("write worktree");
    std::fs::write(fixture.join("added.txt"), b"added\n").expect("write addition");
    let index_before = std::fs::read(fixture.join(".git/index")).expect("read real index");
    let candidate = discover_git_candidate(&fixture).expect("capture candidate");
    let index_after = std::fs::read(fixture.join(".git/index")).expect("reread real index");
    assert_eq!(index_after, index_before);
    let tracked = super::bounded_git_output(
        &fixture,
        "read candidate fixture blob",
        &["show", &format!("{}:tracked.txt", candidate.tree_oid())],
    );
    assert_eq!(tracked, b"worktree\n");
    assert!(
        candidate
            .entries()
            .iter()
            .any(|entry| entry.relative() == Path::new("added.txt"))
    );
    candidate
        .require_unchanged_checkout(&fixture)
        .expect("candidate remains unchanged");
    std::fs::write(fixture.join("tracked.txt"), b"changed again\n").expect("mutate fixture");
    assert!(candidate.require_unchanged_checkout(&fixture).is_err());
    drop(candidate);
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[test]
fn persistent_capture_reuses_one_tree_keyed_isolated_root_and_fails_on_mutation() {
    let fixture = fixture_path("candidate-persistent-fixture");
    std::fs::create_dir_all(&fixture).expect("create fixture");
    initialize_fixture(&fixture);
    std::fs::write(
        fixture.join("tracked.txt"),
        b"persistent-candidate-root-v1\n",
    )
    .expect("write persistent fixture");
    commit_all(&fixture, "persistent candidate base");

    let first = discover_persistent_git_candidate(&fixture).expect("capture persistent candidate");
    let analysis_root = first.analysis_root().to_path_buf();
    let tree = first.tree_oid().to_owned();
    assert_ne!(analysis_root, fixture);
    assert!(!analysis_root.starts_with(&fixture));
    drop(first);
    assert!(analysis_root.is_dir());
    assert_eq!(
        candidate_execution_root(&fixture, &tree).expect("exact execution root"),
        analysis_root
    );
    assert!(candidate_execution_root(&fixture, "wrong-tree").is_err());

    let second =
        discover_persistent_git_candidate(&fixture).expect("reuse persistent candidate root");
    assert_eq!(second.analysis_root(), analysis_root);
    drop(second);

    std::fs::write(
        analysis_root.join("tracked.txt"),
        b"mutated persistent candidate\n",
    )
    .expect("mutate persistent candidate root");
    let violations = discover_persistent_git_candidate(&fixture)
        .expect_err("mutated persistent candidate root must fail closed");
    assert!(
        violations
            .iter()
            .any(|violation| violation.detail.contains("tracked mutations"))
    );

    std::fs::remove_dir_all(&analysis_root).expect("remove persistent candidate root");
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[test]
fn execution_tree_rejects_untracked_and_hidden_mutations_without_touching_index() {
    let fixture = fixture_path("candidate-execution-root-fixture");
    std::fs::create_dir_all(&fixture).expect("fixture");
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("tracked.txt"), b"candidate\n").expect("source");
    commit_all(&fixture, "candidate");
    let candidate = discover_git_candidate(&fixture).expect("capture");
    let root = candidate.analysis_root();
    let index = root.join(".git/index");
    let original_index = std::fs::read(&index).expect("original index");
    require_candidate_execution_tree(root, candidate.object_format(), candidate.tree_oid())
        .expect("exact archive accepted");
    assert_eq!(std::fs::read(&index).expect("index"), original_index);
    let extra = root.join("untracked.py");
    std::fs::write(&extra, b"def extra(): return 1\n").expect("untracked source");
    assert!(
        require_candidate_execution_tree(root, candidate.object_format(), candidate.tree_oid())
            .is_err()
    );
    assert_eq!(std::fs::read(&index).expect("index"), original_index);
    std::fs::remove_file(extra).expect("remove exact fixture extra");
    assert!(
        Command::new("git")
            .current_dir(root)
            .args(["update-index", "--assume-unchanged", "tracked.txt"])
            .status()
            .expect("hide fixture mutation")
            .success()
    );
    let hidden_index = std::fs::read(&index).expect("hidden index");
    std::fs::write(root.join("tracked.txt"), b"different\n").expect("hidden source mutation");
    assert!(
        require_candidate_execution_tree(root, candidate.object_format(), candidate.tree_oid())
            .is_err()
    );
    assert_eq!(std::fs::read(&index).expect("index"), hidden_index);
    drop(candidate);
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[cfg(unix)]
#[test]
fn capture_tracks_deletion_rename_mode_and_ignored_membership() {
    let fixture = fixture_path("candidate-membership-fixture");
    std::fs::create_dir_all(&fixture).expect("create fixture");
    initialize_fixture(&fixture);
    std::fs::write(fixture.join(".gitignore"), b"ignored.tmp\n").expect("write ignore");
    std::fs::write(fixture.join("deleted.txt"), b"delete\n").expect("write deletion base");
    std::fs::write(fixture.join("renamed.txt"), b"rename\n").expect("write rename base");
    std::fs::write(fixture.join("executable.sh"), b"#!/bin/sh\nexit 0\n")
        .expect("write executable base");
    commit_all(&fixture, "membership base");
    std::fs::remove_file(fixture.join("deleted.txt")).expect("delete tracked file");
    std::fs::rename(fixture.join("renamed.txt"), fixture.join("moved.txt"))
        .expect("rename tracked file");
    let executable = fixture.join("executable.sh");
    let mut permissions = std::fs::metadata(&executable)
        .expect("read executable metadata")
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(&executable, permissions).expect("set executable mode");
    std::fs::write(fixture.join("ignored.tmp"), b"ignored\n").expect("write ignored file");
    let candidate = discover_git_candidate(&fixture).expect("capture membership candidate");
    let entries = candidate.entries();
    assert!(
        !entries
            .iter()
            .any(|entry| entry.relative() == Path::new("deleted.txt"))
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.relative() == Path::new("renamed.txt"))
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.relative() == Path::new("moved.txt"))
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.relative() == Path::new("ignored.tmp"))
    );
    assert_eq!(
        entries
            .iter()
            .find(|entry| entry.relative() == Path::new("executable.sh"))
            .expect("captured executable")
            .mode(),
        0o100755
    );
    drop(candidate);
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[cfg(unix)]
#[test]
fn governed_source_symlinks_are_rejected_structurally() {
    let fixture = fixture_path("candidate-symlink-fixture");
    std::fs::create_dir_all(fixture.join("src")).expect("create fixture");
    initialize_fixture(&fixture);
    std::fs::write(fixture.join("target.txt"), b"fn hidden() {}\n").expect("write target");
    symlink("../target.txt", fixture.join("src/hidden.rs")).expect("create source symlink");
    let violations = discover_git_candidate(&fixture).expect_err("source symlink must fail");
    assert!(violations.iter().any(|violation| {
        violation.path == Path::new("src/hidden.rs") && violation.detail.contains("symlink")
    }));
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_nongoverned_paths_are_allowed_but_governed_paths_fail() {
    let fixture = fixture_path("candidate-non-utf8-fixture");
    std::fs::create_dir_all(&fixture).expect("create fixture");
    initialize_fixture(&fixture);
    for name in [b"opaque-\xff.bin", b"opaque-\xfe.bin"] {
        let opaque = PathBuf::from(std::ffi::OsString::from_vec(name.to_vec()));
        std::fs::write(fixture.join(&opaque), b"opaque\n").expect("write opaque file");
    }
    let candidate = discover_git_candidate(&fixture).expect("distinct binary paths are legal");
    assert_eq!(candidate.entries().len(), 2);
    for (name, bytes) in [
        (b"source-\xff.rs".as_slice(), b"fn main() {}\n".as_slice()),
        (
            b"command-\xfe",
            b"#!/usr/bin/env python3\nprint('governed')\n",
        ),
    ] {
        let governed = PathBuf::from(std::ffi::OsString::from_vec(name.to_vec()));
        std::fs::write(fixture.join(&governed), bytes).expect("write governed file");
        let violations =
            discover_git_candidate(&fixture).expect_err("governed non-UTF-8 source must fail");
        assert!(violations.iter().any(|violation| {
            violation.path == governed && violation.detail.contains("path is not UTF-8")
        }));
        std::fs::remove_file(fixture.join(governed)).unwrap();
    }
    std::fs::remove_dir_all(&fixture).expect("remove fixture");
}

#[cfg(unix)]
#[test]
fn binary_git_paths_preserve_identity_and_shebang_governance_without_lossy_decoding() {
    let mut violations = Vec::new();
    let entries = parse_tree_records(
        b"100644 blob first\topaque-\xff\0\
          100644 blob second\topaque-\xfe\0",
        &mut violations,
    );
    assert!(violations.is_empty());
    assert_ne!(entries[0].relative, entries[1].relative);
    assert_eq!(
        entries[0].relative.to_string_lossy(),
        entries[1].relative.to_string_lossy(),
        "the formerly used text conversion destroys identity"
    );
    for entry in entries {
        assert_eq!(
            classify_regular_source(&entry.relative, b"opaque\n"),
            Ok(None)
        );
        for program in [
            b"#!/usr/bin/env python3\nprint('entrypoint')\n".as_slice(),
            b"#!/bin/sh\nprintf entrypoint\n",
        ] {
            assert_eq!(
                classify_regular_source(&entry.relative, program),
                Err("governed source path is not UTF-8")
            );
        }
    }
    assert_eq!(
        classify_regular_source(Path::new("nested/command"), b"#!/bin/sh\nexit 0\n"),
        Ok(Some(CandidateSourceKind::Shell))
    );
}
#[cfg(windows)]
#[test]
fn git_windows_paths_preserve_drive_unc_and_non_unicode_identity() {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::Path;

    assert_eq!(
        super::git_path(Path::new(r"\\?\D:\a\candidate\.git\index")),
        OsString::from(r"D:\a\candidate\.git\index")
    );
    assert_eq!(
        super::git_path(Path::new(r"\\?\UNC\server\share\candidate")),
        OsString::from(r"\\server\share\candidate")
    );
    assert_eq!(
        super::git_path(Path::new(r"\\?\d:\mixed case\index")),
        OsString::from(r"d:\mixed case\index")
    );
    let unsupported = Path::new(r"\\?\Volume{1234}\index");
    assert_eq!(super::git_path(unsupported), unsupported.as_os_str());
    let mut path = r"\\?\D:\workspace\".encode_utf16().collect::<Vec<_>>();
    path.push(0xd800);
    let converted = super::git_path(Path::new(&OsString::from_wide(&path)));
    assert_eq!(converted.encode_wide().collect::<Vec<_>>(), path[4..]);
    let untouched = Path::new(r"D:\normal\index");
    assert_eq!(super::git_path(untouched), untouched.as_os_str());
}

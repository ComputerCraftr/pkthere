use crate::candidate::{GitCaptureContext, git_object_command};
use crate::lifecycle_policy::{
    check_abandonment, check_lifecycle_surfaces, check_serving_boundaries,
};
use crate::unsafe_surface::check_inventory;
use crate::{
    LayoutConfig, RepositorySemanticIndex, discover_git_candidate, evaluate_complete,
    test_execution_violations, validate_loom_evidence,
};
use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Source checks run through the normal policy/CI suite, independently of Git
/// staging. A Git tree match is identity evidence, never a test or release pass.
pub fn validate_candidate_source_policy(
    repository: &RepositorySemanticIndex,
) -> Result<(), Vec<String>> {
    let mut errors = evaluate_complete(repository, LayoutConfig::default())
        .violations()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    errors.extend(test_execution_violations(repository.rust()));
    for result in [
        validate_loom_evidence(repository.rust()),
        check_lifecycle_surfaces(repository.rust()),
        check_abandonment(repository.rust()),
        check_serving_boundaries(repository.rust()),
        check_inventory(repository.root(), repository.rust()),
    ] {
        if let Err(violations) = result {
            errors.extend(violations);
        }
    }
    errors.sort();
    errors.dedup();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Result of an explicitly requested index publication. This does not assert
/// test success or release readiness.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommitPreparation {
    pub object_format: String,
    pub candidate_tree: String,
    pub staged_tree: String,
}

/// Git-derived commit identity. CI results remain attached to the commit in CI,
/// not copied into a handwritten repository certification ledger.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CommitAttestation {
    pub object_format: String,
    pub commit: String,
    pub parent_commits: Vec<String>,
    pub committed_tree: String,
}

/// Stage only an explicitly selected, unchanged normalized worktree snapshot.
/// Local tests precede the user's invocation; this helper neither runs nor
/// certifies tests, commits, pushes, or depends on future platform CI.
pub fn prepare_commit(root: &Path, tree: &str) -> Result<CommitPreparation, String> {
    let candidate = discover_git_candidate(root).map_err(format_inventory_violations)?;
    if candidate.tree_oid() != tree {
        return Err(format!(
            "checkout tree {} differs from selected tree {tree}",
            candidate.tree_oid()
        ));
    }
    candidate
        .require_unchanged_checkout(root)
        .map_err(format_inventory_violations)?;
    let publication = PreparedIndexPublication::claim(real_index_path(root)?)?;
    let staged_tree = publication.prepare(root, tree)?;
    if staged_tree != tree {
        return Err(format!(
            "staged tree {staged_tree} differs from selected tree {tree}"
        ));
    }
    candidate
        .require_unchanged_checkout(root)
        .map_err(format_inventory_violations)?;
    let prepared = CommitPreparation {
        object_format: candidate.object_format().to_owned(),
        candidate_tree: candidate.tree_oid().to_owned(),
        staged_tree,
    };
    publication.publish()?;
    Ok(prepared)
}

/// Verify the committed tree after the user's commit. The actual parents are
/// reported from Git; this operation cannot turn local checks into a release.
pub fn attest_commit(root: &Path, tree: &str) -> Result<CommitAttestation, String> {
    let object_format = git_text(root, &["rev-parse", "--show-object-format"])?;
    let commit = git_text(root, &["rev-parse", "HEAD"])?;
    // Resolve HEAD once: a concurrent commit must not splice its tree or
    // parents into the identity of the commit observed above.
    let committed_tree = git_text(root, &["rev-parse", &format!("{commit}^{{tree}}")])?;
    if committed_tree != tree {
        return Err(format!(
            "committed tree {committed_tree} differs from selected tree {tree}"
        ));
    }
    let parents = git_text(root, &["rev-list", "--parents", "-n", "1", &commit])?;
    Ok(CommitAttestation {
        object_format,
        commit,
        parent_commits: parents
            .split_ascii_whitespace()
            .skip(1)
            .map(str::to_owned)
            .collect(),
        committed_tree,
    })
}

fn real_index_path(root: &Path) -> Result<PathBuf, String> {
    let value = git_text(
        root,
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    )?;
    let path = PathBuf::from(value);
    Ok(if path.is_absolute() {
        path
    } else {
        root.join(path)
    })
}

fn index_lock_path(index: &Path) -> PathBuf {
    let mut value = index.as_os_str().to_owned();
    value.push(".lock");
    PathBuf::from(value)
}

/// Hold Git's real lock until atomic publication. No rollback can overwrite
/// another Git writer: every failure leaves the original index bytes in place.
#[must_use = "the exact locked index publication must publish or retain rollback custody"]
struct PreparedIndexPublication {
    index: PathBuf,
    lock: PathBuf,
    private_directory: Option<PathBuf>,
    file: Option<fs::File>,
    published: bool,
}

impl PreparedIndexPublication {
    fn claim(index: PathBuf) -> Result<Self, String> {
        let lock = index_lock_path(&index);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
            .map_err(|error| format!("claim real Git index lock {}: {error}", lock.display()))?;
        let mut publication = Self {
            index,
            lock,
            private_directory: None,
            file: Some(file),
            published: false,
        };
        let mut private = publication.lock.as_os_str().to_owned();
        private.push(".preparation");
        let private = PathBuf::from(private);
        // Never reuse an orphaned directory from an interrupted preparation.
        fs::create_dir(&private).map_err(|error| {
            format!(
                "create private Git preparation {}: {error}",
                private.display()
            )
        })?;
        publication.private_directory = Some(private);
        Ok(publication)
    }

    fn private_index(&self) -> Result<PathBuf, String> {
        self.private_directory
            .as_ref()
            .map(|directory| directory.join("index"))
            .ok_or_else(|| "Git index publication has no private workspace".to_owned())
    }

    fn private_git(&self, root: &Path, arguments: &[&str]) -> Result<String, String> {
        let index = self.private_index()?;
        let context = GitCaptureContext::new(root)?;
        let output = context
            .command()
            .current_dir(root)
            .env("GIT_INDEX_FILE", &index)
            .args([
                "-c",
                "core.splitIndex=false",
                "-c",
                "core.sparseCheckout=false",
                "-c",
                "core.fsmonitor=false",
            ])
            .arg("-c")
            .arg(format!("core.hooksPath={}", index.display()))
            .args(arguments)
            .output()
            .map_err(|error| format!("prepare private Git index: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "private Git index preparation failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        String::from_utf8(output.stdout)
            .map(|text| text.trim().to_owned())
            .map_err(|error| format!("private Git index identity is not UTF-8: {error}"))
    }

    fn prepare(&self, root: &Path, tree: &str) -> Result<String, String> {
        // Stage the exact already-normalized selected tree, not live bytes
        // through a second filter pass. Git owns its own index representation.
        self.private_git(root, &["read-tree", tree])?;
        self.private_git(root, &["write-tree"])
    }

    fn publish(mut self) -> Result<(), String> {
        let bytes = fs::read(self.private_index()?)
            .map_err(|error| format!("read prepared Git index: {error}"))?;
        let file = self
            .file
            .as_mut()
            .ok_or("Git index publication lost its lock")?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("flush prepared Git index: {error}"))?;
        // Close the handle before rename for Windows as well as POSIX hosts.
        drop(self.file.take());
        fs::rename(&self.lock, &self.index)
            .map_err(|error| format!("atomically publish prepared Git index: {error}"))?;
        self.published = true;
        Ok(())
    }
}

impl Drop for PreparedIndexPublication {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some(directory) = self.private_directory.take() {
            drop(fs::remove_dir_all(directory));
        }
        if !self.published {
            drop(fs::remove_file(&self.lock));
        }
    }
}

fn git_text(root: &Path, arguments: &[&str]) -> Result<String, String> {
    match String::from_utf8(git(root, arguments)?) {
        Ok(value) => Ok(value.trim().to_owned()),
        Err(error) => Err(format!("Git output is not UTF-8: {error}")),
    }
}

fn git(root: &Path, arguments: &[&str]) -> Result<Vec<u8>, String> {
    let output = git_object_command(root)
        .current_dir(root)
        .args(arguments)
        .output()
        .map_err(|error| format!("run git {}: {error}", arguments.join(" ")))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!(
            "git {} failed: {}",
            arguments.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub fn format_inventory_violations(violations: Vec<crate::InventoryViolation>) -> String {
    let mut rendered = Vec::new();
    for violation in violations {
        rendered.push(violation.to_string());
    }
    rendered.join("\n")
}

#[cfg(test)]
mod tests {
    use super::{PreparedIndexPublication, attest_commit, prepare_commit, real_index_path};
    use crate::discover_git_candidate;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static FIXTURE_ID: AtomicU64 = AtomicU64::new(0);

    fn fixture() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pkthere-promotion-fixture-{}-{}",
            std::process::id(),
            FIXTURE_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("create fixture");
        run(&path, &["init", "--quiet"]);
        std::fs::write(path.join("tracked.txt"), b"base\n").expect("write base");
        std::fs::write(path.join(".gitignore"), b".artifacts/\n").expect("write ignore");
        run(&path, &["add", "-A"]);
        commit(&path, "base");
        path
    }

    fn run(root: &Path, arguments: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(root)
            .args(arguments)
            .output()
            .expect("run fixture Git");
        assert!(
            output.status.success(),
            "git {:?}: {}",
            arguments,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("UTF-8 fixture output")
            .trim()
            .to_owned()
    }

    fn commit(root: &Path, message: &str) {
        run(
            root,
            &[
                "-c",
                "user.name=Candidate Fixture",
                "-c",
                "user.email=candidate@example.invalid",
                "commit",
                "--quiet",
                "--allow-empty",
                "-m",
                message,
            ],
        );
    }

    #[test]
    fn prepare_commit_stages_only_the_exact_selected_tree() {
        let root = fixture();
        std::fs::write(root.join("tracked.txt"), b"candidate\n").expect("write candidate");
        std::fs::write(root.join("addition.txt"), b"addition\n").expect("write addition");
        let candidate = discover_git_candidate(&root).expect("capture selected tree");
        let prepared = prepare_commit(&root, candidate.tree_oid()).expect("prepare exact tree");
        assert_eq!(prepared.staged_tree, candidate.tree_oid());
        assert_eq!(run(&root, &["write-tree"]), candidate.tree_oid());
        std::fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn prepare_commit_refuses_changed_worktree_without_mutating_index() {
        let root = fixture();
        std::fs::write(root.join("tracked.txt"), b"candidate\n").expect("write candidate");
        let candidate = discover_git_candidate(&root).expect("capture selected tree");
        let index = std::fs::read(root.join(".git/index")).expect("read index");
        std::fs::write(root.join("tracked.txt"), b"later mutation\n").expect("mutate");
        assert!(prepare_commit(&root, candidate.tree_oid()).is_err());
        assert_eq!(
            std::fs::read(root.join(".git/index")).expect("reread index"),
            index
        );
        std::fs::remove_dir_all(root).expect("remove fixture");
    }

    #[test]
    fn private_index_failure_preserves_original_and_excludes_other_git_writers() {
        for split in [false, true] {
            let root = fixture();
            if split {
                run(&root, &["update-index", "--split-index"]);
            }
            let index = root.join(".git/index");
            let original = std::fs::read(&index).unwrap();
            let publication = PreparedIndexPublication::claim(index.clone()).unwrap();
            std::fs::write(root.join("tracked.txt"), b"not yet staged\n").unwrap();
            let competing = Command::new("git")
                .current_dir(&root)
                .args(["add", "-A"])
                .output()
                .unwrap();
            assert!(
                !competing.status.success(),
                "the real lock excludes competing staging"
            );
            assert!(publication.prepare(&root, "absent-fixture-tree").is_err());
            assert_eq!(std::fs::read(&index).unwrap(), original);
            drop(publication);
            assert_eq!(
                std::fs::read(&index).unwrap(),
                original,
                "failure never restores over newer data"
            );
            assert!(!root.join(".git/index.lock").exists());
            assert!(!root.join(".git/index.lock.preparation").exists());
            run(&root, &["add", "-A"]);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn prepared_tree_is_invisible_until_atomic_publication_and_ignores_later_bytes() {
        let root = fixture();
        std::fs::write(root.join("tracked.txt"), b"candidate\n").unwrap();
        let candidate = discover_git_candidate(&root).unwrap();
        let index = root.join(".git/index");
        let original = std::fs::read(&index).unwrap();
        let publication = PreparedIndexPublication::claim(index.clone()).unwrap();
        std::fs::write(root.join("tracked.txt"), b"later, not selected\n").unwrap();
        assert_eq!(
            publication.prepare(&root, candidate.tree_oid()).unwrap(),
            candidate.tree_oid()
        );
        assert_eq!(
            std::fs::read(&index).unwrap(),
            original,
            "private preparation is not staging"
        );
        assert!(candidate.require_unchanged_checkout(&root).is_err());
        drop(publication);
        assert_eq!(std::fs::read(&index).unwrap(), original);
        std::fs::write(root.join("tracked.txt"), b"candidate\n").unwrap();
        let publication = PreparedIndexPublication::claim(index.clone()).unwrap();
        publication.prepare(&root, candidate.tree_oid()).unwrap();
        candidate.require_unchanged_checkout(&root).unwrap();
        publication.publish().unwrap();
        assert_eq!(run(&root, &["write-tree"]), candidate.tree_oid());
        assert!(!root.join(".git/index.lock").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn existing_lock_and_orphan_private_directory_are_never_deleted_or_reused() {
        let root = fixture();
        let index = root.join(".git/index");
        let lock = root.join(".git/index.lock");
        std::fs::write(&lock, b"another writer").unwrap();
        assert!(PreparedIndexPublication::claim(index.clone()).is_err());
        assert_eq!(std::fs::read(&lock).unwrap(), b"another writer");
        std::fs::remove_file(&lock).unwrap();
        let orphan = root.join(".git/index.lock.preparation");
        std::fs::create_dir(&orphan).unwrap();
        std::fs::write(orphan.join("retained"), b"prior failure evidence").unwrap();
        assert!(PreparedIndexPublication::claim(index).is_err());
        assert!(!lock.exists());
        assert_eq!(
            std::fs::read(orphan.join("retained")).unwrap(),
            b"prior failure evidence"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn linked_worktree_publication_never_changes_the_main_checkout_index() {
        let root = fixture();
        let linked = root.join(".artifacts/linked-fixture");
        std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
        run(
            &root,
            &[
                "worktree",
                "add",
                "--detach",
                linked.to_str().unwrap(),
                "HEAD",
            ],
        );
        let original_main = std::fs::read(real_index_path(&root).unwrap()).unwrap();
        run(&linked, &["update-index", "--split-index"]);
        std::fs::write(linked.join("tracked.txt"), b"linked candidate\n").unwrap();
        let candidate = discover_git_candidate(&linked).expect("capture selected linked tree");
        let prepared = prepare_commit(&linked, candidate.tree_oid()).unwrap();
        assert_eq!(prepared.staged_tree, candidate.tree_oid());
        assert_eq!(run(&linked, &["write-tree"]), candidate.tree_oid());
        assert_eq!(
            std::fs::read(real_index_path(&root).unwrap()).unwrap(),
            original_main
        );
        run(
            &root,
            &["worktree", "remove", "--force", linked.to_str().unwrap()],
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn commit_attestation_rejects_and_accepts_by_tree_identity() {
        let root = fixture();
        std::fs::write(root.join("tracked.txt"), b"candidate\n").expect("write candidate");
        let candidate = discover_git_candidate(&root).expect("capture selected tree");
        assert!(attest_commit(&root, candidate.tree_oid()).is_err());
        prepare_commit(&root, candidate.tree_oid()).expect("prepare exact tree");
        commit(&root, "candidate");
        let attestation = attest_commit(&root, candidate.tree_oid()).expect("attest exact commit");
        assert_eq!(attestation.committed_tree, candidate.tree_oid());
        assert_eq!(attestation.parent_commits, vec![candidate.base_commit()]);
        commit(&root, "same tree, another commit");
        let later = attest_commit(&root, candidate.tree_oid()).expect("same source tree");
        assert_eq!(later.parent_commits, vec![attestation.commit]);
        std::fs::write(root.join("tracked.txt"), b"hook changed the tree\n").unwrap();
        run(&root, &["add", "-A"]);
        commit(&root, "different tree");
        assert!(attest_commit(&root, candidate.tree_oid()).is_err());
        std::fs::remove_dir_all(root).expect("remove fixture");
    }
}

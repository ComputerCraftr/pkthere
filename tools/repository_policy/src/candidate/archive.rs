use super::{
    CapturedTree, GitCandidateTree, GitCaptureContext, analyze_captured_tree, capture_tree_once,
    empty_tree_oid, git_optional_string, git_string, run_checked, temporary_path, violation,
};
use crate::InventoryViolation;
use std::io::BufRead;
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Git's batch protocol is an exact identity/length frame, not best-effort text.
pub(super) fn read_blob_response(
    output: &mut impl BufRead,
    expected_oid: &str,
) -> Result<Vec<u8>, String> {
    let mut header = String::new();
    output
        .read_line(&mut header)
        .map_err(|error| format!("read Git blob header: {error}"))?;
    let header = header
        .strip_suffix('\n')
        .ok_or("unterminated Git blob header")?;
    let mut fields = header.split(' ');
    if fields.next() != Some(expected_oid) || fields.next() != Some("blob") {
        return Err("Git blob response identity or object kind differs from request".into());
    }
    let size = fields.next().ok_or("Git blob response has no size")?;
    if fields.next().is_some() || size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err("Git blob response has malformed cardinality or size".into());
    }
    let size = size
        .parse::<usize>()
        .map_err(|_| "Git blob size is unrepresentable")?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| "Git blob response allocation exceeds capacity")?;
    bytes.resize(size, 0);
    output
        .read_exact(&mut bytes)
        .map_err(|error| format!("truncated Git blob payload: {error}"))?;
    let mut delimiter = [0];
    output
        .read_exact(&mut delimiter)
        .map_err(|error| format!("missing Git blob delimiter: {error}"))?;
    if delimiter != *b"\n" {
        return Err("Git blob response has an invalid delimiter".into());
    }
    Ok(bytes)
}

/// Own the namespace before allowing Git to create its index or lock. A bare
/// predictable index pathname could already name another file or symlink.
#[derive(Debug)]
#[must_use = "temporary index custody must cover every Git operation that uses it"]
pub(super) struct TemporaryIndex {
    directory: PathBuf,
    path: PathBuf,
}

impl TemporaryIndex {
    pub(super) fn new() -> Result<Self, String> {
        Self::claim(temporary_path("git-index-workspace"))
    }

    pub(super) fn claim(directory: PathBuf) -> Result<Self, String> {
        let builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        let mut builder = builder;
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(&directory)
            .map_err(|error| format!("claim private Git index directory: {error}"))?;
        Ok(Self {
            path: directory.join("index"),
            directory,
        })
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TemporaryIndex {
    fn drop(&mut self) {
        // This directory was created exclusively by this owner, never supplied
        // by Git. Retire also split-index files and locks on every error path.
        drop(std::fs::remove_dir_all(&self.directory));
    }
}

/// Read one exact existing tree for semantic comparison. This never captures
/// mutable worktree bytes or certifies the tree; HEAD supplies analysis baseline
/// metadata only. References, abbreviated OIDs and commit OIDs are not tree IDs.
pub fn discover_git_tree(
    root: &Path,
    tree_oid: &str,
) -> Result<GitCandidateTree, Vec<InventoryViolation>> {
    super::require_capture_environment()
        .map_err(|detail| vec![violation(Path::new("<git-tree-config>"), detail)])?;
    let root = root.canonicalize().map_err(|error| {
        vec![violation(
            root,
            format!("cannot canonicalize repository root: {error}"),
        )]
    })?;
    let resolved = git_optional_string(
        &root,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{tree_oid}^{{tree}}"),
        ],
    );
    if resolved.as_deref() != Some(tree_oid) {
        return Err(vec![violation(
            Path::new("<git-tree-analysis>"),
            "analysis requires the complete OID of an existing Git tree",
        )]);
    }
    let object_format = git_string(
        &root,
        "Git object format",
        &["rev-parse", "--show-object-format"],
    );
    let base_commit = git_optional_string(&root, &["rev-parse", "--verify", "HEAD"])
        .unwrap_or_else(|| "<unborn>".to_owned());
    let base_tree = git_optional_string(&root, &["rev-parse", "--verify", "HEAD^{tree}"])
        .unwrap_or_else(|| empty_tree_oid(&root));
    let index = TemporaryIndex::new()
        .map_err(|detail| vec![violation(Path::new("<git-tree-analysis>"), detail)])?;
    let context = GitCaptureContext::new(&root)
        .map_err(|detail| vec![violation(Path::new("<git-tree-config>"), detail)])?;
    let mut command = context.command();
    command
        .current_dir(&root)
        .env("GIT_INDEX_FILE", super::git_path(index.path()))
        .args(["read-tree", tree_oid]);
    if let Err(detail) = run_checked(&mut command, "initialize exact-tree analysis index") {
        return Err(vec![violation(Path::new("<git-tree-analysis>"), detail)]);
    }
    analyze_captured_tree(
        root,
        object_format,
        base_commit,
        base_tree,
        CapturedTree {
            tree_oid: tree_oid.to_owned(),
            index,
            context,
        },
        true,
    )
}

/// Shared lifetime of one exact materialization. Analysis indexes may outlive
/// the metadata capture owner, but never the bytes they still need to inspect.
#[derive(Debug)]
#[must_use = "candidate analysis must retain its materialized archive owner"]
pub(crate) struct CandidateArchive {
    root: std::path::PathBuf,
    remove_on_drop: bool,
}

impl CandidateArchive {
    pub(super) fn new(root: std::path::PathBuf, remove_on_drop: bool) -> Self {
        Self {
            root,
            remove_on_drop,
        }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }
}

impl Drop for CandidateArchive {
    fn drop(&mut self) {
        if self.remove_on_drop {
            drop(std::fs::remove_dir_all(&self.root));
        }
    }
}

pub(super) fn require_exact_checkout_tree(
    root: &Path,
    expected_tree: &str,
) -> Result<(), Vec<crate::InventoryViolation>> {
    let first = capture_tree_once(root)?;
    let second = capture_tree_once(root)?;
    if first.tree_oid != second.tree_oid {
        return Err(vec![violation(
            Path::new("<git-candidate>"),
            "working tree changed while the candidate was recaptured",
        )]);
    }
    if first.tree_oid != expected_tree {
        return Err(vec![violation(
            Path::new("<git-candidate>"),
            format!(
                "mutable checkout now produces tree {}, certified tree is {expected_tree}",
                first.tree_oid
            ),
        )]);
    }
    Ok(())
}

pub(super) fn materialize_candidate(
    root: &Path,
    object_format: &str,
    tree_oid: &str,
    serial: u64,
) -> Result<std::path::PathBuf, String> {
    let parent = root.parent().ok_or("repository root has no parent")?;
    let analysis_root = parent.join(format!(
        ".pkthere-candidate-root-{}-{serial}",
        std::process::id()
    ));
    // An archive must never merge into stale or foreign bytes. Claim a fresh
    // directory, and fail without touching an existing destination.
    std::fs::create_dir(&analysis_root)
        .map_err(|error| format!("create isolated candidate root: {error}"))?;
    let mut owned_root = CandidateArchive::new(analysis_root.clone(), true);
    let archive = OwnedArchiveFile::write(root, tree_oid, analysis_root.with_extension("tar"))?;
    let status = Command::new("tar")
        .arg("-xf")
        .arg(&archive.path)
        .arg("-C")
        .arg(&analysis_root)
        .status()
        .map_err(|error| format!("extract isolated candidate: {error}"))?;
    if !status.success() {
        return Err("extracting the Git candidate archive failed".to_owned());
    }
    materialize_tooling(root, tree_oid, &analysis_root)?;
    super::initialize_isolated_repository(
        #[cfg(windows)]
        root,
        &analysis_root,
        object_format,
        tree_oid,
    )?;
    owned_root.remove_on_drop = false;
    Ok(analysis_root)
}

pub(super) fn materialize_persistent_candidate(
    root: &Path,
    object_format: &str,
    tree_oid: &str,
    serial: u64,
) -> Result<std::path::PathBuf, String> {
    let parent = root.parent().ok_or("repository root has no parent")?;
    let stable_root = parent.join(format!(
        ".pkthere-candidate-tree-{object_format}-{tree_oid}"
    ));
    if stable_root.exists() {
        validate_persistent_candidate(&stable_root, object_format, tree_oid)?;
        return Ok(stable_root);
    }
    let temporary = materialize_candidate(root, object_format, tree_oid, serial)?;
    match std::fs::rename(&temporary, &stable_root) {
        Ok(()) => Ok(stable_root),
        Err(_) if stable_root.exists() => {
            drop(std::fs::remove_dir_all(&temporary));
            validate_persistent_candidate(&stable_root, object_format, tree_oid)?;
            Ok(stable_root)
        }
        Err(error) => {
            drop(std::fs::remove_dir_all(&temporary));
            Err(format!("publish persistent candidate root: {error}"))
        }
    }
}

pub(super) fn validate_persistent_candidate(
    analysis_root: &Path,
    object_format: &str,
    expected_tree: &str,
) -> Result<(), String> {
    let context = GitCaptureContext::new(analysis_root)?;
    let index = git_string(
        analysis_root,
        "isolated candidate index",
        &["rev-parse", "--path-format=absolute", "--git-path", "index"],
    );
    let run = |arguments: &[&str]| -> Result<Vec<u8>, String> {
        let output = context
            .command()
            .current_dir(analysis_root)
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_INDEX_FILE", super::git_path(Path::new(&index)))
            .args(arguments)
            .output()
            .map_err(|error| format!("run isolated Git command: {error}"))?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(format!(
                "isolated Git command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ))
        }
    };
    let observed_format = String::from_utf8(run(&["rev-parse", "--show-object-format"])?)
        .map_err(|error| format!("isolated object format is not UTF-8: {error}"))?;
    let observed_tree = String::from_utf8(run(&["rev-parse", "HEAD^{tree}"])?)
        .map_err(|error| format!("isolated tree OID is not UTF-8: {error}"))?;
    let status = run(&["status", "--porcelain=v1", "--untracked-files=no"])?;
    if observed_format.trim() != object_format
        || observed_tree.trim() != expected_tree
        || !status.is_empty()
    {
        return Err(format!(
            "persistent candidate root has format {}, tree {}, or tracked mutations; expected {object_format} {expected_tree}",
            observed_format.trim(),
            observed_tree.trim()
        ));
    }
    // Status alone can miss assume-unchanged entries and previously untracked
    // sources. Reuse the canonical worktree capture with a fresh private index.
    super::require_exact_checkout_tree(analysis_root, expected_tree)
        .map_err(crate::format_inventory_violations)?;
    if tooling_link_present(analysis_root, expected_tree)? {
        verify_tooling_checkout(analysis_root)?;
    }
    Ok(())
}

fn tooling_link_present(root: &Path, tree_oid: &str) -> Result<bool, String> {
    let context = GitCaptureContext::new(root)?;
    let output = run_checked(
        context.command().args([
            "ls-tree",
            "-z",
            tree_oid,
            "--",
            super::VERIFIED_TOOLING_PATH,
        ]),
        "inspect candidate tooling link",
    )?;
    if output.is_empty() {
        return Ok(false);
    }
    let expected = format!(
        "160000 commit {}\t{}\0",
        super::VERIFIED_TOOLING_COMMIT,
        super::VERIFIED_TOOLING_PATH
    );
    if output != expected.as_bytes() {
        return Err(
            "candidate verified-tooling entry has an unexpected mode, identity, or path".into(),
        );
    }
    Ok(true)
}

/// Verify the exact commit and all checkout bytes using a private index.
/// The extra force-add also includes ignored and previously untracked files.
pub(super) fn verify_tooling_checkout(root: &Path) -> Result<(), String> {
    let tooling = root.join(super::VERIFIED_TOOLING_PATH);
    let metadata = std::fs::symlink_metadata(&tooling)
        .map_err(|error| format!("inspect verified-tooling checkout: {error}"))?;
    if !metadata.file_type().is_dir() {
        return Err("verified-tooling checkout must be a real directory".into());
    }
    let git_entry = std::fs::symlink_metadata(tooling.join(".git"))
        .map_err(|error| format!("inspect verified-tooling Git metadata: {error}"))?;
    if !(git_entry.file_type().is_file() || git_entry.file_type().is_dir()) {
        return Err("verified-tooling Git metadata must not be a symlink".into());
    }
    let private = TemporaryIndex::new()?;
    let empty = private
        .path()
        .parent()
        .ok_or("missing private Git namespace")?
        .join("empty-config");
    std::fs::write(&empty, [])
        .map_err(|error| format!("create Git preflight configuration: {error}"))?;
    let mut preflight = Command::new("git");
    super::configuration::isolate_environment(&mut preflight, &empty);
    preflight
        .current_dir(&tooling)
        .args(["rev-parse", "--show-toplevel"]);
    let root_output = run_checked(&mut preflight, "verify tooling repository")?;
    let root_string = std::str::from_utf8(&root_output)
        .map_err(|error| format!("tooling root is not UTF-8: {error}"))?
        .trim_end_matches('\n');
    if Path::new(root_string)
        .canonicalize()
        .map_err(|error| format!("resolve tooling repository: {error}"))?
        != tooling
            .canonicalize()
            .map_err(|error| format!("resolve tooling checkout: {error}"))?
    {
        return Err("verified-tooling resolves to a different repository root".into());
    }
    let context = GitCaptureContext::new(&tooling)?;
    let index = TemporaryIndex::new()?;
    let head = run_checked(
        context.command().args(["rev-parse", "--verify", "HEAD"]),
        "verify tooling HEAD",
    )?;
    if head != format!("{}\n", super::VERIFIED_TOOLING_COMMIT).as_bytes() {
        return Err("verified-tooling checkout HEAD differs from its pinned commit".into());
    }
    let tree = run_checked(
        context.command().args([
            "rev-parse",
            "--verify",
            &format!("{}^{{tree}}", super::VERIFIED_TOOLING_COMMIT),
        ]),
        "verify tooling commit tree",
    )?;
    let mut command = context.command();
    command
        .env("GIT_INDEX_FILE", super::git_path(index.path()))
        .args(["read-tree", super::VERIFIED_TOOLING_COMMIT]);
    run_checked(&mut command, "initialize tooling verification index")?;
    let mut command = context.command();
    command
        .env("GIT_INDEX_FILE", super::git_path(index.path()))
        .args(["add", "--force", "-A", "--", ":/"]);
    run_checked(&mut command, "capture tooling checkout")?;
    let mut command = context.command();
    command
        .env("GIT_INDEX_FILE", super::git_path(index.path()))
        .arg("write-tree");
    if run_checked(&mut command, "write tooling checkout tree")? != tree {
        return Err("verified-tooling checkout differs from the pinned commit tree".into());
    }
    Ok(())
}

fn materialize_tooling(root: &Path, tree_oid: &str, destination: &Path) -> Result<(), String> {
    if !tooling_link_present(root, tree_oid)? {
        return Ok(());
    }
    verify_tooling_checkout(root)?;
    let target = destination.join(super::VERIFIED_TOOLING_PATH);
    if target.exists() {
        std::fs::remove_dir(&target)
            .map_err(|error| format!("claim tooling archive directory: {error}"))?;
    }
    let private = TemporaryIndex::new()?;
    let empty = private
        .path()
        .parent()
        .ok_or("missing private clone namespace")?
        .join("empty-config");
    std::fs::write(&empty, []).map_err(|error| format!("create clone configuration: {error}"))?;
    let mut clone = Command::new("git");
    super::configuration::isolate_environment(&mut clone, &empty);
    let (source_arg, target_arg) = tooling_clone_paths(root, destination)?;
    clone
        .current_dir(root)
        .args([
            "-c",
            "protocol.file.allow=always",
            "clone",
            "--no-hardlinks",
            "--no-checkout",
            "--local",
            "--",
        ])
        .arg(source_arg)
        .arg(target_arg);
    run_checked(&mut clone, "clone local tooling object store")?;
    let mut checkout = Command::new("git");
    super::configuration::isolate_environment(&mut checkout, &empty);
    checkout
        .current_dir(&target)
        .args([
            "-c",
            "advice.detachedHead=false",
            "-c",
            "core.fsmonitor=false",
        ])
        .arg("-c")
        .arg("core.hooksPath=.git/pkthere-no-hooks")
        .args(["checkout", "--detach", super::VERIFIED_TOOLING_COMMIT]);
    run_checked(&mut checkout, "checkout pinned tooling")?;
    verify_tooling_checkout(destination)
}

/// Git for Windows does not accept the verbatim paths returned by canonicalize
/// as clone operands. The candidate is created beside the checkout, so pass
/// relative paths without changing either filesystem identity.
fn tooling_clone_paths(root: &Path, destination: &Path) -> Result<(PathBuf, PathBuf), String> {
    if root.parent() != destination.parent() {
        return Err("candidate directory is not adjacent to its checkout".into());
    }
    let candidate = destination
        .file_name()
        .ok_or("candidate directory has no name")?;
    Ok((
        Path::new(".").join(super::VERIFIED_TOOLING_PATH),
        Path::new("..")
            .join(candidate)
            .join(super::VERIFIED_TOOLING_PATH),
    ))
}

pub(super) fn publish_tree_archive(
    analysis_root: &Path,
    tree_oid: &str,
    destination: &Path,
    serial: u64,
) -> Result<(), String> {
    let parent = destination
        .parent()
        .ok_or_else(|| "candidate archive destination has no parent".to_owned())?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("create {}: {error}", parent.display()))?;
    let temporary = parent.join(format!(
        ".candidate-archive-{}-{serial}.tmp",
        std::process::id()
    ));
    let archive = OwnedArchiveFile::write(analysis_root, tree_oid, temporary)?;
    std::fs::rename(&archive.path, destination).map_err(|error| {
        format!(
            "publish candidate archive {}: {error}",
            destination.display()
        )
    })
}

/// Pass the exclusively opened file to Git, never an output pathname which Git
/// could reopen and truncate. Failed archive/extraction paths retire only files
/// claimed by this owner; existing files or symlinks remain untouched.
#[must_use = "the archive file must remain owned through extraction and verification"]
struct OwnedArchiveFile {
    path: PathBuf,
}

impl OwnedArchiveFile {
    fn write(root: &Path, tree_oid: &str, path: PathBuf) -> Result<Self, String> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| format!("claim private Git archive file: {error}"))?;
        let archive = Self { path };
        let context = GitCaptureContext::new(root)?;
        let mut command = context.command();
        command
            .current_dir(root)
            .args(["archive", "--format=tar", tree_oid]);
        super::bounded_command_output_to(&mut command, "archive exact Git tree", Stdio::from(file));
        Ok(archive)
    }
}

impl Drop for OwnedArchiveFile {
    fn drop(&mut self) {
        drop(std::fs::remove_file(&self.path));
    }
}

#[cfg(test)]
mod tooling_tests {
    use super::{tooling_clone_paths, verify_tooling_checkout};
    use crate::candidate::{VERIFIED_TOOLING_PATH, temporary_path};
    use std::path::Path;

    #[test]
    fn tooling_clone_uses_relative_adjacent_paths() {
        let root = Path::new("parent").join("checkout with spaces");
        let candidate = Path::new("parent").join(".candidate with spaces");
        let (source, target) = tooling_clone_paths(&root, &candidate).unwrap();
        assert_eq!(source, Path::new(".").join(VERIFIED_TOOLING_PATH));
        assert_eq!(
            target,
            Path::new("..")
                .join(".candidate with spaces")
                .join(VERIFIED_TOOLING_PATH)
        );
        assert!(!source.is_absolute() && !target.is_absolute());
        assert!(tooling_clone_paths(&root, &Path::new("other").join("candidate")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn tooling_clone_operands_do_not_contain_windows_verbatim_prefixes() {
        let root = Path::new(r"\\?\D:\a\project\checkout");
        let candidate = Path::new(r"\\?\D:\a\project\.candidate");
        let (source, target) = tooling_clone_paths(root, candidate).unwrap();
        assert_eq!(source, Path::new(r".\verified_tooling"));
        assert_eq!(target, Path::new(r"..\.candidate\verified_tooling"));
        assert!(!source.is_absolute() && !target.is_absolute());
    }

    #[test]
    fn absent_or_non_repository_tooling_cannot_inherit_parent_repository() {
        let root = temporary_path("missing-tooling-checkout");
        std::fs::create_dir(&root).unwrap();
        assert!(verify_tooling_checkout(&root).is_err());
        std::fs::create_dir(root.join(VERIFIED_TOOLING_PATH)).unwrap();
        assert!(verify_tooling_checkout(&root).is_err());
        std::fs::remove_dir(root.join(VERIFIED_TOOLING_PATH)).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn tooling_checkout_cannot_be_a_symlink() {
        let root = temporary_path("tooling-checkout-symlink");
        std::fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(&root, root.join(VERIFIED_TOOLING_PATH)).unwrap();
        assert!(verify_tooling_checkout(&root).is_err());
        std::fs::remove_file(root.join(VERIFIED_TOOLING_PATH)).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}

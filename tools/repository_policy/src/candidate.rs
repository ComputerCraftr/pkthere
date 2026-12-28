use crate::RustSemanticIndex;
use std::collections::{BTreeMap, BTreeSet};
#[cfg(unix)]
use std::ffi::OsString;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Convert canonical Win32 extended paths to forms Git for Windows accepts.
/// Keep native non-Unicode path data intact and leave other path forms alone.
#[cfg(windows)]
fn git_path(path: &Path) -> std::ffi::OsString {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let input = path.as_os_str().encode_wide().collect::<Vec<_>>();
    let extended: Vec<u16> = r"\\?\".encode_utf16().collect();
    let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    if input.starts_with(&unc) {
        let mut output: Vec<u16> = r"\\".encode_utf16().collect();
        output.extend_from_slice(&input[unc.len()..]);
        return std::ffi::OsString::from_wide(&output);
    }
    if input.starts_with(&extended)
        && input.get(extended.len()).is_some_and(|letter| {
            (*letter >= b'A' as u16 && *letter <= b'Z' as u16)
                || (*letter >= b'a' as u16 && *letter <= b'z' as u16)
        })
        && input.get(extended.len() + 1) == Some(&(b':' as u16))
        && input.get(extended.len() + 2) == Some(&(b'\\' as u16))
    {
        return std::ffi::OsString::from_wide(&input[extended.len()..]);
    }
    path.as_os_str().to_os_string()
}

#[cfg(not(windows))]
fn git_path(path: &Path) -> std::ffi::OsString {
    path.as_os_str().to_os_string()
}

fn git_path_argument(prefix: &str, path: &Path) -> std::ffi::OsString {
    let mut argument = std::ffi::OsString::from(prefix);
    argument.push(git_path(path));
    argument
}

const COMMAND_DEADLINE: Duration = Duration::from_secs(30);
const LFS_POINTER_PREFIX: &[u8] = b"version https://git-lfs.github.com/spec/v1";
static TEMPORARY_ID: AtomicU64 = AtomicU64::new(0);

mod archive;
pub(crate) use archive::CandidateArchive;
pub use archive::discover_git_tree;
use archive::{TemporaryIndex, read_blob_response, require_exact_checkout_tree};
mod blob_batch;
use blob_batch::read_blobs_batch;
mod attributes;
use attributes::validate_candidate_attributes;
mod configuration;
pub(crate) use configuration::GitCaptureContext;
use configuration::require_capture_environment;
mod source;
mod tooling_link;
pub(crate) use tooling_link::VERIFIED_TOOLING_PATH;
use tooling_link::{VERIFIED_TOOLING_COMMIT, validate_tooling_link};
#[cfg(test)]
mod tests;

use source::{
    classify_regular_source, normalized_path_violation, source_kind_from_extension,
    validate_source_bytes, violation,
};

/// Verify executable inputs using the same Git capture as candidate creation.
/// This does not parse sources, materialize another archive, or touch the index.
pub fn require_candidate_execution_tree(
    root: &Path,
    object_format: &str,
    tree_oid: &str,
) -> Result<(), String> {
    archive::validate_persistent_candidate(root, object_format, tree_oid)
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CandidateSourceKind {
    Rust,
    Python,
    PythonStub,
    Shell,
    Dockerfile,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateSource {
    relative: PathBuf,
    absolute: PathBuf,
    kind: CandidateSourceKind,
    text: String,
    blob_oid: String,
}

impl CandidateSource {
    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn absolute(&self) -> &Path {
        &self.absolute
    }

    #[must_use]
    pub const fn kind(&self) -> CandidateSourceKind {
        self.kind
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn blob_oid(&self) -> &str {
        &self.blob_oid
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CandidateTreeEntry {
    relative: PathBuf,
    absolute: PathBuf,
    mode: u32,
    blob_oid: String,
    utf8_text: Option<String>,
}

impl CandidateTreeEntry {
    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn absolute(&self) -> &Path {
        &self.absolute
    }

    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    #[must_use]
    pub fn blob_oid(&self) -> &str {
        &self.blob_oid
    }

    #[must_use]
    pub fn utf8_text(&self) -> Option<&str> {
        self.utf8_text.as_deref()
    }
}

#[must_use]
#[derive(Debug)]
pub struct GitCandidateTree {
    object_format: String,
    base_commit: String,
    base_tree: String,
    tree_oid: String,
    differs_from_head: bool,
    analysis_root: PathBuf,
    archive: Arc<CandidateArchive>,
    entries: Vec<CandidateTreeEntry>,
    sources: Vec<CandidateSource>,
    dependency_sources: Vec<CandidateSource>,
}

impl GitCandidateTree {
    pub(crate) fn analysis_owner(&self) -> Arc<CandidateArchive> {
        Arc::clone(&self.archive)
    }
    #[must_use]
    pub fn object_format(&self) -> &str {
        &self.object_format
    }

    #[must_use]
    pub fn base_commit(&self) -> &str {
        &self.base_commit
    }

    #[must_use]
    pub fn base_tree(&self) -> &str {
        &self.base_tree
    }

    #[must_use]
    pub fn tree_oid(&self) -> &str {
        &self.tree_oid
    }

    #[must_use]
    pub const fn differs_from_head(&self) -> bool {
        self.differs_from_head
    }

    #[must_use]
    pub fn analysis_root(&self) -> &Path {
        &self.analysis_root
    }

    #[must_use]
    pub fn entries(&self) -> &[CandidateTreeEntry] {
        &self.entries
    }

    #[must_use]
    pub fn sources(&self) -> &[CandidateSource] {
        &self.sources
    }

    pub(crate) fn dependency_sources(&self) -> &[CandidateSource] {
        &self.dependency_sources
    }

    /// Recapture the mutable checkout without touching its real index and
    /// require it to still describe this exact candidate tree.
    pub fn require_unchanged_checkout(
        &self,
        mutable_root: &Path,
    ) -> Result<(), Vec<crate::InventoryViolation>> {
        require_candidate_execution_tree(&self.analysis_root, &self.object_format, &self.tree_oid)
            .map_err(|detail| vec![violation(Path::new("<git-candidate-execution>"), detail)])?;
        require_exact_checkout_tree(mutable_root, &self.tree_oid)
    }

    /// Build a Git tree containing only the selected candidate entries. The
    /// selection is semantic output, not a second repository inventory.
    pub fn write_subset_tree(&self, relative_paths: &[String]) -> Result<String, String> {
        let by_path = self
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.relative.to_string_lossy().into_owned(),
                    (entry.mode, entry.blob_oid.as_str()),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let index = TemporaryIndex::new()?;
        let index_path = index.path();
        let context = GitCaptureContext::new(&self.analysis_root)?;
        (|| {
            let mut initialize = context.command();
            initialize
                .current_dir(&self.analysis_root)
                .env("GIT_INDEX_FILE", git_path(index_path))
                .args(["read-tree", "--empty"]);
            run_checked(&mut initialize, "initialize Git subset index")?;
            let mut update = context
                .command()
                .current_dir(&self.analysis_root)
                .env("GIT_INDEX_FILE", git_path(index_path))
                .args(["update-index", "-z", "--index-info"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|error| format!("spawn Git subset update: {error}"))?;
            {
                let mut input = update.stdin.take().expect("subset Git stdin");
                for relative in relative_paths {
                    let Some((mode, oid)) = by_path.get(relative) else {
                        return Err(format!(
                            "semantic runtime closure selected absent candidate entry {relative}"
                        ));
                    };
                    write!(input, "{mode:o} {oid}\t{relative}\0")
                        .map_err(|error| format!("write Git subset entry: {error}"))?;
                }
            }
            let output = update
                .wait_with_output()
                .map_err(|error| format!("wait for Git subset update: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "Git subset update failed: {}",
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
            let mut write_tree = context.command();
            write_tree
                .current_dir(&self.analysis_root)
                .env("GIT_INDEX_FILE", git_path(index_path))
                .arg("write-tree");
            let oid = run_checked(&mut write_tree, "write Git subset tree")?;
            String::from_utf8(oid)
                .map(|value| value.trim().to_owned())
                .map_err(|error| format!("Git subset tree OID is not UTF-8: {error}"))
        })()
    }

    pub fn archive_tree(&self, tree_oid: &str, destination: &Path) -> Result<(), String> {
        let serial = TEMPORARY_ID.fetch_add(1, Ordering::Relaxed);
        archive::publish_tree_archive(&self.analysis_root, tree_oid, destination, serial)
    }
}

pub fn discover_git_candidate(
    root: &Path,
) -> Result<GitCandidateTree, Vec<crate::InventoryViolation>> {
    discover_git_candidate_with_lifetime(root, true)
}

pub(crate) fn discover_persistent_git_candidate(
    root: &Path,
) -> Result<GitCandidateTree, Vec<crate::InventoryViolation>> {
    discover_git_candidate_with_lifetime(root, false)
}

/// Return the canonical persistent archive for an explicitly captured tree.
/// This is materialization only, not policy or behavioral certification.
pub fn candidate_execution_root(root: &Path, expected_tree: &str) -> Result<PathBuf, String> {
    let candidate =
        discover_persistent_git_candidate(root).map_err(crate::format_inventory_violations)?;
    if candidate.tree_oid() != expected_tree {
        return Err(format!(
            "candidate tree {} differs from requested execution tree {expected_tree}",
            candidate.tree_oid()
        ));
    }
    candidate
        .require_unchanged_checkout(root)
        .map_err(crate::format_inventory_violations)?;
    Ok(candidate.analysis_root().to_path_buf())
}

fn discover_git_candidate_with_lifetime(
    root: &Path,
    remove_analysis_root_on_drop: bool,
) -> Result<GitCandidateTree, Vec<crate::InventoryViolation>> {
    require_capture_environment()
        .map_err(|detail| vec![violation(Path::new("<git-candidate-config>"), detail)])?;
    let root = root.canonicalize().map_err(|error| {
        vec![violation(
            root,
            format!("cannot canonicalize repository root: {error}"),
        )]
    })?;
    let object_format = git_string(
        &root,
        "Git object format",
        &["rev-parse", "--show-object-format"],
    );
    let base_commit = git_optional_string(&root, &["rev-parse", "--verify", "HEAD"])
        .unwrap_or_else(|| "<unborn>".to_owned());
    let base_tree = git_optional_string(&root, &["rev-parse", "--verify", "HEAD^{tree}"])
        .unwrap_or_else(|| empty_tree_oid(&root));
    let first = capture_tree_once(&root)?;
    let second = capture_tree_once(&root)?;
    if first.tree_oid != second.tree_oid {
        return Err(vec![violation(
            Path::new("<git-candidate>"),
            "working tree changed while the candidate was captured",
        )]);
    }
    drop(first);
    analyze_captured_tree(
        root,
        object_format,
        base_commit,
        base_tree,
        second,
        remove_analysis_root_on_drop,
    )
}

fn analyze_captured_tree(
    root: PathBuf,
    object_format: String,
    base_commit: String,
    base_tree: String,
    captured: CapturedTree,
    remove_analysis_root_on_drop: bool,
) -> Result<GitCandidateTree, Vec<crate::InventoryViolation>> {
    let CapturedTree {
        tree_oid,
        index,
        context,
    } = captured;
    let output = bounded_git_output(
        &root,
        "Git candidate tree",
        &["ls-tree", "-rz", "--full-tree", &tree_oid],
    );
    let mut violations = Vec::new();
    let mut raw_entries = parse_tree_records(&output, &mut violations);
    validate_candidate_attributes(&context, index.path(), &raw_entries, &mut violations);
    drop((index, context));
    // Archive conversion can itself invoke smudge/process filters. A rejected
    // attribute must stop capture before any materialization or analysis.
    if !violations.is_empty() {
        return Err(violations);
    }
    let blob_oids = raw_entries
        .iter()
        .filter(|entry| entry.mode != 0o160000)
        .map(|entry| entry.oid.clone())
        .collect::<Vec<_>>();
    let mut blobs = read_blobs_batch(&root, &blob_oids, &mut violations);
    if let Err(detail) = validate_tooling_link(&raw_entries, &blobs) {
        violations.push(violation(Path::new(VERIFIED_TOOLING_PATH), detail));
    }
    if !violations.is_empty() {
        return Err(violations);
    }
    let materialized = materialize_candidate(
        &root,
        &object_format,
        &tree_oid,
        remove_analysis_root_on_drop,
    );
    let analysis_result = match materialized {
        Ok(path) => path
            .canonicalize()
            .map_err(|error| format!("canonicalize isolated candidate: {error}")),
        Err(detail) => Err(detail),
    };
    let analysis_root =
        analysis_result.map_err(|detail| vec![violation(Path::new("<git-candidate>"), detail)])?;
    let project_end = raw_entries.len();
    if raw_entries.iter().any(|entry| entry.mode == 0o160000) {
        tooling_link::expand_dependency(
            &analysis_root,
            &mut raw_entries,
            &mut blobs,
            &mut violations,
        );
    }
    let mut entries = Vec::new();
    let mut sources = Vec::new();
    let mut folded = BTreeMap::<String, PathBuf>::new();
    let mut blob_index = 0usize;
    let mut dependency_sources = Vec::new();
    for (ordinal, raw) in raw_entries.into_iter().enumerate() {
        let mode = raw.mode;
        let relative = raw.relative;
        if mode == 0o160000 {
            // External dependency, authenticated independently of project source.
            continue;
        }
        let bytes = blobs.get(blob_index).cloned().unwrap_or_default();
        blob_index += 1;
        if let Some(detail) = normalized_path_violation(&relative) {
            violations.push(violation(&relative, detail));
            continue;
        }
        let absolute = analysis_root.join(&relative);
        let extension_kind = source_kind_from_extension(&relative);
        if extension_kind.is_some() && relative.to_str().is_none() {
            violations.push(violation(&relative, "governed source path is not UTF-8"));
            continue;
        }
        if mode == 0o120000 {
            if extension_kind.is_some() {
                violations.push(violation(
                    &relative,
                    "governed source symlinks are prohibited",
                ));
            }
            continue;
        }
        if !matches!(mode, 0o100644 | 0o100755) {
            continue;
        }
        // Binary nongoverned names remain distinct Git paths. Lossy decoding
        // would invent collisions between different invalid UTF-8 byte strings.
        if let Some(folded_path) = relative.to_str().map(str::to_ascii_lowercase)
            && let Some(previous) = folded.insert(folded_path, relative.clone())
        {
            violations.push(violation(
                &relative,
                format!("case-folded path collides with {}", previous.display()),
            ));
        }
        entries.push(CandidateTreeEntry {
            relative: relative.clone(),
            absolute: absolute.clone(),
            mode,
            blob_oid: raw.oid.clone(),
            utf8_text: String::from_utf8(bytes.clone()).ok(),
        });
        let kind = match classify_regular_source(&relative, &bytes) {
            Ok(kind) => kind,
            Err(detail) => {
                violations.push(violation(&relative, detail));
                continue;
            }
        };
        let Some(kind) = kind else {
            continue;
        };
        validate_source_bytes(&relative, &bytes, &mut violations);
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(error) => {
                violations.push(violation(
                    &relative,
                    format!("governed source is not UTF-8: {error}"),
                ));
                continue;
            }
        };
        let output = if ordinal < project_end {
            &mut sources
        } else {
            &mut dependency_sources
        };
        output.push(CandidateSource {
            relative,
            absolute,
            kind,
            text,
            blob_oid: raw.oid,
        });
    }
    sources.sort_by(|left, right| left.relative.cmp(&right.relative));
    entries.sort_by(|left, right| left.relative.cmp(&right.relative));
    violations.sort();
    violations.dedup();
    if violations.is_empty() {
        Ok(GitCandidateTree {
            object_format,
            base_commit,
            differs_from_head: tree_oid != base_tree,
            base_tree,
            tree_oid,
            archive: Arc::new(CandidateArchive::new(
                analysis_root.clone(),
                remove_analysis_root_on_drop,
            )),
            analysis_root,
            entries,
            sources,
            dependency_sources,
        })
    } else {
        if remove_analysis_root_on_drop {
            drop(std::fs::remove_dir_all(analysis_root));
        }
        Err(violations)
    }
}

pub fn require_source_universe_parity(
    candidate: &GitCandidateTree,
    rust: &RustSemanticIndex,
) -> Result<(), Vec<crate::InventoryViolation>> {
    let candidate_rust = candidate
        .sources
        .iter()
        .filter(|source| source.kind == CandidateSourceKind::Rust)
        .map(|source| source.relative.clone())
        .collect::<BTreeSet<_>>();
    let indexed_rust = rust
        .sources()
        .iter()
        .map(|source| source.relative().to_path_buf())
        .collect::<BTreeSet<_>>();
    let mut violations = Vec::new();
    for missing in candidate_rust.difference(&indexed_rust) {
        violations.push(violation(
            missing,
            "tracked Rust source is absent from canonical index",
        ));
    }
    for extra in indexed_rust.difference(&candidate_rust) {
        violations.push(violation(
            extra,
            "canonical Rust source is absent from Git candidate",
        ));
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

pub fn bounded_git_output(root: &Path, label: &'static str, arguments: &[&str]) -> Vec<u8> {
    let mut command = git_object_command(root);
    command.current_dir(root).args(arguments);
    bounded_command_output(&mut command, label)
}

pub(crate) fn git_object_command(root: &Path) -> Command {
    let mut command = Command::new("git");
    // Candidate OIDs identify stored objects, never local replacement-ref views
    // or objects fetched by an ambient remote/helper during analysis.
    command
        .current_dir(root)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1");
    command
}

#[derive(Debug)]
struct CapturedTree {
    tree_oid: String,
    index: TemporaryIndex,
    context: GitCaptureContext,
}

#[derive(Debug)]
struct RawTreeEntry {
    mode: u32,
    oid: String,
    relative: PathBuf,
}

fn temporary_path(label: &str) -> PathBuf {
    let serial = TEMPORARY_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("pkthere-{label}-{}-{serial}", std::process::id()))
}

fn capture_tree_once(root: &Path) -> Result<CapturedTree, Vec<crate::InventoryViolation>> {
    let index = TemporaryIndex::new()
        .map_err(|detail| vec![violation(Path::new("<git-candidate>"), detail)])?;
    let index_path = index.path();
    let context = GitCaptureContext::new(root)
        .map_err(|detail| vec![violation(Path::new("<git-candidate-config>"), detail)])?;
    let mut read_tree = context.command();
    read_tree
        .current_dir(root)
        .env("GIT_INDEX_FILE", git_path(index_path));
    if git_optional_string(root, &["rev-parse", "--verify", "HEAD"]).is_some() {
        read_tree.args(["read-tree", "HEAD"]);
    } else {
        read_tree.args(["read-tree", "--empty"]);
    }
    bounded_command_output(&mut read_tree, "initialize temporary Git candidate index");
    let mut add = context.command();
    add.current_dir(root)
        .env("GIT_INDEX_FILE", git_path(index_path))
        .args(["add", "-A", "--", ":/"]);
    bounded_command_output(&mut add, "populate temporary Git candidate index");
    let mut write_tree = context.command();
    write_tree
        .current_dir(root)
        .env("GIT_INDEX_FILE", git_path(index_path))
        .args(["write-tree"]);
    let output = bounded_command_output(&mut write_tree, "write Git candidate tree");
    let tree_oid = String::from_utf8(output)
        .map_err(|error| {
            vec![violation(
                Path::new("<git-candidate>"),
                format!("Git tree OID is not UTF-8: {error}"),
            )]
        })?
        .trim()
        .to_owned();
    if tree_oid.is_empty() {
        return Err(vec![violation(
            Path::new("<git-candidate>"),
            "Git write-tree returned no candidate OID",
        )]);
    }
    if root.join(VERIFIED_TOOLING_PATH).exists() || root.join(".gitmodules").exists() {
        archive::verify_tooling_checkout(root)
            .map_err(|detail| vec![violation(Path::new(VERIFIED_TOOLING_PATH), detail)])?;
    }
    Ok(CapturedTree {
        tree_oid,
        index,
        context,
    })
}

fn git_string(root: &Path, label: &'static str, arguments: &[&str]) -> String {
    String::from_utf8(bounded_git_output(root, label, arguments))
        .unwrap_or_else(|error| panic!("{label} is not UTF-8: {error}"))
        .trim()
        .to_owned()
}

fn git_optional_string(root: &Path, arguments: &[&str]) -> Option<String> {
    let output = git_object_command(root)
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run optional Git query");
    output.status.success().then(|| {
        String::from_utf8(output.stdout)
            .expect("optional Git query is UTF-8")
            .trim()
            .to_owned()
    })
}

fn empty_tree_oid(root: &Path) -> String {
    let mut command = git_object_command(root);
    command.current_dir(root).arg("mktree");
    git_command_with_empty_input(&mut command, "create empty Git base tree")
}

fn git_command_with_empty_input(command: &mut Command, label: &'static str) -> String {
    let output = command
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|error| panic!("run {label}: {error}"));
    assert!(
        output.status.success(),
        "{label} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap_or_else(|error| panic!("{label} is not UTF-8: {error}"))
        .trim()
        .to_owned()
}

fn parse_tree_records(
    output: &[u8],
    violations: &mut Vec<crate::InventoryViolation>,
) -> Vec<RawTreeEntry> {
    if output.is_empty() {
        return Vec::new();
    }
    let Some(records) = output.strip_suffix(&[0]) else {
        violations.push(violation(
            Path::new("<git-candidate>"),
            "unterminated Git tree response",
        ));
        return Vec::new();
    };
    let mut entries = Vec::new();
    let mut paths = BTreeSet::new();
    for (ordinal, record) in records.split(|byte| *byte == 0).enumerate() {
        match parse_tree_record(record) {
            Ok(entry) if paths.insert(entry.relative.clone()) => entries.push(entry),
            result => {
                let detail = result
                    .err()
                    .unwrap_or_else(|| "duplicate Git tree path".into());
                violations.push(violation(
                    Path::new("<git-candidate>"),
                    format!("Git tree record {ordinal}: {detail}"),
                ));
            }
        }
    }
    entries
}

fn parse_tree_record(record: &[u8]) -> Result<RawTreeEntry, String> {
    let tab = record
        .iter()
        .position(|byte| *byte == b'\t')
        .ok_or("missing header/path separator")?;
    let header = std::str::from_utf8(&record[..tab]).map_err(|_| "non-UTF-8 Git header")?;
    let mut fields = header.split(' ');
    let mode_text = fields.next().ok_or("missing Git mode")?;
    let kind = fields.next().ok_or("missing Git object kind")?;
    let oid = fields.next().ok_or("missing Git object identity")?;
    if fields.next().is_some()
        || oid.is_empty()
        || oid.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("malformed Git header cardinality or identity".into());
    }
    if !matches!(
        (mode_text, kind),
        ("100644" | "100755" | "120000", "blob") | ("160000", "commit")
    ) {
        return Err("unsupported Git mode/object-kind pairing".into());
    }
    let mode = u32::from_str_radix(mode_text, 8).map_err(|_| "invalid Git mode")?;
    let path = &record[tab + 1..];
    if path.is_empty() {
        return Err("empty Git tree path".into());
    }
    Ok(RawTreeEntry {
        mode,
        oid: oid.to_owned(),
        relative: path_from_git_bytes(path)?,
    })
}

fn path_from_git_bytes(bytes: &[u8]) -> Result<PathBuf, String> {
    #[cfg(unix)]
    {
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|error| format!("candidate path is not UTF-8 on this host: {error}"))
    }
}

fn materialize_candidate(
    root: &Path,
    object_format: &str,
    tree_oid: &str,
    remove_analysis_root_on_drop: bool,
) -> Result<PathBuf, String> {
    let serial = TEMPORARY_ID.fetch_add(1, Ordering::Relaxed);
    if remove_analysis_root_on_drop {
        archive::materialize_candidate(root, object_format, tree_oid, serial)
    } else {
        archive::materialize_persistent_candidate(root, object_format, tree_oid, serial)
    }
}

fn initialize_isolated_repository(
    #[cfg(windows)] source_root: &Path,
    analysis_root: &Path,
    object_format: &str,
    expected_tree: &str,
) -> Result<(), String> {
    let initialization = TemporaryIndex::new()?;
    let directory = initialization
        .path()
        .parent()
        .expect("owned initialization namespace");
    let empty = directory.join("empty-config");
    std::fs::write(&empty, []).map_err(|error| format!("create initialization config: {error}"))?;
    let hooks = directory.join("empty-hooks");
    std::fs::create_dir(&hooks)
        .map_err(|error| format!("create empty initialization hooks: {error}"))?;
    let run = |arguments: &[&str]| -> Result<Vec<u8>, String> {
        let mut command = git_object_command(analysis_root);
        configuration::isolate_environment(&mut command, &empty);
        let output = command
            .arg("-c")
            .arg(git_path_argument("core.hooksPath=", &hooks))
            .args(["-c", "core.fsmonitor=false"])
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
    let mut initialize = git_object_command(analysis_root);
    configuration::isolate_environment(&mut initialize, &empty);
    initialize
        .arg("-c")
        .arg(git_path_argument("core.hooksPath=", &hooks))
        .args(["-c", "core.fsmonitor=false"])
        .args(["init", "--quiet"])
        .arg(git_path_argument("--template=", &hooks))
        .arg(format!("--object-format={object_format}"));
    run_checked(&mut initialize, "initialize isolated Git repository")?;
    let context = GitCaptureContext::new(analysis_root)?;
    let normalized = |arguments: &[&str]| {
        let mut command = context.command();
        command
            .env(
                "GIT_INDEX_FILE",
                git_path(&analysis_root.join(".git/index")),
            )
            .args(arguments);
        run_checked(
            &mut command,
            "normalize isolated archive with frozen Git config",
        )
    };
    // Every extracted entry already belongs to the exact Git tree, including
    // tracked files now matched by ignore rules. This fresh private repository
    // has no HEAD/index yet, so ordinary add would silently omit those entries.
    normalized(&["add", "--force", "-A", "--", ":/"])?;
    #[cfg(windows)]
    restore_expected_executable_modes(source_root, expected_tree, &context, analysis_root)?;
    let observed_tree = String::from_utf8(normalized(&["write-tree"])?)
        .map_err(|error| format!("isolated tree OID is not UTF-8: {error}"))?
        .trim()
        .to_owned();
    if observed_tree != expected_tree {
        return Err(format!(
            "isolated archive tree {observed_tree} differs from candidate tree {expected_tree}"
        ));
    }
    let commit = String::from_utf8(run(&[
        "-c",
        "user.name=pkthere candidate",
        "-c",
        "user.email=candidate@pkthere.invalid",
        "commit-tree",
        expected_tree,
        "-m",
        "isolated candidate",
    ])?)
    .map_err(|error| format!("isolated commit OID is not UTF-8: {error}"))?
    .trim()
    .to_owned();
    run(&["symbolic-ref", "HEAD", "refs/heads/candidate"])?;
    run(&["update-ref", "refs/heads/candidate", &commit])?;
    Ok(())
}

/// Windows does not expose Git's executable bit on extracted regular files.
/// Recover only the mode bit from the source tree after indexing the actual
/// extracted bytes. The final full-tree comparison still proves membership,
/// blob identities, non-executable modes, and every other tree entry.
#[cfg(any(test, windows))]
fn restore_expected_executable_modes(
    source_root: &Path,
    expected_tree: &str,
    context: &GitCaptureContext,
    analysis_root: &Path,
) -> Result<(), String> {
    let mut command = git_object_command(source_root);
    command.args(["ls-tree", "-rz", "--full-tree", expected_tree]);
    let listing = run_checked(&mut command, "read expected executable modes")?;
    let mut violations = Vec::new();
    let entries = parse_tree_records(&listing, &mut violations);
    if !violations.is_empty() {
        return Err(crate::format_inventory_violations(violations));
    }
    let executable = entries
        .into_iter()
        .filter(|entry| entry.mode == 0o100755)
        .collect::<Vec<_>>();
    if executable.is_empty() {
        return Ok(());
    }
    let private = TemporaryIndex::new()?;
    let paths = private.path().with_extension("paths");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&paths)
        .map_err(|error| format!("create executable mode input: {error}"))?;
    for entry in executable {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            file.write_all(entry.relative.as_os_str().as_bytes())
                .map_err(|error| format!("write executable mode path: {error}"))?;
        }
        #[cfg(not(unix))]
        file.write_all(
            entry
                .relative
                .to_str()
                .ok_or("executable path is not UTF-8")?
                .as_bytes(),
        )
        .map_err(|error| format!("write executable mode path: {error}"))?;
        file.write_all(&[0])
            .map_err(|error| format!("write executable mode delimiter: {error}"))?;
    }
    drop(file);
    let input = std::fs::File::open(&paths)
        .map_err(|error| format!("open executable mode input: {error}"))?;
    let mut command = context.command();
    command
        .env(
            "GIT_INDEX_FILE",
            git_path(&analysis_root.join(".git/index")),
        )
        .args(["update-index", "--chmod=+x", "-z", "--stdin"]);
    checked_output_to_with_stdin(
        &mut command,
        "restore expected executable modes",
        Stdio::piped(),
        Stdio::from(input),
    )?;
    Ok(())
}

fn bounded_command_output(command: &mut Command, label: &'static str) -> Vec<u8> {
    bounded_command_output_to(command, label, Stdio::piped())
}

fn bounded_command_output_to(
    command: &mut Command,
    label: &'static str,
    destination: Stdio,
) -> Vec<u8> {
    checked_output_to(command, label, destination).unwrap_or_else(|detail| panic!("{detail}"))
}

fn checked_output_to(
    command: &mut Command,
    label: &'static str,
    destination: Stdio,
) -> Result<Vec<u8>, String> {
    checked_output_to_with_stdin(command, label, destination, Stdio::null())
}

fn checked_output_to_with_stdin(
    command: &mut Command,
    label: &'static str,
    destination: Stdio,
    input: Stdio,
) -> Result<Vec<u8>, String> {
    command
        .stdin(input)
        .stdout(destination)
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|error| format!("spawn {label}: {error}"))?;
    let stdout_reader = child
        .stdout
        .take()
        .map(|stdout| thread::spawn(move || read_stream(stdout)));
    let stderr = child.stderr.take().expect("piped stderr");
    let stderr_reader = thread::spawn(move || read_stream(stderr));
    let status = wait_bounded(&mut child, label)?;
    let stdout = stdout_reader
        .map(|reader| reader.join().expect("stdout reader panicked"))
        .unwrap_or_default();
    let stderr = stderr_reader.join().expect("stderr reader panicked");
    if status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "{label} failed ({status}): {}",
            String::from_utf8_lossy(&stderr)
        ))
    }
}

fn wait_bounded(
    child: &mut std::process::Child,
    label: &'static str,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + COMMAND_DEADLINE;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            failure => {
                let reason = match failure {
                    Err(error) => format!("wait for {label}: {error}"),
                    _ => format!("{label} exceeded {} seconds", COMMAND_DEADLINE.as_secs()),
                };
                let _ = child.kill();
                child
                    .wait()
                    .map_err(|error| format!("{reason}, reap failed: {error}"))?;
                return Err(reason);
            }
        }
    }
}

fn run_checked(command: &mut Command, label: &'static str) -> Result<Vec<u8>, String> {
    checked_output_to(command, label, Stdio::piped())
}

fn read_stream(mut stream: impl Read) -> Vec<u8> {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("read child stream");
    bytes
}

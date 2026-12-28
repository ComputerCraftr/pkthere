//! A private Git command context freezes effective configuration before capture.
//! No command rereads a mutable local/global filter registry after that boundary.
use super::archive::TemporaryIndex;
use super::{bounded_git_output, git_optional_string, git_string, run_checked};
use std::ffi::OsString;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug)]
pub(crate) struct GitCaptureContext {
    namespace: TemporaryIndex,
    git_dir: PathBuf,
    worktree: PathBuf,
    objects: PathBuf,
    attributes: PathBuf,
}

impl GitCaptureContext {
    pub(crate) fn new(root: &Path) -> Result<Self, String> {
        require_capture_environment()?;
        let observed_root = git_string(
            root,
            "resolve Git worktree root",
            &["rev-parse", "--show-toplevel"],
        );
        if Path::new(&observed_root)
            .canonicalize()
            .map_err(|error| format!("resolve observed Git root: {error}"))?
            != root
                .canonicalize()
                .map_err(|error| format!("resolve requested Git root: {error}"))?
        {
            return Err("effective Git configuration selects a different worktree root".into());
        }
        let settings = frozen_settings(&bounded_git_output(
            root,
            "capture effective Git configuration",
            &["config", "--null", "--list", "--includes"],
        ))?;
        let namespace = TemporaryIndex::new()?;
        let directory = namespace.path().parent().expect("owned index directory");
        let git_dir = directory.join("repository");
        let empty = directory.join("empty");
        std::fs::write(&empty, []).map_err(|error| format!("create empty Git config: {error}"))?;
        let templates = directory.join("templates");
        std::fs::create_dir(&templates)
            .map_err(|error| format!("create empty Git templates: {error}"))?;
        let attributes = directory.join("attributes");
        let mut attribute_bytes = Vec::new();
        // Git resolves its own configured/default locations. Preserve the
        // system < global priority in one private global-scope attribute input;
        // both have no per-directory path prefix. Never reread either file.
        for variable in ["GIT_ATTR_SYSTEM", "GIT_ATTR_GLOBAL"] {
            let path = git_string(root, "resolve effective Git attributes", &["var", variable]);
            let path = PathBuf::from(path);
            let path = if path.is_absolute() {
                path
            } else {
                root.join(path)
            };
            match std::fs::read(&path) {
                Ok(bytes) => {
                    attribute_bytes.extend(bytes);
                    attribute_bytes.push(b'\n');
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(format!("freeze {variable}: {error}")),
            }
        }
        std::fs::write(&attributes, attribute_bytes)
            .map_err(|error| format!("write frozen Git attributes: {error}"))?;
        let format = git_string(
            root,
            "capture Git object format",
            &["rev-parse", "--show-object-format"],
        );
        let mut initialize = Command::new("git");
        isolate_environment(&mut initialize, &empty);
        initialize
            .args(["init", "--bare", "--quiet"])
            .arg(format!("--object-format={format}"))
            .arg(super::git_path_argument("--template=", &templates))
            .arg(super::git_path(&git_dir));
        run_checked(
            &mut initialize,
            "initialize private Git configuration context",
        )?;
        // Do not copy credentials or arbitrary config values into argv (and
        // therefore process listings). The exclusively owned directory contains
        // a literal snapshot; no include directive or driver survived parsing.
        let mut config = std::fs::OpenOptions::new()
            .append(true)
            .open(git_dir.join("config"))
            .map_err(|error| format!("open private Git configuration: {error}"))?;
        config
            .write_all(&serialize_settings(&settings)?)
            .map_err(|error| format!("write private Git configuration: {error}"))?;
        if let Some(head) = git_optional_string(root, &["rev-parse", "--verify", "HEAD"]) {
            std::fs::write(git_dir.join("HEAD"), format!("{head}\n"))
                .map_err(|error| format!("bind private Git HEAD: {error}"))?;
        }
        let object_path = git_string(
            root,
            "capture Git object directory",
            &[
                "rev-parse",
                "--path-format=absolute",
                "--git-path",
                "objects",
            ],
        );
        // Keep Git's nontracked ignore/attribute inputs, but never its mutable
        // configuration or executable filter/hook definitions. Their effects
        // are checked again by the double tree capture and attribute policy.
        for name in ["exclude", "attributes", "sparse-checkout"] {
            let source = git_string(
                root,
                "capture Git info input",
                &[
                    "rev-parse",
                    "--path-format=absolute",
                    "--git-path",
                    &format!("info/{name}"),
                ],
            );
            let bytes = match std::fs::read(&source) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(format!("read Git info/{name}: {error}")),
            };
            std::fs::create_dir_all(git_dir.join("info"))
                .map_err(|error| format!("create private Git info: {error}"))?;
            std::fs::write(git_dir.join("info").join(name), bytes)
                .map_err(|error| format!("freeze Git info/{name}: {error}"))?;
        }
        Ok(Self {
            namespace,
            git_dir,
            worktree: root.to_path_buf(),
            objects: object_path.into(),
            attributes,
        })
    }

    pub(crate) fn command(&self) -> Command {
        let mut command = Command::new("git");
        let directory = self
            .namespace
            .path()
            .parent()
            .expect("owned index directory");
        isolate_environment(&mut command, &directory.join("empty"));
        command
            .current_dir(&self.worktree)
            .env("GIT_DIR", super::git_path(&self.git_dir))
            .env("GIT_COMMON_DIR", super::git_path(&self.git_dir))
            .env("GIT_WORK_TREE", super::git_path(&self.worktree))
            .env("GIT_OBJECT_DIRECTORY", super::git_path(&self.objects))
            .env("GIT_ATTR_NOSYSTEM", "1");
        command
            .args(["-c", "core.bare=false", "-c", "core.fsmonitor=false"])
            .arg("-c")
            .arg(super::git_path_argument(
                "core.attributesFile=",
                &self.attributes,
            ))
            .arg("-c")
            .arg(super::git_path_argument(
                "core.hooksPath=",
                &directory.join("templates"),
            ));
        command
    }
}

fn serialize_settings(settings: &[OsString]) -> Result<Vec<u8>, String> {
    let mut output = Vec::new();
    for setting in settings {
        let bytes = setting.as_encoded_bytes();
        let value = bytes.iter().position(|byte| *byte == b'=');
        let key = &bytes[..value.unwrap_or(bytes.len())];
        let first = key
            .iter()
            .position(|byte| *byte == b'.')
            .ok_or("Git config key has no section")?;
        let last = key
            .iter()
            .rposition(|byte| *byte == b'.')
            .expect("config section delimiter");
        output.extend_from_slice(b"\n[");
        output.extend_from_slice(&key[..first]);
        if last != first {
            output.extend_from_slice(b" \"");
            escape_config_bytes(&key[first + 1..last], &mut output);
            output.push(b'"');
        }
        output.extend_from_slice(b"]\n\t");
        output.extend_from_slice(&key[last + 1..]);
        if let Some(value) = value {
            output.extend_from_slice(b" = \"");
            escape_config_bytes(&bytes[value + 1..], &mut output);
            output.push(b'"');
        }
        output.push(b'\n');
    }
    Ok(output)
}

fn escape_config_bytes(bytes: &[u8], output: &mut Vec<u8>) {
    for byte in bytes {
        match byte {
            b'\\' => output.extend_from_slice(b"\\\\"),
            b'"' => output.extend_from_slice(b"\\\""),
            b'\n' => output.extend_from_slice(b"\\n"),
            b'\t' => output.extend_from_slice(b"\\t"),
            8 => output.extend_from_slice(b"\\b"),
            byte => output.push(*byte),
        }
    }
}

pub(super) fn require_capture_environment() -> Result<(), String> {
    let mut rejected = std::env::vars_os()
        .map(|(key, _)| key)
        .filter(|key| key.to_str().is_some_and(overrides_capture_authority))
        .collect::<Vec<_>>();
    rejected.sort();
    if rejected.is_empty() {
        return Ok(());
    }
    Err(format!(
        "ambient Git repository/attribute overrides are not capture authority: {}",
        rejected
            .iter()
            .map(|key| key.to_string_lossy())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn overrides_capture_authority(key: &str) -> bool {
    matches!(
        key.to_ascii_uppercase().as_str(),
        "GIT_DIR"
            | "GIT_COMMON_DIR"
            | "GIT_WORK_TREE"
            | "GIT_INDEX_FILE"
            | "GIT_OBJECT_DIRECTORY"
            | "GIT_ALTERNATE_OBJECT_DIRECTORIES"
            | "GIT_NAMESPACE"
            | "GIT_SHALLOW_FILE"
            | "GIT_REPLACE_REF_BASE"
            | "GIT_ATTR_SOURCE"
            | "GIT_ATTR_NOSYSTEM"
            | "GIT_EXEC_PATH"
            | "GIT_CONFIG_PARAMETERS"
            | "GIT_CONFIG_COUNT"
            | "GIT_CONFIG"
    )
}

pub(super) fn isolate_environment(command: &mut Command, empty_config: &Path) {
    // The caller owns repository/objects/index selection. Do not inherit an
    // alternate repository, config injection or executable discovery override.
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|key| {
            key.get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("GIT_"))
        }) {
            command.env_remove(key);
        }
    }
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_SYSTEM", super::git_path(empty_config))
        .env("GIT_CONFIG_GLOBAL", super::git_path(empty_config))
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1");
}

fn frozen_settings(bytes: &[u8]) -> Result<Vec<OsString>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = bytes
        .strip_suffix(&[0])
        .ok_or("unterminated Git config response")?;
    let mut result = Vec::new();
    for record in bytes.split(|byte| *byte == 0) {
        let split = record.iter().position(|byte| *byte == b'\n');
        let key = std::str::from_utf8(&record[..split.unwrap_or(record.len())])
            .map_err(|_| "non-UTF-8 Git configuration key")?;
        if key.is_empty() {
            return Err("empty Git configuration key".into());
        }
        // Includes have already been resolved. Never reread them, nor inherit
        // a filter driver that could be activated by a racing attribute edit.
        if key.starts_with("filter.")
            || key == "include.path"
            || key.starts_with("includeif.")
            || matches!(
                key,
                "core.worktree"
                    | "core.bare"
                    | "core.fsmonitor"
                    | "core.hookspath"
                    | "core.attributesfile"
                    | "extensions.worktreeconfig"
            )
        {
            continue;
        }
        let mut setting = key.as_bytes().to_vec();
        if let Some(split) = split {
            setting.push(b'=');
            setting.extend_from_slice(&record[split + 1..]);
        }
        #[cfg(unix)]
        let setting = OsString::from_vec(setting);
        #[cfg(not(unix))]
        let setting = OsString::from(
            String::from_utf8(setting).map_err(|_| "non-UTF-8 Git configuration value")?,
        );
        result.push(setting);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::{GitCaptureContext, frozen_settings, overrides_capture_authority};
    use crate::candidate::archive::TemporaryIndex;
    use crate::candidate::tests::{commit_all, fixture_path, initialize_fixture};
    use crate::candidate::{
        RawTreeEntry, discover_git_candidate, run_checked, validate_candidate_attributes,
    };
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    #[test]
    fn metadata_cannot_inherit_foreign_repository_or_attribute_authority() {
        for key in [
            "GIT_DIR",
            "GIT_COMMON_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_ATTR_SOURCE",
            "GIT_ATTR_NOSYSTEM",
            "GIT_CONFIG_COUNT",
            "GIT_CONFIG",
            "GIT_EXEC_PATH",
        ] {
            assert!(overrides_capture_authority(key));
            // Windows environment names are case-insensitive. A differently
            // cased metadata redirect must not bypass capture's admission.
            assert!(overrides_capture_authority(&key.to_ascii_lowercase()));
        }
        // Inactive global configuration, including Git LFS, is still accepted
        // and frozen without its external drivers. Diagnostic knobs are harmless.
        for key in [
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_TRACE",
        ] {
            assert!(!overrides_capture_authority(key));
        }
    }

    #[test]
    fn frozen_configuration_roundtrips_without_values_in_process_arguments() {
        let fixture = fixture_path("private-config-values");
        std::fs::create_dir(&fixture).unwrap();
        initialize_fixture(&fixture);
        let key = "audit.Renamed\\\"domain.value";
        let value = "synthetic-private-value\nwith\ttabs, quotes \\\" and spaces ";
        assert!(
            Command::new("git")
                .current_dir(&fixture)
                .args(["config", key, value])
                .status()
                .unwrap()
                .success()
        );
        let context = GitCaptureContext::new(&fixture).unwrap();
        let mut query = context.command();
        query.args(["config", "--null", "--get", key]);
        assert!(!query.get_args().any(|argument| {
            argument
                .to_string_lossy()
                .contains("synthetic-private-value")
        }));
        let mut expected = value.as_bytes().to_vec();
        expected.push(0);
        assert_eq!(
            run_checked(&mut query, "read private frozen configuration").unwrap(),
            expected
        );
        #[cfg(unix)]
        {
            assert_eq!(
                std::fs::metadata(context.namespace.path().parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        drop(context);
        std::fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn archive_reconstruction_preserves_tracked_files_now_matched_by_ignore_rules() {
        let fixture = fixture_path("tracked-source-ignore-rules");
        std::fs::create_dir(&fixture).unwrap();
        initialize_fixture(&fixture);
        std::fs::write(fixture.join("source.rs"), "fn tracked_source() {}\n").unwrap();
        commit_all(&fixture, "tracked original");
        std::fs::write(fixture.join(".gitignore"), "*.rs\n").unwrap();
        std::fs::write(fixture.join("untracked.rs"), "fn ignored_source() {}\n").unwrap();
        let index = std::fs::read(fixture.join(".git/index")).unwrap();
        let candidate = discover_git_candidate(&fixture).unwrap();
        assert_eq!(candidate.sources().len(), 1);
        assert_eq!(candidate.sources()[0].text(), "fn tracked_source() {}\n");
        assert!(!candidate.analysis_root().join("untracked.rs").exists());
        assert_eq!(std::fs::read(fixture.join(".git/index")).unwrap(), index);
        candidate.require_unchanged_checkout(&fixture).unwrap();
        drop(candidate);
        std::fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn replacement_refs_cannot_diverge_semantic_bytes_from_the_isolated_archive() {
        let fixture = fixture_path("candidate-replacement-ref");
        std::fs::create_dir(&fixture).unwrap();
        initialize_fixture(&fixture);
        let original = "fn original_candidate() {}\n";
        let replaced = "fn unrelated_replacement() {}\n";
        std::fs::write(fixture.join("source.rs"), original).unwrap();
        commit_all(&fixture, "original candidate");
        let query = |arguments: &[&str]| {
            let output = Command::new("git")
                .current_dir(&fixture)
                .args(arguments)
                .output()
                .unwrap();
            assert!(output.status.success());
            String::from_utf8(output.stdout).unwrap()
        };
        let blob = query(&["rev-parse", "HEAD:source.rs"]);
        std::fs::write(fixture.join(".git/replacement-payload"), replaced).unwrap();
        let replacement = query(&["hash-object", "-w", ".git/replacement-payload"]);
        query(&["replace", blob.trim(), replacement.trim()]);
        assert_eq!(
            query(&["show", "HEAD:source.rs"]),
            replaced,
            "replacement fixture must be effective"
        );
        let index = std::fs::read(fixture.join(".git/index")).unwrap();
        let candidate = discover_git_candidate(&fixture).unwrap();
        assert_eq!(candidate.sources()[0].text(), original);
        assert_eq!(
            std::fs::read_to_string(candidate.analysis_root().join("source.rs")).unwrap(),
            original
        );
        assert_eq!(std::fs::read(fixture.join(".git/index")).unwrap(), index);
        drop(candidate);
        std::fs::remove_dir_all(fixture).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn isolated_reconstruction_never_executes_global_reference_hooks() {
        const CHILD: &str = "PKTHERE_GIT_HOOK_FIXTURE_ROOT";
        const MARKER: &str = "PKTHERE_GIT_HOOK_FIXTURE_MARKER";
        let child_root = std::env::var_os(CHILD);
        if let Some(root) = child_root.as_ref() {
            let candidate = discover_git_candidate(&PathBuf::from(root)).unwrap();
            assert_eq!(
                candidate.sources()[0].text(),
                "fn hook_free_candidate() {}\n"
            );
            assert!(!PathBuf::from(std::env::var_os(MARKER).unwrap()).exists());
        } else {
            let fixture = fixture_path("isolated-global-reference-hook");
            std::fs::create_dir(&fixture).unwrap();
            initialize_fixture(&fixture);
            std::fs::write(fixture.join("source.rs"), "fn hook_free_candidate() {}\n").unwrap();
            let hooks = fixture.join(".git/test-hooks");
            std::fs::create_dir(&hooks).unwrap();
            let hook = hooks.join("reference-transaction");
            std::fs::write(
                &hook,
                "#!/bin/sh\nprintf invoked > \"$PKTHERE_GIT_HOOK_FIXTURE_MARKER\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            let global = fixture.join(".git/synthetic-global");
            assert!(
                Command::new("git")
                    .args(["config", "--file"])
                    .arg(&global)
                    .arg("core.hooksPath")
                    .arg(&hooks)
                    .status()
                    .unwrap()
                    .success()
            );
            let marker = fixture.join(".git/hook-invoked");
            assert!(
                Command::new("git")
                    .current_dir(&fixture)
                    .env("GIT_CONFIG_GLOBAL", &global)
                    .env(MARKER, &marker)
                    .args(["update-ref", "refs/heads/positive-control", "HEAD"])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                marker.exists(),
                "the hook positive control must actually execute"
            );
            std::fs::remove_file(&marker).unwrap();
            let name = concat!(
                module_path!(),
                "::isolated_reconstruction_never_executes_global_reference_hooks"
            );
            let (_, selector) = name.split_once("::").unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([selector, "--exact"])
                .env(CHILD, &fixture)
                .env("GIT_CONFIG_GLOBAL", &global)
                .env(MARKER, &marker)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed; 0 ignored")
            );
            assert!(!marker.exists());
            std::fs::remove_dir_all(fixture).unwrap();
        }
    }

    #[test]
    fn attribute_validation_uses_the_same_frozen_inputs_as_capture() {
        let fixture = fixture_path("frozen-attribute-identity");
        std::fs::create_dir(&fixture).unwrap();
        initialize_fixture(&fixture);
        let attributes = fixture.join(".git/external-attributes");
        std::fs::write(&attributes, "*.rs filter=BeforeCapture\n").unwrap();
        assert!(
            Command::new("git")
                .current_dir(&fixture)
                .args(["config", "core.attributesFile", ".git/external-attributes"])
                .status()
                .unwrap()
                .success()
        );
        std::fs::write(fixture.join("source.rs"), "fn retained() {}\n").unwrap();
        let context = GitCaptureContext::new(&fixture).unwrap();
        let index = TemporaryIndex::new().unwrap();
        let mut add = context.command();
        add.env("GIT_INDEX_FILE", index.path())
            .args(["add", "-A", "--", ":/"]);
        run_checked(&mut add, "capture frozen-attribute fixture").unwrap();
        std::fs::write(&attributes, "*.rs -filter\n").unwrap();
        std::fs::write(fixture.join(".git/info/attributes"), "*.rs -filter\n").unwrap();
        let mut violations = Vec::new();
        validate_candidate_attributes(
            &context,
            index.path(),
            &[RawTreeEntry {
                relative: PathBuf::from("source.rs"),
                mode: 0o100644,
                oid: "not-read".into(),
            }],
            &mut violations,
        );
        assert!(
            violations
                .iter()
                .any(|entry| entry.detail.contains("filter=BeforeCapture"))
        );
        drop((context, index));
        std::fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn config_protocol_preserves_values_but_never_filter_or_include_execution() {
        let settings = frozen_settings(b"core.filemode\ntrue\0core.autocrlf\nfalse\0key.flag\0key.value\nfirst\nsecond\0filter.New.process\nunsafe\0filter.New.required\ntrue\0include.path\nlater-config\0includeif.onbranch:main.path\nother\0core.fsmonitor\nunsafe\0extensions.worktreeconfig\ntrue\0").unwrap();
        assert_eq!(
            settings,
            [
                "core.filemode=true",
                "core.autocrlf=false",
                "key.flag",
                "key.value=first\nsecond"
            ]
            .map(OsString::from)
        );
        for invalid in [b"core.filemode\ntrue".as_slice(), b"\0", b"\xff\nvalue\0"] {
            assert!(frozen_settings(invalid).is_err());
        }
    }
}

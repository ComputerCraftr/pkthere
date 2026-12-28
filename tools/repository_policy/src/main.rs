use pkthere_repository_policy::{
    attest_commit, candidate_execution_root, format_inventory_violations, generate_candidate_plan,
    load_repository, prepare_commit, require_candidate_execution_tree, validate_candidate_plan,
    validate_candidate_source_policy,
};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).collect()) {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: Vec<OsString>) -> Result<String, String> {
    match arguments.first().and_then(|value| value.to_str()) {
        Some("candidate") => candidate_command(&arguments[1..]),
        Some("check") => check(arguments.get(1).map_or(Path::new("."), Path::new)),
        Some(value) if value.starts_with('-') => Err(format!("unsupported option {value}")),
        _ => check(arguments.first().map_or(Path::new("."), Path::new)),
    }
}

fn check(root: &Path) -> Result<String, String> {
    let repository = load(root)?;
    validate_candidate_source_policy(&repository).map_err(|errors| errors.join("\n"))?;
    validate_candidate_plan(&repository).map_err(|errors| errors.join("\n"))?;
    Ok(format!(
        "DEVELOPMENT_TREE {} {}",
        repository.candidate().object_format(),
        repository.candidate().tree_oid()
    ))
}

fn candidate_command(arguments: &[OsString]) -> Result<String, String> {
    let operation = arguments
        .first()
        .and_then(|value| value.to_str())
        .ok_or_else(|| {
            "candidate requires an operation (for example capture or relocation-diff)".to_owned()
        })?;
    if operation == "relocation-diff" {
        return relocation_diff_command(&arguments[1..]);
    }
    let (tree, root) = parse_tree_and_root(&arguments[1..])?;
    let root = root
        .canonicalize()
        .map_err(|error| format!("canonicalize {}: {error}", root.display()))?;
    match operation {
        "execution-root" => {
            let tree = tree.ok_or_else(|| "execution-root requires --tree <OID>".to_owned())?;
            let execution_root = candidate_execution_root(&root, &tree)?;
            execution_root
                .into_os_string()
                .into_string()
                .map_err(|_| "candidate execution root is not UTF-8".to_owned())
        }
        "capture" => {
            if tree.is_some() {
                return Err("candidate capture does not accept --tree".into());
            }
            let candidate = pkthere_repository_policy::discover_git_candidate(&root)
                .map_err(format_inventory_violations)?;
            candidate
                .require_unchanged_checkout(&root)
                .map_err(format_inventory_violations)?;
            serde_json::to_string(&serde_json::json!({
                "state": "DEVELOPMENT_TREE", "certification": false,
                "object_format": candidate.object_format(), "tree": candidate.tree_oid(),
            }))
            .map_err(|error| format!("serialize candidate capture: {error}"))
        }
        "verify-root" => {
            let tree = tree.ok_or_else(|| "verify-root requires --tree <OID>".to_owned())?;
            let object_format = git_value(&root, &["rev-parse", "--show-object-format"])?;
            require_candidate_execution_tree(&root, &object_format, &tree)?;
            Ok(format!("VERIFIED_EXECUTION_TREE {object_format} {tree}"))
        }
        "plan" => {
            if tree.is_some() {
                return Err("candidate plan does not accept --tree".to_owned());
            }
            let repository = load(&root)?;
            let plan = generate_candidate_plan(&repository).map_err(|errors| {
                candidate_analysis_failure(
                    repository.candidate().object_format(),
                    repository.candidate().tree_oid(),
                    "plan",
                    &errors,
                )
            })?;
            let directory = candidate_artifact_directory(&root, &repository);
            fs::create_dir_all(&directory)
                .map_err(|error| format!("create {}: {error}", directory.display()))?;
            let runtime_archive = directory.join("runtime-tree.tar");
            repository
                .candidate()
                .archive_tree(plan.runtime_tree(), &runtime_archive)?;
            repository.candidate().archive_tree(
                repository.candidate().tree_oid(),
                &directory.join("candidate-tree.tar"),
            )?;
            let destination = directory.join("candidate-plan.json");
            plan.write_json(&destination)?;
            repository
                .candidate()
                .require_unchanged_checkout(&root)
                .map_err(format_inventory_violations)?;
            Ok(destination.display().to_string())
        }
        "unsafe-review-diff" => {
            if tree.is_some() {
                return Err(
                    "unsafe-review-diff captures the current candidate; --tree is unsupported"
                        .to_owned(),
                );
            }
            let repository = load(&root)?;
            let diff = pkthere_repository_policy::unsafe_surface::review_diff(
                repository.root(),
                repository.rust(),
            )
            .map_err(|errors| errors.join("\n"))?;
            repository
                .candidate()
                .require_unchanged_checkout(&root)
                .map_err(format_inventory_violations)?;
            serde_json::to_string_pretty(&serde_json::json!({
                "object_format": repository.candidate().object_format(),
                "candidate_tree": repository.candidate().tree_oid(),
                "review_diff": diff,
            }))
            .map_err(|error| format!("serialize unsafe review difference: {error}"))
        }
        "prepare-commit" => {
            let tree = tree.ok_or_else(|| "prepare-commit requires --tree <OID>".to_owned())?;
            serde_json::to_string_pretty(&prepare_commit(&root, &tree)?)
                .map_err(|error| format!("serialize staged Git identity: {error}"))
        }
        "attest-commit" => {
            let tree = tree.ok_or_else(|| "attest-commit requires --tree <OID>".to_owned())?;
            serde_json::to_string_pretty(&attest_commit(&root, &tree)?)
                .map_err(|error| format!("serialize committed Git identity: {error}"))
        }
        _ => Err(format!("unsupported candidate operation {operation}")),
    }
}

fn relocation_diff_command(arguments: &[OsString]) -> Result<String, String> {
    let mut before = None;
    let mut after = None;
    let mut root = None;
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let target = match argument.to_str() {
            Some("--before-tree") => &mut before,
            Some("--after-tree") => &mut after,
            Some("--root") => &mut root,
            _ => return Err(format!("unsupported relocation-diff argument {argument:?}")),
        };
        if target.is_some() {
            return Err(format!("duplicate relocation-diff argument {argument:?}"));
        }
        *target = Some(
            arguments
                .next()
                .ok_or_else(|| format!("missing value for {argument:?}"))?,
        );
    }
    let oid = |value: Option<&OsString>, label| {
        value
            .and_then(|value| value.to_str())
            .map(str::to_owned)
            .ok_or_else(|| format!("relocation-diff requires {label} <exact tree OID>"))
    };
    let report = pkthere_repository_policy::relocation_diff(
        root.map_or(Path::new("."), Path::new),
        &oid(before, "--before-tree")?,
        &oid(after, "--after-tree")?,
    )?;
    serde_json::to_string_pretty(&report)
        .map_err(|error| format!("serialize relocation difference: {error}"))
}

fn parse_tree_and_root(arguments: &[OsString]) -> Result<(Option<String>, PathBuf), String> {
    let mut tree = None;
    let mut root = None;
    let mut index = 0;
    while index < arguments.len() {
        if arguments[index] == "--tree" {
            index += 1;
            tree = Some(
                arguments
                    .get(index)
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| "--tree requires a UTF-8 OID".to_owned())?
                    .to_owned(),
            );
        } else if root.replace(PathBuf::from(&arguments[index])).is_some() {
            return Err("candidate operation accepts at most one repository root".to_owned());
        }
        index += 1;
    }
    Ok((tree, root.unwrap_or_else(|| PathBuf::from("."))))
}

fn load(root: &Path) -> Result<pkthere_repository_policy::RepositorySemanticIndex, String> {
    load_repository(root).map_err(format_inventory_violations)
}

fn candidate_artifact_directory(
    root: &Path,
    repository: &pkthere_repository_policy::RepositorySemanticIndex,
) -> PathBuf {
    artifact_directory(
        root,
        repository.candidate().object_format(),
        repository.candidate().tree_oid(),
    )
}

fn artifact_directory(root: &Path, object_format: &str, tree: &str) -> PathBuf {
    root.join(".artifacts/release-audit")
        .join(format!("{object_format}-{tree}"))
}

/// Diagnostic identity comes from the analysis owner, not a second capture of
/// a possibly changed checkout. This is neither a plan nor a success receipt.
fn candidate_analysis_failure(
    object_format: &str,
    tree: &str,
    phase: &str,
    diagnostics: &[String],
) -> String {
    serde_json::json!({
        "schema": 1,
        "kind": "candidate-analysis-failure",
        "object_format": object_format,
        "candidate_tree": tree,
        "phase": phase,
        "closure_credit": false,
        "diagnostics": diagnostics,
    })
    .to_string()
}

fn git_value(root: &Path, arguments: &[&str]) -> Result<String, String> {
    let output = std::process::Command::new("git")
        .current_dir(root)
        .args(arguments)
        .output()
        .map_err(|error| format!("run Git: {error}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|error| format!("Git returned non-UTF-8 identity: {error}"))
}

#[cfg(test)]
mod tests {
    use super::candidate_analysis_failure;

    #[test]
    fn failed_analysis_keeps_opaque_identity_and_structured_diagnostics() {
        let diagnostics = vec!["renamed issue\nwith continuation".to_owned()];
        let output =
            candidate_analysis_failure("future-format", "opaque-oid", "plan", &diagnostics);
        let value: serde_json::Value = serde_json::from_str(&output).expect("failure JSON");
        assert_eq!(value["candidate_tree"], "opaque-oid");
        assert_eq!(value["object_format"], "future-format");
        assert_eq!(value["diagnostics"], serde_json::json!(diagnostics));
        assert_eq!(value["closure_credit"], false);
        assert_eq!(value["phase"], "plan");
        assert_eq!(output.lines().count(), 1);
    }
}

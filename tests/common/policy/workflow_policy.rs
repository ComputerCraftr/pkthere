use crate::common::policy::portable_policy::DockerfilePolicy;
use crate::common::source_layout_policy::tracked_repository_paths;
use pkthere_repository_policy::{
    FREEBSD_VM_ACTION, active_workflow_job_command_count, possible_workflow_command_count,
    workflow_job_produces_log, workflow_step_is_active,
};
pub(super) use pkthere_repository_policy::{
    active_workflow_command_count as active_command_count,
    unauthorized_workflow_process_count as unauthorized_process_count,
};
use serde_yaml_ng::Value;

use super::{read, repo_root};

const APPROVED_CI_ACTIONS: &[&str] = &[
    "./.github/actions/enable_icmp_ping",
    "./.github/actions/setup_rust",
    "Swatinem/rust-cache@v2",
    "actions/cache/restore@v6",
    "actions/cache/save@v6",
    "actions/checkout@v7",
    "actions/setup-node@v7",
    "actions/setup-python@v7",
    "actions/upload-artifact@v7",
    "docker/build-push-action@v7",
    "docker/setup-buildx-action@v4",
    "dtolnay/rust-toolchain@v1",
    FREEBSD_VM_ACTION,
];

fn jobs(workflow: &Value) -> &serde_yaml_ng::Mapping {
    workflow
        .get("jobs")
        .and_then(Value::as_mapping)
        .expect("workflow jobs mapping")
}

fn job<'a>(workflow: &'a Value, name: &str) -> &'a Value {
    jobs(workflow)
        .get(Value::from(name))
        .unwrap_or_else(|| panic!("missing CI job {name}"))
}

fn steps(job: &Value) -> &[Value] {
    job.get("steps")
        .and_then(Value::as_sequence)
        .map(Vec::as_slice)
        .expect("CI job steps")
}

fn active_steps(job: &Value) -> impl Iterator<Item = &Value> {
    steps(job)
        .iter()
        .filter(|step| workflow_step_is_active(step))
}

fn active_job_command_count(workflow: &Value, job_name: &str, needle: &str) -> usize {
    active_workflow_job_command_count(workflow, job_name, needle)
}

fn named_step<'a>(workflow: &'a Value, job_name: &str, step_name: &str) -> &'a Value {
    active_steps(job(workflow, job_name))
        .find(|step| step.get("name").and_then(Value::as_str) == Some(step_name))
        .unwrap_or_else(|| panic!("missing active CI step {job_name}/{step_name}"))
}

fn env_contains_key(value: &Value, key: &str) -> bool {
    value
        .get("env")
        .and_then(Value::as_mapping)
        .is_some_and(|env| env.contains_key(Value::from(key)))
}

fn assert_approved_action_tags(workflow: &Value) {
    for action in jobs(workflow)
        .values()
        .flat_map(active_steps)
        .filter_map(|step| step.get("uses").and_then(Value::as_str))
    {
        assert!(
            APPROVED_CI_ACTIONS.contains(&action),
            "CI action is not on the audited current-tag inventory: {action}"
        );
    }
}

fn validate_checkout_submodules(workflow: &Value) -> Result<(), &'static str> {
    let mut checkout_count = 0;
    for step in jobs(workflow).values().flat_map(active_steps) {
        let Some(action) = step.get("uses").and_then(Value::as_str) else {
            continue;
        };
        if action.split_once('@').map(|(name, _)| name) != Some("actions/checkout") {
            continue;
        }
        checkout_count += 1;
        if step
            .get("with")
            .and_then(|with| with.get("submodules"))
            .and_then(Value::as_str)
            != Some("recursive")
        {
            return Err("every active checkout must initialize submodules recursively");
        }
    }
    if checkout_count == 0 {
        return Err("workflow has no active source checkout");
    }
    Ok(())
}

fn validate_rust_setup_action(action: &Value) -> Result<(), &'static str> {
    let runs = action.get("runs").ok_or("missing composite runs")?;
    if runs.as_mapping().is_none_or(|map| map.len() != 2)
        || runs.get("using").and_then(Value::as_str) != Some("composite")
    {
        return Err("Rust setup must be a composite with only its declared steps");
    }
    let steps = runs
        .get("steps")
        .and_then(Value::as_sequence)
        .ok_or("missing Rust setup steps")?;
    let [step] = steps.as_slice() else {
        return Err("Rust setup must execute exactly one action");
    };
    if step.as_mapping().is_none_or(|map| map.len() != 2)
        || step.get("uses").and_then(Value::as_str) != Some("dtolnay/rust-toolchain@v1")
        || step
            .get("with")
            .and_then(Value::as_mapping)
            .is_none_or(|map| map.len() != 1)
        || step
            .get("with")
            .and_then(|value| value.get("toolchain"))
            .and_then(Value::as_str)
            != Some("stable")
    {
        return Err("Rust setup must install only the stable toolchain");
    }
    if action.get("inputs").is_some() || action.get("outputs").is_some() {
        return Err("Rust setup must not expose alternate behavior");
    }
    Ok(())
}

fn assert_canonical_workflow_inventory(root: &std::path::Path) {
    let path = canonical_workflow_path(root);
    let metadata =
        std::fs::symlink_metadata(root.join(&path)).expect("canonical workflow metadata");
    assert!(
        metadata.file_type().is_file() && !metadata.file_type().is_symlink(),
        "canonical workflow must be a regular non-symlink file"
    );
}

pub(super) fn canonical_workflow_path(root: &std::path::Path) -> std::path::PathBuf {
    let paths = tracked_repository_paths()
        .into_iter()
        .filter_map(|path| {
            if path.is_absolute() {
                path.strip_prefix(root)
                    .ok()
                    .map(std::path::Path::to_path_buf)
            } else {
                Some(path)
            }
        })
        .filter(|path| path.starts_with(".github/workflows"))
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect::<Vec<_>>();
    let path_refs = paths.iter().map(String::as_str).collect::<Vec<_>>();
    assert!(
        canonical_workflow_paths(&path_refs).is_ok(),
        "WORKFLOW-CANONICAL-OWNER-001: rust.yml must be the sole workflow owner"
    );
    paths
        .into_iter()
        .next()
        .expect("canonical workflow path")
        .into()
}

pub(super) fn canonical_workflow_paths(paths: &[&str]) -> Result<(), &'static str> {
    if paths.len() == 1
        && paths[0]
            .rsplit_once('.')
            .is_some_and(|(_, extension)| matches!(extension, "yml" | "yaml"))
    {
        Ok(())
    } else {
        Err("WORKFLOW-CANONICAL-OWNER-001")
    }
}

pub(super) fn assert_ci_workflow_has_executable_semantics() {
    let root = repo_root();
    assert_canonical_workflow_inventory(&root);
    let workflow_path = canonical_workflow_path(&root);
    let workflow: Value = serde_yaml_ng::from_str(&read(&root.join(workflow_path)))
        .expect("parse Rust workflow YAML");

    assert_eq!(
        unauthorized_process_count(&workflow),
        0,
        "Rust workflow executable processes must delegate to the canonical runner"
    );
    assert_approved_action_tags(&workflow);
    validate_checkout_submodules(&workflow).expect("recursive source checkout policy");
    let action_path = root.join(".github/actions/setup_rust/action.yml");
    let action_metadata =
        std::fs::symlink_metadata(&action_path).expect("Rust setup action metadata");
    assert!(action_metadata.file_type().is_file());
    let action: Value =
        serde_yaml_ng::from_str(&read(&action_path)).expect("parse Rust setup action");
    validate_rust_setup_action(&action).expect("stable Rust setup action policy");

    for (name, timeout) in [
        ("quality", 30),
        ("authority-audit", 30),
        ("allocation-audit", 30),
        ("msrv", 30),
        ("macos-profile", 30),
        ("miri-production-units", 30),
        ("test", 30),
        ("stress-release", 15),
        ("aarch64-musl", 30),
        ("alpine-socket-reality", 20),
    ] {
        assert_eq!(
            job(&workflow, name)
                .get("timeout-minutes")
                .and_then(Value::as_u64),
            Some(timeout),
            "CI job {name} must retain its bounded timeout"
        );
    }

    for command in [
        "-m ci.pkthere_ci aarch64-musl",
        "-m ci.pkthere_ci alpine-build",
        "-m ci.pkthere_ci alpine-runtime",
        "-m ci.pkthere_ci allocation-audit",
        "-m ci.pkthere_ci authority-audit-deep",
        "-m ci.pkthere_ci bootstrap-quality-tools",
        "-m ci.pkthere_ci quality",
        "-m ci.pkthere_ci msrv",
        "-m ci.pkthere_ci release-stress",
        "-m ci.pkthere_ci miri-boundaries",
    ] {
        assert_eq!(
            active_command_count(&workflow, command),
            1,
            "active workflow must execute {command} exactly once"
        );
    }

    let tool_outputs = "-m ci.pkthere_ci ci-tool-outputs";
    let tool_consumers = [
        ("quality", "Set up Rust", "rust_quality_toolchain"),
        (
            "miri-production-units",
            "Set up pinned nightly Miri",
            "miri_toolchain",
        ),
    ];
    assert_eq!(
        active_command_count(&workflow, tool_outputs),
        tool_consumers.len()
    );
    for (owner, setup, output) in tool_consumers {
        assert_eq!(active_job_command_count(&workflow, owner, tool_outputs), 1);
        let resolver = named_step(&workflow, owner, "Resolve pinned CI tool versions");
        assert_eq!(resolver["id"].as_str(), Some("ci-tools"));
        let toolchain = &named_step(&workflow, owner, setup)["with"]["toolchain"];
        assert_eq!(
            toolchain.as_str().unwrap(),
            format!("${{{{ steps.ci-tools.outputs.{output} }}}}")
        );
    }

    assert_eq!(
        active_job_command_count(&workflow, "test", "-m ci.pkthere_ci platform-ci"),
        1,
        "Linux, macOS, and Windows must share one matrix-owned platform lifecycle"
    );
    assert_eq!(
        active_job_command_count(&workflow, "freebsd", "-m ci.pkthere_ci platform-ci-vm",),
        1,
        "FreeBSD must delegate its VM lifecycle to the same canonical runner"
    );
    for forbidden in [
        "sudo setcap",
        "sudo chown",
        "find target/debug/deps",
        "cargo clean",
        "cache-targets: false",
        "cargo miri test --locked --workspace",
        "net::managed_socket::receive_tests -- --nocapture",
        ".github/scripts/grant_raw_capability.sh",
        "cargo check --locked --workspace",
        "cargo clippy --locked --workspace",
        "cargo fmt --all",
        "cargo test --locked --workspace",
        "git ls-files",
        "python3 -m docker.alpine",
        "cargo miri setup",
        "cargo install cross",
        "sudo apt-get",
    ] {
        assert_eq!(
            possible_workflow_command_count(&workflow, forbidden),
            0,
            "forbidden/dead workflow command became executable: {forbidden}"
        );
    }

    assert_eq!(
        active_job_command_count(&workflow, "stress-release", "ci.pkthere_ci release-stress",),
        1,
        "workflow must delegate the complete stress profile to one command owner"
    );
    assert_eq!(
        active_job_command_count(
            &workflow,
            "authority-audit",
            "ci.pkthere_ci authority-audit-deep",
        ),
        1,
        "authority evidence must have one authority-only CI owner"
    );
    assert_eq!(
        active_job_command_count(
            &workflow,
            "authority-audit",
            "ci.pkthere_ci allocation-audit",
        ),
        0,
        "authority evidence must not execute allocation owners"
    );
    assert_eq!(
        active_job_command_count(
            &workflow,
            "allocation-audit",
            "ci.pkthere_ci allocation-audit",
        ),
        1,
        "allocation evidence must have one allocation-only CI owner"
    );
    for active_job in jobs(&workflow).values() {
        let has_runner_command = active_steps(active_job).any(|step| {
            step.get("run")
                .and_then(Value::as_str)
                .is_some_and(|command| command.contains("python -m ci.pkthere_ci "))
        });
        if has_runner_command {
            assert!(
                active_steps(active_job).any(|step| {
                    step.get("uses").and_then(Value::as_str) == Some("actions/setup-python@v7")
                }),
                "every canonical Python runner job must install the pinned Python"
            );
        }
    }

    let native = named_step(&workflow, "test", "Run canonical native platform lifecycle");
    let native_command = native
        .get("run")
        .and_then(Value::as_str)
        .expect("native lifecycle command");
    assert!(native_command.contains("--app-bin \"${{ matrix.app_source }}\""));
    assert!(native_command.contains("--privileged-app-bin \"${{ matrix.test_app }}\""));
    let native_matrix = job(&workflow, "test")
        .get("strategy")
        .and_then(|strategy| strategy.get("matrix"))
        .and_then(|matrix| matrix.get("include"))
        .and_then(Value::as_sequence)
        .expect("native CI matrix rows");
    assert!(native_matrix.iter().all(|row| {
        row.get("os").and_then(Value::as_str).is_some()
            && row.get("platform").is_none()
            && row.get("label").is_none()
    }));

    assert!(jobs(&workflow).values().all(|job| {
        !env_contains_key(job, "PKTHERE_ALLOW_RAW_ICMP")
            && steps(job)
                .iter()
                .all(|step| !env_contains_key(step, "PKTHERE_ALLOW_RAW_ICMP"))
    }));

    validate_uploads(&workflow).expect("one exact upload per evidence or diagnostic owner");

    assert_eq!(
        active_job_command_count(&workflow, "quality", "ci.pkthere_ci quality"),
        1,
        "quality tools and inventories must have one command-plan owner"
    );
    let ping_setup_uses = jobs(&workflow)
        .values()
        .flat_map(active_steps)
        .filter(|step| {
            step.get("uses").and_then(Value::as_str) == Some("./.github/actions/enable_icmp_ping")
        })
        .count();
    assert_eq!(ping_setup_uses, 5);
    assert!(active_steps(job(&workflow, "authority-audit")).any(|step| {
        step.get("uses").and_then(Value::as_str) == Some("./.github/actions/enable_icmp_ping")
    }));
    assert!(
        possible_workflow_command_count(&workflow, "ping_group_range") == 0,
        "Linux socket setup command must remain owned by its composite action"
    );

    let dockerfile = DockerfilePolicy::parse(&read(&root.join("docker/alpine/Dockerfile")));
    assert!(!dockerfile.contains("PKTHERE_ALLOW_RAW_ICMP"));

    assert_freebsd_workflow(&workflow);
}

pub(super) fn validate_uploads(workflow: &Value) -> Result<(), &'static str> {
    let mut evidence = 0;
    let mut diagnostics = 0;
    for owner in jobs(workflow).values() {
        let mut seen = false;
        for step in active_steps(owner).filter(|step| {
            step.get("uses").and_then(Value::as_str) == Some("actions/upload-artifact@v7")
        }) {
            if seen {
                return Err("duplicate upload owner");
            }
            seen = true;
            match step.get("if").and_then(Value::as_str) {
                Some("always()") => evidence += 1,
                Some("failure()") => {
                    let config = step.get("with").ok_or("missing diagnostic settings")?;
                    let path = config
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or("missing log")?;
                    if config.get("retention-days").and_then(Value::as_u64) != Some(7)
                        || !path.ends_with(".log")
                        || !path
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-._".contains(&byte))
                        || !workflow_job_produces_log(owner, path)
                    {
                        return Err("diagnostics must retain only the owning job's bounded log");
                    }
                    diagnostics += 1;
                }
                _ => return Err("unsupported upload condition"),
            }
        }
    }
    if (evidence, diagnostics) != (5, 3) {
        return Err("missing evidence or failure diagnostic upload");
    }
    Ok(())
}

fn assert_freebsd_workflow(workflow: &Value) {
    let freebsd = job(workflow, "freebsd");
    assert_eq!(
        freebsd.get("timeout-minutes").and_then(Value::as_u64),
        Some(60),
        "FreeBSD native and authority suites require a bounded VM allowance"
    );
    assert_eq!(
        freebsd
            .get("strategy")
            .and_then(|strategy| strategy.get("fail-fast"))
            .and_then(Value::as_bool),
        Some(false)
    );
    let releases = freebsd
        .get("strategy")
        .and_then(|strategy| strategy.get("matrix"))
        .and_then(|matrix| matrix.get("release"))
        .and_then(Value::as_sequence)
        .expect("FreeBSD release matrix")
        .iter()
        .map(|release| release.as_str().expect("quoted FreeBSD release"))
        .collect::<Vec<_>>();
    assert_eq!(releases, ["14.4", "15.1"]);

    let environment = freebsd
        .get("env")
        .and_then(Value::as_mapping)
        .expect("FreeBSD Cargo cache environment");
    for (name, suffix) in [
        ("CARGO_HOME", "cargo-home"),
        ("CARGO_TARGET_DIR", "target"),
        ("PKTHERE_AUTHORITY_TARGET_DIR", "authority-target"),
    ] {
        let value = environment
            .get(Value::from(name))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("missing FreeBSD cache environment {name}"));
        assert!(value.starts_with(".freebsd-cache/${{ matrix.release }}/"));
        assert!(value.ends_with(suffix));
    }

    let restore = named_step(workflow, "freebsd", "Restore FreeBSD Cargo cache");
    assert_eq!(
        restore.get("uses").and_then(Value::as_str),
        Some("actions/cache/restore@v6")
    );
    let save = named_step(workflow, "freebsd", "Save FreeBSD Cargo cache");
    assert_eq!(
        save.get("uses").and_then(Value::as_str),
        Some("actions/cache/save@v6")
    );
    assert_eq!(
        save.get("if").and_then(Value::as_str),
        Some("success() && steps.freebsd-cargo-cache.outputs.cache-hit != 'true'")
    );
    for cache_step in [restore, save] {
        let cache = cache_step
            .get("with")
            .and_then(Value::as_mapping)
            .expect("FreeBSD Cargo cache configuration");
        assert_eq!(
            cache.get(Value::from("path")).and_then(Value::as_str),
            Some(".freebsd-cache/${{ matrix.release }}/cargo-home/registry/cache/*/*.crate")
        );
        let key = cache
            .get(Value::from("key"))
            .and_then(Value::as_str)
            .expect("FreeBSD Cargo cache key");
        assert_eq!(
            key,
            "freebsd-${{ matrix.release }}-amd64-crates-v2-${{ hashFiles('Cargo.lock') }}"
        );
        assert!(!cache.contains_key(Value::from("restore-keys")));
    }

    let lifecycle = named_step(
        workflow,
        "freebsd",
        "Run canonical FreeBSD platform lifecycle",
    );
    assert_eq!(
        lifecycle.get("uses").and_then(Value::as_str),
        Some(FREEBSD_VM_ACTION)
    );
    let configuration = lifecycle
        .get("with")
        .and_then(Value::as_mapping)
        .expect("FreeBSD VM configuration");
    assert_eq!(
        configuration
            .get(Value::from("sync"))
            .and_then(Value::as_str),
        Some("rsync")
    );
    assert_eq!(
        configuration
            .get(Value::from("copyback"))
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        configuration
            .get(Value::from("cache-after-prepare"))
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        configuration
            .get(Value::from("envs"))
            .and_then(Value::as_str),
        Some("CARGO_HOME CARGO_TARGET_DIR PKTHERE_AUTHORITY_TARGET_DIR PYTHONDONTWRITEBYTECODE")
    );
    let prepare = configuration
        .get(Value::from("prepare"))
        .and_then(Value::as_str)
        .expect("FreeBSD package preparation");
    assert_eq!(prepare, "pkg install -y git python314 rust");
    let command = configuration
        .get(Value::from("run"))
        .and_then(Value::as_str)
        .expect("FreeBSD canonical runner command");
    assert_eq!(
        active_job_command_count(workflow, "freebsd", "-m ci.pkthere_ci platform-ci-vm",),
        1
    );
    assert!(
        command
            .trim()
            .starts_with("python3.14 -B -m ci.pkthere_ci platform-ci-vm")
    );
    assert!(command.contains("--result freebsd-${{ matrix.release }}.result.json"));
    for forbidden in [
        "export ",
        "python -c",
        "python3 -c",
        "cargo build",
        "cargo check",
        "cargo clippy",
        "cargo test",
        "cargo clean",
        "PKTHERE_ALLOW_RAW_ICMP",
    ] {
        assert!(
            !command.contains(forbidden),
            "FreeBSD VM duplicated canonical command authority: {forbidden}"
        );
    }

    let uploads = active_steps(freebsd)
        .filter(|step| {
            step.get("uses")
                .and_then(Value::as_str)
                .is_some_and(|uses| uses.starts_with("actions/upload-artifact@"))
        })
        .collect::<Vec<_>>();
    assert_eq!(uploads.len(), 1);
    assert_eq!(
        uploads[0].get("if").and_then(Value::as_str),
        Some("always()")
    );
    let verification = named_step(
        workflow,
        "freebsd",
        "Verify canonical FreeBSD platform result",
    );
    assert_eq!(
        verification.get("if").and_then(Value::as_str),
        Some("always()")
    );
    let verification_command = verification
        .get("run")
        .and_then(Value::as_str)
        .expect("FreeBSD result verification command");
    assert!(verification_command.contains("-m ci.pkthere_ci platform-ci-result"));
    assert!(verification_command.contains("--result freebsd-${{ matrix.release }}.result.json"));
}

#[cfg(test)]
mod checkout_policy_tests {
    use super::{validate_checkout_submodules, validate_rust_setup_action};
    use serde_yaml_ng::Value;

    #[test]
    fn recursive_submodule_configuration_is_required_for_every_active_checkout() {
        let parse = |source: &str| serde_yaml_ng::from_str::<Value>(source).unwrap();
        let recursive = parse(
            "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v7\n        with:\n          submodules: recursive\n",
        );
        assert!(validate_checkout_submodules(&recursive).is_ok());
        for configuration in [
            "",
            "        with:\n          submodules: true\n",
            "        with:\n          submodules: false\n",
            "        with:\n          submodules: ${{ inputs.submodules }}\n",
        ] {
            let workflow = parse(&format!(
                "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v7\n        with:\n          submodules: recursive\n      - uses: actions/checkout@v7\n{configuration}"
            ));
            assert!(validate_checkout_submodules(&workflow).is_err());
        }
        let none = parse("jobs:\n  build:\n    steps:\n      - run: echo no checkout\n");
        assert!(validate_checkout_submodules(&none).is_err());
    }

    #[test]
    fn composite_rust_setup_cannot_change_toolchain_or_execute_extra_steps() {
        let parse = |source: &str| serde_yaml_ng::from_str::<Value>(source).unwrap();
        let valid = "runs:\n  using: composite\n  steps:\n    - uses: dtolnay/rust-toolchain@v1\n      with:\n        toolchain: stable\n";
        assert!(validate_rust_setup_action(&parse(valid)).is_ok());
        for invalid in [
            valid.replace("toolchain: stable", "toolchain: nightly"),
            valid.replace("dtolnay/rust-toolchain@v1", "untrusted/action@v1"),
            format!("{valid}    - run: echo unwanted\n      shell: bash\n"),
            valid.replace("    - uses:", "    - if: false\n      uses:"),
            format!("inputs:\n  toolchain:\n    required: true\n{valid}"),
        ] {
            assert!(validate_rust_setup_action(&parse(&invalid)).is_err());
        }
    }
}

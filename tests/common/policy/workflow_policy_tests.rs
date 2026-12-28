use serde_yaml_ng::Value;

use crate::common::policy::workflow_policy::{
    active_command_count, canonical_workflow_paths, unauthorized_process_count, validate_uploads,
};

#[test]
fn alternate_hidden_and_reusable_workflows_fail_the_canonical_owner_invariant() {
    for alternate in [
        ".github/workflows/freebsd.yml",
        ".github/workflows/.disabled.yml",
        ".github/workflows/reusable.yaml",
    ] {
        assert_eq!(
            canonical_workflow_paths(&[".github/workflows/rust.yml", alternate]),
            Err("WORKFLOW-CANONICAL-OWNER-001")
        );
    }
}

#[test]
fn renamed_workflow_identity_is_derived_instead_of_handwritten() {
    assert_eq!(
        canonical_workflow_paths(&[".github/workflows/renamed_release_v81.yaml"]),
        Ok(())
    );
}

#[test]
fn comments_and_literal_dead_steps_cannot_satisfy_executable_semantics() {
    let fixture: Value = serde_yaml_ng::from_str(
        r#"
jobs:
  test:
    steps:
      - run: |
          # required-command
          actual-command
      - if: false
        run: required-command
      - if: "false"
        run: required-command
"#,
    )
    .expect("parse workflow mutation fixture");
    assert_eq!(active_command_count(&fixture, "required-command"), 0);
    assert_eq!(active_command_count(&fixture, "actual-command"), 1);
}

#[test]
fn action_run_inputs_cannot_bypass_canonical_process_ownership() {
    let fixture: Value = serde_yaml_ng::from_str(
        r#"
jobs:
  test:
    steps:
      - uses: example/action@v1
        with:
          run: cargo test --workspace
      - uses: example/action@v1
        with:
          run: python3.14 -m ci.pkthere_ci platform-ci-vm
      - uses: example/action@v1
        with:
          prepare: pkg install -y rust
"#,
    )
    .expect("parse action-run fixture");
    assert_eq!(active_command_count(&fixture, "cargo test"), 1);
    assert_eq!(unauthorized_process_count(&fixture), 2);
}

#[test]
fn failure_diagnostics_are_bound_to_their_unique_live_log_producer() {
    let mut owners = serde_yaml_ng::Mapping::new();
    for ordinal in 0..8 {
        let condition = if ordinal < 5 { "always()" } else { "failure()" };
        let owner: Value = serde_yaml_ng::from_str(&format!(
            "steps:\n - run: python -B -m ci.pkthere_ci quality --log scope-{ordinal}.log\n - uses: actions/upload-artifact@v7\n   if: {condition}\n   with: {{path: scope-{ordinal}.log, retention-days: 7}}"
        )).unwrap();
        owners.insert(Value::from(format!("renamed-{ordinal}")), owner);
    }
    let mut workflow = Value::Mapping(serde_yaml_ng::Mapping::new());
    workflow["jobs"] = Value::Mapping(owners);
    assert_eq!(validate_uploads(&workflow), Ok(()));
    for path in ["scope-6.log", "target/**", "../private.log"] {
        let mut wrong = workflow.clone();
        wrong["jobs"]["renamed-7"]["steps"][1]["with"]["path"] = Value::from(path);
        assert!(validate_uploads(&wrong).is_err());
    }
    workflow["jobs"]["renamed-7"]["steps"][0]["if"] = Value::from(false);
    assert!(validate_uploads(&workflow).is_err());
}

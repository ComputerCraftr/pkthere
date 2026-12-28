use crate::catalog_io::atomic_write;
use crate::function_logic::{FunctionRecord, collect_function_records};
use crate::inventory::{CargoSourceDomain, CargoTargetIdentity, RustSemanticIndex, RustSource};
use crate::loom_evidence::{
    function_expects_failure, function_failure_identity, function_selects_loom_in_source,
    local_identity, loom_source_candidate_test_names, target_test_identity,
};
use crate::python_semantics::PythonSemanticIndex;
use crate::workflow_semantics::{
    ExecutionDomainOwnerV1, ExecutionDomainV1, WorkflowExecutionGraphV1,
};
use crate::{GitCandidateTree, PythonCallableIdentity, RepositorySemanticIndex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod allocation;
mod loom_bounds;
mod loom_reachability;
mod loom_transitions;
mod portable;

use allocation::{
    AllocationEvidenceRow, allocation_evidence_rows, allocation_execution_rows,
    bind_allocation_execution_domains, transfer_overlapping_authority_execution,
};
use portable::{PortableBuildRow, portable_build_rows};
const SCHEMA: u32 = 9;
const RUNTIME_ENTRYPOINT: &str = "docker.alpine.harness";
const LOCAL_COMMIT_SELECTOR: &str = "local-commit-ready";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CandidatePlan {
    schema: u32,
    object_format: String,
    base_commit: String,
    base_tree: String,
    candidate_tree: String,
    differs_from_head: bool,
    cargo_lock_blob: String,
    runtime_tree: String,
    local_execution_operations: Vec<LocalExecutionOperationRow>,
    execution_domain_owners: Vec<ExecutionDomainOwnerV1>,
    evidence: Vec<EvidenceRow>,
    allocation_evidence: Vec<AllocationEvidenceRow>,
    miri_evidence: Vec<MiriEvidenceRecord>,
    staged_executables: Vec<String>,
    runtime_staged_executables: Vec<String>,
    portable_builds: Vec<PortableBuildRow>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct LocalExecutionOperationRow {
    ordinal: usize,
    operation_id: String,
    callable_module: String,
    callable_scope: Vec<String>,
}

impl CandidatePlan {
    #[must_use]
    pub fn runtime_tree(&self) -> &str {
        &self.runtime_tree
    }

    #[must_use]
    pub fn candidate_tree(&self) -> &str {
        &self.candidate_tree
    }

    pub fn write_json(&self, destination: &std::path::Path) -> Result<(), String> {
        let mut payload = serde_json::to_vec_pretty(self)
            .map_err(|error| format!("serialize candidate plan: {error}"))?;
        payload.push(b'\n');
        atomic_write(destination, &payload)
            .map_err(|error| format!("publish {}: {error}", destination.display()))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceRow {
    family: String,
    evidence_id: String,
    invariant_id: String,
    evidence_class: String,
    scheduler: String,
    test_name: String,
    #[serde(skip)]
    source: String,
    package: String,
    target_flag: String,
    target_name: Option<String>,
    staged_executable: String,
    /// Scheduling identity only. It cannot establish an execution outcome.
    execution_domain: String,
    /// Workflow-required receipt domains, never behavioral-pass evidence.
    required_platforms: Vec<String>,
    #[serde(skip)]
    compatible_platforms: BTreeSet<String>,
    ignored: bool,
    execution_isolation: String,
    ci_phase: String,
    capabilities: Vec<String>,
    expected_failure: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum EvidenceClass {
    ProductionCore,
    PrimitiveOnly,
    NegativeControl,
    ExplanatoryModel,
    BoundedModel,
}

impl EvidenceClass {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "production-core" => Some(Self::ProductionCore),
            "primitive-only" => Some(Self::PrimitiveOnly),
            "negative-control" => Some(Self::NegativeControl),
            "explanatory-model" => Some(Self::ExplanatoryModel),
            "bounded-model" => Some(Self::BoundedModel),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AuthorityEvidenceRecord {
    row: EvidenceRow,
}

impl AuthorityEvidenceRecord {
    #[must_use]
    pub fn class(&self) -> EvidenceClass {
        EvidenceClass::parse(&self.row.evidence_class)
            .expect("canonical evidence class was validated")
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.row.source
    }

    #[must_use]
    pub fn function(&self) -> &str {
        self.row
            .test_name
            .rsplit("::")
            .next()
            .unwrap_or(&self.row.test_name)
    }

    #[must_use]
    pub fn selector(&self) -> &str {
        &self.row.test_name
    }

    #[must_use]
    pub fn scheduler(&self) -> &str {
        &self.row.scheduler
    }

    #[must_use]
    pub fn invariant(&self) -> &str {
        &self.row.invariant_id
    }

    #[must_use]
    pub fn is_loom(&self) -> bool {
        self.row.scheduler == "loom"
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MiriEvidenceRecord {
    label: String,
    package: String,
    target_flag: String,
    target_name: String,
    test_name: String,
    #[serde(skip)]
    source: String,
}

pub fn authority_evidence_records(
    index: &RustSemanticIndex,
) -> Result<Vec<AuthorityEvidenceRecord>, Vec<String>> {
    let mut errors = Vec::new();
    let (authority, _) = evidence_rows(index, &mut errors);
    validate_evidence_semantics(&authority, &mut errors);
    if errors.is_empty() {
        Ok(authority
            .into_iter()
            .map(|row| AuthorityEvidenceRecord { row })
            .collect())
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

pub fn validate_loom_evidence(index: &RustSemanticIndex) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let (authority, _) = evidence_rows(index, &mut errors);
    validate_evidence_semantics(&authority, &mut errors);
    let attributed = authority
        .iter()
        .filter(|row| row.scheduler == "loom")
        .map(|row| (row.source.clone(), row.test_name.clone()))
        .collect::<BTreeSet<_>>();
    for source in index.sources() {
        for test in loom_source_candidate_test_names(source) {
            let Some(test) =
                evidence_owner(source).and_then(|owner| target_test_identity(source, owner, &test))
            else {
                errors.push(format!(
                    "{}::{test}: Loom test has no exact Cargo selector identity",
                    source.relative().display()
                ));
                continue;
            };
            if !attributed.contains(&(
                source.relative().to_string_lossy().into_owned(),
                test.clone(),
            )) {
                errors.push(format!(
                    "{}::{test}: Loom test has no source-attributed evidence class",
                    source.relative().display()
                ));
            }
        }
    }
    errors.extend(
        crate::function_logic::ExternalCallbackContracts::unreviewed_loom_dependencies(index),
    );
    let production_reachability = loom_reachability::ProductionReachabilityIndex::new(index);
    let reviewed_transitions = match crate::reviewed_facts::read(index.root()) {
        Ok(reviewed) => reviewed.transition_reviews,
        Err(review_errors) => {
            errors.extend(review_errors);
            BTreeMap::new()
        }
    };
    errors.extend(loom_transitions::validate_transition_bindings(
        &authority,
        &production_reachability,
        &loom_transitions::TransitionOwners::from_index(index, &production_reachability),
        &reviewed_transitions,
    ));
    // Every bounded owner queries the same immutable semantic index. Discover
    // bounds once, rather than walking every source AST again for each row.
    let explicit_bounds = loom_bounds::explicit_cap_callables(&production_reachability);
    for row in authority
        .iter()
        .filter(|row| row.scheduler == "loom" && row.evidence_class == "bounded-model")
    {
        if !loom_bounds::record_reaches_explicit_bound(
            &production_reachability,
            row,
            &explicit_bounds,
        ) {
            errors.push(format!(
                "{}::{}: bounded-model evidence reaches no indexed max_permutations or preemption_bound assignment",
                row.source, row.test_name
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

pub fn miri_evidence_records(
    index: &RustSemanticIndex,
) -> Result<Vec<MiriEvidenceRecord>, Vec<String>> {
    let mut records = Vec::new();
    let mut errors = Vec::new();
    for source in index.sources() {
        let mut collector = MarkerCollector::new(source);
        collector.collect();
        records.extend(collector.miri);
        errors.extend(collector.errors);
    }
    records.sort();
    validate_miri_semantics(&records, &mut errors);
    if errors.is_empty() {
        Ok(records)
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

pub fn generate_candidate_plan(
    repository: &RepositorySemanticIndex,
) -> Result<CandidatePlan, Vec<String>> {
    generate_candidate_plan_from_parts(
        repository.rust(),
        repository.python(),
        repository.candidate(),
    )
}

fn generate_candidate_plan_from_parts(
    index: &RustSemanticIndex,
    python: &PythonSemanticIndex,
    candidate: &GitCandidateTree,
) -> Result<CandidatePlan, Vec<String>> {
    let mut errors = Vec::new();
    let mut allocation_evidence = match allocation_execution_rows(index) {
        Ok(records) => records,
        Err(mut violations) => {
            errors.append(&mut violations);
            Vec::new()
        }
    };
    let miri_evidence = match miri_evidence_records(index) {
        Ok(records) => records,
        Err(mut violations) => {
            errors.append(&mut violations);
            Vec::new()
        }
    };
    let (authority, release) = evidence_rows(index, &mut errors);
    validate_evidence_semantics(&authority, &mut errors);
    let mut evidence = authority;
    evidence.extend(release);
    transfer_overlapping_authority_execution(&allocation_evidence, &mut evidence, &mut errors);
    let workflow = match WorkflowExecutionGraphV1::from_candidate(candidate) {
        Ok(workflow) => Some(workflow),
        Err(mut violations) => {
            errors.append(&mut violations);
            None
        }
    };
    let execution_domain_owners = workflow.as_ref().map_or_else(Vec::new, |workflow| {
        bind_execution_domains(
            workflow,
            &mut evidence,
            &mut allocation_evidence,
            &mut errors,
        )
    });
    let local_execution_operations = workflow.as_ref().map_or_else(Vec::new, |workflow| {
        local_execution_operation_rows(python, workflow, &mut errors)
    });
    evidence.sort();
    validate_evidence(&evidence, &mut errors);
    let portable_builds = portable_build_rows(index, &evidence, &mut errors);
    let runtime_staged_executables = portable_builds
        .iter()
        .map(|row| row.staged_executable.clone())
        .collect();
    let runtime_source_paths = match python.runtime_source_paths(candidate, RUNTIME_ENTRYPOINT) {
        Ok(paths) => paths,
        Err(error) => {
            errors.push(error);
            Vec::new()
        }
    };
    if !errors.is_empty() {
        errors.sort();
        errors.dedup();
        return Err(errors);
    }
    let staged_executables = evidence
        .iter()
        .map(|row| row.staged_executable.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let runtime_tree = candidate
        .write_subset_tree(&runtime_source_paths)
        .map_err(|error| vec![error])?;
    Ok(CandidatePlan {
        schema: SCHEMA,
        object_format: candidate.object_format().to_owned(),
        base_commit: candidate.base_commit().to_owned(),
        base_tree: candidate.base_tree().to_owned(),
        candidate_tree: candidate.tree_oid().to_owned(),
        differs_from_head: candidate.differs_from_head(),
        cargo_lock_blob: candidate
            .entries()
            .iter()
            .find(|entry| entry.relative() == std::path::Path::new("Cargo.lock"))
            .map(|entry| entry.blob_oid().to_owned())
            .ok_or_else(|| vec!["candidate has no Cargo.lock blob".to_owned()])?,
        runtime_tree,
        local_execution_operations,
        execution_domain_owners,
        evidence,
        allocation_evidence,
        miri_evidence,
        staged_executables,
        runtime_staged_executables,
        portable_builds,
    })
}

fn local_execution_operation_rows(
    python: &PythonSemanticIndex,
    workflow: &WorkflowExecutionGraphV1,
    errors: &mut Vec<String>,
) -> Vec<LocalExecutionOperationRow> {
    let entry =
        PythonCallableIdentity::new(format!("{}.__main__", workflow.runner_module()), ["main"]);
    let target = match python.literal_dispatch_target(&entry, "command", LOCAL_COMMIT_SELECTOR) {
        Ok(target) => target,
        Err(mut violations) => {
            errors.append(&mut violations);
            return Vec::new();
        }
    };
    match python.planned_operations(&target) {
        Ok(operations) => operations
            .into_iter()
            .map(|operation| LocalExecutionOperationRow {
                ordinal: operation.ordinal(),
                operation_id: operation.operation_id().to_owned(),
                callable_module: operation.callable().module().to_owned(),
                callable_scope: operation.callable().scope().to_vec(),
            })
            .collect(),
        Err(mut violations) => {
            errors.append(&mut violations);
            Vec::new()
        }
    }
}

pub fn validate_candidate_plan(repository: &RepositorySemanticIndex) -> Result<(), Vec<String>> {
    let mut errors = generate_candidate_plan(repository)
        .err()
        .unwrap_or_default();
    if let Err(violations) = allocation_evidence_rows(repository.rust()) {
        errors.extend(violations);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

fn evidence_rows(
    index: &RustSemanticIndex,
    errors: &mut Vec<String>,
) -> (Vec<EvidenceRow>, Vec<EvidenceRow>) {
    let mut authority = Vec::new();
    let mut release = Vec::new();
    for source in index.sources() {
        if !contains_evidence_marker(source.syntax()) {
            continue;
        }
        let mut collector = MarkerCollector::new(source);
        collector.collect();
        authority.extend(collector.authority);
        release.extend(collector.release);
        errors.extend(collector.errors);
    }
    (authority, release)
}

fn contains_evidence_marker(syntax: &syn::File) -> bool {
    struct EvidenceMarkerPresence(bool);

    impl syn::visit::Visit<'_> for EvidenceMarkerPresence {
        fn visit_attribute(&mut self, attribute: &syn::Attribute) {
            if self.0 || !attribute.path().is_ident("doc") {
                return;
            }
            self.0 = match &attribute.meta {
                syn::Meta::NameValue(value) => matches!(
                    &value.value,
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(text),
                        ..
                    }) if {
                        let text = text.value();
                        text.starts_with("pkthere-evidence|")
                            || text.starts_with("pkthere-release|")
                            || text.starts_with("pkthere-miri|")
                    }
                ),
                _ => false,
            };
        }

        fn visit_block(&mut self, _: &syn::Block) {
            // Evidence declarations are item attributes. Function bodies can
            // contain nested item decoys, but those are not Cargo test owners.
        }
    }

    let mut presence = EvidenceMarkerPresence(false);
    syn::visit::Visit::visit_file(&mut presence, syntax);
    presence.0
}

// Evidence identity comes from the attached Cargo-owned test, not a duplicated selector.
fn authority_marker_fields<'a>(
    marker: &'a str,
    selector: Option<&str>,
) -> Result<Vec<&'a str>, &'static str> {
    let fields = marker.split('|').collect::<Vec<_>>();
    if fields.len() != 5
        || fields.iter().any(|field| field.is_empty())
        || fields[0] != "pkthere-evidence"
    {
        return Err("malformed authority evidence marker");
    }
    selector
        .filter(|selector| !selector.is_empty())
        .ok_or("authority evidence has no exact test identity")?;
    Ok(fields)
}

fn miri_marker_label<'a>(
    marker: &'a str,
    selector: Option<&str>,
    is_test: bool,
) -> Result<&'a str, &'static str> {
    let fields = marker.split('|').collect::<Vec<_>>();
    if fields.len() != 2 || fields[0] != "pkthere-miri" || fields[1].is_empty() {
        return Err("malformed Miri evidence marker");
    }
    if !is_test || selector.is_none_or(str::is_empty) {
        return Err("Miri evidence has no exact test identity");
    }
    Ok(fields[1])
}

fn release_marker_fields(marker: &str) -> Option<Vec<&str>> {
    let fields = marker.split('|').collect::<Vec<_>>();
    (fields.len() == 13
        && fields[0] == "pkthere-release"
        && fields.iter().all(|field| !field.is_empty()))
    .then_some(fields)
}

fn release_test_identity(
    owner_count: usize,
    is_test: bool,
    identity: Option<&str>,
) -> Option<&str> {
    (owner_count == 1 && is_test)
        .then_some(identity)
        .flatten()
        .filter(|identity| !identity.is_empty())
}

struct MarkerCollector<'a> {
    source: &'a RustSource,
    functions: Vec<FunctionRecord>,
    authority: Vec<EvidenceRow>,
    release: Vec<EvidenceRow>,
    miri: Vec<MiriEvidenceRecord>,
    errors: Vec<String>,
}

impl<'a> MarkerCollector<'a> {
    fn new(source: &'a RustSource) -> Self {
        Self {
            source,
            functions: collect_function_records("", source.syntax(), false),
            authority: Vec::new(),
            release: Vec::new(),
            miri: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn authority_row(&mut self, marker: &str, function: &FunctionRecord) {
        let Some(owner) = evidence_owner(self.source) else {
            self.errors.push(format!(
                "{}::{}: authority evidence has no unique Cargo owner",
                self.source.relative().display(),
                function.name
            ));
            return;
        };
        let selector = target_test_identity(self.source, owner, &local_identity(function));
        let fields = match authority_marker_fields(marker, selector.as_deref()) {
            Ok(fields) => fields,
            Err(error) => {
                self.errors.push(format!(
                    "{}::{}: {error}",
                    self.source.relative().display(),
                    function.name
                ));
                return;
            }
        };
        let Some(test_name) = selector else { return };
        if !has_test_attribute(function) {
            self.errors.push(format!(
                "{}::{}: authority evidence owner is not a test",
                self.source.relative().display(),
                function.name
            ));
        }
        let is_loom = function_selects_loom_in_source(self.source, function);
        if (fields[4] == "loom") != is_loom {
            self.errors.push(format!(
                "{}::{}: scheduler does not match structural Loom selection",
                self.source.relative().display(),
                function.name
            ));
        }
        let failure = function_failure_identity(function);
        if fields[3] == "negative-control" && fields[4] == "loom" && failure.is_none() {
            self.errors.push(format!(
                "{}::{}: negative control lacks exact should_panic identity",
                self.source.relative().display(),
                function.name
            ));
        } else if fields[3] != "negative-control" && function_expects_failure(function) {
            self.errors.push(format!(
                "{}::{}: positive evidence cannot use should_panic",
                self.source.relative().display(),
                function.name
            ));
        }
        let (target_flag, target_name, executable) = authority_execution(owner);
        self.authority.push(evidence_row(EvidenceInput {
            family: "authority",
            evidence_id: fields[1],
            invariant_id: fields[2],
            evidence_class: fields[3],
            scheduler: fields[4],
            test_name: &test_name,
            source: &self.source.relative().to_string_lossy(),
            package: &owner.package,
            target_flag,
            target_name: &target_name,
            executable: &executable,
            execution_domain: "authority-model",
            compatible_platforms: function.target_mask.possible_target_os_values(),
            capabilities: "-",
            ignored: false,
            isolation: "native-base",
            expected_failure: failure,
        }));
    }

    fn release_row(&mut self, marker: &str, function: &FunctionRecord) {
        let Some(fields) = release_marker_fields(marker) else {
            self.errors.push(format!(
                "{}::{}: malformed release evidence marker",
                self.source.relative().display(),
                function.name
            ));
            return;
        };
        if let Err(error) = ExecutionDomainV1::parse(fields[8]) {
            self.errors.push(format!(
                "{}::{}: {error}",
                self.source.relative().display(),
                function.name
            ));
            return;
        }
        if !matches!(fields[9], "true" | "false") {
            self.errors.push(format!(
                "{}::{}: release ignored field must be true or false",
                self.source.relative().display(),
                function.name
            ));
            return;
        }
        let owner = self
            .source
            .owners()
            .iter()
            .filter(|owner| {
                let (flag, name) = target_selection(owner);
                owner.package == fields[4] && flag == fields[5] && name == fields[6]
            })
            .collect::<Vec<_>>();
        let identity = owner
            .first()
            .and_then(|owner| target_test_identity(self.source, owner, &local_identity(function)));
        let Some(test_name) = release_test_identity(
            owner.len(),
            has_test_attribute(function),
            identity.as_deref(),
        ) else {
            self.errors.push(format!(
                "{}::{}: release evidence has no unique test owner and selector",
                self.source.relative().display(),
                function.name
            ));
            return;
        };
        self.release.push(evidence_row(EvidenceInput {
            family: "release",
            evidence_id: fields[1],
            invariant_id: fields[2],
            evidence_class: fields[3],
            package: fields[4],
            target_flag: fields[5],
            target_name: fields[6],
            executable: fields[7],
            execution_domain: fields[8],
            compatible_platforms: function.target_mask.possible_target_os_values(),
            ignored: fields[9] == "true",
            isolation: fields[10],
            scheduler: fields[11],
            test_name,
            capabilities: fields[12],
            source: &self.source.relative().to_string_lossy(),
            expected_failure: function_failure_identity(function),
        }));
    }

    fn miri_row(&mut self, marker: &str, function: &FunctionRecord) {
        let owners = self.source.owners().iter().collect::<Vec<_>>();
        let [owner] = owners.as_slice() else {
            self.errors.push(format!(
                "{}::{}: Miri evidence has no unique Cargo owner",
                self.source.relative().display(),
                function.name
            ));
            return;
        };
        let selector = target_test_identity(self.source, owner, &local_identity(function));
        let label =
            match miri_marker_label(marker, selector.as_deref(), has_test_attribute(function)) {
                Ok(label) => label,
                Err(error) => {
                    self.errors.push(format!(
                        "{}::{}: {error}",
                        self.source.relative().display(),
                        function.name
                    ));
                    return;
                }
            };
        let Some(test_name) = selector else { return };
        let (target_flag, target_name) = target_selection(owner);
        self.miri.push(MiriEvidenceRecord {
            label: label.to_owned(),
            package: owner.package.clone(),
            target_flag: target_flag.to_owned(),
            target_name: target_name.to_owned(),
            test_name,
            source: self.source.relative().to_string_lossy().into_owned(),
        });
    }
}

impl MarkerCollector<'_> {
    fn collect(&mut self) {
        for function in std::mem::take(&mut self.functions) {
            for marker in doc_markers(&function) {
                if marker.starts_with("pkthere-evidence|") {
                    self.authority_row(&marker, &function);
                } else if marker.starts_with("pkthere-release|") {
                    self.release_row(&marker, &function);
                } else if marker.starts_with("pkthere-miri|") {
                    self.miri_row(&marker, &function);
                }
            }
        }
    }
}

fn doc_markers(function: &FunctionRecord) -> Vec<String> {
    function
        .attributes
        .iter()
        .filter_map(|attribute| match &attribute.meta {
            syn::Meta::NameValue(value) if value.path.is_ident("doc") => match &value.value {
                syn::Expr::Lit(literal) => match &literal.lit {
                    syn::Lit::Str(text) => Some(text.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn evidence_owner(source: &RustSource) -> Option<&CargoTargetIdentity> {
    let runtime = source
        .owners()
        .iter()
        .filter(|owner| owner.source_domain == CargoSourceDomain::Runtime)
        .collect::<Vec<_>>();
    let [owner] = runtime.as_slice() else {
        return None;
    };
    Some(*owner)
}

fn target_selection(owner: &CargoTargetIdentity) -> (&'static str, &str) {
    if owner.kinds.contains("test") {
        ("--test", &owner.name)
    } else if owner.kinds.contains("lib") {
        ("--lib", "-")
    } else {
        ("--bin", &owner.name)
    }
}

fn has_test_attribute(function: &FunctionRecord) -> bool {
    function
        .attributes
        .iter()
        .any(|attribute| attribute.path().is_ident("test"))
}

fn authority_execution(owner: &CargoTargetIdentity) -> (&'static str, String, String) {
    if owner.kinds.contains("test") {
        let executable = format!("{}-test", owner.name.replace('_', "-"));
        ("--test", owner.name.clone(), executable)
    } else if owner.kinds.contains("lib") {
        (
            "--lib",
            "-".to_owned(),
            format!("{}-authority-audit-test", owner.package),
        )
    } else {
        (
            "--bin",
            owner.name.clone(),
            format!("{}-authority-audit-test", owner.name),
        )
    }
}

fn validate_evidence_semantics(rows: &[EvidenceRow], errors: &mut Vec<String>) {
    if rows.is_empty() {
        errors.push("authority evidence selector set is empty".to_owned());
        return;
    }
    let mut ids = BTreeSet::new();
    let mut owners = BTreeSet::new();
    for row in rows {
        if EvidenceClass::parse(&row.evidence_class).is_none() {
            errors.push(format!("{}: unsupported evidence class", row.evidence_id));
        }
        if !matches!(row.scheduler.as_str(), "loom" | "native") {
            errors.push(format!("{}: unsupported scheduler", row.evidence_id));
        }
        if !ids.insert(&row.evidence_id) {
            errors.push(format!(
                "{}: duplicate authority evidence ID",
                row.evidence_id
            ));
        }
        if !owners.insert((&row.source, &row.test_name)) {
            errors.push(format!(
                "{}::{}: duplicate authority evidence owner",
                row.source, row.test_name
            ));
        }
    }
    for bounded in rows
        .iter()
        .filter(|row| row.evidence_class == "bounded-model")
    {
        let Some(stem) = bounded.evidence_id.strip_suffix("-bounded") else {
            errors.push(format!(
                "{}: bounded-model ID must end in -bounded",
                bounded.evidence_id
            ));
            continue;
        };
        let deep_id = format!("{stem}-deep");
        let valid = rows.iter().any(|row| {
            row.evidence_id == deep_id
                && row.invariant_id == bounded.invariant_id
                && row.evidence_class == "production-core"
                && row.scheduler == "loom"
        });
        if !valid {
            errors.push(format!(
                "{}: bounded-model has no exact uncapped deep production-core pair",
                bounded.evidence_id
            ));
        }
    }
}

fn validate_miri_semantics(records: &[MiriEvidenceRecord], errors: &mut Vec<String>) {
    if records.is_empty() {
        errors.push("Miri evidence selector set is empty".to_owned());
        return;
    }
    let mut labels = BTreeSet::new();
    let mut selectors = BTreeSet::new();
    for record in records {
        if !labels.insert(&record.label) {
            errors.push(format!("{}: duplicate Miri evidence label", record.label));
        }
        if !selectors.insert((
            &record.package,
            &record.target_flag,
            &record.target_name,
            &record.test_name,
        )) {
            errors.push(format!(
                "{}: duplicate Miri evidence selector",
                record.test_name
            ));
        }
    }
}

struct EvidenceInput<'a> {
    family: &'a str,
    evidence_id: &'a str,
    invariant_id: &'a str,
    evidence_class: &'a str,
    scheduler: &'a str,
    test_name: &'a str,
    source: &'a str,
    package: &'a str,
    target_flag: &'a str,
    target_name: &'a str,
    executable: &'a str,
    execution_domain: &'a str,
    compatible_platforms: BTreeSet<String>,
    capabilities: &'a str,
    ignored: bool,
    isolation: &'a str,
    expected_failure: Option<String>,
}

fn evidence_row(input: EvidenceInput<'_>) -> EvidenceRow {
    let capabilities = if input.capabilities == "-" {
        Vec::new()
    } else {
        input
            .capabilities
            .split(',')
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let ci_phase = if input.family == "authority" {
        "authority"
    } else if input.execution_domain == "quality-structural" {
        "quality"
    } else if input.executable == "stress-test" {
        "stress"
    } else {
        "platform-reality-native"
    };
    EvidenceRow {
        family: input.family.to_owned(),
        evidence_id: input.evidence_id.to_owned(),
        invariant_id: input.invariant_id.to_owned(),
        evidence_class: input.evidence_class.to_owned(),
        scheduler: input.scheduler.to_owned(),
        test_name: input.test_name.to_owned(),
        source: input.source.to_owned(),
        package: input.package.to_owned(),
        target_flag: input.target_flag.to_owned(),
        target_name: (input.target_name != "-").then(|| input.target_name.to_owned()),
        staged_executable: input.executable.to_owned(),
        execution_domain: input.execution_domain.to_owned(),
        required_platforms: Vec::new(),
        compatible_platforms: input.compatible_platforms.clone(),
        ignored: input.ignored,
        execution_isolation: input.isolation.to_owned(),
        ci_phase: ci_phase.to_owned(),
        capabilities,
        expected_failure: input.expected_failure,
    }
}

fn bind_execution_domains(
    workflow: &WorkflowExecutionGraphV1,
    rows: &mut [EvidenceRow],
    allocation_rows: &mut [AllocationEvidenceRow],
    errors: &mut Vec<String>,
) -> Vec<ExecutionDomainOwnerV1> {
    let mut requested = rows
        .iter()
        .map(|row| (row.execution_domain.clone(), row.ci_phase.clone()))
        .collect::<BTreeSet<_>>();
    if !allocation_rows.is_empty() {
        requested.insert(("authority-model".to_owned(), "allocation".to_owned()));
    }
    let mut owners = Vec::new();
    let mut resolved = BTreeMap::new();
    for (identity, phase) in requested {
        let domain = match ExecutionDomainV1::parse(&identity) {
            Ok(domain) => domain,
            Err(error) => {
                errors.push(error);
                continue;
            }
        };
        match workflow.resolve(domain, &phase) {
            Ok(domain_owners) => {
                let required = domain_owners
                    .iter()
                    .flat_map(|owner| owner.required_platforms.iter().cloned())
                    .collect::<BTreeSet<_>>();
                if required.is_empty() {
                    errors.push(format!(
                        "execution domain {identity} phase {phase} has an empty workflow join"
                    ));
                } else {
                    resolved.insert((identity, phase), required);
                    owners.extend(domain_owners);
                }
            }
            Err(error) => errors.push(error),
        }
    }
    for row in rows {
        row.required_platforms.clear();
        let Some(required) = resolved.get(&(row.execution_domain.clone(), row.ci_phase.clone()))
        else {
            continue;
        };
        let selected = required
            .intersection(&row.compatible_platforms)
            .cloned()
            .collect::<BTreeSet<_>>();
        if selected.is_empty() {
            errors.push(format!(
                "{}: execution domain {} has no workflow platform compatible with its cfg domain",
                row.evidence_id, row.execution_domain
            ));
        } else {
            row.required_platforms = selected.into_iter().collect();
        }
    }
    bind_allocation_execution_domains(
        allocation_rows,
        resolved.get(&("authority-model".to_owned(), "allocation".to_owned())),
        errors,
    );
    owners.sort();
    owners.dedup();
    owners
}

fn validate_evidence(rows: &[EvidenceRow], errors: &mut Vec<String>) {
    let mut identities = BTreeSet::new();
    let mut owners = BTreeSet::new();
    for row in rows {
        validate_execution_domain_contract(row, errors);
        if !identities.insert((row.family.clone(), row.evidence_id.clone())) {
            errors.push(format!(
                "duplicate evidence identity: {}:{}",
                row.family, row.evidence_id
            ));
        }
        if row.required_platforms.is_empty() {
            errors.push(format!(
                "{}: evidence owner has no generated workflow platform",
                row.evidence_id
            ));
        }
        for platform in &row.required_platforms {
            let execution_profile = format!("{}:{}", row.scheduler, row.execution_isolation);
            if !owners.insert((
                row.test_name.clone(),
                platform.clone(),
                execution_profile.clone(),
            )) {
                errors.push(format!(
                    "duplicate execution ownership: {} {platform} {execution_profile}",
                    row.test_name
                ));
            }
        }
    }
    if rows.is_empty() {
        errors.push("repository evidence catalog is empty".to_owned());
    }
}

fn validate_execution_domain_contract(row: &EvidenceRow, errors: &mut Vec<String>) {
    let domain = match ExecutionDomainV1::parse(&row.execution_domain) {
        Ok(domain) => domain,
        Err(error) => {
            errors.push(format!("{}: {error}", row.evidence_id));
            return;
        }
    };
    let valid = match domain {
        ExecutionDomainV1::AuthorityModel => row.family == "authority",
        ExecutionDomainV1::CapabilityRuntime => {
            row.family == "release"
                && matches!(
                    row.evidence_class.as_str(),
                    "capability-semantic" | "platform-reality"
                )
                && row.ci_phase == "platform-reality-native"
                && row.ignored
        }
        ExecutionDomainV1::LinuxMuslCertification => {
            row.family == "release"
                && row.execution_isolation == "alpine-musl"
                && row.scheduler == "native"
                && row.required_platforms == ["linux"]
        }
        ExecutionDomainV1::PortableNative => {
            row.family == "release"
                && row.evidence_class == "production-core"
                && row.scheduler == "native"
                && row.ignored
        }
        ExecutionDomainV1::QualityStructural => {
            row.family == "release"
                && row.evidence_class == "structural-policy"
                && row.scheduler == "native"
                && row.execution_isolation == "native-base"
                && row.ci_phase == "quality"
                && !row.ignored
                && row.capabilities.is_empty()
        }
    };
    if !valid {
        errors.push(format!(
            "{}: evidence class, phase, isolation, and terminal policy conflict with execution domain {}",
            row.evidence_id, row.execution_domain
        ));
    }
}

#[cfg(test)]
mod serialization_tests {
    use super::{
        AllocationEvidenceRow, EvidenceRow, LocalExecutionOperationRow, MiriEvidenceRecord,
    };
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    fn require_path_free_roundtrip<T: DeserializeOwned + Serialize>(row: Value) {
        let parsed: T = serde_json::from_value(row.clone()).expect("semantic row accepted");
        assert_eq!(serde_json::to_value(parsed).unwrap(), row);
        for forbidden in ["source", "test_source"] {
            let mut legacy = row.clone();
            legacy[forbidden] = json!("renamed/deeper/hidden.rs");
            assert!(
                serde_json::from_value::<T>(legacy).is_err(),
                "legacy physical path field {forbidden} must be rejected"
            );
        }
    }

    #[test]
    fn evidence_wire_rows_reject_physical_path_inventories() {
        require_path_free_roundtrip::<LocalExecutionOperationRow>(json!({
            "ordinal": 0,
            "operation_id": "renamed-operation-v9",
            "callable_module": "renamed.deep.runner",
            "callable_scope": ["RenamedRunner", "operation_v9"]
        }));
        let internal = MiriEvidenceRecord {
            label: "boundary-v7".to_owned(),
            package: "fixture".to_owned(),
            target_flag: "--lib".to_owned(),
            target_name: "-".to_owned(),
            test_name: "nested::ownership_boundary".to_owned(),
            source: "renamed/deeper/diagnostic.rs".to_owned(),
        };
        let projected = serde_json::to_value(&internal).unwrap();
        assert!(projected.get("source").is_none());
        assert_eq!(internal.source, "renamed/deeper/diagnostic.rs");
        require_path_free_roundtrip::<EvidenceRow>(json!({
            "family": "authority", "evidence_id": "proof-v7",
            "invariant_id": "causal-v7", "evidence_class": "production-core",
            "scheduler": "native", "test_name": "crate::nested::proof",
            "package": "fixture", "target_flag": "--lib", "target_name": null,
            "staged_executable": "fixture", "execution_domain": "authority-model",
            "required_platforms": ["linux"], "ignored": false,
            "execution_isolation": "serial", "ci_phase": "authority",
            "capabilities": [], "expected_failure": null
        }));
        require_path_free_roundtrip::<MiriEvidenceRecord>(projected);
        require_path_free_roundtrip::<AllocationEvidenceRow>(json!({
            "owner_id": "owner-v7", "kind": "hot", "platform": "all",
            "owner": "fixture::nested::Owner::serve", "owner_ast_hash": "ast-owner",
            "test": "nested::allocation_boundary", "test_ast_hash": "ast-test",
            "binding": "invoke", "execution_domain": "authority-model",
            "required_platforms": ["linux"], "ci_phase": "allocation"
        }));
    }
}

#[cfg(test)]
mod authority_marker_tests {
    use super::authority_marker_fields;

    #[test]
    fn selector_free_authority_marker_requires_exact_derived_identity() {
        let marker = "pkthere-evidence|renamed-proof|INVARIANT-7|production-core|loom";
        assert!(authority_marker_fields(marker, Some("nested::renamed::proof")).is_ok());
        assert!(authority_marker_fields(marker, None).is_err());
        assert!(authority_marker_fields(marker, Some("")).is_err());
        assert!(
            authority_marker_fields("pkthere-evidence|id||production-core|loom", Some("proof"))
                .is_err()
        );
        assert!(
            authority_marker_fields(
                "pkthere-evidence|id|invariant|production-core|loom|legacy|extra",
                Some("proof")
            )
            .is_err()
        );
    }

    #[test]
    fn duplicated_legacy_selector_is_rejected_even_when_it_matches() {
        let marker = "pkthere-evidence|renamed-proof|INVARIANT-7|negative-control|loom|nested::renamed::proof";
        assert!(authority_marker_fields(marker, Some("nested::renamed::proof")).is_err());
        assert!(authority_marker_fields(marker, Some("other::renamed::proof")).is_err());
        assert!(authority_marker_fields(marker, None).is_err());
    }
}

#[cfg(test)]
mod miri_marker_tests {
    use super::miri_marker_label;

    #[test]
    fn attached_miri_label_requires_exact_test_and_rejects_legacy_mirrors() {
        let marker = "pkthere-miri|A meaningful ownership invariant";
        assert_eq!(
            miri_marker_label(marker, Some("renamed::deep::proof"), true),
            Ok("A meaningful ownership invariant")
        );
        assert!(miri_marker_label(marker, None, true).is_err());
        assert!(miri_marker_label(marker, Some(""), true).is_err());
        assert!(miri_marker_label(marker, Some("renamed::deep::proof"), false).is_err());
        assert!(miri_marker_label("pkthere-miri|", Some("proof"), true).is_err());
        assert!(miri_marker_label("pkthere-miri|A meaningful ownership invariant|fixture|--lib|-|renamed::deep::proof", Some("renamed::deep::proof"), true).is_err());
    }
}

#[cfg(test)]
mod release_marker_tests {
    use super::{release_marker_fields, release_test_identity};

    #[test]
    fn release_selector_follows_renamed_nested_test_syntax() {
        let syntax = syn::parse_file("mod moved { mod deeper { #[test] fn proof() {} } }").unwrap();
        let identities = crate::loom_evidence::loom_test_names(&syntax);
        assert_eq!(identities, ["moved::deeper::proof"]);
        assert_eq!(
            release_test_identity(1, true, identities.first().map(String::as_str)),
            Some("moved::deeper::proof")
        );
    }

    #[test]
    fn release_selector_is_derived_and_requires_one_exact_test_owner() {
        let marker = "pkthere-release|renamed-proof|INVARIANT-7|production-core|fixture|--test|runner|runner-test|portable-native|true|native-base|native|capability";
        assert!(release_marker_fields(marker).is_some());
        assert_eq!(
            release_test_identity(1, true, Some("renamed::deep::proof")),
            Some("renamed::deep::proof")
        );
        assert_eq!(
            release_test_identity(1, true, Some("moved::deeper::proof")),
            Some("moved::deeper::proof")
        );
        assert!(release_test_identity(0, true, Some("renamed::deep::proof")).is_none());
        assert!(release_test_identity(2, true, Some("renamed::deep::proof")).is_none());
        assert!(release_test_identity(1, false, Some("renamed::deep::proof")).is_none());
        assert!(release_test_identity(1, true, None).is_none());
        assert!(release_test_identity(1, true, Some("")).is_none());
        assert!(release_marker_fields("pkthere-release|renamed-proof|INVARIANT-7|production-core|fixture|--test|runner|runner-test|portable-native|true|native-base|native|renamed::deep::proof|capability").is_none());
    }
}

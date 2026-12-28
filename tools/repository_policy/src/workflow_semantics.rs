use crate::GitCandidateTree;
use crate::lexical_adapters::{RegisteredLexicalAdapter, use_registered_lexical_adapter};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ExecutionDomainV1 {
    AuthorityModel,
    CapabilityRuntime,
    LinuxMuslCertification,
    PortableNative,
    QualityStructural,
}

impl ExecutionDomainV1 {
    pub(crate) fn parse(value: &str) -> Result<Self, String> {
        match value {
            "authority-model" => Ok(Self::AuthorityModel),
            "capability-runtime" => Ok(Self::CapabilityRuntime),
            "linux-musl-certification" => Ok(Self::LinuxMuslCertification),
            "portable-native" => Ok(Self::PortableNative),
            "quality-structural" => Ok(Self::QualityStructural),
            _ if value.contains(',') => Err(format!(
                "legacy comma-separated execution platform list is forbidden: {value}"
            )),
            _ => Err(format!("unknown semantic execution domain: {value}")),
        }
    }

    pub(crate) const fn identity(self) -> &'static str {
        match self {
            Self::AuthorityModel => "authority-model",
            Self::CapabilityRuntime => "capability-runtime",
            Self::LinuxMuslCertification => "linux-musl-certification",
            Self::PortableNative => "portable-native",
            Self::QualityStructural => "quality-structural",
        }
    }

    fn workflow_operation(self, phase: &str) -> Result<WorkflowOperationV1, String> {
        match (self, phase) {
            (Self::AuthorityModel, "authority") => Ok(WorkflowOperationV1::Authority),
            (Self::AuthorityModel, "allocation") => Ok(WorkflowOperationV1::Allocation),
            (Self::CapabilityRuntime, "platform-reality-native") => {
                Ok(WorkflowOperationV1::NativePlatform)
            }
            (Self::LinuxMuslCertification, "platform-reality-native" | "stress") => {
                Ok(WorkflowOperationV1::LinuxMuslRuntime)
            }
            (Self::PortableNative, "platform-reality-native") => {
                Ok(WorkflowOperationV1::NativePlatform)
            }
            (Self::PortableNative, "stress") => Ok(WorkflowOperationV1::NativeStress),
            (Self::QualityStructural, "quality") => Ok(WorkflowOperationV1::Quality),
            _ => Err(format!(
                "execution domain {} cannot be owned by CI phase {phase}",
                self.identity()
            )),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExecutionDomainOwnerV1 {
    /// These fields assign a workflow receipt owner. They do not certify the
    /// behavior, timing, capability, or expected terminal encoded by evidence.
    pub(crate) execution_domain: String,
    pub(crate) ci_phase: String,
    pub(crate) workflow_owner: String,
    pub(crate) required_platforms: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum WorkflowOperationV1 {
    Allocation,
    Authority,
    LinuxMuslRuntime,
    NativePlatform,
    NativeStress,
    Quality,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct WorkflowOwnerV1 {
    name: String,
    operation: WorkflowOperationV1,
    platforms: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct WorkflowExecutionGraphV1 {
    owners: Vec<WorkflowOwnerV1>,
    runner_module: String,
}

impl WorkflowExecutionGraphV1 {
    pub(crate) fn from_candidate(candidate: &GitCandidateTree) -> Result<Self, Vec<String>> {
        let workflows = candidate
            .entries()
            .iter()
            .filter(|entry| {
                entry.relative().parent() == Some(Path::new(".github/workflows"))
                    && entry
                        .relative()
                        .extension()
                        .and_then(|extension| extension.to_str())
                        .is_some_and(|extension| matches!(extension, "yml" | "yaml"))
            })
            .collect::<Vec<_>>();
        let [workflow] = workflows.as_slice() else {
            return Err(vec![format!(
                "canonical execution graph requires exactly one tracked GitHub workflow, found {}",
                workflows.len()
            )]);
        };
        let Some(text) = workflow.utf8_text() else {
            return Err(vec![
                "canonical GitHub workflow is not valid UTF-8".to_owned(),
            ]);
        };
        Self::parse(text)
    }

    pub(crate) fn parse(text: &str) -> Result<Self, Vec<String>> {
        let workflow: Value = serde_yaml_ng::from_str(text)
            .map_err(|error| vec![format!("parse canonical GitHub workflow YAML: {error}")])?;
        let Some(jobs) = workflow.get("jobs").and_then(Value::as_mapping) else {
            return Err(vec![
                "canonical GitHub workflow has no jobs mapping".to_owned(),
            ]);
        };
        let mut owners = Vec::new();
        let mut errors = Vec::new();
        for (name, job) in jobs {
            let Some(name) = name.as_str() else {
                errors.push("GitHub workflow job identity is not a string".to_owned());
                continue;
            };
            let job_condition = condition_truth(job.get("if"));
            if job_condition == WorkflowConditionV1::False {
                continue;
            }
            let operations = match workflow_operations(job) {
                Ok(operations) => operations,
                Err(error) => {
                    errors.push(format!("workflow job {name}: {error}"));
                    continue;
                }
            };
            if job_condition == WorkflowConditionV1::Unknown && !operations.is_empty() {
                errors.push(format!(
                    "workflow job {name}: conditional runner invocation is not a guaranteed execution owner"
                ));
                continue;
            }
            if operations.is_empty() {
                continue;
            }
            let platforms = match workflow_platforms(job) {
                Ok(platforms) => platforms,
                Err(error) => {
                    errors.push(format!("workflow job {name}: {error}"));
                    continue;
                }
            };
            for operation in operations {
                owners.push(WorkflowOwnerV1 {
                    name: name.to_owned(),
                    operation,
                    platforms: platforms.clone(),
                });
            }
        }
        owners.sort();
        let runner_module = runner_module_from_workflow(&workflow).unwrap_or_else(|error| {
            errors.push(error);
            String::new()
        });
        if owners.is_empty() {
            errors.push("canonical GitHub workflow exposes no execution owners".to_owned());
        }
        if errors.is_empty() {
            Ok(Self {
                owners,
                runner_module,
            })
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }

    pub(crate) fn runner_module(&self) -> &str {
        &self.runner_module
    }

    pub(crate) fn resolve(
        &self,
        domain: ExecutionDomainV1,
        phase: &str,
    ) -> Result<Vec<ExecutionDomainOwnerV1>, String> {
        let operation = domain.workflow_operation(phase)?;
        let matching = self
            .owners
            .iter()
            .filter(|owner| owner.operation == operation)
            .collect::<Vec<_>>();
        if matching.is_empty() {
            return Err(format!(
                "execution domain {} phase {phase} has no GitHub workflow owner",
                domain.identity()
            ));
        }
        let mut claimed = BTreeMap::<String, String>::new();
        let mut rows = Vec::new();
        for owner in matching {
            if owner.platforms.is_empty() {
                return Err(format!(
                    "workflow owner {} has an empty execution-platform join",
                    owner.name
                ));
            }
            for platform in &owner.platforms {
                if let Some(previous) = claimed.insert(platform.clone(), owner.name.clone()) {
                    return Err(format!(
                        "execution domain {} phase {phase} has overlapping workflow owners {previous} and {} for {platform}",
                        domain.identity(),
                        owner.name
                    ));
                }
            }
            rows.push(ExecutionDomainOwnerV1 {
                execution_domain: domain.identity().to_owned(),
                ci_phase: phase.to_owned(),
                workflow_owner: owner.name.clone(),
                required_platforms: owner.platforms.iter().cloned().collect(),
            });
        }
        rows.sort();
        Ok(rows)
    }
}

fn runner_module_from_workflow(workflow: &Value) -> Result<String, String> {
    let mut modules = BTreeSet::new();
    for line in workflow_jobs(workflow)
        .into_iter()
        .flat_map(|jobs| jobs.values())
        .filter(|job| condition_truth(job.get("if")) == WorkflowConditionV1::True)
        .flat_map(guaranteed_steps)
        .flat_map(executable_lines)
    {
        let Ok(words) = runner_words(line) else {
            continue;
        };
        if words.len() < 4
            || !matches!(words[0].as_str(), "python" | "python3" | "python3.14")
            || words[1] != "-m"
            || canonical_operation(&words[3]).is_err()
        {
            continue;
        }
        let module = &words[2];
        if module.split('.').any(|component| {
            component.is_empty()
                || !component.chars().enumerate().all(|(index, character)| {
                    character == '_'
                        || character.is_ascii_alphanumeric()
                            && (index > 0 || !character.is_ascii_digit())
                })
        }) {
            return Err(format!("canonical runner module is malformed: {module}"));
        }
        modules.insert(module.clone());
    }
    let modules = modules.into_iter().collect::<Vec<_>>();
    let [module] = modules.as_slice() else {
        return Err("canonical workflow does not resolve one Python runner module".to_owned());
    };
    Ok(module.clone())
}

fn workflow_operations(job: &Value) -> Result<Vec<WorkflowOperationV1>, String> {
    let Some(steps) = job.get("steps").and_then(Value::as_sequence) else {
        return Err("execution owner has no steps sequence".to_owned());
    };
    let mut operations = Vec::new();
    for step in steps {
        let blocks = executable_blocks(step).collect::<Vec<_>>();
        let step_condition = condition_truth(step.get("if"));
        if step_condition == WorkflowConditionV1::False {
            continue;
        }
        let block_operations = blocks
            .into_iter()
            .map(canonical_runner_operations)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        if step_condition == WorkflowConditionV1::Unknown {
            if !block_operations.is_empty() {
                return Err(
                    "conditional runner invocation is not a guaranteed execution owner".to_owned(),
                );
            }
            continue;
        }
        operations.extend(block_operations);
    }
    let mut seen = BTreeSet::new();
    if let Some(duplicate) = operations
        .iter()
        .find(|operation| !seen.insert(**operation))
    {
        return Err(format!(
            "duplicate canonical runner operation {duplicate:?}"
        ));
    }
    Ok(operations)
}

#[must_use]
pub fn workflow_step_is_active(step: &Value) -> bool {
    active(step)
}

#[must_use]
pub fn active_workflow_command_count(workflow: &Value, needle: &str) -> usize {
    workflow_jobs(workflow)
        .into_iter()
        .flat_map(|jobs| jobs.values())
        .filter(|job| condition_truth(job.get("if")) == WorkflowConditionV1::True)
        .flat_map(guaranteed_steps)
        .flat_map(executable_lines)
        .map(|line| command_needle_count(line, needle))
        .sum()
}

#[must_use]
pub fn active_workflow_job_command_count(workflow: &Value, job_name: &str, needle: &str) -> usize {
    workflow_jobs(workflow)
        .and_then(|jobs| jobs.get(Value::from(job_name)))
        .filter(|job| condition_truth(job.get("if")) == WorkflowConditionV1::True)
        .into_iter()
        .flat_map(guaranteed_steps)
        .flat_map(executable_lines)
        .map(|line| command_needle_count(line, needle))
        .sum()
}

#[must_use]
pub fn possible_workflow_command_count(workflow: &Value, needle: &str) -> usize {
    workflow_jobs(workflow)
        .into_iter()
        .flat_map(|jobs| jobs.values())
        .filter(|job| active(job))
        .flat_map(active_steps)
        .flat_map(executable_lines)
        .map(|line| command_needle_count(line, needle))
        .sum()
}

pub const FREEBSD_VM_ACTION: &str = "vmactions/freebsd-vm@ce0e1b31d546d0c27ad43c9ec18f10bca2487915";

#[must_use]
pub fn unauthorized_workflow_process_count(workflow: &Value) -> usize {
    workflow_jobs(workflow)
        .into_iter()
        .flat_map(|jobs| jobs.values())
        .filter(|job| active(job))
        .flat_map(active_steps)
        .map(|step| {
            let unauthorized_runs = executable_processes(step)
                .filter(|command| !is_canonical_runner_process(command.trim()))
                .count();
            let unauthorized_prepare = step
                .get("with")
                .and_then(|configuration| configuration.get("prepare"))
                .and_then(Value::as_str)
                .is_some_and(|prepare| {
                    step.get("uses").and_then(Value::as_str) != Some(FREEBSD_VM_ACTION)
                        || prepare != "pkg install -y git python314 rust"
                });
            unauthorized_runs + usize::from(unauthorized_prepare)
        })
        .sum()
}

fn workflow_jobs(workflow: &Value) -> Option<&serde_yaml_ng::Mapping> {
    workflow.get("jobs").and_then(Value::as_mapping)
}

fn command_needle_count(line: &str, needle: &str) -> usize {
    if !needle.contains("ci.pkthere_ci") {
        return line.matches(needle).count();
    }
    let Ok(command) = direct_runner_words(line) else {
        return 0;
    };
    let Ok(expected) = runner_words(needle) else {
        return 0;
    };
    let offset = match expected.first().map(String::as_str) {
        Some("python" | "python3" | "python3.14") => 0,
        Some("-m") => 1,
        Some("ci.pkthere_ci") => 2,
        _ => return 0,
    };
    usize::from(command.get(offset..offset + expected.len()) == Some(expected.as_slice()))
}

/// A diagnostic upload must refer to one log actually produced in this job.
#[must_use]
pub fn workflow_job_produces_log(job: &Value, path: &str) -> bool {
    let mut logs = guaranteed_steps(job)
        .flat_map(executable_lines)
        .filter_map(|line| direct_runner_words(line).ok())
        .filter(|words| words.iter().any(|word| word == "--log"));
    let Some(words) = logs.next() else {
        return false;
    };
    logs.next().is_none()
        && words.iter().filter(|word| *word == "--log").count() == 1
        && words.windows(2).any(|pair| pair == ["--log", path])
}

fn is_canonical_runner_process(command: &str) -> bool {
    direct_runner_words(command).is_ok()
}

fn runner_words(command: &str) -> Result<Vec<String>, String> {
    let mut words = shell_words(command)?;
    // Only the bytecode switch immediately before module invocation is
    // transparent. Never skip arbitrary interpreter or shell arguments.
    if matches!(words.as_slice(), [_, flag, module, ..] if flag == "-B" && module == "-m") {
        words.remove(1);
    }
    Ok(words)
}

fn direct_runner_words(command: &str) -> Result<Vec<String>, String> {
    let words = runner_words(command)?;
    if words.len() < 4
        || !matches!(words[0].as_str(), "python" | "python3" | "python3.14")
        || words[1] != "-m"
        || words[2] != "ci.pkthere_ci"
        || canonical_operation(&words[3]).is_err()
    {
        return Err(format!(
            "runner reference is not a direct canonical process invocation: {command}"
        ));
    }
    Ok(words)
}

fn canonical_runner_operations(command: &str) -> Result<Vec<WorkflowOperationV1>, String> {
    use_registered_lexical_adapter(RegisteredLexicalAdapter::WorkflowEmbeddedCommand);
    let mut operations = Vec::new();
    let lines = command
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    if lines.iter().any(|line| contains_runner_reference(line)) && lines.len() != 1 {
        return Err(
            "canonical runner must be the sole executable process in its workflow block".to_owned(),
        );
    }
    for line in lines
        .into_iter()
        .filter(|line| contains_runner_reference(line))
    {
        let words = direct_runner_words(line)?;
        let operation = canonical_operation(&words[3])?;
        operations.extend(operation);
    }
    Ok(operations)
}

fn canonical_operation(operation: &str) -> Result<Option<WorkflowOperationV1>, String> {
    let operation = match operation {
        "allocation-audit" => Some(WorkflowOperationV1::Allocation),
        "authority-audit-deep" => Some(WorkflowOperationV1::Authority),
        "alpine-runtime" => Some(WorkflowOperationV1::LinuxMuslRuntime),
        "platform-ci" | "platform-ci-vm" => Some(WorkflowOperationV1::NativePlatform),
        "quality" => Some(WorkflowOperationV1::Quality),
        "release-stress" => Some(WorkflowOperationV1::NativeStress),
        "aarch64-musl"
        | "alpine-build"
        | "alpine-candidate-output"
        | "bootstrap-quality-tools"
        | "ci-tool-outputs"
        | "macos-profile"
        | "miri-boundaries"
        | "msrv"
        | "platform-ci-result" => None,
        unknown => return Err(format!("unknown canonical runner operation {unknown}")),
    };
    Ok(operation)
}

fn contains_runner_reference(command: &str) -> bool {
    command.contains("ci.pkthere_ci")
}

fn shell_words(line: &str) -> Result<Vec<String>, String> {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Quote {
        Double,
        None,
        Single,
    }
    let mut quote = Quote::None;
    let mut escaped = false;
    let mut word = String::new();
    let mut words = Vec::new();
    let characters = line.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if escaped {
            word.push(character);
            escaped = false;
            index += 1;
            continue;
        }
        match (quote, character) {
            (Quote::None, '\\') | (Quote::Double, '\\') => escaped = true,
            (Quote::None, '\'') => quote = Quote::Single,
            (Quote::Single, '\'') => quote = Quote::None,
            (Quote::None, '"') => quote = Quote::Double,
            (Quote::Double, '"') => quote = Quote::None,
            (Quote::None, '#') if word.is_empty() => break,
            (Quote::None, character) if character.is_ascii_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            (Quote::None, ';' | '|' | '&' | '<' | '>') => {
                return Err("runner command uses unsupported shell control syntax".to_owned());
            }
            (_, '`') => return Err("runner command uses command substitution".to_owned()),
            (_, '$') if characters.get(index + 1) == Some(&'(') => {
                return Err("runner command uses command substitution".to_owned());
            }
            (_, character) => word.push(character),
        }
        index += 1;
    }
    if escaped || quote != Quote::None {
        return Err("runner command has incomplete shell quoting".to_owned());
    }
    if !word.is_empty() {
        words.push(word);
    }
    Ok(words)
}

fn workflow_platforms(job: &Value) -> Result<BTreeSet<String>, String> {
    let Some(runner) = job.get("runs-on").and_then(Value::as_str) else {
        return Err("execution owner has no string runs-on identity".to_owned());
    };
    if runner == "${{ matrix.os }}" {
        let Some(matrix) = job
            .get("strategy")
            .and_then(|strategy| strategy.get("matrix"))
            .and_then(Value::as_mapping)
        else {
            return Err("matrix runner has no structural matrix mapping".to_owned());
        };
        let included = matrix.get(Value::from("include"));
        let axis = matrix.get(Value::from("os"));
        if matrix
            .keys()
            .any(|key| !matches!(key.as_str(), Some("include" | "os")))
        {
            return Err("matrix runner uses an unsupported axis or modifier".to_owned());
        }
        if included.is_some() == axis.is_some() {
            return Err(
                "matrix runner requires exactly one include.os or os-axis representation"
                    .to_owned(),
            );
        }
        let identities = if let Some(included) = included {
            let Some(rows) = included.as_sequence() else {
                return Err("matrix include is not a sequence".to_owned());
            };
            let mut identities = Vec::new();
            let mut execution_rows = BTreeSet::new();
            for row in rows {
                let Some(row) = row.as_mapping() else {
                    return Err("matrix include row is not a mapping".to_owned());
                };
                let execution_identity = normalized_matrix_row_identity(row)?;
                if !execution_rows.insert(execution_identity) {
                    return Err("matrix contains a duplicate effective execution row".to_owned());
                }
                let Some(identity) = row.get("os").and_then(Value::as_str) else {
                    return Err("matrix include row has no string os runner".to_owned());
                };
                identities.push(identity);
            }
            identities
        } else {
            axis.and_then(Value::as_sequence)
                .ok_or_else(|| "matrix os axis is not a sequence".to_owned())?
                .iter()
                .map(|identity| {
                    identity
                        .as_str()
                        .ok_or_else(|| "matrix os axis contains a non-string runner".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        if identities.is_empty() {
            return Err("matrix execution-platform join is empty".to_owned());
        }
        let mut platforms = BTreeSet::new();
        for identity in identities {
            let platform = normalize_runner_platform(identity)?;
            if !platforms.insert(platform.clone()) {
                return Err(format!(
                    "matrix contains duplicate execution platform {platform}"
                ));
            }
        }
        return Ok(platforms);
    }
    let mut platforms = BTreeSet::from([normalize_runner_platform(runner)?]);
    let freebsd_runtime = active_steps(job)
        .map(is_freebsd_runtime_step)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .any(|runtime| runtime);
    if freebsd_runtime {
        platforms.clear();
        platforms.insert("freebsd".to_owned());
    }
    Ok(platforms)
}

fn normalize_runner_platform(runner: &str) -> Result<String, String> {
    let platform = if runner.starts_with("ubuntu-") {
        "linux"
    } else if runner.starts_with("macos-") {
        "macos"
    } else if runner.starts_with("windows-") {
        "windows"
    } else {
        return Err(format!("unsupported GitHub runner identity {runner}"));
    };
    Ok(platform.to_owned())
}

fn normalized_matrix_row_identity(row: &serde_yaml_ng::Mapping) -> Result<String, String> {
    let mut fields = BTreeMap::new();
    for (key, value) in row {
        let Some(key) = key.as_str() else {
            return Err("matrix include row has a non-string execution-input key".to_owned());
        };
        fields.insert(key.to_owned(), normalized_matrix_value(value)?);
    }
    let mut normalized = Vec::new();
    for (key, value) in fields {
        let key = serde_json::to_string(&key)
            .map_err(|error| format!("normalize matrix input key: {error}"))?;
        normalized.push(format!("{key}:{value}"));
    }
    Ok(normalized.join(","))
}

fn normalized_matrix_value(value: &Value) -> Result<String, String> {
    match value {
        Value::Null => Ok("null".to_owned()),
        Value::Bool(value) => Ok(value.to_string()),
        Value::Number(value) => Ok(value.to_string()),
        Value::String(value) => serde_json::to_string(value)
            .map_err(|error| format!("normalize matrix string input: {error}")),
        Value::Sequence(values) => values
            .iter()
            .map(normalized_matrix_value)
            .collect::<Result<Vec<_>, _>>()
            .map(|values| format!("[{}]", values.join(","))),
        Value::Mapping(values) => {
            normalized_matrix_row_identity(values).map(|fields| format!("{{{fields}}}"))
        }
        Value::Tagged(_) => Err("matrix include row uses a tagged YAML input".to_owned()),
    }
}

fn is_freebsd_runtime_step(step: &Value) -> Result<bool, String> {
    let freebsd_action = step
        .get("uses")
        .and_then(Value::as_str)
        .is_some_and(|action| action.starts_with("vmactions/freebsd-vm@"));
    if !freebsd_action {
        return Ok(false);
    }
    let operations = executable_blocks(step)
        .map(canonical_runner_operations)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten();
    Ok(operations
        .into_iter()
        .any(|operation| operation == WorkflowOperationV1::NativePlatform))
}

fn active(step: &Value) -> bool {
    condition_truth(step.get("if")) != WorkflowConditionV1::False
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WorkflowConditionV1 {
    False,
    True,
    Unknown,
}

fn condition_truth(condition: Option<&Value>) -> WorkflowConditionV1 {
    match condition {
        None | Some(Value::Bool(true)) => WorkflowConditionV1::True,
        Some(Value::Bool(false)) => WorkflowConditionV1::False,
        Some(Value::String(condition)) => {
            let normalized = condition.trim().to_ascii_lowercase();
            let literal = normalized
                .strip_prefix("${{")
                .and_then(|condition| condition.strip_suffix("}}"))
                .map(str::trim)
                .unwrap_or(&normalized);
            match literal {
                "true" => WorkflowConditionV1::True,
                "false" => WorkflowConditionV1::False,
                _ => WorkflowConditionV1::Unknown,
            }
        }
        Some(_) => WorkflowConditionV1::Unknown,
    }
}

fn active_steps(job: &Value) -> impl Iterator<Item = &Value> {
    job.get("steps")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter(|step| active(step))
}

fn guaranteed_steps(job: &Value) -> impl Iterator<Item = &Value> {
    job.get("steps")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter(|step| condition_truth(step.get("if")) == WorkflowConditionV1::True)
}

fn executable_lines(step: &Value) -> impl Iterator<Item = &str> {
    use_registered_lexical_adapter(RegisteredLexicalAdapter::WorkflowEmbeddedCommand);
    executable_blocks(step)
        .flat_map(str::lines)
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

fn executable_processes(step: &Value) -> impl Iterator<Item = &str> {
    let direct = step.get("run").and_then(Value::as_str);
    let action_run = step
        .get("with")
        .and_then(|configuration| configuration.get("run"))
        .and_then(Value::as_str);
    direct.into_iter().chain(action_run)
}

fn executable_blocks(step: &Value) -> impl Iterator<Item = &str> {
    let direct = step.get("run").and_then(Value::as_str);
    let action_inputs = ["prepare", "run"].into_iter().filter_map(|name| {
        step.get("with")
            .and_then(|configuration| configuration.get(name))
            .and_then(Value::as_str)
    });
    direct.into_iter().chain(action_inputs)
}

#[cfg(test)]
mod tests {
    use super::{
        ExecutionDomainV1, WorkflowExecutionGraphV1, active_workflow_command_count,
        canonical_runner_operations, possible_workflow_command_count, runner_module_from_workflow,
    };

    const FIXTURE: &str = r#"
jobs:
  renamed_quality_v81:
    runs-on: ubuntu-latest
    steps:
      - run: python -m ci.pkthere_ci quality --log q.log
  renamed_native_v82:
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
          - os: macos-latest
          - os: windows-latest
    runs-on: ${{ matrix.os }}
    steps:
      - run: python -m ci.pkthere_ci platform-ci --log n.log
  nested_freebsd_v83:
    runs-on: ubuntu-latest
    steps:
      - uses: vmactions/freebsd-vm@v9
        with:
          run: python3.14 -m ci.pkthere_ci platform-ci-vm --log f.log
  hidden_android_compatibility_v84:
    runs-on: ubuntu-latest
    steps:
      - if: false
        run: python -m ci.pkthere_ci platform-ci --platform android
"#;

    #[test]
    fn runner_module_is_derived_from_exact_invocations_and_rejects_ambiguity() {
        let renamed: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&FIXTURE.replace("ci.pkthere_ci", "renamed.runner_pkg"))
                .unwrap();
        assert_eq!(
            runner_module_from_workflow(&renamed).unwrap(),
            "renamed.runner_pkg"
        );
        let ambiguous: serde_yaml_ng::Value = serde_yaml_ng::from_str(&format!(
            "{FIXTURE}\n  conflicting_module_v93:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m other.runner msrv\n"
        ))
        .unwrap();
        assert!(runner_module_from_workflow(&ambiguous).is_err());
        let unrelated: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            "jobs:\n  owner:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m renamed.runner quality\n      - run: python -m pip install pytest\n",
        )
        .unwrap();
        assert_eq!(
            runner_module_from_workflow(&unrelated).unwrap(),
            "renamed.runner"
        );
    }

    #[test]
    fn renamed_deep_workflow_owners_generate_disjoint_runtime_platforms() {
        let graph = WorkflowExecutionGraphV1::parse(FIXTURE).unwrap();
        let rows = graph
            .resolve(
                ExecutionDomainV1::CapabilityRuntime,
                "platform-reality-native",
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].required_platforms, ["freebsd"]);
        assert_eq!(rows[1].required_platforms, ["linux", "macos", "windows"]);
        assert!(rows.iter().all(|row| {
            !row.required_platforms
                .iter()
                .any(|platform| platform == "android")
        }));
    }

    #[test]
    fn legacy_unknown_empty_and_overlapping_domain_joins_fail_closed() {
        assert!(
            ExecutionDomainV1::parse("android,linux")
                .unwrap_err()
                .contains("legacy comma-separated")
        );
        assert!(ExecutionDomainV1::parse("renamed-domain-v85").is_err());
        let missing = WorkflowExecutionGraphV1::parse(FIXTURE).unwrap();
        assert!(
            missing
                .resolve(ExecutionDomainV1::AuthorityModel, "authority")
                .unwrap_err()
                .contains("no GitHub workflow owner")
        );
        let duplicate = WorkflowExecutionGraphV1::parse(&format!(
            "{FIXTURE}\n  duplicate_native_v86:\n    runs-on: macos-latest\n    steps:\n      - run: python -m ci.pkthere_ci platform-ci --log duplicate.log\n"
        ))
        .unwrap();
        assert!(
            duplicate
                .resolve(
                    ExecutionDomainV1::CapabilityRuntime,
                    "platform-reality-native"
                )
                .unwrap_err()
                .contains("overlapping workflow owners")
        );
    }

    #[test]
    fn structural_domain_has_one_quality_owner_and_rejects_other_phases() {
        let graph = WorkflowExecutionGraphV1::parse(FIXTURE).unwrap();
        let rows = graph
            .resolve(ExecutionDomainV1::QualityStructural, "quality")
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].required_platforms, ["linux"]);
        assert!(
            graph
                .resolve(
                    ExecutionDomainV1::QualityStructural,
                    "platform-reality-native"
                )
                .is_err()
        );
    }

    #[test]
    fn comments_echoes_and_shell_control_cannot_impersonate_a_runner_process() {
        assert!(
            canonical_runner_operations("# python -m ci.pkthere_ci quality")
                .unwrap()
                .is_empty()
        );
        for decoy in [
            "echo python -m ci.pkthere_ci quality",
            "python -m ci.pkthere_ci quality | tee result.log",
            "python -m ci.pkthere_ci quality && true",
            "false\npython -m ci.pkthere_ci quality",
            "python -m ci.pkthere_ci renamed-unknown-v87",
        ] {
            assert!(canonical_runner_operations(decoy).is_err(), "{decoy}");
        }
        let workflow: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            "jobs:\n  decoy_v86:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo python -m ci.pkthere_ci quality\n",
        )
        .unwrap();
        assert_eq!(
            active_workflow_command_count(&workflow, "-m ci.pkthere_ci quality"),
            0
        );
        let argument_decoy: serde_yaml_ng::Value = serde_yaml_ng::from_str(
            "jobs:\n  argument_v87:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m ci.pkthere_ci msrv --label 'ci.pkthere_ci quality'\n",
        )
        .unwrap();
        assert_eq!(
            active_workflow_command_count(&argument_decoy, "ci.pkthere_ci quality"),
            0
        );
    }

    #[test]
    fn conditional_and_duplicate_runner_invocations_never_gain_owner_credit() {
        for condition in ["failure()", "cancelled()", "${{ matrix.enabled }}"] {
            let workflow = format!(
                "jobs:\n  conditional_v88:\n    if: '{condition}'\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m ci.pkthere_ci quality\n"
            );
            assert!(WorkflowExecutionGraphV1::parse(&workflow).is_err());
            let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&workflow).unwrap();
            assert_eq!(
                active_workflow_command_count(&parsed, "-m ci.pkthere_ci quality"),
                0
            );
            assert_eq!(
                possible_workflow_command_count(&parsed, "-m ci.pkthere_ci quality"),
                1
            );
        }
        let inactive = "jobs:\n  inactive_v89:\n    if: '${{ false }}'\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m ci.pkthere_ci quality\n";
        assert!(
            WorkflowExecutionGraphV1::parse(inactive)
                .unwrap_err()
                .iter()
                .any(|error| error.contains("no execution owners"))
        );
        let duplicate = "jobs:\n  duplicate_v90:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m ci.pkthere_ci quality\n      - run: python3 -m ci.pkthere_ci quality\n";
        assert!(
            WorkflowExecutionGraphV1::parse(duplicate)
                .unwrap_err()
                .iter()
                .any(|error| error.contains("duplicate canonical runner operation"))
        );
    }

    #[test]
    fn matrix_axis_is_structural_and_duplicate_or_unsupported_rows_fail() {
        let axis = "jobs:\n  axis_v91:\n    strategy:\n      matrix:\n        os: [ubuntu-latest, macos-latest, windows-latest]\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: python -m ci.pkthere_ci platform-ci\n";
        let graph = WorkflowExecutionGraphV1::parse(axis).unwrap();
        let rows = graph
            .resolve(
                ExecutionDomainV1::CapabilityRuntime,
                "platform-reality-native",
            )
            .unwrap();
        assert_eq!(rows[0].required_platforms, ["linux", "macos", "windows"]);
        let execution_inputs = "jobs:\n  inputs_v92:\n    strategy:\n      matrix:\n        include:\n          - os: ubuntu-latest\n            renamed_app_source: target/debug/app\n            nested_execution_input: { binary: target/debug/helper, enabled: true }\n          - os: macos-latest\n            renamed_app_source: target/debug/app\n            nested_execution_input: { binary: target/debug/helper, enabled: true }\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: python -m ci.pkthere_ci platform-ci\n";
        let graph = WorkflowExecutionGraphV1::parse(execution_inputs).unwrap();
        let rows = graph
            .resolve(
                ExecutionDomainV1::CapabilityRuntime,
                "platform-reality-native",
            )
            .unwrap();
        assert_eq!(rows[0].required_platforms, ["linux", "macos"]);
        for matrix in [
            "os: [ubuntu-latest, ubuntu-24.04]",
            "include: [{ os: ubuntu-latest }]\n        os: [macos-latest]",
            "include: [{ os: ubuntu-latest, renamed_input: a }, { renamed_input: a, os: ubuntu-latest }]",
            "os: ubuntu-latest",
            "os: [ubuntu-latest]\n        exclude: [{ os: ubuntu-latest }]",
        ] {
            let workflow = format!(
                "jobs:\n  malformed_v92:\n    strategy:\n      matrix:\n        {matrix}\n    runs-on: ${{{{ matrix.os }}}}\n    steps:\n      - run: python -m ci.pkthere_ci platform-ci\n"
            );
            assert!(
                WorkflowExecutionGraphV1::parse(&workflow).is_err(),
                "{matrix}"
            );
        }
    }

    #[test]
    fn bytecode_control_preserves_only_direct_module_execution() {
        let operation = "python3.14 -B -m ci.pkthere_ci platform-ci-vm";
        assert!(super::direct_runner_words(operation).is_ok());
        for invalid in ["-B -B", "-c", "-B -c", "-B ; python", "-I -B"] {
            assert!(super::direct_runner_words(&operation.replace("-B", invalid)).is_err());
        }
    }

    #[test]
    fn tracked_candidate_workflow_shape_loads_through_git_inventory() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("tool crate is nested below the repository root");
        let candidate = crate::discover_git_candidate(root).expect("capture candidate tree");
        let graph = WorkflowExecutionGraphV1::from_candidate(&candidate)
            .expect("tracked workflow is structurally executable");
        let rows = graph
            .resolve(
                ExecutionDomainV1::CapabilityRuntime,
                "platform-reality-native",
            )
            .expect("tracked native capability domain has workflow owners");
        let platforms = rows
            .iter()
            .flat_map(|row| row.required_platforms.iter().map(String::as_str))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(platforms, ["freebsd", "linux", "macos", "windows"].into());
    }
}

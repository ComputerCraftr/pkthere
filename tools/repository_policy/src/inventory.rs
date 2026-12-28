use crate::candidate::CandidateArchive;
use crate::{CandidateSourceKind, GitCandidateTree, discover_git_candidate};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use syn::visit::Visit;
mod callables;
mod module_graph;
mod path_attribute;
pub(crate) use callables::CallableCollector;
pub(crate) use callables::{CanonicalOwnerIdentity, OwnerFieldDefinition};
use module_graph::walk_target_modules;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CallableIdentity {
    pub source: PathBuf,
    pub module: String,
    pub owner: Option<String>,
    pub name: String,
    pub line: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CallableRecord {
    pub identity: CallableIdentity,
    pub parameter_types: Vec<String>,
    pub return_type: String,
    pub calls: BTreeSet<String>,
}

/// Parses each Git/Cargo candidate source once and proves its ownership/reachability.
pub fn load(root: &Path) -> Result<RustSemanticIndex, Vec<InventoryViolation>> {
    CanonicalRustInventory::discover(root).map(RustSemanticIndex::from_inventory)
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CargoSourceDomain {
    Runtime,
    RepositoryTooling,
    TestSupport,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CargoTargetIdentity {
    pub package: String,
    pub name: String,
    pub kinds: BTreeSet<String>,
    pub required_features: BTreeSet<String>,
    pub source: PathBuf,
    pub source_domain: CargoSourceDomain,
    pub resolved_dependencies: BTreeSet<ResolvedCargoDependency>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ResolvedCargoDependency {
    pub alias: String,
    pub package_id: String,
    pub package: String,
    pub version: String,
    pub source: Option<String>,
}

pub struct RustSource {
    relative: PathBuf,
    absolute: PathBuf,
    text: String,
    syntax: syn::File,
    owners: BTreeSet<CargoTargetIdentity>,
    production_reachable: bool,
    source_root: PathBuf,
    module_contexts: Vec<RustModuleContext>,
}

#[derive(Clone)]
pub(crate) struct RustModuleContext {
    pub target: CargoTargetIdentity,
    pub module: Vec<String>,
    pub attributes: Vec<syn::Attribute>,
}

impl fmt::Debug for RustSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RustSource")
            .field("relative", &self.relative)
            .field("absolute", &self.absolute)
            .field("owners", &self.owners)
            .field("source_root", &self.source_root)
            .finish_non_exhaustive()
    }
}

impl RustSource {
    pub(crate) fn module_contexts(&self) -> &[RustModuleContext] {
        &self.module_contexts
    }
    #[must_use]
    pub fn relative(&self) -> &Path {
        &self.relative
    }

    #[must_use]
    pub fn absolute(&self) -> &Path {
        &self.absolute
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn syntax(&self) -> &syn::File {
        &self.syntax
    }

    #[must_use]
    pub fn owners(&self) -> &BTreeSet<CargoTargetIdentity> {
        &self.owners
    }

    #[must_use]
    pub fn source_root(&self) -> &Path {
        &self.source_root
    }

    #[must_use]
    pub fn is_production(&self) -> bool {
        self.production_reachable
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct InventoryViolation {
    pub path: PathBuf,
    pub detail: String,
}

impl fmt::Display for InventoryViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.detail)
    }
}

#[derive(Debug)]
pub struct CanonicalRustInventory {
    archive: Arc<CandidateArchive>,
    sources: Vec<RustSource>,
}

impl CanonicalRustInventory {
    pub fn discover(root: &Path) -> Result<Self, Vec<InventoryViolation>> {
        let candidate = discover_git_candidate(root)?;
        Self::from_candidate(candidate.analysis_root(), &candidate)
    }

    pub fn from_candidate(
        root: &Path,
        candidate: &GitCandidateTree,
    ) -> Result<Self, Vec<InventoryViolation>> {
        let root = root.canonicalize().map_err(|error| {
            vec![violation(
                root,
                format!("cannot canonicalize repository root: {error}"),
            )]
        })?;
        if root != candidate.analysis_root() {
            return Err(vec![violation(
                &root,
                "analysis root does not belong to the captured candidate",
            )]);
        }
        // Cargo failure is an unavailable ownership input, not evidence that
        // every source is unreachable. Do not fabricate downstream findings
        // by walking an empty target graph after a failed command or decode.
        let packages = cargo_workspace(&root)?;
        let mut violations = Vec::new();
        let mut parsed = BTreeMap::<PathBuf, ParsedSource>::new();
        for source in candidate
            .sources()
            .iter()
            .filter(|source| source.kind() == CandidateSourceKind::Rust)
        {
            let relative = source.relative().to_path_buf();
            let absolute = source.absolute().to_path_buf();
            let text = source.text().to_owned();
            match syn::parse_file(source.text()) {
                Ok(syntax) => {
                    parsed.insert(
                        absolute,
                        ParsedSource {
                            relative,
                            text,
                            syntax,
                        },
                    );
                }
                Err(error) => violations.push(violation(
                    &relative,
                    format!("candidate Rust source does not parse: {error}"),
                )),
            }
        }

        let mut owners = BTreeMap::<PathBuf, BTreeSet<CargoTargetIdentity>>::new();
        let mut production_reachable = BTreeSet::new();
        let mut module_contexts = BTreeMap::<PathBuf, Vec<RustModuleContext>>::new();
        for package in &packages {
            for target in &package.targets {
                walk_target_modules(
                    &root,
                    target,
                    &parsed,
                    &mut owners,
                    &mut production_reachable,
                    &mut module_contexts,
                    &mut violations,
                );
            }
        }
        for path in parsed.keys() {
            if !owners.contains_key(path) {
                let relative = path.strip_prefix(&root).unwrap_or(path);
                violations.push(violation(
                    relative,
                    "tracked Rust source is not reachable from any Cargo target",
                ));
            }
        }
        violations.sort();
        violations.dedup();
        if !violations.is_empty() {
            return Err(violations);
        }

        let package_roots = packages
            .iter()
            .map(|package| package.root.clone())
            .collect::<Vec<_>>();
        let mut sources = parsed
            .into_iter()
            .map(|(absolute, parsed)| {
                let source_root = source_root_for(&absolute, &package_roots)
                    .expect("reachable source has a workspace package source root");
                RustSource {
                    relative: parsed.relative,
                    absolute: absolute.clone(),
                    text: parsed.text,
                    syntax: parsed.syntax,
                    owners: owners.remove(&absolute).unwrap_or_default(),
                    production_reachable: production_reachable.contains(&absolute),
                    source_root,
                    module_contexts: module_contexts.remove(&absolute).unwrap_or_default(),
                }
            })
            .collect::<Vec<_>>();
        sources.sort_by(|left, right| left.relative.cmp(&right.relative));
        Ok(Self {
            sources,
            archive: candidate.analysis_owner(),
        })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        self.archive.root()
    }

    #[must_use]
    pub fn sources(&self) -> &[RustSource] {
        &self.sources
    }
}

#[derive(Debug)]
pub struct RustSemanticIndex {
    inventory: CanonicalRustInventory,
    by_relative: BTreeMap<PathBuf, usize>,
    callables: Vec<CallableRecord>,
    owner_fields: Vec<OwnerFieldDefinition>,
}

impl RustSemanticIndex {
    #[must_use]
    pub fn from_inventory(inventory: CanonicalRustInventory) -> Self {
        let by_relative = inventory
            .sources
            .iter()
            .enumerate()
            .map(|(index, source)| (source.relative.clone(), index))
            .collect();
        let mut callables = Vec::new();
        let mut owner_fields = Vec::new();
        for source in inventory.sources() {
            let mut collector = CallableCollector::new(source.relative());
            collector.visit_file(source.syntax());
            owner_fields.extend(collector.bound_owner_fields(source));
            callables.extend(collector.records);
        }
        callables.sort_by(|left, right| left.identity.cmp(&right.identity));
        Self {
            inventory,
            by_relative,
            callables,
            owner_fields,
        }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        self.inventory.root()
    }

    #[must_use]
    pub fn sources(&self) -> &[RustSource] {
        self.inventory.sources()
    }

    #[must_use]
    pub fn source(&self, relative: &Path) -> Option<&RustSource> {
        self.by_relative
            .get(relative)
            .map(|index| &self.inventory.sources[*index])
    }

    #[must_use]
    pub fn callables(&self) -> &[CallableRecord] {
        &self.callables
    }

    pub(crate) fn owner_fields(&self) -> &[OwnerFieldDefinition] {
        &self.owner_fields
    }
}

#[must_use]
pub fn target_os_values(function: &syn::ItemFn) -> BTreeSet<String> {
    crate::function_logic::cfg_target_mask(&function.attrs).possible_target_os_values()
}

struct ParsedSource {
    relative: PathBuf,
    text: String,
    syntax: syn::File,
}

struct WorkspacePackage {
    root: PathBuf,
    targets: Vec<CargoTargetIdentity>,
}

fn cargo_workspace(root: &Path) -> Result<Vec<WorkspacePackage>, Vec<InventoryViolation>> {
    // Source discovery visits feature-gated branches, so its dependency aliases
    // must cover the feature union too. This is not an all-features test result.
    let output = command_output(
        root,
        "locked Cargo metadata",
        "cargo",
        &[
            "metadata",
            "--locked",
            "--offline",
            "--all-features",
            "--format-version",
            "1",
        ],
    )
    .map_err(|error| vec![error])?;
    let metadata = decode_cargo_metadata(&output).map_err(|error| vec![error])?;
    let mut violations = Vec::new();
    let members = metadata["workspace_members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    let mut packages = Vec::new();
    for package in metadata["packages"].as_array().into_iter().flatten() {
        let Some(id) = package["id"].as_str() else {
            continue;
        };
        if !members.contains(id) {
            continue;
        }
        let Some(manifest) = package["manifest_path"].as_str() else {
            continue;
        };
        let Some(package_root) = Path::new(manifest).parent() else {
            continue;
        };
        // Cargo can report ordinary drive paths while the candidate root uses
        // Windows' canonical verbatim form. Compare the same filesystem identity.
        let package_root = match package_root.canonicalize() {
            Ok(root) => root,
            Err(error) => {
                violations.push(violation(
                    Path::new(manifest),
                    format!("cannot resolve Cargo package root: {error}"),
                ));
                continue;
            }
        };
        let package_name = package["name"].as_str().unwrap_or("<unnamed>");
        let resolved_dependencies = resolved_dependencies(&metadata, id);
        let source_domain = match package["metadata"]["repository-policy"]["source-domain"].as_str()
        {
            Some("runtime") => CargoSourceDomain::Runtime,
            Some("repository-tooling") => CargoSourceDomain::RepositoryTooling,
            Some("test-support") => CargoSourceDomain::TestSupport,
            Some(other) => {
                violations.push(violation(
                    Path::new(manifest),
                    format!("unsupported package source-domain classification {other}"),
                ));
                CargoSourceDomain::Runtime
            }
            None => {
                violations.push(violation(
                    Path::new(manifest),
                    "package is missing repository-policy source-domain classification",
                ));
                CargoSourceDomain::Runtime
            }
        };
        let targets = package["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|target| {
                let raw_source = PathBuf::from(target["src_path"].as_str()?);
                let source = match raw_source.canonicalize() {
                    Ok(source) => source,
                    Err(error) => {
                        violations.push(violation(
                            &raw_source,
                            format!("cannot resolve Cargo target source: {error}"),
                        ));
                        return None;
                    }
                };
                Some(CargoTargetIdentity {
                    package: package_name.to_string(),
                    name: target["name"].as_str()?.to_string(),
                    kinds: target["kind"]
                        .as_array()?
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    required_features: target["required-features"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                    source,
                    source_domain: source_domain.clone(),
                    resolved_dependencies: resolved_dependencies.clone(),
                })
            })
            .collect();
        packages.push(WorkspacePackage {
            root: package_root,
            targets,
        });
    }
    packages.sort_by(|left, right| left.root.cmp(&right.root));
    if violations.is_empty() {
        Ok(packages)
    } else {
        Err(violations)
    }
}

fn decode_cargo_metadata(output: &[u8]) -> Result<Value, InventoryViolation> {
    let metadata: Value = serde_json::from_slice(output).map_err(|error| {
        violation(
            Path::new("Cargo.toml"),
            format!("Cargo metadata is invalid JSON: {error}"),
        )
    })?;
    if !complete_cargo_membership(&metadata) {
        return Err(violation(
            Path::new("Cargo.toml"),
            "Cargo metadata is missing complete workspace membership or dependency resolution",
        ));
    }
    Ok(metadata)
}

fn complete_cargo_membership(metadata: &Value) -> bool {
    let (Some(members), Some(packages), Some(nodes)) = (
        metadata["workspace_members"].as_array(),
        metadata["packages"].as_array(),
        metadata["resolve"]["nodes"].as_array(),
    ) else {
        return false;
    };
    let mut seen = BTreeSet::new();
    for member in members {
        let Some(id) = member.as_str() else {
            return false;
        };
        if !seen.insert(id) || unique_metadata_record(packages, id).is_none() {
            return false;
        }
        let Some(node) = unique_metadata_record(nodes, id) else {
            return false;
        };
        let Some(dependencies) = node["deps"].as_array() else {
            return false;
        };
        for dependency in dependencies {
            let Some(package) = dependency["pkg"].as_str() else {
                return false;
            };
            let Some(definition) = unique_metadata_record(packages, package) else {
                return false;
            };
            if !dependency["name"].is_string()
                || !definition["name"].is_string()
                || !definition["version"].is_string()
            {
                return false;
            }
        }
    }
    !members.is_empty()
}

fn unique_metadata_record<'a>(records: &'a [Value], id: &str) -> Option<&'a Value> {
    let mut matches = records
        .iter()
        .filter(|record| record["id"].as_str() == Some(id));
    let record = matches.next()?;
    matches.next().is_none().then_some(record)
}

fn resolved_dependencies(metadata: &Value, package_id: &str) -> BTreeSet<ResolvedCargoDependency> {
    metadata["resolve"]["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|node| node["id"].as_str() == Some(package_id))
        .flat_map(|node| node["deps"].as_array().into_iter().flatten())
        .filter_map(|dependency| {
            let id = dependency["pkg"].as_str()?;
            let package = metadata["packages"]
                .as_array()?
                .iter()
                .find(|package| package["id"].as_str() == Some(id))?;
            Some(ResolvedCargoDependency {
                alias: dependency["name"].as_str()?.to_owned(),
                package_id: id.to_owned(),
                package: package["name"].as_str()?.to_owned(),
                version: package["version"].as_str()?.to_owned(),
                source: package["source"].as_str().map(str::to_owned),
            })
        })
        .collect()
}

/// Returns whether an item is reachable only from a test configuration.
/// Policy adapters share this implementation instead of maintaining independent cfg walkers.
#[must_use]
pub fn attributes_require_test(attrs: &[syn::Attribute]) -> bool {
    fn meta_requires_test(meta: &syn::Meta) -> bool {
        match meta {
            syn::Meta::Path(path) => path.is_ident("test"),
            syn::Meta::NameValue(_) => false,
            syn::Meta::List(list) if list.path.is_ident("all") => list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|nested| nested.iter().any(meta_requires_test)),
            syn::Meta::List(list) if list.path.is_ident("any") => list
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|nested| !nested.is_empty() && nested.iter().all(meta_requires_test)),
            syn::Meta::List(_) => false,
        }
    }

    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Meta>()
                    .is_ok_and(|meta| meta_requires_test(&meta)))
    })
}

fn source_root_for(path: &Path, package_roots: &[PathBuf]) -> Option<PathBuf> {
    let package = package_roots
        .iter()
        .filter(|root| path.starts_with(root))
        .max_by_key(|root| root.components().count())?;
    let relative = path.strip_prefix(package).ok()?;
    let first = relative.components().next()?.as_os_str();
    match first.to_str()? {
        "src" | "tests" | "benches" | "examples" => Some(package.join(first)),
        "build.rs" => Some(package.clone()),
        // Cargo permits explicit target roots and build-script support modules
        // outside the conventional directories. Reachability, not a path
        // allowlist, is authoritative; their package root is the layout root.
        _ => Some(package.clone()),
    }
}

fn command_output(
    root: &Path,
    purpose: &str,
    program: &str,
    arguments: &[&str],
) -> Result<Vec<u8>, InventoryViolation> {
    match Command::new(program)
        .current_dir(root)
        .args(arguments)
        .output()
    {
        Ok(output) if output.status.success() => Ok(output.stdout),
        Ok(output) => Err(violation(
            Path::new("<repository>"),
            format!(
                "{purpose} failed with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        )),
        Err(error) => Err(violation(
            Path::new("<repository>"),
            format!("cannot run {purpose}: {error}"),
        )),
    }
}

fn violation(path: &Path, detail: impl Into<String>) -> InventoryViolation {
    InventoryViolation {
        path: path.to_path_buf(),
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CallableCollector, CargoSourceDomain, CargoTargetIdentity, ParsedSource, cargo_workspace,
        command_output, decode_cargo_metadata, resolved_dependencies, target_os_values,
        walk_target_modules,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use syn::visit::Visit;

    #[test]
    fn optional_renamed_dependency_reaches_deep_feature_gated_source() {
        let root = std::env::temp_dir().join(format!(
            "pkthere-optional-cargo-input-{}",
            std::process::id()
        ));
        std::fs::create_dir(&root).expect("exclusively claim local Cargo fixture");
        let source_files = [
            ("src/lib.rs", "#[cfg(feature = \"alternate\")] mod renamed;"),
            ("src/renamed.rs", "mod deeper;"),
            (
                "src/renamed/deeper.rs",
                "pub fn operation() { obscured_alias::operation(); }",
            ),
            (
                "deep/other/actual_dependency/src/lib.rs",
                "pub fn operation() {}",
            ),
        ];
        let manifests = [
            (
                "Cargo.toml",
                r#"[package]
name = "renamed-host-v81"
version = "0.1.0"
edition = "2024"
[package.metadata.repository-policy]
source-domain = "runtime"
[workspace]
members = ["deep/other/actual_dependency"]
resolver = "3"
[features]
alternate = ["dep:obscured_alias"]
[dependencies]
obscured_alias = { package = "actual-dependency-v92", path = "deep/other/actual_dependency", optional = true }
"#,
            ),
            (
                "deep/other/actual_dependency/Cargo.toml",
                r#"[package]
name = "actual-dependency-v92"
version = "0.1.0"
edition = "2024"
[package.metadata.repository-policy]
source-domain = "test-support"
"#,
            ),
        ];
        for (relative, text) in source_files.into_iter().chain(manifests) {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        command_output(
            &root,
            "local lockfile",
            "cargo",
            &["generate-lockfile", "--offline"],
        )
        .unwrap();
        let lockfile = std::fs::read(root.join("Cargo.lock")).unwrap();
        let baseline = command_output(
            &root,
            "default feature negative control",
            "cargo",
            &["metadata", "--locked", "--offline", "--format-version", "1"],
        )
        .unwrap();
        let baseline = decode_cargo_metadata(&baseline).unwrap();
        let host_id = baseline["resolve"]["root"].as_str().unwrap();
        assert!(resolved_dependencies(&baseline, host_id).is_empty());
        let packages = cargo_workspace(&root).unwrap();
        let target = packages
            .iter()
            .flat_map(|package| &package.targets)
            .find(|target| target.package == "renamed-host-v81")
            .unwrap();
        assert_eq!(
            target.source,
            root.join("src/lib.rs").canonicalize().unwrap()
        );
        assert_eq!(
            packages
                .iter()
                .find(|package| package
                    .targets
                    .iter()
                    .any(|owner| owner.package == "renamed-host-v81"))
                .unwrap()
                .root,
            root.canonicalize().unwrap()
        );
        let dependencies = &target.resolved_dependencies;
        assert_eq!(dependencies.len(), 1);
        let dependency = dependencies.first().unwrap();
        assert_eq!(dependency.alias, "obscured_alias");
        assert_eq!(dependency.package, "actual-dependency-v92");
        assert_eq!(dependency.version, "0.1.0");
        assert_eq!(dependency.source, None);
        let actual_id = baseline["packages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|package| package["name"] == "actual-dependency-v92")
            .unwrap()["id"]
            .as_str()
            .unwrap();
        assert_eq!(dependency.package_id, actual_id);
        assert!(
            packages
                .iter()
                .flat_map(|package| &package.targets)
                .filter(|target| target.package == "actual-dependency-v92")
                .all(|target| target.resolved_dependencies.is_empty())
        );
        let canonical_root = root.canonicalize().unwrap();
        let parsed = source_files
            .into_iter()
            .map(|(relative, text)| {
                (
                    canonical_root.join(relative),
                    ParsedSource {
                        relative: relative.into(),
                        text: text.to_owned(),
                        syntax: syn::parse_file(text).unwrap(),
                    },
                )
            })
            .collect();
        let mut owners = BTreeMap::new();
        let mut production = BTreeSet::new();
        let mut contexts = BTreeMap::new();
        let mut violations = Vec::new();
        walk_target_modules(
            &canonical_root,
            target,
            &parsed,
            &mut owners,
            &mut production,
            &mut contexts,
            &mut violations,
        );
        assert!(violations.is_empty());
        let leaf = canonical_root.join("src/renamed/deeper.rs");
        assert!(production.contains(&leaf));
        assert_eq!(contexts[&leaf].len(), 1);
        assert_eq!(contexts[&leaf][0].module, ["renamed", "deeper"]);
        assert_eq!(
            &contexts[&leaf][0].target.resolved_dependencies,
            dependencies
        );
        assert_eq!(std::fs::read(root.join("Cargo.lock")).unwrap(), lockfile);
        std::fs::remove_dir_all(&root).expect("remove exclusively owned local fixture");
    }

    #[test]
    fn failed_cargo_input_does_not_become_empty_source_ownership() {
        let root = std::env::temp_dir().join(format!(
            "pkthere-missing-cargo-input-{}",
            std::process::id()
        ));
        std::fs::create_dir(&root).expect("unique empty Cargo fixture");
        let errors = match cargo_workspace(&root) {
            Ok(_) => panic!("missing Cargo input must not yield an ownership graph"),
            Err(errors) => errors,
        };
        std::fs::remove_dir(&root).expect("remove empty Cargo fixture");
        assert_eq!(errors.len(), 1, "no JSON or source-reachability cascades");
        assert!(errors[0].detail.starts_with("locked Cargo metadata failed"));
    }

    #[test]
    fn malformed_cargo_membership_cannot_authorize_an_empty_graph() {
        for input in [
            b"not JSON".as_slice(),
            br#"{}"#,
            br#"{"workspace_members":[],"packages":[],"resolve":{"nodes":[]}}"#,
            br#"{"workspace_members":["missing"],"packages":[],"resolve":{"nodes":[]}}"#,
            br#"{"workspace_members":["duplicate"],"packages":[{"id":"duplicate"},{"id":"duplicate"}],"resolve":{"nodes":[]}}"#,
            br#"{"workspace_members":["owner"],"packages":[{"id":"owner"}],"resolve":{"nodes":[]}}"#,
            br#"{"workspace_members":["owner"],"packages":[{"id":"owner"}],"resolve":{"nodes":[{"id":"owner","deps":[{"name":"missing","pkg":"absent"}]}]}}"#,
        ] {
            assert!(decode_cargo_metadata(input).is_err());
        }
        assert!(decode_cargo_metadata(br#"{"workspace_members":["owner"],"packages":[{"id":"owner"}],"resolve":{"nodes":[{"id":"owner","deps":[]}]}}"#).is_ok());
    }

    #[test]
    fn external_module_context_keeps_namespace_and_parent_cfg_not_target_filename() {
        let root = Path::new("/candidate");
        let target = CargoTargetIdentity {
            package: "fixture".to_owned(),
            name: "renamed_root".to_owned(),
            kinds: BTreeSet::from(["test".to_owned()]),
            required_features: BTreeSet::new(),
            source: root.join("tests/renamed_root.rs"),
            source_domain: CargoSourceDomain::Runtime,
            resolved_dependencies: BTreeSet::new(),
        };
        let parsed = [
            (
                "tests/renamed_root.rs",
                "#[cfg(loom)] mod sibling_v73 { mod peer_v92; }",
            ),
            ("tests/sibling_v73/peer_v92.rs", "mod deep_v61;"),
            (
                "tests/sibling_v73/peer_v92/deep_v61.rs",
                "#[test] fn neutral_v83() {} mod renamed_v42 { struct OwnerV84 { slot_v51: u64 } #[cfg(feature = \"first\")] struct DuplicateV91 { first: u64 } #[cfg(not(feature = \"first\"))] struct DuplicateV91 { second: u64 } }",
            ),
        ]
        .into_iter()
        .map(|(path, text)| {
            (
                root.join(path),
                ParsedSource {
                    relative: path.into(),
                    text: text.to_owned(),
                    syntax: syn::parse_file(text).expect("module fixture parses"),
                },
            )
        })
        .collect();
        let mut owners = BTreeMap::new();
        let mut production = BTreeSet::new();
        let mut contexts = BTreeMap::new();
        let mut violations = Vec::new();
        walk_target_modules(
            root,
            &target,
            &parsed,
            &mut owners,
            &mut production,
            &mut contexts,
            &mut violations,
        );
        assert!(violations.is_empty());
        let leaf = &contexts[&root.join("tests/sibling_v73/peer_v92/deep_v61.rs")];
        assert_eq!(leaf.len(), 1);
        assert_eq!(leaf[0].module, ["sibling_v73", "peer_v92", "deep_v61"]);
        assert!(
            leaf[0]
                .attributes
                .iter()
                .any(|attribute| attribute.path().is_ident("cfg"))
        );
        assert!(contexts[&target.source][0].module.is_empty());
        let mut collector =
            CallableCollector::new(Path::new("tests/sibling_v73/peer_v92/deep_v61.rs"));
        collector.visit_file(&parsed[&root.join("tests/sibling_v73/peer_v92/deep_v61.rs")].syntax);
        let fields = collector.owner_fields_in_context(&leaf[0]);
        assert_eq!(fields.len(), 3);
        assert!(fields.iter().all(|definition| definition.identity.module
            == ["sibling_v73", "peer_v92", "deep_v61", "renamed_v42"]));
        assert!(
            fields
                .iter()
                .all(|definition| definition.identity.target == target)
        );
        assert_eq!(
            fields
                .iter()
                .filter(|definition| definition.identity.name == "DuplicateV91")
                .count(),
            2,
            "cfg alternatives must not overwrite each other's ownership definitions"
        );
    }

    #[test]
    fn cfg_platform_query_is_structural_and_name_independent() {
        let syntax = syn::parse_file(
            r#"
            mod deep {
                mod sibling {
                    #[cfg(any(target_os = "linux", all(feature = "x", target_os = "freebsd")))]
                    fn RenamedRealityOwnerV73() {}
                }
            }
            "#,
        )
        .unwrap();
        struct Finder(std::collections::BTreeSet<String>);
        impl<'ast> Visit<'ast> for Finder {
            fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
                self.0.extend(target_os_values(item));
            }
        }
        let mut finder = Finder(Default::default());
        finder.visit_file(&syntax);
        assert_eq!(
            finder.0.into_iter().collect::<Vec<_>>(),
            ["freebsd", "linux"]
        );
        for (attribute, expected) in [
            (
                "#[cfg(not(target_os = \"linux\"))]",
                vec!["freebsd", "macos", "windows"],
            ),
            (
                "#[cfg(any(target_os = \"linux\", target_os = \"windows\"))]",
                vec!["linux", "windows"],
            ),
            (
                "#[cfg(any(target_os = \"linux\", renamed_unknown_v74))]",
                vec!["freebsd", "linux", "macos", "windows"],
            ),
            ("#[cfg(any())]", vec![]),
        ] {
            let function =
                syn::parse_str::<syn::ItemFn>(&format!("{attribute} fn renamed_target_v75() {{}}"))
                    .unwrap();
            assert_eq!(
                target_os_values(&function).into_iter().collect::<Vec<_>>(),
                expected,
                "{attribute}"
            );
        }
    }

    #[test]
    fn callable_index_covers_nested_free_impl_and_trait_functions() {
        let syntax = syn::parse_file(
            "mod deep { fn free(x: u64) -> bool { RenamedCoreV73::helper(x) } struct T; impl T { fn method(&self) { self.work() } } trait X { fn defaulted(&self) { callback() } } }",
        ).unwrap();
        let mut collector = CallableCollector::new(Path::new("src/lib.rs"));
        collector.visit_file(&syntax);
        assert_eq!(collector.records.len(), 3);
        assert!(
            collector
                .records
                .iter()
                .any(|record| record.identity.name == "free"
                    && record.calls.contains("RenamedCoreV73::helper"))
        );
        assert!(
            collector
                .records
                .iter()
                .any(|record| record.identity.name == "method"
                    && record.identity.owner.as_deref() == Some("T"))
        );
        assert!(
            collector
                .records
                .iter()
                .any(|record| record.identity.name == "defaulted"
                    && record.calls.contains("callback"))
        );
    }
}

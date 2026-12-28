use super::EvidenceRow;
use crate::RustSemanticIndex;
use crate::function_logic::{CanonicalFunctionInput, FunctionRecord, qualified_function_name};
use crate::lifecycle_policy::{
    StructuralAllocationSurfaceKindV1, discover_structural_allocation_surfaces,
};
use crate::rust_semantics::{AllocationBindings, type_name};
use quote::ToTokens as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const OWNER_PREFIX: &str = "pkthere-allocation-owner|";
const EVIDENCE_PREFIX: &str = "pkthere-allocation-evidence|";
const SUPPLEMENT_PREFIX: &str = "pkthere-allocation-supplement|";

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AllocationEvidenceRow {
    owner_id: String,
    kind: String,
    platform: String,
    #[serde(skip)]
    source: String,
    owner: String,
    owner_ast_hash: String,
    #[serde(skip)]
    test_source: String,
    test: String,
    test_ast_hash: String,
    binding: String,
    execution_domain: String,
    required_platforms: Vec<String>,
    #[serde(skip)]
    compatible_platforms: BTreeSet<String>,
    ci_phase: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct OwnerRow {
    owner_id: String,
    kind: String,
    platform: String,
    source: String,
    owner: String,
    owner_ast_hash: String,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct SurfaceKey {
    source: String,
    owner: Option<String>,
    callable: String,
    normalized_item: String,
}

#[must_use]
struct ParsedAllocationMarkerV1 {
    identity: String,
    kind: String,
    platform: String,
}

/// Transfer an already-classified native authority test to the allocation
/// phase when it is also the exact source-bound allocation executor. A
/// standalone allocation test needs no authority evidence row, while an
/// overlapping test retains one execution owner rather than running twice.
pub(super) fn transfer_overlapping_authority_execution(
    allocations: &[AllocationEvidenceRow],
    evidence: &mut [EvidenceRow],
    errors: &mut Vec<String>,
) {
    let tests = allocations
        .iter()
        .map(|row| (&row.test_source, &row.test))
        .collect::<BTreeSet<_>>();
    for (source, test) in tests {
        let matches = evidence
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                row.family == "authority"
                    && row.scheduler == "native"
                    && &row.source == source
                    && &row.test_name == test
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        let ([] | [_]) = matches.as_slice() else {
            errors.push(format!(
                "{source}::{test}: allocation test has multiple authority execution bindings"
            ));
            continue;
        };
        let Some(index) = matches.first().copied() else {
            continue;
        };
        let row = &mut evidence[index];
        if row.expected_failure.is_some()
            || row.ignored
            || row.execution_isolation != "native-base"
            || row.ci_phase != "authority"
        {
            errors.push(format!(
                "{source}::{test}: overlapping authority evidence cannot transfer to allocation execution"
            ));
        } else {
            row.ci_phase = "allocation".to_owned();
        }
    }
}

pub(super) fn bind_allocation_execution_domains(
    allocations: &mut [AllocationEvidenceRow],
    required: Option<&BTreeSet<String>>,
    errors: &mut Vec<String>,
) {
    for row in allocations {
        row.required_platforms.clear();
        let Some(required) = required else {
            errors.push(format!(
                "{}: allocation execution has no generated workflow domain owner",
                row.owner_id
            ));
            continue;
        };
        let selected = required
            .intersection(&row.compatible_platforms)
            .cloned()
            .collect::<Vec<_>>();
        if selected.is_empty() {
            errors.push(format!(
                "{}: allocation execution has no workflow platform compatible with its reviewed and cfg domains",
                row.owner_id
            ));
        } else {
            row.required_platforms = selected;
        }
    }
}

pub(super) fn allocation_evidence_rows(
    index: &RustSemanticIndex,
) -> Result<Vec<AllocationEvidenceRow>, Vec<String>> {
    let parsed_sources = index
        .sources()
        .iter()
        .filter(|source| source.is_production())
        .map(|source| {
            (
                source.relative().to_string_lossy().into_owned(),
                source.syntax().clone(),
            )
        })
        .collect::<Vec<_>>();
    let mut errors = Vec::new();
    let owners = discover_owners(index, &parsed_sources, &mut errors);
    let owner_map = owners
        .into_iter()
        .map(|owner| (owner.owner_id.clone(), owner))
        .collect::<BTreeMap<_, _>>();
    let mut evidence = discover_evidence(index, &owner_map, &mut errors);
    let covered = evidence
        .iter()
        .map(|row| row.owner_id.as_str())
        .collect::<BTreeSet<_>>();
    for owner_id in owner_map.keys() {
        if !covered.contains(owner_id.as_str()) {
            errors.push(format!(
                "allocation owner {owner_id} has no exact positive evidence"
            ));
        }
    }
    evidence.sort();
    if evidence.is_empty() {
        errors.push("structural allocation evidence discovery returned zero rows".to_owned());
    }
    if errors.is_empty() {
        Ok(evidence)
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

/// Resolve executable identities from source declarations, without treating
/// discovery as approval of their structural allocation proofs. Unknown or
/// conflicting identities are still fatal; proof coverage belongs to the
/// allocation-policy phase through `allocation_evidence_rows`.
pub(super) fn allocation_execution_rows(
    index: &RustSemanticIndex,
) -> Result<Vec<AllocationEvidenceRow>, Vec<String>> {
    let mut markers = BTreeMap::new();
    for source in index
        .sources()
        .iter()
        .filter(|source| source.is_production())
    {
        collect_owner_markers(
            &source.relative().to_string_lossy(),
            &source.syntax().items,
            &mut markers,
        );
    }
    let mut errors = Vec::new();
    let owners = declared_owner_identities(markers, &mut errors);
    let input = CanonicalFunctionInput::new(index);
    let rows = execution_rows_in_input(&input, &owners, &mut errors);
    if rows.is_empty() {
        errors.push("allocation execution discovery returned zero source rows".to_owned());
    }
    if errors.is_empty() {
        Ok(rows)
    } else {
        errors.sort();
        errors.dedup();
        Err(errors)
    }
}

fn declared_owner_identities(
    markers: BTreeMap<SurfaceKey, Vec<String>>,
    errors: &mut Vec<String>,
) -> BTreeMap<String, OwnerRow> {
    let mut owners = BTreeMap::new();
    for (key, declarations) in markers {
        if declarations.is_empty() {
            continue;
        }
        let owner = format!(
            "{}::{}",
            key.owner.as_deref().unwrap_or("<free>"),
            key.callable
        );
        if declarations.len() != 1 {
            errors.push(format!(
                "{}::{owner}: allocation execution identity has conflicting owner markers",
                key.source
            ));
            continue;
        }
        let Some(marker) = parse_marker(
            &declarations[0],
            OWNER_PREFIX,
            &["hot", "drop"],
            &key.source,
            &owner,
            errors,
        ) else {
            continue;
        };
        let row = OwnerRow {
            owner_id: marker.identity.clone(),
            kind: marker.kind,
            platform: marker.platform,
            source: key.source,
            owner,
            owner_ast_hash: stable_ast_hash(&key.normalized_item),
        };
        if owners.insert(marker.identity.clone(), row).is_some() {
            errors.push(format!("duplicate allocation owner ID {}", marker.identity));
        }
    }
    owners
}

fn execution_rows_in_input(
    input: &CanonicalFunctionInput,
    owners: &BTreeMap<String, OwnerRow>,
    errors: &mut Vec<String>,
) -> Vec<AllocationEvidenceRow> {
    let mut rows = Vec::new();
    for function in &input.functions {
        let markers = doc_markers(&function.attributes, EVIDENCE_PREFIX);
        if markers.is_empty() {
            continue;
        }
        let test = qualified_function_name(function)
            .split_once("::")
            .map(|(_, local)| local.to_owned())
            .unwrap_or_default();
        if !function
            .attributes
            .iter()
            .any(|attr| attr.path().is_ident("test"))
        {
            errors.push(format!(
                "{}::{test}: allocation execution declaration is not an actual Rust test",
                function.path
            ));
            continue;
        }
        for marker in markers {
            let Some(marker) = parse_marker(
                &marker,
                EVIDENCE_PREFIX,
                &["invoke", "drop"],
                &function.path,
                &test,
                errors,
            ) else {
                continue;
            };
            let Some(owner) = owners.get(&marker.identity) else {
                errors.push(format!(
                    "{}::{test}: allocation execution references unknown owner {}",
                    function.path, marker.identity
                ));
                continue;
            };
            if marker.platform != owner.platform || (owner.kind == "drop" && marker.kind != "drop")
            {
                errors.push(format!(
                    "{}::{test}: allocation execution declaration conflicts with owner {}",
                    function.path, marker.identity
                ));
            }
            rows.push(evidence_row(function, &test, owner, marker));
        }
    }
    rows.sort();
    rows.dedup();
    let mut identities = BTreeSet::new();
    for row in &rows {
        if !identities.insert(&row.owner_id) {
            errors.push(format!(
                "allocation execution identity {} has conflicting test declarations",
                row.owner_id
            ));
        }
    }
    rows
}

fn evidence_row(
    function: &FunctionRecord,
    test: &str,
    owner: &OwnerRow,
    marker: ParsedAllocationMarkerV1,
) -> AllocationEvidenceRow {
    let signature = &function.signature;
    let attributes = &function.attributes;
    let block = &function.syntax;
    let cfg_platforms = function.target_mask.possible_target_os_values();
    let reviewed_platforms = if marker.platform == "all" {
        cfg_platforms.clone()
    } else {
        BTreeSet::from([marker.platform.clone()])
    };
    AllocationEvidenceRow {
        owner_id: marker.identity,
        kind: owner.kind.clone(),
        platform: marker.platform,
        source: owner.source.clone(),
        owner: owner.owner.clone(),
        owner_ast_hash: owner.owner_ast_hash.clone(),
        test_source: function.path.clone(),
        test: test.to_owned(),
        test_ast_hash: stable_ast_hash(
            &quote::quote!(#(#attributes)* #signature #block).to_string(),
        ),
        binding: marker.kind,
        execution_domain: "authority-model".to_owned(),
        required_platforms: Vec::new(),
        compatible_platforms: cfg_platforms
            .intersection(&reviewed_platforms)
            .cloned()
            .collect(),
        ci_phase: "allocation".to_owned(),
    }
}

fn discover_owners(
    index: &RustSemanticIndex,
    sources: &[(String, syn::File)],
    errors: &mut Vec<String>,
) -> Vec<OwnerRow> {
    let surfaces = match discover_structural_allocation_surfaces(index) {
        Ok(surfaces) => surfaces,
        Err(surface_errors) => {
            errors.extend(surface_errors);
            Vec::new()
        }
    };
    let mut markers = BTreeMap::new();
    for (source, syntax) in sources {
        collect_owner_markers(source, &syntax.items, &mut markers);
    }
    let mut owners = Vec::new();
    let mut used = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for surface in surfaces {
        let key = SurfaceKey {
            source: surface.source.clone(),
            owner: surface.owner.clone(),
            callable: surface.callable.clone(),
            normalized_item: surface.normalized_item.clone(),
        };
        let owner = format!(
            "{}::{}",
            surface.owner.as_deref().unwrap_or("<free>"),
            surface.callable
        );
        let expected = match surface.kind {
            StructuralAllocationSurfaceKindV1::HotRoot => "hot",
            StructuralAllocationSurfaceKindV1::ArmedDrop => "drop",
        };
        let exact = markers.get(&key).cloned().unwrap_or_default();
        used.insert(key);
        if exact.len() != 1 {
            errors.push(format!(
                "{}::{owner}: expected exactly one structural allocation owner marker, found {}",
                surface.source,
                exact.len()
            ));
            continue;
        }
        let Some(parsed) = parse_marker(
            &exact[0],
            OWNER_PREFIX,
            &["hot", "drop"],
            &surface.source,
            &owner,
            errors,
        ) else {
            continue;
        };
        let ParsedAllocationMarkerV1 {
            identity: owner_id,
            kind,
            platform,
        } = parsed;
        if kind != expected {
            errors.push(format!(
                "{}::{owner}: allocation owner kind mismatch",
                surface.source
            ));
        }
        if !identities.insert(owner_id.clone()) {
            errors.push(format!("duplicate allocation owner ID {owner_id}"));
        }
        owners.push(OwnerRow {
            owner_id,
            kind,
            platform,
            source: surface.source,
            owner,
            owner_ast_hash: stable_ast_hash(&surface.normalized_item),
        });
    }
    for (key, exact) in markers {
        if !exact.is_empty() && !used.contains(&key) {
            errors.push(format!(
                "{}::{}::{}: allocation owner marker is not on a structurally discovered surface",
                key.source,
                key.owner.as_deref().unwrap_or("<free>"),
                key.callable
            ));
        }
    }
    owners.sort();
    owners
}

fn discover_evidence(
    index: &RustSemanticIndex,
    owners: &BTreeMap<String, OwnerRow>,
    errors: &mut Vec<String>,
) -> Vec<AllocationEvidenceRow> {
    let input = CanonicalFunctionInput::new(index);
    discover_evidence_in_input(&input, owners, errors)
}

fn discover_evidence_in_input(
    input: &CanonicalFunctionInput,
    owners: &BTreeMap<String, OwnerRow>,
    errors: &mut Vec<String>,
) -> Vec<AllocationEvidenceRow> {
    let bindings = AllocationBindings::new(input);
    errors.extend(bindings.provider_errors());
    let mut records = Vec::new();
    let mut covered = BTreeSet::new();
    let mut supplements = BTreeSet::new();
    let mut measured_helpers = BTreeSet::new();
    let mut seen_tests = BTreeMap::<(String, String), Vec<&FunctionRecord>>::new();
    for function in &input.functions {
        if !function
            .attributes
            .iter()
            .any(|attr| attr.path().is_ident("test"))
        {
            continue;
        }
        let source_name = &function.path;
        let test = qualified_function_name(function)
            .split_once("::")
            .map(|(_, local)| local.to_owned())
            .unwrap_or_default();
        let variants = seen_tests
            .entry((source_name.clone(), test.clone()))
            .or_default();
        if variants.iter().any(|prior| {
            let prior_start = prior.signature.ident.span().start();
            let current_start = function.signature.ident.span().start();
            prior.line == function.line
                && prior_start.column == current_start.column
                && prior.cfg_domain == function.cfg_domain
                && prior.body == function.body
        }) {
            // One physical declaration may be reachable through multiple
            // Cargo module contexts. Repository membership is physical; the
            // duplicate context is not a second executed evidence owner.
            continue;
        }
        let selects_loom = crate::loom_evidence::function_selects_loom(function);
        if variants.iter().any(|prior| {
            prior.target_mask.overlaps(function.target_mask)
                && crate::loom_evidence::function_selects_loom(prior) == selects_loom
        }) {
            errors.push(format!(
                "{source_name}::{test}: allocation test has overlapping target/module ownership"
            ));
            continue;
        }
        variants.push(function);
        let evidence = doc_markers(&function.attributes, EVIDENCE_PREFIX);
        let supplementary = doc_markers(&function.attributes, SUPPLEMENT_PREFIX);
        let measurement = bindings.measure(function);
        measured_helpers.extend(measurement.counters.iter().cloned());
        if measurement.counters.is_empty() {
            if !evidence.is_empty() || !supplementary.is_empty() {
                errors.push(format!("{source_name}::{test}: allocation marker has no exactly bound executed measurement"));
            }
            continue;
        }
        if evidence.is_empty() == supplementary.is_empty() {
            errors.push(format!("{source_name}::{test}: allocation measurement requires exactly one classification family"));
        }
        for marker in supplementary {
            let Some(identity) = marker.strip_prefix(SUPPLEMENT_PREFIX) else {
                continue;
            };
            if identity.is_empty()
                || identity.contains('|')
                || !supplements.insert(identity.to_owned())
            {
                errors.push(format!(
                    "{source_name}::{test}: malformed or duplicate allocation supplement identity"
                ));
            }
        }
        for marker in evidence {
            let Some(parsed) = parse_marker(
                &marker,
                EVIDENCE_PREFIX,
                &["invoke", "drop"],
                source_name,
                &test,
                errors,
            ) else {
                continue;
            };
            let ParsedAllocationMarkerV1 {
                identity: owner_id,
                kind: binding,
                platform,
            } = parsed;
            let Some(owner) = owners.get(&owner_id) else {
                errors.push(format!(
                    "{source_name}::{test}: allocation evidence references unknown owner {owner_id}"
                ));
                continue;
            };
            if platform != owner.platform {
                errors.push(format!(
                    "{source_name}::{test}: allocation platform differs from owner {owner_id}"
                ));
            }
            if !covered.insert(owner_id.clone()) {
                errors.push(format!(
                    "duplicate allocation evidence for owner {owner_id}"
                ));
            }
            if !bindings.binds(&measurement, function, &owner_id, &binding) {
                errors.push(format!("{source_name}::{test}: evidence does not bind exact measured {binding} owner {} to its executed zero-count assertion", owner.owner));
            }
            records.push(evidence_row(
                function,
                &test,
                owner,
                ParsedAllocationMarkerV1 {
                    identity: owner_id,
                    kind: binding,
                    platform,
                },
            ));
        }
    }
    for function in &input.functions {
        if function
            .attributes
            .iter()
            .any(|attr| attr.path().is_ident("test"))
        {
            continue;
        }
        if !doc_markers(&function.attributes, EVIDENCE_PREFIX).is_empty()
            || !doc_markers(&function.attributes, SUPPLEMENT_PREFIX).is_empty()
        {
            errors.push(format!(
                "{}::{}: allocation evidence classification must belong to an actual Rust test",
                function.path, function.name
            ));
        }
        let identity = qualified_function_name(function);
        if bindings.directly_measures(function) && !measured_helpers.contains(&identity) {
            errors.push(format!(
                "{}::{}: allocation measurement helper has no exactly bound executing Rust test",
                function.path, function.name
            ));
        }
    }
    records
}

fn collect_owner_markers(
    source: &str,
    items: &[syn::Item],
    result: &mut BTreeMap<SurfaceKey, Vec<String>>,
) {
    let mut pending = vec![(source.to_owned(), items)];
    while let Some((module, items)) = pending.pop() {
        for item in items {
            match item {
                syn::Item::Fn(function) => {
                    result.insert(
                        SurfaceKey {
                            source: module.clone(),
                            owner: None,
                            callable: function.sig.ident.to_string(),
                            normalized_item: function.to_token_stream().to_string(),
                        },
                        doc_markers(&function.attrs, OWNER_PREFIX),
                    );
                }
                syn::Item::Impl(implementation) => {
                    let owner = type_name(&implementation.self_ty);
                    for member in &implementation.items {
                        let syn::ImplItem::Fn(method) = member else {
                            continue;
                        };
                        result.insert(
                            SurfaceKey {
                                source: module.clone(),
                                owner: owner.clone(),
                                callable: method.sig.ident.to_string(),
                                normalized_item: method.to_token_stream().to_string(),
                            },
                            doc_markers(&method.attrs, OWNER_PREFIX),
                        );
                    }
                }
                syn::Item::Mod(nested) => {
                    if let Some((_, items)) = &nested.content {
                        pending.push((format!("{module}::{}", nested.ident), items));
                    }
                }
                _ => {}
            }
        }
    }
}

fn doc_markers(attrs: &[syn::Attribute], prefix: &str) -> Vec<String> {
    attrs
        .iter()
        .filter_map(|attribute| match &attribute.meta {
            syn::Meta::NameValue(value) if value.path.is_ident("doc") => match &value.value {
                syn::Expr::Lit(expression) => match &expression.lit {
                    syn::Lit::Str(text) if text.value().starts_with(prefix) => Some(text.value()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn parse_marker(
    marker: &str,
    prefix: &str,
    kinds: &[&str],
    source: &str,
    item: &str,
    errors: &mut Vec<String>,
) -> Option<ParsedAllocationMarkerV1> {
    let fields = marker.strip_prefix(prefix)?.split('|').collect::<Vec<_>>();
    if !(2..=3).contains(&fields.len())
        || fields.iter().any(|field| field.is_empty())
        || !kinds.contains(&fields[1])
    {
        errors.push(format!(
            "{source}::{item}: malformed structural allocation marker"
        ));
        return None;
    }
    let platform = fields.get(2).copied().unwrap_or("all");
    if !matches!(platform, "all" | "linux" | "macos" | "windows" | "freebsd") {
        errors.push(format!(
            "{source}::{item}: unsupported allocation platform {platform}"
        ));
        return None;
    }
    Some(ParsedAllocationMarkerV1 {
        identity: fields[0].to_owned(),
        kind: fields[1].to_owned(),
        platform: platform.to_owned(),
    })
}

fn stable_ast_hash(normalized: &str) -> String {
    let digest = Sha256::digest(normalized.as_bytes());
    let hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{hex}")
}

#[cfg(test)]
mod tests {
    use super::collect_owner_markers;
    use std::collections::BTreeMap;

    #[test]
    fn renamed_deep_marker_identity_is_module_exact() {
        let syntax = syn::parse_file(
            "mod one { fn probe() {} } mod two { #[doc = \"pkthere-allocation-owner|renamed-v51|hot\"] fn probe() {} }",
        )
        .expect("fixture parses");
        let mut markers = BTreeMap::new();
        collect_owner_markers("fixture.rs", &syntax.items, &mut markers);
        assert_eq!(markers.values().filter(|rows| !rows.is_empty()).count(), 1);
        assert!(markers.keys().any(|key| key.source == "fixture.rs::two"));
    }
}

#[cfg(test)]
#[path = "allocation_evidence_tests.rs"]
mod evidence_tests;

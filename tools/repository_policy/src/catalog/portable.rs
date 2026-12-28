use super::EvidenceRow;
use crate::inventory::{CargoSourceDomain, CargoTargetIdentity, RustSemanticIndex, RustSource};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const SOURCE_ONLY_TARGET_FEATURE: &str = "repository-policy-tests";

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(super) struct PortableBuildRow {
    pub(super) package: String,
    pub(super) target_flag: String,
    pub(super) target_name: Option<String>,
    pub(super) cargo_mode: String,
    pub(super) features: Vec<String>,
    pub(super) artifact_name: String,
    pub(super) staged_executable: String,
}

pub(super) fn portable_build_rows(
    index: &RustSemanticIndex,
    evidence: &[EvidenceRow],
    errors: &mut Vec<String>,
) -> Vec<PortableBuildRow> {
    let targets = index
        .sources()
        .iter()
        .flat_map(RustSource::owners)
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut rows = evidence
        .iter()
        .map(|row| PortableBuildRow {
            package: row.package.clone(),
            target_flag: row.target_flag.clone(),
            target_name: row.target_name.clone(),
            cargo_mode: "test".to_owned(),
            features: (row.ci_phase == "stress")
                .then(|| "authority-audit".to_owned())
                .into_iter()
                .collect(),
            artifact_name: row
                .target_name
                .clone()
                .unwrap_or_else(|| row.package.replace('-', "_")),
            staged_executable: row.staged_executable.clone(),
        })
        .collect::<BTreeSet<_>>();
    for target in &targets {
        if target.kinds.contains("bin")
            && matches!(
                target.source_domain,
                CargoSourceDomain::Runtime | CargoSourceDomain::TestSupport
            )
        {
            rows.insert(PortableBuildRow {
                package: target.package.clone(),
                target_flag: "--bin".to_owned(),
                target_name: Some(target.name.clone()),
                cargo_mode: "build".to_owned(),
                features: Vec::new(),
                artifact_name: target.name.clone(),
                staged_executable: target.name.clone(),
            });
        }
    }
    for row in evidence.iter().filter(|row| {
        row.family == "authority" && row.target_flag == "--bin" && row.target_name.is_some()
    }) {
        let target = row.target_name.as_deref().expect("filtered target name");
        rows.insert(PortableBuildRow {
            package: row.package.clone(),
            target_flag: "--bin".to_owned(),
            target_name: Some(target.to_owned()),
            cargo_mode: "build".to_owned(),
            features: vec!["authority-audit".to_owned()],
            artifact_name: target.to_owned(),
            staged_executable: format!("{target}-authority-audit"),
        });
    }
    rows.retain(|row| {
        target_for_row(&targets, row).is_none_or(|target| {
            !target
                .required_features
                .contains(SOURCE_ONLY_TARGET_FEATURE)
        })
    });
    let rows = rows
        .into_iter()
        .map(|mut row| {
            if let Some(target) = target_for_row(&targets, &row) {
                row.features
                    .extend(target.required_features.iter().cloned());
                row.features.sort();
                row.features.dedup();
            }
            row
        })
        .collect::<Vec<_>>();
    let mut destinations = BTreeSet::new();
    for row in &rows {
        if !destinations.insert(&row.staged_executable) {
            errors.push(format!(
                "{}: portable staged executable has multiple build owners",
                row.staged_executable
            ));
        }
        let matching = target_for_row(&targets, row).is_some();
        if !matching {
            errors.push(format!(
                "{}: portable build target does not exist in locked Cargo inventory",
                row.staged_executable
            ));
        }
    }
    rows
}

fn target_for_row<'a>(
    targets: &'a BTreeSet<CargoTargetIdentity>,
    row: &PortableBuildRow,
) -> Option<&'a CargoTargetIdentity> {
    targets.iter().find(|target| {
        target.package == row.package
            && match row.target_flag.as_str() {
                "--lib" => target.kinds.contains("lib"),
                "--bin" => {
                    target.kinds.contains("bin")
                        && row.target_name.as_deref() == Some(target.name.as_str())
                }
                "--test" => {
                    target.kinds.contains("test")
                        && row.target_name.as_deref() == Some(target.name.as_str())
                }
                _ => false,
            }
    })
}

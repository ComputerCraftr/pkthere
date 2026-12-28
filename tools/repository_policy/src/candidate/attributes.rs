//! Git's attribute/configuration protocols are lexical adapters, not source
//! inventories. Candidate attributes remain forbidden even with drivers disabled.
use super::{GitCaptureContext, RawTreeEntry, path_from_git_bytes, violation};
use crate::InventoryViolation;
use std::collections::BTreeSet;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;

pub(super) fn validate_candidate_attributes(
    context: &GitCaptureContext,
    index_path: &Path,
    entries: &[RawTreeEntry],
    violations: &mut Vec<InventoryViolation>,
) {
    let governed = entries
        .iter()
        .filter(|entry| entry.mode != 0o160000)
        .collect::<Vec<_>>();
    if governed.is_empty() {
        return;
    }
    let mut child = context
        .command()
        .env("GIT_INDEX_FILE", super::git_path(index_path))
        .args([
            "check-attr",
            "--cached",
            "-z",
            "filter",
            "working-tree-encoding",
            "export-ignore",
            "export-subst",
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn Git candidate attribute check");
    let mut input = child.stdin.take().expect("Git attribute stdin");
    // Drain responses while sending paths. At whole-tree scale, writing all
    // stdin first can deadlock against Git's full stdout pipe.
    let output = thread::scope(|scope| {
        let paths = &governed;
        let writer = scope.spawn(move || -> std::io::Result<()> {
            for entry in paths {
                write_git_path(&mut input, &entry.relative);
                input.write_all(&[0])?;
            }
            Ok(())
        });
        let output = child.wait_with_output();
        writer
            .join()
            .map_err(|_| std::io::Error::other("Git attribute input writer failed"))??;
        output
    });
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            violations.push(violation(
                Path::new("<git-candidate>"),
                format!("Git attribute exchange failed: {error}"),
            ));
            return;
        }
    };
    if !output.status.success() {
        violations.push(violation(
            Path::new("<git-candidate>"),
            "git check-attr failed for candidate sources",
        ));
        return;
    }
    validate_attribute_response(&output.stdout, &governed, violations);
}

fn validate_attribute_response(
    response: &[u8],
    governed: &[&RawTreeEntry],
    violations: &mut Vec<InventoryViolation>,
) {
    if let Some(bytes) = response.strip_suffix(&[0]) {
        validate_terminated_attribute_response(bytes, governed, violations);
    } else {
        violations.push(violation(
            Path::new("<git-candidate>"),
            "unterminated Git attribute response",
        ));
    }
}

fn validate_terminated_attribute_response(
    bytes: &[u8],
    governed: &[&RawTreeEntry],
    violations: &mut Vec<InventoryViolation>,
) {
    let fields = bytes.split(|byte| *byte == 0).collect::<Vec<_>>();
    let (records, remainder) = fields.as_chunks::<3>();
    if !remainder.is_empty() || records.len() != governed.len() * 4 {
        violations.push(violation(
            Path::new("<git-candidate>"),
            "Git attribute response cardinality differs",
        ));
        return;
    }
    let mut expected = BTreeSet::new();
    for entry in governed {
        let mut path = Vec::new();
        write_git_path(&mut path, &entry.relative);
        // These are Git's requested lexical protocol fields, not source scope.
        for attribute in [
            "filter",
            "working-tree-encoding",
            "export-ignore",
            "export-subst",
        ] {
            expected.insert((path.clone(), attribute.as_bytes().to_vec()));
        }
    }
    for record in records {
        if !expected.remove(&(record[0].to_vec(), record[1].to_vec())) {
            violations.push(violation(
                Path::new("<git-candidate>"),
                "Git attribute response has an unrequested or duplicate path/attribute identity",
            ));
            continue;
        }
        let value = record[2];
        if !matches!(value, b"unspecified" | b"unset") {
            let relative = path_from_git_bytes(record[0])
                .unwrap_or_else(|_| PathBuf::from("<non-utf8-source>"));
            let attribute = String::from_utf8_lossy(record[1]);
            let value = String::from_utf8_lossy(value);
            violations.push(violation(
                &relative,
                format!("governed source uses prohibited Git attribute {attribute}={value}"),
            ));
        }
    }
    if !expected.is_empty() {
        violations.push(violation(
            Path::new("<git-candidate>"),
            "Git attribute response omits requested path/attribute identities",
        ));
    }
}

fn write_git_path(output: &mut impl Write, path: &Path) {
    #[cfg(unix)]
    let bytes = path.as_os_str().as_bytes();
    #[cfg(not(unix))]
    let text = path.to_string_lossy();
    #[cfg(not(unix))]
    let bytes = text.as_bytes();
    output.write_all(bytes).expect("write Git path bytes");
}

#[cfg(test)]
mod tests {
    use super::validate_attribute_response;
    use crate::candidate::RawTreeEntry;
    use std::path::PathBuf;

    #[test]
    fn exact_attribute_identities_cannot_be_replaced_by_equal_counts() {
        let entry = RawTreeEntry {
            relative: PathBuf::from("deep/renamed/source.rs"),
            mode: 0o100644,
            oid: "opaque-blob".to_owned(),
        };
        let record = |path: &str, attribute: &str, value: &str| {
            format!("{path}\0{attribute}\0{value}\0").into_bytes()
        };
        let fields = [
            "filter",
            "working-tree-encoding",
            "export-ignore",
            "export-subst",
        ];
        let valid =
            fields.map(|attribute| record("deep/renamed/source.rs", attribute, "unspecified"));
        let mut violations = Vec::new();
        validate_attribute_response(&valid.concat(), &[&entry], &mut violations);
        assert!(violations.is_empty());
        for replacement in [
            record("other.rs", "filter", "unspecified"),
            record("deep/renamed/source.rs", "export-subst", "unspecified"),
            record("deep/renamed/source.rs", "unrequested", "unspecified"),
            record("deep/renamed/source.rs", "filter", "external-driver"),
        ] {
            let mut forged = valid.clone();
            forged[0] = replacement;
            let mut violations = Vec::new();
            validate_attribute_response(&forged.concat(), &[&entry], &mut violations);
            assert!(!violations.is_empty());
        }
        let mut reordered = valid;
        reordered.reverse();
        let mut violations = Vec::new();
        validate_attribute_response(&reordered.concat(), &[&entry], &mut violations);
        assert!(violations.is_empty(), "order alone is not source authority");
    }
}

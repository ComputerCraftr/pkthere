use super::{CandidateSourceKind, LFS_POINTER_PREFIX};
use std::path::{Component, Path};

pub(super) fn normalized_path_violation(path: &Path) -> Option<&'static str> {
    (path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_))))
    .then_some("candidate path must be relative and normalized")
}

pub(super) fn source_kind_from_extension(path: &Path) -> Option<CandidateSourceKind> {
    let file_name = match path.file_name() {
        Some(name) => name.to_str(),
        None => None,
    };
    if matches!(file_name, Some("Dockerfile" | "Containerfile")) {
        return Some(CandidateSourceKind::Dockerfile);
    }
    let extension = match path.extension() {
        Some(value) => value.to_str(),
        None => None,
    };
    match extension {
        Some("rs") => Some(CandidateSourceKind::Rust),
        Some("py") => Some(CandidateSourceKind::Python),
        Some("pyi") => Some(CandidateSourceKind::PythonStub),
        Some("sh" | "bash" | "dash" | "ksh" | "zsh") => Some(CandidateSourceKind::Shell),
        _ => None,
    }
}

pub(super) fn shebang_kind(bytes: &[u8]) -> Option<CandidateSourceKind> {
    let line = std::str::from_utf8(bytes.split(|byte| *byte == b'\n').next()?)
        .ok()?
        .strip_prefix("#!")?
        .trim();
    let mut words = line.split_ascii_whitespace();
    let executable = Path::new(words.next()?).file_name()?.to_str()?;
    let interpreter = if executable == "env" {
        let next = words.next()?;
        Path::new(if next == "-S" { words.next()? } else { next })
            .file_name()?
            .to_str()?
    } else {
        executable
    };
    match interpreter {
        "python" | "python3" => Some(CandidateSourceKind::Python),
        "sh" | "bash" | "dash" | "ksh" | "zsh" => Some(CandidateSourceKind::Shell),
        _ => None,
    }
}

pub(super) fn classify_regular_source(
    path: &Path,
    bytes: &[u8],
) -> Result<Option<CandidateSourceKind>, &'static str> {
    let kind = source_kind_from_extension(path).or_else(|| shebang_kind(bytes));
    if kind.is_some() && path.to_str().is_none() {
        return Err("governed source path is not UTF-8");
    }
    Ok(kind)
}

pub(super) fn validate_source_bytes(
    path: &Path,
    bytes: &[u8],
    violations: &mut Vec<crate::InventoryViolation>,
) {
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        violations.push(violation(path, "UTF-8 BOM is prohibited"));
    }
    if bytes.starts_with(LFS_POINTER_PREFIX) {
        violations.push(violation(
            path,
            "Git LFS pointers are prohibited for source",
        ));
    }
}

pub(super) fn violation(path: &Path, detail: impl Into<String>) -> crate::InventoryViolation {
    crate::InventoryViolation {
        path: path.to_path_buf(),
        detail: detail.into(),
    }
}

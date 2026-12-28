use crate::candidate::discover_persistent_git_candidate;
use crate::{
    CanonicalRustInventory, GitCandidateTree, InventoryViolation, PythonSemanticIndex,
    RustSemanticIndex, discover_git_candidate,
};
use std::path::{Path, PathBuf};

pub struct RepositorySemanticIndex {
    root: PathBuf,
    candidate: GitCandidateTree,
    rust: RustSemanticIndex,
    python: PythonSemanticIndex,
}

impl RepositorySemanticIndex {
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn candidate(&self) -> &GitCandidateTree {
        &self.candidate
    }

    #[must_use]
    pub fn rust(&self) -> &RustSemanticIndex {
        &self.rust
    }

    #[must_use]
    pub fn python(&self) -> &PythonSemanticIndex {
        &self.python
    }
}

pub fn load_repository(root: &Path) -> Result<RepositorySemanticIndex, Vec<InventoryViolation>> {
    load_repository_with_lifetime(root, false)
}

pub fn load_persistent_repository(
    root: &Path,
) -> Result<RepositorySemanticIndex, Vec<InventoryViolation>> {
    load_repository_with_lifetime(root, true)
}

fn load_repository_with_lifetime(
    root: &Path,
    persistent: bool,
) -> Result<RepositorySemanticIndex, Vec<InventoryViolation>> {
    let root = root.canonicalize().map_err(|error| {
        vec![InventoryViolation {
            path: root.to_path_buf(),
            detail: format!("cannot canonicalize repository root: {error}"),
        }]
    })?;
    let candidate = if persistent {
        discover_persistent_git_candidate(&root)?
    } else {
        discover_git_candidate(&root)?
    };
    let analysis_root = candidate.analysis_root().to_path_buf();
    let rust = RustSemanticIndex::from_inventory(CanonicalRustInventory::from_candidate(
        &analysis_root,
        &candidate,
    )?);
    let python = PythonSemanticIndex::from_candidate(&candidate).map_err(|violations| {
        violations
            .into_iter()
            .map(|detail| InventoryViolation {
                path: analysis_root.clone(),
                detail,
            })
            .collect::<Vec<_>>()
    })?;
    Ok(RepositorySemanticIndex {
        root: analysis_root,
        candidate,
        rust,
        python,
    })
}

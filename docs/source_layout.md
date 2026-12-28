# Source layout policy

- Repository scope comes from the captured Git candidate tree, not a checked-in
  source list or live filesystem hash inventory. Nonignored worktree additions,
  modifications, deletions and modes are included; worktree content wins over
  partial staging.
- Governed sources include Rust, Python, shell, and extensionless scripts whose
  shebang selects a supported interpreter.
- Generated outputs, local evidence, and ignored artifacts are not release
  source.

The same mechanical limits apply to production, crates, tests, support code,
repository tooling, CI Python, and Docker harnesses:

- at most 1,000 physical lines per source file;
- at most 300 physical lines per function and 24 fields per Rust struct;
- at most two source-module directories below an owned source root;
- at most 24 direct source files and 12 source-bearing child directories;
- non-facade files require at least 40 non-comment lines.

Entrypoints and facades are recognized from Cargo/Python structure rather than
path allowlists. A domain that cannot fit these limits must become a cohesive
sibling domain or workspace tool/crate instead of another nested directory.

Rust modules use ordinary module resolution and remain inside their Cargo-owned
source root. Analysis runs only on an isolated archive of that tree. The canonical
inventory must equal its Rust blobs, and the Python AST/import inventory must
equal its Python blobs. Orphaned,
unreachable, duplicated, or independently scanned source fails policy.

Imports are module-level and exact. Rust bodies use imported names instead of
long project-qualified paths; Python uses sorted absolute project imports.
Wildcards, local imports, and source-path inventories are prohibited.

## Move procedure

Before moving source, record all occurrences of:

- `module_path!`, `file!`, `include_str!`, and `include_bytes!`;
- restricted visibility paths, `$crate`, and `type_name`;
- intra-doc links, snapshots, golden files, and data paths;
- Cargo target paths and exact test filters;
- Python imports and shell source paths;
- CI or script references to exact filenames.

For each occurrence, record the old path, semantic dependency, destination,
required edit, and validation. Keep candidate-specific results in ignored
artifacts; only this reusable procedure belongs in the repository.

After each cohesive move, run formatting, workspace checks, Clippy, focused
tests, and the repository policy test. After a completed migration, run the
full platform suite because module movement can alter target discovery and
conditional compilation even when the local build succeeds.

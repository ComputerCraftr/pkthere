# Testing procedures

## Select a check

Run from the repository root with the pinned submodule initialized.
For documentation changes, check relative links, headings and command names.
For a code change, start with the affected test target and confirm that the
requested tests actually executed. Examples include `cargo test --locked --test cli`
and `cargo test --locked --test worker_modes`.

## Workspace checks

```text
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --test policy -- --nocapture
cargo test --locked --workspace --lib --bins --tests
cargo test --locked --workspace --doc
```

## Platform checks

Use the [hosted workflow](../.github/workflows/rust.yml) to identify the
appropriate runner and [test manifest](../ci/pkthere_ci/test_manifest.py).
Inspect `python3 -B -m ci.pkthere_ci --help` for the available entry points.
Privileged socket checks require an isolated test executable. Use the runner
to manage the copy and its cleanup. Keep the ordinary application unprivileged.
An unavailable capability or cancelled job cannot demonstrate a passing test.

See [builds and profiling](builds.md) for the portable artifact procedures.

## Local evidence

Machine-specific audits, command logs, capability measurements, hashes,
profiles, and release-closure overlays are local evidence. Write them below an
ignored artifact directory such as `.artifacts/`, `docker-artifacts/`,
`cross-artifacts/`, or `macos-profile-artifacts/`. Do not add those records to
source control: they can contain host paths, toolchain details, privilege
configuration, and other system-specific information.

Only reusable procedures and source-enforced invariants belong in the
repository. Before committing, verify that tracked files contain no generated
evidence:

```text
git status --short
git ls-files .artifacts docker-artifacts cross-artifacts macos-profile-artifacts
```

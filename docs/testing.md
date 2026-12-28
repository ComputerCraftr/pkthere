# Testing procedures

- Quality owns formatting, lints, types, repository policy, and pytest.
- Platform CI records socket reality before ordinary native tests.
- Authority CI owns exact native and Loom authority evidence.
- Stress, allocation, Miri, and portable-runtime evidence each have one owner.
- Every selected test must be listed and successfully executed exactly once in
  its `(platform, profile)` domain.
- Miri runs all discovered boundary selectors for a Cargo target in one exact
  invocation, reusing its sysroot and compilation cache. Missing completions
  still fail; target batching does not reuse behavioral results across trees.

Start with the [checkout and build steps](../README.md#prerequisites-and-install).
Run relevant checks from the repository root. Use a Python environment with
the quality tools pinned in `pyproject.toml`. Pass `-B` so Python leaves the
verified dependency checkout unchanged.

To provision the quality tools, run
`python3 -B -m ci.pkthere_ci bootstrap-quality-tools --log quality-bootstrap.log`.

```text
cargo fmt --all -- --check
cargo check --locked --workspace --all-targets
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --features repository-policy-tests --test policy -- --nocapture
cargo test --locked --workspace --lib --bins --tests
python3 -B -I -m pytest
python3 -B -m ci.pkthere_ci allocation-audit --log allocation-audit.log
python3 -B -m ci.pkthere_ci authority-audit-deep --log authority-audit-deep.log
```

Compiling policy tests with Clippy does not execute them. The policy command
above is a separate required check: `unused_must_use` rejects discarded results,
but does not prove finality for owners stored in bindings or containers.

Deep Loom evidence fails closed on duration limits, `max_permutations`, and
`preemption_bound`. A P0/P1 bounded selector must use the `-bounded` identity,
carry the `bounded-model` classification, and have a separately registered,
uncapped `-deep` production-core counterpart.

## Actual-core Loom provenance

- A constructor call or matching invariant label is not a concurrency proof.
  Each positive owner declares its exact transition obligation; the proven
  execution graph must reach that transition in the applicable Cargo/cfg domain.
- Transition facts bind an indexed production core, declared field and executed
  operation. A paired exact-failure control must reach its reviewed weakening
  on that same core and field. Duplicate, orphaned, dormant, foreign-target and
  incompatible-cfg facts fail closed.
- Source transition annotations are proposals, not approvals. The single
  `ci/policy/reviewed_facts.json` registry retains unsafe and transition facts;
  discovery must reconcile both families exactly. Signature, body, binding,
  owner or primitive changes invalidate the corresponding transition review.
- A method spelling is not proof of atomic semantics. Unresolved primitive
  aliases, generic/trait dispatch and downstream operations stay open even if
  an approval is supplied. Reviewed semantics and exact receipts are required.
- Unexpanded macros and unresolved calls cannot donate execution credit. Keep
  the operation itself explicit before an assertion when its expansion is not
  indexed; do not weaken the assertion or borrow another model's evidence.

## Synchronized startup and timing

- Bootstrap negotiation is control-only; two-second calibration precedes any
  assigned user-service slot. The capability-selected semantic test checks that
  user data cannot escape before that interval.
- Calibration selects bounded starting preferences, not a WCET or certification
  claim; raw probe overruns remain observable and every active slot still counts.
- Activation fixes the future absolute timeline. Active schedules cannot
  recalibrate or adopt UTC rebases to discard misses.
- `missed_before_service` counts every skipped owner assignment, not one per
  late poll. `sync-missed-range` records first slot, count, stride and maximum
  lateness from the deadline; it does not claim an observed wakeup cause.
- `backend_submission_misses` records expiry after preparation authorization;
  it is not a preparation failure and never increases preparation lead. Old
  evidence lacking this counter, zero owners and zero-rate requests fail closed.
- Passing semantic forwarding is not timing certification. The complete
  candidate-bound gate must still prove zero misses from the first active slot.

Diagnostic pending queues are fixed-size bootstrap allocations, not large
by-value worker handoffs. Their full capacity remains charged to the runtime
workspace; TLS installation, return and saturated publication must allocate zero.

## Statistics under consumer starvation

- A full bounded latency ring does not block forwarding or overwrite retained
  observations. `stats_latency_reservation_drops` counts failed reservations;
  packet totals remain available and resumed observations retain receive order.
- `stats_accounting_overflowed` and `stats_final_flush_incomplete` remain set
  after such loss, including after a successful final producer drain. Collection
  success is not proof that every latency observation was retained.
- Corrupted ownership or exhausted generation identities are fatal, not ordinary
  capacity loss. Normal release evidence still requires complete statistics;
  intentionally stalled-consumer tests assert the incomplete result explicitly.
- Consumer batch boundaries must not change the ordered EWMA recurrence.

Use the CI and Alpine entry points for platform and privileged profiles. Their
selection catalog is generated from source and reconciled with Cargo discovery;
Python does not own a parallel test-name or source-path list.

The Alpine runner verifies every catalog-derived executable and staged harness
source before executing. Whole worker-mode, ICMP-integration, and socket-reality
suites require their unique nonempty listed set to equal the successful
executed set; filtered, partial, duplicate, or zero-test output fails.

Before any profile starts, the host orchestrator requires immutable image,
candidate/runtime Git tree and executable/archive identities to match canonical
`.artifacts/alpine`. An older or alternate stage is invalid evidence. Git owns
source membership and bytes; per-source SHA maps are not another authority.

## Commit and CI order

- `cargo run --locked -p pkthere-repository-policy -- candidate capture .`
  reports a development tree without staging or certification.
- `candidate relocation-diff --before-tree <OID> --after-tree <OID> .`
  compares exact archived Rust syntax and binding context. Its differences are
  review diagnostics, not behavioral proof or a source/hash inventory.
- First fix reproducible local failures and run quality/native checks, focused
  allocation/Loom/Miri regressions and the relevant immutable Colima profiles.
  Reuse compatible compilation caches; never substitute results from older source.
- Commit after local verification. GitHub CI runs the committed source on all
  configured release platforms, including Windows and FreeBSD. Review failures
  before release; future CI results are not required to stage local changes.
- Private Git commands use frozen configuration and attribute inputs without
  external filters or hooks. A driver installed during capture cannot execute;
  active filter attributes still fail policy. Repository-selection environment
  overrides are rejected, and configuration values never enter process argv.
- Archive reconstruction retains already-tracked files even if new ignore rules
  match them; ignored untracked files remain outside the candidate.
- The ephemeral source-derived `candidate-plan.json` lives under ignored
  `.artifacts/release-audit/<object-format>-<tree>/`. Historical finding ledgers
  and handwritten release receipts are not inputs to current builds or tests.
- Exact selector counts, expected weakened failures, socket capability outcomes
  and candidate/runtime/image identity checks remain enforced by their runners.
- Only on explicit request, run `candidate prepare-commit --tree <OID> .` through
  the same tooling entrypoint. It stages all nonignored changes and verifies
  equality, preserving the original index on failure. It performs no testing,
  certification, commit, ref update or push; run it only after reviewing local checks.
- After the user commits, `candidate attest-commit --tree <OID> .` must prove
  `HEAD^{tree}` equality. It reports Git identity, not release approval. A
  hook-produced different tree fails identity checking and needs fresh validation.

## Local evidence

Machine-specific audits, command logs, capability measurements, hashes,
profiles, and release-closure overlays are local evidence. Write them below an
ignored `.artifacts/` directory. Existing alternate artifact directories remain
historical and must not substitute for canonical staging. Do not add records to
source control: they can contain host paths, toolchain details, privilege
configuration, and other system-specific information.

Only reusable procedures and source-enforced invariants belong in the
repository. Before committing, verify that tracked files contain no generated
evidence:

```text
git status --short
git ls-files .artifacts docker-artifacts cross-artifacts macos-profile-artifacts
```

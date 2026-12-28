use super::{PythonCallableIdentity, PythonPlannedOperationV1, Resolver};
use crate::{PythonSemanticIndex, discover_git_candidate};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

static FIXTURE_SEQUENCE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn fixture_index(name: &str, files: &[(&str, &str)]) -> PythonSemanticIndex {
    let root = std::env::temp_dir().join(format!(
        "pkthere-python-call-{name}-{}-{}",
        std::process::id(),
        FIXTURE_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).expect("create fixture");
    assert!(
        Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&root)
            .status()
            .expect("git init")
            .success()
    );
    for (path, source) in files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap_or(Path::new("."))).expect("create parent");
        std::fs::write(path, source).expect("write fixture");
    }
    let candidate = discover_git_candidate(&root).expect("discover fixture");
    let index = PythonSemanticIndex::from_candidate(&candidate).expect("parse fixture");
    std::fs::remove_dir_all(root).expect("remove completed fixture");
    index
}

#[test]
fn operation_tuple_resolves_renamed_deep_inherited_and_lambda_calls() {
    let index = fixture_index(
        "tuple",
        &[
            ("pkg/__init__.py", ""),
            ("pkg/deep/__init__.py", ""),
            (
                "pkg/deep/base.py",
                "class RenamedBase:\n    def inherited_leaf(self):\n        pass\n",
            ),
            (
                "pkg/deep/runner.py",
                "from pkg.deep.base import RenamedBase as ImportedBase\n\nclass RenamedRunner(ImportedBase):\n    def allocation_leaf(self):\n        pass\n    def miri_leaf(self):\n        pass\n    def local_entry(self):\n        operations = ((\"decoy-label\", self.allocation_leaf), (\"other\", lambda: self.miri_leaf()), (\"base\", self.inherited_leaf))\n        for _, operation in operations:\n            operation()\n",
            ),
        ],
    );
    let entry = PythonCallableIdentity::new("pkg.deep.runner", ["RenamedRunner", "local_entry"]);
    let graph = index
        .planned_callable_closure(&entry)
        .expect("resolve exact graph");
    let names = graph
        .reachable()
        .iter()
        .map(|identity| identity.scope().join("."))
        .collect::<Vec<_>>();
    assert_eq!(
        names,
        vec![
            "RenamedBase.inherited_leaf",
            "RenamedRunner.allocation_leaf",
            "RenamedRunner.local_entry",
            "RenamedRunner.miri_leaf"
        ]
    );
}

#[test]
fn decoys_shadows_and_dead_or_conditional_calls_gain_no_credit() {
    let index = fixture_index(
        "negative",
        &[
            ("pkg/__init__.py", ""),
            (
                "pkg/runner.py",
                "class Runner:\n    def owned(self):\n        pass\n    def entry(self, condition, foreign):\n        alias = self.owned\n        if False:\n            alias()\n        alias = foreign.owned\n        if condition:\n            self.owned()\n        return\n        self.owned()\n",
            ),
        ],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let graph = index
        .planned_callable_closure(&entry)
        .expect("resolve fail-closed graph");
    assert_eq!(
        graph.reachable(),
        &std::collections::BTreeSet::from([entry])
    );
}

#[test]
fn exact_reexport_and_mro_win_over_same_name_sibling_decoy() {
    let index = fixture_index(
        "reexport",
        &[
            ("pkg/__init__.py", ""),
            (
                "pkg/base.py",
                "class Base:\n    def leaf(self):\n        pass\n",
            ),
            ("pkg/facade.py", "from pkg.base import Base as Exported\n"),
            (
                "pkg/decoy.py",
                "class Base:\n    def leaf(self):\n        pass\n",
            ),
            (
                "pkg/runner.py",
                "from pkg.facade import Exported\nclass Runner(Exported):\n    def entry(self):\n        self.leaf()\n",
            ),
        ],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let graph = index
        .planned_callable_closure(&entry)
        .expect("resolve reexport");
    assert!(
        graph
            .reachable()
            .contains(&PythonCallableIdentity::new("pkg.base", ["Base", "leaf"]))
    );
    assert!(
        !graph
            .reachable()
            .contains(&PythonCallableIdentity::new("pkg.decoy", ["Base", "leaf"]))
    );
}

#[test]
fn unresolved_and_inconsistent_inheritance_fail_closed() {
    let index = fixture_index(
        "bad-mro",
        &[
            ("pkg/__init__.py", ""),
            (
                "pkg/runner.py",
                "class Runner(MissingBase):\n    def entry(self):\n        self.missing()\n",
            ),
        ],
    );
    let resolver = Resolver::from_index(&index);
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let errors = resolver
        .closure(&entry)
        .expect_err("unknown base cannot resolve");
    assert!(errors.iter().any(|error| error.contains("unresolved base")));
}

#[test]
fn package_facade_relative_reexport_uses_shared_import_resolution() {
    let index = fixture_index(
        "package-facade",
        &[
            (
                "pkg/__init__.py",
                "from .deep.base import Base as ExportedBase\n",
            ),
            ("pkg/deep/__init__.py", ""),
            (
                "pkg/deep/base.py",
                "class Base:\n    def leaf(self):\n        pass\n",
            ),
            (
                "pkg/runner.py",
                "from pkg import ExportedBase\nclass Runner(ExportedBase):\n    def entry(self):\n        self.leaf()\n",
            ),
        ],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let graph = index
        .planned_callable_closure(&entry)
        .expect("resolve package facade");
    assert!(graph.reachable().contains(&PythonCallableIdentity::new(
        "pkg.deep.base",
        ["Base", "leaf"]
    )));
}

#[test]
fn parameters_self_rebinding_and_branch_state_cannot_retain_stale_credit() {
    let index = fixture_index(
        "binding-soundness",
        &[(
            "pkg/runner.py",
            "def selected():\n    pass\nclass Runner:\n    def owned(self):\n        pass\n    def entry(self, selected, flag, foreign):\n        alias = self.owned\n        if flag:\n            alias = foreign.owned\n        alias()\n        self = foreign\n        self.owned()\n        selected()\n",
        )],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let graph = index
        .planned_callable_closure(&entry)
        .expect("unknown bindings stay external");
    assert_eq!(
        graph.reachable(),
        &std::collections::BTreeSet::from([entry])
    );
}

#[test]
fn loop_carried_shadow_and_nested_definition_do_not_reopen_old_aliases() {
    let index = fixture_index(
        "loop-shadow",
        &[(
            "pkg/runner.py",
            "class Runner:\n    def owned(self):\n        pass\n    def entry(self, foreign):\n        operation = self.owned\n        operations = (foreign.owned,)\n        for operation in operations:\n            pass\n        def operation():\n            return None\n        operation()\n",
        )],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let errors = index
        .planned_callable_closure(&entry)
        .expect_err("nested callable resolution remains fail closed");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("unsupported internal Python callable"))
    );
}

#[test]
fn duplicates_cycles_and_unresolved_internal_symbols_fail_closed() {
    let duplicate = fixture_index(
        "duplicate",
        &[(
            "pkg/runner.py",
            "def entry():\n    pass\ndef entry():\n    pass\n",
        )],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["entry"]);
    assert!(duplicate.planned_callable_closure(&entry).is_err());

    let cycle = fixture_index(
        "cycle",
        &[(
            "pkg/runner.py",
            "class Left(Right):\n    def entry(self):\n        self.missing()\nclass Right(Left):\n    pass\n",
        )],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Left", "entry"]);
    let errors = cycle
        .planned_callable_closure(&entry)
        .expect_err("cyclic MRO is rejected");
    assert!(errors.iter().any(|error| error.contains("cyclic")));

    let unresolved = fixture_index(
        "unresolved",
        &[
            ("pkg/__init__.py", ""),
            ("pkg/facade.py", ""),
            (
                "pkg/runner.py",
                "from pkg.facade import Missing\ndef entry():\n    Missing()\n",
            ),
        ],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["entry"]);
    let errors = unresolved
        .planned_callable_closure(&entry)
        .expect_err("unresolved internal import is rejected");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("unresolved internal Python symbol"))
    );
}

#[test]
fn async_and_decorated_callables_are_not_synchronous_execution_credit() {
    let index = fixture_index(
        "runtime-transform",
        &[(
            "pkg/runner.py",
            "async def async_leaf():\n    pass\n@staticmethod\ndef decorated_leaf():\n    pass\ndef entry():\n    async_leaf()\n    decorated_leaf()\n",
        )],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["entry"]);
    let errors = index
        .planned_callable_closure(&entry)
        .expect_err("runtime-transformed callables are rejected");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("runtime transformation"))
    );
}

#[test]
fn current_local_commit_entry_resolves_exact_allocation_and_miri_operations() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("repository root")
        .to_path_buf();
    let candidate = discover_git_candidate(&root).expect("capture current candidate");
    let index = PythonSemanticIndex::from_candidate(&candidate).expect("parse current Python");
    let entry =
        PythonCallableIdentity::new("ci.pkthere_ci.runner", ["TestRunner", "local_commit_ready"]);
    let calls = index
        .planned_direct_calls(&entry)
        .expect("resolve current local runner operations");
    for method in ["allocation_audit", "miri_boundaries"] {
        assert!(
            calls.contains(&PythonCallableIdentity::new(
                "ci.pkthere_ci.runner",
                ["TestRunner", method]
            )),
            "missing exact local operation {method}: {calls:?}"
        );
    }
}

#[test]
fn current_local_commit_entry_preserves_every_exact_operation_binding_once() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root");
    let candidate = discover_git_candidate(root).expect("discover current candidate");
    let index =
        PythonSemanticIndex::from_candidate(&candidate).expect("current Python semantic index");
    let entry =
        PythonCallableIdentity::new("ci.pkthere_ci.runner", ["TestRunner", "local_commit_ready"]);
    let cli_entry = PythonCallableIdentity::new("ci.pkthere_ci.__main__", ["main"]);
    assert_eq!(
        index
            .literal_dispatch_target(&cli_entry, "command", "local-commit-ready")
            .expect("canonical CLI dispatch"),
        entry
    );
    let operations = index
        .planned_operations(&entry)
        .expect("canonical local operations");
    assert_eq!(operations.len(), 12);
    assert_eq!(
        operations
            .iter()
            .map(PythonPlannedOperationV1::ordinal)
            .collect::<Vec<_>>(),
        (0..operations.len()).collect::<Vec<_>>()
    );
    let labels = operations
        .iter()
        .map(PythonPlannedOperationV1::operation_id)
        .collect::<BTreeSet<_>>();
    assert_eq!(labels.len(), operations.len());
    assert!(operations.iter().any(|operation| {
        operation.operation_id() == "miri"
            && operation.callable().scope().last().map(String::as_str) == Some("miri_boundaries")
    }));
}

#[test]
fn literal_cli_dispatch_resolves_renamed_dynamic_module_and_rejects_decoys() {
    let index = fixture_index(
        "literal-dispatch",
        &[
            ("renamed/__init__.py", ""),
            ("renamed/pkg/__init__.py", ""),
            (
                "renamed/pkg/configuration.py",
                "RENAMED_TARGETS = (\"local-ready-v1\", \"other\")\n",
            ),
            (
                "renamed/pkg/runner.py",
                "class RenamedRunner:\n    def local_entry(self):\n        pass\n",
            ),
            (
                "renamed/pkg/cli.py",
                "import argparse\nimport importlib as module_loader\nfrom renamed.pkg.configuration import RENAMED_TARGETS as AVAILABLE\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    parser.add_argument(\"command\", choices=sorted(AVAILABLE))\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    runner_type = module_loader.import_module(\"renamed.pkg.runner\").RenamedRunner\n    runner_alias = runner_type()\n    if args.command == \"local-ready-v1\":\n        runner_alias.local_entry()\n    elif args.command == \"other\":\n        runner_alias.local_entry()\n\ndef decoy(args, foreign):\n    if args.command == \"local-ready-v1-decoy\":\n        foreign.local_entry()\n",
            ),
        ],
    );
    let cli = PythonCallableIdentity::new("renamed.pkg.cli", ["main"]);
    assert_eq!(
        index
            .literal_dispatch_target(&cli, "command", "local-ready-v1")
            .expect("exact renamed dispatch"),
        PythonCallableIdentity::new("renamed.pkg.runner", ["RenamedRunner", "local_entry"])
    );
    assert!(
        index
            .literal_dispatch_target(&cli, "command", "local-ready-v1-decoy")
            .is_err(),
        "unresolved foreign dispatch cannot define the local execution root"
    );
}

#[test]
fn literal_cli_dispatch_rejects_rebound_imported_choice_data() {
    let index = fixture_index(
        "literal-dispatch-rebound-choice-data",
        &[
            (
                "pkg/configuration.py",
                "RENAMED_TARGETS = (\"ready\",)\nRENAMED_TARGETS = (\"other\",)\n",
            ),
            (
                "pkg/runner.py",
                "class Runner:\n    def entry(self):\n        pass\n",
            ),
            (
                "pkg/cli.py",
                "import argparse\nimport importlib\nfrom pkg.configuration import RENAMED_TARGETS as AVAILABLE\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    parser.add_argument(\"command\", choices=sorted(AVAILABLE))\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
            ),
        ],
    );
    assert!(
        index
            .literal_dispatch_target(
                &PythonCallableIdentity::new("pkg.cli", ["main"]),
                "command",
                "ready",
            )
            .is_err(),
        "rebound imported choice data cannot establish a CLI dispatch root"
    );
}

#[test]
fn literal_cli_dispatch_rejects_duplicate_and_shadowed_importlib_roots() {
    let duplicate = fixture_index(
        "literal-dispatch-duplicate",
        &[
            (
                "pkg/runner.py",
                "class Runner:\n    def entry(self):\n        pass\n",
            ),
            (
                "pkg/cli.py",
                "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n    if args.command == \"ready\":\n        owner.entry()\n",
            ),
        ],
    );
    let cli = PythonCallableIdentity::new("pkg.cli", ["main"]);
    assert!(
        duplicate
            .literal_dispatch_target(&cli, "command", "ready")
            .is_err()
    );

    let shadowed = fixture_index(
        "literal-dispatch-shadowed",
        &[
            (
                "pkg/runner.py",
                "class Runner:\n    def entry(self):\n        pass\n",
            ),
            (
                "pkg/cli.py",
                "import argparse\nimport importlib\nimportlib = object()\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
            ),
        ],
    );
    assert!(
        shadowed
            .literal_dispatch_target(&cli, "command", "ready")
            .is_err()
    );
}

#[test]
fn literal_cli_dispatch_rejects_unreachable_shadowed_and_conditionally_rebound_roots() {
    let cases = [
        (
            "early-return",
            "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    return\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "parameter-shadow",
            "import argparse\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main(importlib):\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "conditional-rebind",
            "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main(flag, foreign):\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if flag:\n        owner = foreign\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "later-local-shadow",
            "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main(foreign):\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    importlib = foreign\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "foreign-selector",
            "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main(foreign):\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if foreign.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "global-scope",
            "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    return parser.parse_args()\n\ndef main():\n    global importlib\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "parser-returns-none",
            "import importlib\n\ndef parse_cli():\n    pass\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "unrelated-factory-selector",
            "import importlib\n\ndef unrelated_factory():\n    return object()\n\ndef main():\n    foreign = unrelated_factory()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if foreign.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "parser-method-replaced",
            "import argparse\nimport importlib\n\ndef foreign():\n    pass\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    setattr(parser, \"parse_args\", foreign)\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "parser-leaked-to-mutator",
            "import argparse\nimport importlib\n\ndef mutate(parser):\n    pass\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    mutate(parser)\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "effectful-parser-constructor",
            "import argparse\nimport importlib\n\ndef foreign():\n    pass\n\ndef parse_cli():\n    parser = argparse.ArgumentParser(foreign())\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "argument-type-callback",
            "import argparse\nimport importlib\n\ndef foreign(value):\n    return value\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    parser.add_argument(\"command\", type=foreign)\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "argument-action-callback",
            "import argparse\nimport importlib\n\nclass ForeignAction:\n    pass\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    parser.add_argument(\"command\", action=ForeignAction)\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
        (
            "argument-keyword-expansion",
            "import argparse\nimport importlib\n\ndef parse_cli():\n    parser = argparse.ArgumentParser()\n    options = {\"required\": True}\n    parser.add_argument(\"command\", **options)\n    return parser.parse_args()\n\ndef main():\n    args = parse_cli()\n    kind = importlib.import_module(\"pkg.runner\").Runner\n    owner = kind()\n    if args.command == \"ready\":\n        owner.entry()\n",
        ),
    ];
    for (name, cli_source) in cases {
        let index = fixture_index(
            name,
            &[
                (
                    "pkg/runner.py",
                    "class Runner:\n    def entry(self):\n        pass\n",
                ),
                ("pkg/cli.py", cli_source),
            ],
        );
        let cli = PythonCallableIdentity::new("pkg.cli", ["main"]);
        assert!(
            index
                .literal_dispatch_target(&cli, "command", "ready")
                .is_err(),
            "{name} cannot establish a CLI dispatch root"
        );
    }
}

#[test]
fn duplicate_operation_tuple_calls_preserve_exact_cardinality() {
    let index = fixture_index(
        "duplicate-operation",
        &[(
            "pkg/runner.py",
            "class Runner:\n    def owned(self):\n        pass\n    def entry(self):\n        operations = (self.owned, self.owned)\n        for operation in operations:\n            operation()\n",
        )],
    );
    let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", "entry"]);
    let owned = PythonCallableIdentity::new("pkg.runner", ["Runner", "owned"]);
    let calls = index
        .planned_direct_calls(&entry)
        .expect("resolve duplicate operation sites");
    assert_eq!(calls.iter().filter(|call| **call == owned).count(), 2);
}

#[test]
fn exception_handlers_and_finally_terminals_remain_scheduling_only() {
    let index = fixture_index(
        "exception-scheduling",
        &[(
            "pkg/runner.py",
            "class Runner:\n    def owned(self):\n        pass\n    def handler_path(self, foreign):\n        operation = self.owned\n        try:\n            operation()\n        except Exception:\n            operation = foreign.owned\n            return\n        finally:\n            return\n    def raising_finally(self):\n        operation = self.owned\n        try:\n            operation()\n        finally:\n            raise RuntimeError()\n",
        )],
    );
    let owned = PythonCallableIdentity::new("pkg.runner", ["Runner", "owned"]);
    for entry_name in ["handler_path", "raising_finally"] {
        let entry = PythonCallableIdentity::new("pkg.runner", ["Runner", entry_name]);
        let planned = index
            .planned_direct_calls(&entry)
            .expect("terminal paths do not manufacture an execution outcome");
        assert_eq!(planned.iter().filter(|call| **call == owned).count(), 1);
    }
}

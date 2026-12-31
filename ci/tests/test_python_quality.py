"""Quality delegation retains the candidate inventory and shared strict preset."""

import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from ci.pkthere_ci import python_quality
from ci.pkthere_ci.ci_commands import (
    QualityInventory,
    aarch64_musl_commands,
    alpine_build_commands,
    alpine_runtime_commands,
    miri_setup_commands,
    quality_bootstrap_commands,
    quality_commands,
    quality_yaml_install,
)
from ci.pkthere_ci.ci_tool_versions import load_ci_tool_versions
from ci.pkthere_ci.command_runner import CommandResult
from verified_tooling.quality import pyright_runtime
from verified_tooling.quality import python_quality as shared_quality

ROOT = Path(__file__).resolve().parents[2]


class SharedPythonQualityTests(unittest.TestCase):
    def test_layout_owner_requires_execution_from_the_policy_harness(self) -> None:
        inventory = QualityInventory.from_paths(
            ("one.rs", "one.py", "one.toml", "one.yml")
        )
        (layout,) = (
            step
            for step in quality_commands(ROOT, inventory, python=sys.executable)
            if step.arguments[:2] == ("cargo", "test")
        )
        name = "source_layout_policy_engine_is_self_consistent"
        self.assertIn(name, layout.arguments)
        self.assertNotIn("--nocapture", layout.arguments)
        header = "    Running tests\\policy.rs (target\\debug\\policy.exe)\n"
        stdout = f"running 1 test\ntest {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 116 filtered out; finished in 0.03s\n"
        layout.verify_execution(CommandResult(layout.arguments, 0, stdout, header, 0.1))
        with self.assertRaises(ValueError):
            layout.verify_execution(CommandResult(layout.arguments, 0, "", header, 0.1))

    def test_one_inventory_preserves_deep_paths_and_rejects_empty_or_duplicate_inputs(
        self,
    ) -> None:
        paths = (
            "renamed/.rs",
            "tools/other.py",
            "manifest.toml",
            "build.yml",
        )
        with_stub = (
            "a/b/c/d/new stub.pyi",
            *paths,
            "guest.zsh",
            "extra.yaml",
            "nested.x.py.bak",
        )
        inventory = QualityInventory.from_paths(with_stub)
        self.assertEqual(inventory.python, (with_stub[0], paths[1]))
        self.assertEqual(inventory.yaml, (paths[3], "extra.yaml"))
        self.assertEqual(inventory.rust, (paths[0],))
        self.assertEqual(inventory.shell, ("guest.zsh",))
        self.assertEqual(inventory.toml, (paths[2],))
        no_shell = QualityInventory.from_paths(paths)
        self.assertFalse(no_shell.shell)
        planned = quality_commands(ROOT, no_shell, python=sys.executable)
        self.assertFalse(any("shell" in command.label.lower() for command in planned))
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            QualityInventory.from_paths((*with_stub, "guest.zsh"))
        for path in paths:
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, "empty"):
                QualityInventory.from_paths(tuple(p for p in paths if p != path))
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(RuntimeError, "duplicate"),
            ):
                QualityInventory.from_paths((*paths, path))

    def test_quality_delegates_candidate_inventory_with_shared_presets(self) -> None:
        files = ["ci/sample.py", "docker/sample.py"]
        with (
            patch("sys.argv", ["python_quality", *files]),
            patch.object(python_quality, "candidate_file_paths", return_value=files),
            patch.object(shared_quality, "check") as check,
        ):
            python_quality.main()
        root, selected = check.call_args.args
        self.assertEqual(root, Path.cwd().resolve())
        self.assertEqual(selected, files)
        self.assertIs(check.call_args.kwargs["verify_output"], True)
        self.assertEqual(len(check.call_args.kwargs["settings"]), 3)

    def test_successful_tools_cannot_hide_an_inconsistent_pyright_report(self) -> None:
        selected = "ci/pkthere_ci/python_quality.py"
        runtime = pyright_runtime.Runtime(ROOT / "node", ROOT / "pyright.js")
        summary = {
            "filesAnalyzed": 1,
            "errorCount": 0,
            "warningCount": 0,
            "informationCount": 0,
            "timeInSec": 1,
        }
        for field, value in (("warningCount", 1), ("timeInSec", -1)):
            report = json.dumps(
                {
                    "version": pyright_runtime.PYRIGHT,
                    "generalDiagnostics": [],
                    "summary": {**summary, field: value},
                }
            )
            outputs = (
                str(Path.cwd() / selected),
                "1 file already formatted",
                "All checks passed!",
                "Success: no issues found in 1 source file",
                report,
            )
            with (
                self.subTest(field=field),
                patch("sys.argv", ["python_quality", selected]),
                patch.object(pyright_runtime, "resolve", return_value=runtime),
                patch.object(shared_quality, "version", return_value="fixture"),
                patch.object(
                    shared_quality.process,
                    "run",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, out) for out in outputs
                    ],
                ) as run,
                self.assertRaisesRegex(ValueError, "Pyright"),
            ):
                python_quality.main()
            self.assertIn("--outputjson", run.call_args.args[0])
            self.assertEqual(run.call_args.args[0][-1], str(Path.cwd() / selected))

    def test_unselected_duplicate_configuration_still_blocks_quality(self) -> None:
        with (
            patch("sys.argv", ["python_quality", "selected.py"]),
            patch.object(
                python_quality,
                "candidate_file_paths",
                return_value=("selected.py", "nested/mypy.ini"),
            ),
            self.assertRaisesRegex(ValueError, "conflict with pinned policy"),
        ):
            python_quality.main()

    def test_shared_quality_rejects_empty_or_duplicate_inventory(self) -> None:
        for files in ([], ["duplicate.py", "duplicate.py"]):
            with (
                self.subTest(files=files),
                self.assertRaisesRegex(ValueError, "empty or repeated"),
            ):
                shared_quality.check(Path.cwd(), files)

    def test_python_tooling_covers_every_workspace_source(self) -> None:
        configuration = tomllib.loads(
            (ROOT / "verified-quality.toml").read_text(encoding="utf-8")
        )
        self.assertEqual(configuration["version"], 1)
        self.assertEqual(configuration["python_version"], "3.13")

        inventory = QualityInventory(
            rust=("sample.rs",),
            python=("sample.py",),
            toml=("Cargo.toml",),
            yaml=("nested/action.yml", "compose.yaml"),
            shell=("sample.sh",),
        )
        planned = tuple(
            argument
            for command in quality_commands(ROOT, inventory, python=sys.executable)
            for argument in command.arguments
        )
        self.assertIn("ci.pkthere_ci.python_quality", planned)
        self.assertIn("sample.py", planned)
        self.assertIn("nested/action.yml", planned)
        self.assertIn("compose.yaml", planned)
        self.assertNotIn("**/*.{yml,yaml}", planned)

    def test_ci_tool_versions_have_one_toml_authority(self) -> None:
        tools = load_ci_tool_versions(ROOT)
        inventory = QualityInventory(
            rust=("sample.rs",),
            python=("sample.py",),
            toml=("Cargo.toml",),
            yaml=("nested/action.yml", "compose.yaml"),
            shell=("sample.sh",),
        )
        quality = tuple(
            argument
            for command in quality_commands(ROOT, inventory, python=sys.executable)
            for argument in command.arguments
        )
        bootstrap = tuple(
            argument
            for command in quality_bootstrap_commands(ROOT)
            for argument in command.arguments
        )
        aarch64 = tuple(
            argument
            for command in aarch64_musl_commands(ROOT)
            for argument in command.arguments
        )
        miri = tuple(
            argument
            for command in miri_setup_commands(ROOT)
            for argument in command.arguments
        )
        alpine = tuple(
            argument
            for command in (*alpine_build_commands(), *alpine_runtime_commands())
            for argument in command.arguments
        )
        self.assertIn("yamllint", quality)
        self.assertNotIn("pipx", quality)
        self.assertIn(tools.taplo_cli, bootstrap)
        self.assertIn(f"prettier@{tools.prettier}", quality)
        self.assertIn(tools.shfmt_image, quality)
        self.assertIn(tools.actionlint_image, quality)
        self.assertIn(tools.cross_revision, aarch64)
        self.assertIn(f"+{tools.miri_toolchain}", miri)
        self.assertIn("docker.alpine.portable_build", aarch64)
        self.assertIn("docker.alpine.portable_build", alpine)
        self.assertIn("docker.alpine.ci", alpine)

        workflow = (ROOT / ".github/workflows/rust.yml").read_text(encoding="utf-8")
        for value in vars(tools).values():
            self.assertNotIn(value, workflow)

        synthetic = {
            "actionlint_image": "example/actionlint:9.8.7",
            "cross_revision": "0123456789abcdef",
            "miri_toolchain": "nightly-2099-01-01",
            "prettier": "9.8.4",
            "shfmt_image": "example/shfmt:9.8.2",
            "taplo_cli": "9.8.1",
            "yamllint": "9.8.0",
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            entries = "\n".join(
                f'{name} = "{value}"' for name, value in synthetic.items()
            )
            (root / "pyproject.toml").write_text(
                f"[tool.pkthere.ci-tools]\n{entries}\n",
                encoding="utf-8",
            )
            synthetic_quality = tuple(
                argument
                for command in quality_commands(root, inventory, python=sys.executable)
                for argument in command.arguments
            )
            synthetic_bootstrap = tuple(
                argument
                for command in quality_bootstrap_commands(root)
                for argument in command.arguments
            )
            synthetic_aarch64 = tuple(
                argument
                for command in aarch64_musl_commands(root)
                for argument in command.arguments
            )
            synthetic_miri = tuple(
                argument
                for command in miri_setup_commands(root)
                for argument in command.arguments
            )
            yaml_install = quality_yaml_install(root, sys.executable)
            synthetic_tools = load_ci_tool_versions(root)
        self.assertEqual(synthetic_tools.miri_toolchain, synthetic["miri_toolchain"])
        for name, value in synthetic.items():
            planned = (
                synthetic_aarch64
                if name == "cross_revision"
                else synthetic_miri
                if name == "miri_toolchain"
                else synthetic_bootstrap
                if name == "taplo_cli"
                else yaml_install
                if name == "yamllint"
                else synthetic_quality
            )
            self.assertTrue(any(value in argument for argument in planned), name)

from __future__ import annotations

import io
import json
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

from ci.pkthere_ci.command_runner import CommandResult, CommandRunner
from ci.pkthere_ci.timing import (
    DOCKER_PROFILE_TIMEOUT_SECONDS,
    DOCKER_REALITY_PROFILE_TIMEOUT_SECONDS,
)
from docker.alpine.ci import Orchestrator

CONTAINER_ID = "a" * 64


def inspection(service: str, status: int = 0, project: str = "pkthere-test") -> str:
    return json.dumps(
        [
            {
                "Id": CONTAINER_ID,
                "Config": {
                    "Labels": {
                        "com.docker.compose.project": project,
                        "com.docker.compose.service": service,
                    }
                },
                "State": {
                    "Status": "exited",
                    "Running": False,
                    "ExitCode": status,
                    "OOMKilled": False,
                    "Error": "",
                },
            }
        ]
    )


class FakeRunner(CommandRunner):
    def __init__(
        self,
        *,
        verdict: int = 0,
        fail_when_arguments_contain: str | None = None,
        failure: BaseException | None = None,
        service_logs: str = "",
        inspect_output: str | None = None,
        wait_output: str | None = None,
    ) -> None:
        self.commands: list[list[str]] = []
        self.timeouts: list[float] = []
        self.verdict = verdict
        self.fail_when_arguments_contain = fail_when_arguments_contain
        self.failure = failure
        self.service_logs = service_logs
        self.inspect_output = inspect_output
        self.wait_output = wait_output
        self.service = ""

    def run(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: float,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        check: bool = True,
        capture_output: bool = False,
        windows_restricted: bool = False,
    ) -> CommandResult:
        del cwd, env, check, capture_output, windows_restricted
        rendered = list(command)
        self.commands.append(rendered)
        self.timeouts.append(timeout_seconds)
        if (
            self.fail_when_arguments_contain is not None
            and self.fail_when_arguments_contain in rendered
        ):
            if self.failure is not None:
                raise self.failure
            raise RuntimeError(f"forced {self.fail_when_arguments_contain} failure")
        if rendered[:2] == ["docker", "wait"]:
            stdout = (
                f"{self.verdict}\n" if self.wait_output is None else self.wait_output
            )
        elif "ps" in rendered and "-q" in rendered:
            if "--no-trunc" in rendered:
                self.service = rendered[-1]
            stdout = CONTAINER_ID + "\n"
        elif rendered[:2] == ["docker", "inspect"]:
            stdout = (
                inspection(self.service, self.verdict)
                if self.inspect_output is None
                else self.inspect_output
            )
        elif "logs" in rendered:
            stdout = self.service_logs
        else:
            stdout = ""
        return CommandResult(tuple(rendered), 0, stdout, "", 0.0)


class OrchestratorTests(unittest.TestCase):
    def test_driver_exit_is_authoritative_and_teardown_is_last(self) -> None:
        runner = FakeRunner(
            verdict=7,
            service_logs='timeout-driver | {"ok":false,"error":"missing ack"}\n',
        )
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with (
                redirect_stderr(stderr),
                self.assertRaisesRegex(RuntimeError, "authoritative status 7"),
            ):
                orchestrator.topology()
        self.assertEqual(runner.commands[-1][-2:], ["down", "--remove-orphans"])
        self.assertTrue(
            any(command[:2] == ["docker", "wait"] for command in runner.commands)
        )
        self.assertIn("Docker Compose topology out tail", stderr.getvalue())
        self.assertIn("missing ack", stderr.getvalue())

    def test_compose_commands_use_unique_project_name(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="stable-project"
            )
            orchestrator.compose(["version"])
        self.assertIn("--project-name", runner.commands[0])
        self.assertIn("stable-project", runner.commands[0])

    def test_success_collects_artifacts_before_teardown(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with patch.object(orchestrator, "_require_artifacts"):
                orchestrator.reality()
        logs_at = next(
            index for index, command in enumerate(runner.commands) if "logs" in command
        )
        teardown_at = next(
            index for index, command in enumerate(runner.commands) if "down" in command
        )
        self.assertLess(logs_at, teardown_at)

    def test_zero_wait_requires_matching_terminal_inspection(self) -> None:
        for data in (
            "[]",
            "invalid JSON",
            inspection("driver").replace(CONTAINER_ID, "b" * 64),
            inspection("reality"),
            inspection("driver", project="another-project"),
            inspection("driver", status=7),
        ):
            runner = FakeRunner(inspect_output=data)
            with self.subTest(data=data), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                orchestrator = Orchestrator(
                    root, runner=runner, project_name="pkthere-test"
                )
                with (
                    patch.object(orchestrator, "_require_artifacts") as artifacts,
                    self.assertRaises(ValueError),
                ):
                    orchestrator.topology()
                artifacts.assert_not_called()
                self.assertEqual(
                    (root / "topology-container-inspect.json").read_text(
                        encoding="utf-8"
                    ),
                    data,
                )
                self.assertIn("down", runner.commands[-1])

    def test_wait_text_is_validated_before_accepting_zero(self) -> None:
        runner = FakeRunner(wait_output="+0\n")
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with self.assertRaises(ValueError):
                orchestrator.topology()
        self.assertIn("down", runner.commands[-1])

    def test_inspection_failure_preserves_nonzero_wait(self) -> None:
        runner = FakeRunner(verdict=7, fail_when_arguments_contain="inspect")
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with self.assertRaisesRegex(
                RuntimeError, "authoritative status 7"
            ) as raised:
                orchestrator.topology()
        self.assertTrue(
            any("forced inspect failure" in n for n in raised.exception.__notes__)
        )
        self.assertIn("down", runner.commands[-1])

    def test_collection_failure_still_tears_down(self) -> None:
        runner = FakeRunner(fail_when_arguments_contain="logs")
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with self.assertRaisesRegex(RuntimeError, "forced logs failure"):
                orchestrator.topology()
        self.assertIn("down", runner.commands[-1])

    def test_timeout_profile_waits_for_timeout_driver(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with patch.object(orchestrator, "_require_artifacts"):
                orchestrator.timeout()
        compose_ps = next(command for command in runner.commands if "ps" in command)
        self.assertIn("timeout-driver", compose_ps)
        self.assertIn("--no-trunc", compose_ps)
        self.assertIn("-a", compose_ps)
        docker_wait = next(
            command for command in runner.commands if command[:2] == ["docker", "wait"]
        )
        self.assertEqual(docker_wait[-1], CONTAINER_ID)

    def test_reality_profile_has_room_for_measured_suites_but_other_profiles_do_not(
        self,
    ) -> None:
        for profile, service, expected_timeout in (
            ("reality", "reality", DOCKER_REALITY_PROFILE_TIMEOUT_SECONDS),
            ("topology", "driver", DOCKER_PROFILE_TIMEOUT_SECONDS),
        ):
            runner = FakeRunner()
            with tempfile.TemporaryDirectory() as directory:
                orchestrator = Orchestrator(
                    Path(directory), runner=runner, project_name="pkthere-test"
                )
                with patch.object(orchestrator, "_require_artifacts"):
                    {
                        "reality": orchestrator.reality,
                        "topology": orchestrator.topology,
                    }[profile]()
            compose_ps = next(command for command in runner.commands if "ps" in command)
            self.assertIn(service, compose_ps)
            wait_index = next(
                index
                for index, command in enumerate(runner.commands)
                if command[:2] == ["docker", "wait"]
            )
            self.assertEqual(runner.timeouts[wait_index], expected_timeout)

    def test_primary_failure_remains_authoritative_when_teardown_fails(self) -> None:
        runner = FakeRunner(verdict=9, fail_when_arguments_contain="down")
        with tempfile.TemporaryDirectory() as directory:
            orchestrator = Orchestrator(
                Path(directory), runner=runner, project_name="pkthere-test"
            )
            with self.assertRaisesRegex(
                RuntimeError, "authoritative status 9"
            ) as raised:
                orchestrator.topology()
        self.assertTrue(
            any(
                "secondary teardown failure" in note
                for note in raised.exception.__notes__
            )
        )


if __name__ == "__main__":
    unittest.main()

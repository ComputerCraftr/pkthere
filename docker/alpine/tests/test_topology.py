from __future__ import annotations

import socket
import tempfile
from pathlib import Path
from typing import cast
from unittest.mock import patch

from ci.pkthere_ci.command_runner import CommandResult
from docker.alpine.pkthere_harness import topology


def test_udp_echo_ignores_stale_reply_without_resending() -> None:

    class ScriptedSocket:
        def __init__(self) -> None:
            self.blocking = True
            self.replies = [b"stale-earlier-phase", b"expected-current-phase"]
            self.sent: list[bytes] = []

        def setblocking(self, blocking: bool) -> None:
            self.blocking = blocking

        def settimeout(self, _timeout: float) -> None:
            self.blocking = True

        def sendto(self, payload: bytes, _peer: object) -> int:
            self.sent.append(payload)
            return len(payload)

        def recvfrom(self, _maximum: int) -> tuple[bytes, object]:
            if not self.blocking:
                raise BlockingIOError
            if self.replies:
                return (self.replies.pop(0), object())
            raise TimeoutError

    client = ScriptedSocket()
    with (
        patch.dict(
            "os.environ",
            {"NODE_A_IP": "127.0.0.1", "CLIENT_UDP_PORT": "5000"},
            clear=True,
        ),
        patch.object(topology, "TOPOLOGY_EVENT_TIMEOUT_SECONDS", 0.1),
    ):
        topology.require_udp_echo(
            cast(socket.socket, client),
            b"expected-current-phase",
            "scripted correlation",
        )
    assert client.sent == [b"expected-current-phase"]


def test_four_id_nodes_select_shared_and_single_worker_modes() -> None:
    environment = {
        "CLIENT_UDP_PORT": "5000",
        "NODE_B_IP": "172.28.0.20",
        "SERVER_DESTINATION_ID": "9999",
        "CLIENT_SOURCE_ID": "40000",
        "CLIENT_REPLY_ID": "40001",
        "NODE_A_WORKERS": "3",
        "SERVER_SOURCE_ID": "7777",
        "ECHO_IP": "172.28.0.10",
        "ECHO_UDP_PORT": "7000",
        "NODE_B_WORKERS": "3",
    }
    with (
        patch.dict("os.environ", environment, clear=True),
        patch.object(topology, "exec_forwarder") as exec_forwarder,
    ):
        topology.node_a()
        topology.node_b()
    node_a_args = exec_forwarder.call_args_list[0].args[1]
    node_b_args = exec_forwarder.call_args_list[1].args[1]
    assert node_a_args[
        node_a_args.index("--workers") : node_a_args.index("--workers") + 4
    ] == ["--workers", "3", "--worker-flow-mode", "shared-flow"]
    assert node_b_args[
        node_b_args.index("--workers") : node_b_args.index("--workers") + 4
    ] == ["--workers", "3", "--worker-flow-mode", "single-flow"]


def test_failure_output_is_retained_until_successful_verdict() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        log_dir = Path(temp_dir)
        failed = CommandResult(
            argv=("topology-verifier",),
            returncode=1,
            stdout="",
            stderr="partial diagnostic record",
            duration_seconds=0.0,
        )
        succeeded = CommandResult(
            argv=("topology-verifier",),
            returncode=0,
            stdout='{"ok":true}\n',
            stderr="",
            duration_seconds=0.0,
        )
        with (
            patch.object(topology, "LOG_DIR", log_dir),
            patch(
                "docker.alpine.pkthere_harness.topology.RUNNER.run",
                side_effect=[failed, succeeded],
            ),
        ):
            assert not topology.run_verifier("timeout", "timeout-verdict.json")
            assert (log_dir / "timeout-verifier.err").read_text(
                encoding="utf-8"
            ) == "stderr:\npartial diagnostic record\n"
            assert topology.run_verifier("timeout", "timeout-verdict.json")
        assert not (log_dir / "timeout-verifier.err").exists()
        assert (log_dir / "timeout-verdict.json").read_text(
            encoding="utf-8"
        ) == succeeded.stdout


def test_structured_stdout_failure_is_included_in_timeout() -> None:
    with tempfile.TemporaryDirectory() as temp_dir:
        log_dir = Path(temp_dir)
        failed = CommandResult(
            argv=("topology-verifier",),
            returncode=1,
            stdout='{"ok":false,"error":"missing ack-matched transition"}\n',
            stderr="",
            duration_seconds=0.0,
        )
        with (
            patch.object(topology, "LOG_DIR", log_dir),
            patch(
                "docker.alpine.pkthere_harness.topology.RUNNER.run", return_value=failed
            ),
        ):
            assert not topology.run_verifier("timeout", "timeout-verdict.json")
            error = topology.verifier_timeout("timeout", "verifier deadline expired")
        assert "missing ack-matched transition" in str(error)
        assert "last verifier failure" in str(error)

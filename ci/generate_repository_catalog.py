import os
from pathlib import Path

from ci.pkthere_ci.command_runner import CommandRunner
from ci.pkthere_ci.timing import ARTIFACT_BUILD_TIMEOUT_SECONDS

if __name__ == "__main__":
    root = Path(__file__).parents[1]
    CommandRunner().run(
        (
            "cargo",
            "run",
            "--locked",
            "--quiet",
            "--package",
            "pkthere-repository-policy",
            "--",
            str(root),
        ),
        cwd=root,
        env=os.environ,
        check=True,
        capture_output=True,
        timeout_seconds=ARTIFACT_BUILD_TIMEOUT_SECONDS,
    )

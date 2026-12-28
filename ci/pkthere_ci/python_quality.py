"""Run the pinned shared Python quality checks on the candidate inventory."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from ci.pkthere_ci.command_runner import CommandRunner
from ci.pkthere_ci.provenance import candidate_file_paths
from verified_tooling.quality import presets, python_quality


def main() -> None:
    root = Path.cwd().resolve()
    files = sys.argv[1:]
    inventory = candidate_file_paths(
        root, ("*",), runner=CommandRunner(), environment=os.environ
    )
    if not set(files).issubset(inventory):
        raise ValueError("quality selection outside candidate")
    presets.guard(set(inventory), (root / "pyproject.toml").read_bytes())
    with presets.configured(root) as settings:
        python_quality.check(root, files, verify_output=True, settings=settings)


if __name__ == "__main__":
    main()

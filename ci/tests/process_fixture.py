"""Small real child programs used by command-runner lifecycle tests."""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "scenario",
        choices=(
            "partial",
            "fork",
            "ignore-parent",
            "ignore-child",
            "newlines",
            "exit",
            "write-pid",
        ),
    )
    parser.add_argument("--path", type=Path)
    parser.add_argument("--sleep", type=float, default=30)
    parser.add_argument("--poll", type=float, default=0.02)
    args = parser.parse_args()
    if args.scenario == "partial":
        print("before-timeout", flush=True)
    elif args.scenario == "fork":
        child = os.fork()
        if child:
            print(f"descendant={child}", flush=True)
    elif args.scenario == "ignore-parent":
        if args.path is None:
            parser.error("--path is required")
        subprocess.Popen(
            [
                sys.executable,
                "-B",
                __file__,
                "ignore-child",
                "--path",
                str(args.path),
                "--sleep",
                str(args.sleep),
                "--poll",
                str(args.poll),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    elif args.scenario == "ignore-child":
        if args.path is None:
            parser.error("--path is required")
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        args.path.write_text(str(os.getpid()), encoding="utf-8")
        deadline = time.monotonic() + args.sleep
        while args.path.exists() and time.monotonic() < deadline:
            time.sleep(args.poll)
        return
    elif args.scenario == "newlines":
        os.write(1, b"a\r\nb\rc\n")
        return
    elif args.scenario == "exit":
        raise SystemExit(7)
    elif args.scenario == "write-pid":
        if args.path is None:
            parser.error("--path is required")
        args.path.write_text(str(os.getpid()), encoding="utf-8")
    time.sleep(args.sleep)


if __name__ == "__main__":
    main()

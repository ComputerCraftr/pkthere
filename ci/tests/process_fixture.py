"""Small real child programs used by command-runner lifecycle tests."""

from __future__ import annotations

import argparse
import os
import signal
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
        if os.fork() == 0:
            with open(os.devnull, "wb") as sink:
                os.dup2(sink.fileno(), 1)
                os.dup2(sink.fileno(), 2)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            args.path.write_text(str(os.getpid()), encoding="utf-8")
            deadline = time.monotonic() + args.sleep
            while args.path.exists() and time.monotonic() < deadline:
                time.sleep(args.poll)
            return
    elif args.scenario == "newlines":
        os.write(1, b"a\r\nb\rc\n")
        os.write(2, b"diagnostic:\xff\r\n")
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

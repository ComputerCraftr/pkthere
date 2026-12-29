"""Guest entry point for Verified Tooling's direct script invocation."""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from ci.pkthere_ci.freebsd_guest import cache_command

    cache_command(Path(__file__).resolve().parents[1], sys.argv[1])

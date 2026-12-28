"""Container command dispatch."""

from __future__ import annotations

import argparse
from collections.abc import Callable

from docker.alpine.pkthere_harness.config import verify_and_record_candidate
from docker.alpine.pkthere_harness.injection import attacker
from docker.alpine.pkthere_harness.reality import (
    development_evidence,
    lossy_icmp_stress,
    reality,
)
from docker.alpine.pkthere_harness.topology import (
    blackhole,
    driver,
    node_a,
    node_b,
    timeout_driver,
    timeout_node,
    udp_echo,
)


def main() -> None:
    commands: dict[str, Callable[[], None]] = {
        "attacker": attacker,
        "blackhole": blackhole,
        "driver": driver,
        "development-evidence": development_evidence,
        "echo": udp_echo,
        "lossy-icmp-stress": lossy_icmp_stress,
        "node-a": node_a,
        "node-b": node_b,
        "reality": reality,
        "timeout-driver": timeout_driver,
        "timeout-node": timeout_node,
    }
    parser = argparse.ArgumentParser()
    image_preflight = "image-preflight"
    parser.add_argument("command", choices=(*commands, image_preflight))
    args = parser.parse_args()
    verify_and_record_candidate(args.command)
    if args.command != image_preflight:
        commands[args.command]()


if __name__ == "__main__":
    main()

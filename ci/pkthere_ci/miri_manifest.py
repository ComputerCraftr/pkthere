"""Exact Miri boundary-test ownership for local and CI runners."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from verified_tooling.ci_plan.workspace import validate_workspace

from .command_runner import CommandResult


@dataclass(frozen=True)
class MiriBoundarySelection:
    label: str
    package: str
    target_flag: str
    target_name: str | None
    test_name: str

    def target_arguments(self) -> tuple[str, ...]:
        if self.target_name is None:
            return (self.target_flag,)
        return (self.target_flag, self.target_name)


def _harness(result: CommandResult) -> str:
    # Miri emits diagnostics on stderr even after the libtest summary.
    # Keep the actual Cargo boundary, never manufacture one from the plan.
    if result.returncode:
        raise RuntimeError(f"Miri command failed with exit {result.returncode}")
    headers = [
        line
        for line in result.stderr.splitlines()
        if line.lstrip().startswith("Running ")
    ]
    if len(headers) != 1:
        raise ValueError("expected one Cargo harness per Miri target")
    return headers[0] + "\n" + result.stdout


def run_boundaries(
    selections: tuple[MiriBoundarySelection, ...],
    run: Callable[[str, tuple[str, ...]], CommandResult],
    toolchain: str,
) -> None:
    """Verify each exact case once, batching only identical Cargo targets."""
    if not selections:
        raise ValueError("empty Miri boundary plan")
    batches: dict[tuple[str, ...], list[str]] = {}
    for selection in selections:
        target = (selection.package, *selection.target_arguments())
        cases = batches.setdefault(target, [])
        if not selection.test_name or selection.test_name in cases:
            raise ValueError(f"invalid or duplicate Miri owner: {selection!r}")
        cases.append(selection.test_name)

    for target, cases in batches.items():
        command = (
            "cargo",
            f"+{toolchain}",
            "miri",
            "test",
            "--locked",
            "-p",
            *target,
            "--",
            "--exact",
            *cases,
        )
        label = f"Miri {target}"
        listing = _harness(run(f"{label} listing", (*command, "--list")))
        ignored = _harness(
            run(f"{label} ignored listing", (*command, "--ignored", "--list"))
        )
        result = run(f"{label} execution", command)
        passed = validate_workspace(
            listing,
            ignored,
            _harness(result),
            result.returncode,
            required_filters=tuple(cases),
            exact=True,
        )
        if passed != len(cases):
            raise RuntimeError(f"Miri target {target} passed {passed} of {len(cases)}")
        print(f"Verified {passed} exact tests for {label}", flush=True)


MIRI_BOUNDARY_TESTS = (
    MiriBoundarySelection(
        "Receive sequence wrap boundary",
        "pkthere",
        "--bin",
        "pkthere",
        "net::icmp_sequence::tests::receive_sequence_space_never_wraps_within_one_session",
    ),
    MiriBoundarySelection(
        "Sequence generation exhaustion boundary",
        "pkthere",
        "--bin",
        "pkthere",
        "net::icmp_sequence::tests::client_lock_sequence_reset_preflights_both_directions_before_mutation",
    ),
    MiriBoundarySelection(
        "Handshake receive-time deadline boundary",
        "pkthere",
        "--bin",
        "pkthere",
        "flow_state::tests::handshake_closure::initial_ack_uses_packet_observation_time_and_preserves_expired_state",
    ),
    MiriBoundarySelection(
        "Reserve ACK receive-time deadline boundary",
        "pkthere",
        "--bin",
        "pkthere",
        "flow_state::session_pool_tests::reserve_ack_deadline_uses_observation_time_without_removing_candidate",
    ),
    MiriBoundarySelection(
        "Directional session allocator wrap boundary",
        "pkthere",
        "--bin",
        "pkthere",
        "net::framing_shim::tests::directional_session_allocation_fails_before_response_identity_wraps",
    ),
    MiriBoundarySelection(
        "Production IPv6 extension parser boundaries",
        "pkthere-wire",
        "--lib",
        None,
        "packet_headers::kernels::kernels_tests::production_ipv6_parser_rejects_extension_chains_fragments_and_truncations",
    ),
)

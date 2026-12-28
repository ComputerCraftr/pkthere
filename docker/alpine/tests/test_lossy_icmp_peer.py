from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from docker.alpine.pkthere_harness.lossy_icmp_peer import (
    CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_SECONDS,
    EXPECTED_STRESS_GENERATIONS,
    ICMP_CONTROL_NEGOTIATE_ACK,
    AlpineLossyIcmpPeerV1,
    FaultStepV1,
    LossyNegotiationScriptV1,
    ParsedNegotiationV1,
    acknowledge_negotiation,
    parse_negotiation,
    require_ordinal_zero_pass_smoke,
)


def test_peer_owns_one_ack_socket_across_all_negotiations(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scapy = MagicMock()
    monkeypatch.setitem(sys.modules, "scapy.all", scapy)
    monkeypatch.setattr(
        "docker.alpine.pkthere_harness.lossy_icmp_peer.LOG_DIR", tmp_path
    )
    monkeypatch.setattr(
        "docker.alpine.pkthere_harness.lossy_icmp_peer.RUNNER", MagicMock()
    )
    peer = AlpineLossyIcmpPeerV1.ready_reserve()
    sniffer = scapy.AsyncSniffer.return_value
    sniffer.start.side_effect = lambda: scapy.AsyncSniffer.call_args.kwargs[
        "started_callback"
    ]()
    socket_factory = scapy.resolve_iface.return_value.l3socket.return_value
    reply_socket = socket_factory.return_value
    with peer:
        callback = scapy.AsyncSniffer.call_args.kwargs["prn"]
        for ordinal in range(32):
            packet = MagicMock()
            packet.__contains__.return_value = True
            ip = MagicMock(src="127.0.0.1", dst="127.0.0.2", id=ordinal)
            icmp = MagicMock(type=8, id=123, seq=ordinal)
            icmp.payload = negotiation_wire(11, ordinal, compact=True)
            packet.__getitem__.side_effect = {
                scapy.IP: ip,
                scapy.ICMP: icmp,
            }.__getitem__
            callback(packet)
        scapy.resolve_iface.assert_called_once_with("lo")
        socket_factory.assert_called_once_with(iface="lo")
        assert reply_socket.send.call_count == 32
        scapy.send.assert_not_called()
        reply_socket.close.assert_not_called()
    evidence = json.loads((tmp_path / "ready-reserve-icmp-peer.json").read_text())
    assert evidence["callback_error"] is None
    sniffer.stop.assert_called_once_with(join=True)
    reply_socket.close.assert_called_once_with()


def test_peer_releases_ack_socket_if_sniffer_shutdown_fails(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    scapy = MagicMock()
    monkeypatch.setitem(sys.modules, "scapy.all", scapy)
    monkeypatch.setattr(
        "docker.alpine.pkthere_harness.lossy_icmp_peer.LOG_DIR", tmp_path
    )
    runner = MagicMock()
    monkeypatch.setattr("docker.alpine.pkthere_harness.lossy_icmp_peer.RUNNER", runner)
    sniffer = scapy.AsyncSniffer.return_value
    sniffer.start.side_effect = lambda: scapy.AsyncSniffer.call_args.kwargs[
        "started_callback"
    ]()
    sniffer.stop.side_effect = RuntimeError("sniffer failed")
    with (
        pytest.raises(RuntimeError, match="sniffer failed"),
        AlpineLossyIcmpPeerV1.ready_reserve(),
    ):
        pass
    scapy.resolve_iface.return_value.l3socket.return_value.return_value.close.assert_called_once_with()
    assert runner.run.call_count == 2
    evidence = json.loads((tmp_path / "ready-reserve-icmp-peer.json").read_text())
    assert evidence["callback_error"] is None


def negotiation_wire(generation: int, ordinal: int, *, compact: bool) -> bytes:
    source = bytes([16]) if compact else bytes([0, 32, 2])
    body = bytearray([3, 1, 32, 2])
    body.extend(generation.to_bytes(8, "big"))
    body.extend(ordinal.to_bytes(4, "big"))
    body.extend((generation + ordinal + 1).to_bytes(8, "big"))
    return source + body


def test_parser_accepts_compact_and_explicit_source_controls() -> None:
    for compact in (False, True):
        parsed = parse_negotiation(negotiation_wire(11, 7, compact=compact))
        assert parsed is not None
        assert parsed is not None
        assert parsed.generation == 11
        assert parsed.ordinal == 7


def test_initial_candidate_passes_without_loss() -> None:
    script = LossyNegotiationScriptV1()
    wire = negotiation_wire(11, 0, compact=True)
    (acknowledged,) = script.observe(wire)
    assert acknowledged[2] == ICMP_CONTROL_NEGOTIATE_ACK


def test_runtime_ordinal_zero_smoke_records_exact_nonloss_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "docker.alpine.pkthere_harness.lossy_icmp_peer.LOG_DIR", tmp_path
    )
    require_ordinal_zero_pass_smoke()
    evidence = json.loads(
        (tmp_path / "lossy-ordinal-zero-smoke.json").read_text(encoding="utf-8")
    )
    assert evidence == {
        "acknowledged": 1,
        "dropped": 0,
        "generation": 1,
        "ordinal": 0,
        "schema": 1,
        "terminal": "ExecutedPass",
    }


def test_odd_candidate_expires_while_even_candidate_eventually_passes() -> None:
    script = LossyNegotiationScriptV1()
    odd = negotiation_wire(11, 1, compact=False)
    assert all(not script.observe(odd) for _ in range(8))
    even = negotiation_wire(11, 2, compact=False)
    assert not script.observe(even)
    assert not script.observe(even)
    assert script.observe(even) == (acknowledge_negotiation(even),)
    evidence = script.evidence()
    assert evidence["dropped"] == 10
    assert evidence["acknowledged"] == 1


def test_depletion_recovery_is_not_subject_to_reserve_candidate_parity() -> None:
    script = LossyNegotiationScriptV1()
    recovery = negotiation_wire(11, 35, compact=False)
    assert script.observe(recovery) == (acknowledge_negotiation(recovery),)


def test_unrelated_or_truncated_payload_is_rejected() -> None:
    assert parse_negotiation(b"") is None
    assert parse_negotiation(b"\x80payload") is None
    with pytest.raises(ValueError):
        acknowledge_negotiation(b"\x10\x03")


def test_complete_stress_requires_every_generation_and_both_dispositions() -> None:
    script = LossyNegotiationScriptV1()
    with pytest.raises(RuntimeError, match="every worker generation"):
        script.validate_complete_stress()
    for generation in range(1, EXPECTED_STRESS_GENERATIONS + 1):
        odd = negotiation_wire(generation, 1, compact=True)
        even = negotiation_wire(generation, 2, compact=True)
        assert not script.observe(odd)
        assert not script.observe(even)
        assert not script.observe(even)
        assert script.observe(even)
    script.validate_complete_stress()


@pytest.mark.parametrize("requested", [1, 3, 4, 9])
def test_ready_peer_acknowledges_requested_reserves_without_sizing_policy(
    requested: int,
) -> None:
    script = LossyNegotiationScriptV1((FaultStepV1.pass_controls(),))
    with pytest.raises(RuntimeError, match="any session generation"):
        script.validate_ready_transport()
    for ordinal in range(requested + 1):
        wire = negotiation_wire(11, ordinal, compact=True)
        assert script.observe(wire) == (acknowledge_negotiation(wire),)
    script.validate_ready_transport()


@pytest.mark.parametrize(
    "ordinals,reason",
    [
        ((0, 0), "did not exercise reserve"),
        ((1, 2), "did not acknowledge the active session"),
    ],
)
def test_ready_peer_requires_actual_active_and_reserve_negotiation(
    ordinals: tuple[int, ...],
    reason: str,
) -> None:
    script = LossyNegotiationScriptV1((FaultStepV1.pass_controls(),))
    for ordinal in ordinals:
        wire = negotiation_wire(11, ordinal, compact=True)
        assert script.observe(wire) == (acknowledge_negotiation(wire),)
    with pytest.raises(RuntimeError, match=reason):
        script.validate_ready_transport()


def test_duplicate_acknowledgements_do_not_become_unique_ready_publications() -> None:
    script = LossyNegotiationScriptV1((FaultStepV1.pass_controls(),))
    for ordinal in (0, 1, 1, 1):
        assert script.observe(negotiation_wire(11, ordinal, compact=True))
    script.validate_ready_transport()
    evidence = script.evidence()
    assert evidence["candidate_count"] == 2
    assert evidence["acknowledged"] == 4
    assert "ready_publications" not in evidence


def test_declarative_delay_duplicate_and_reorder_steps_are_bounded() -> None:
    wire = negotiation_wire(19, 8, compact=True)
    candidate = ParsedNegotiationV1(generation=19, ordinal=8)
    delayed = LossyNegotiationScriptV1(
        (FaultStepV1.delay_until_released(), FaultStepV1.pass_controls())
    )
    assert not delayed.observe(wire)
    assert delayed.release_delayed(candidate) == (acknowledge_negotiation(wire),)
    assert delayed.observe(wire) == (acknowledge_negotiation(wire),)
    duplicated = LossyNegotiationScriptV1(
        (FaultStepV1.duplicate_next(), FaultStepV1.pass_controls())
    )
    assert duplicated.observe(wire) == (
        acknowledge_negotiation(wire),
        acknowledge_negotiation(wire),
    )
    reordered = LossyNegotiationScriptV1(
        (FaultStepV1.reorder_next_pair(), FaultStepV1.pass_controls())
    )
    first = negotiation_wire(19, 8, compact=True)
    second = negotiation_wire(19, 8, compact=False)
    assert not reordered.observe(first)
    assert reordered.observe(second) == (
        acknowledge_negotiation(second),
        acknowledge_negotiation(first),
    )


def test_drop_first_n_rejects_unbounded_or_empty_counts() -> None:
    with pytest.raises(ValueError, match="positive bounded count"):
        FaultStepV1.drop_first_n(0)


def test_certified_ready_gap_withholds_then_recovers_inside_bound() -> None:
    now = [10.0]
    script = LossyNegotiationScriptV1(
        certified_ready_gap_seconds=1.25, clock=lambda: now[0]
    )
    primary = negotiation_wire(11, 0, compact=True)
    reserve = negotiation_wire(11, 1, compact=True)
    assert script.observe(primary) == (acknowledge_negotiation(primary),)
    assert script.evidence()["observed_withholding_seconds"] is None
    now[0] = 20.0
    assert not script.observe(reserve)
    now[0] = 21.249
    assert not script.observe(reserve)
    now[0] = 21.25 + CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_SECONDS / 2
    assert script.observe(reserve) == (acknowledge_negotiation(reserve),)
    evidence = script.evidence()
    observed = evidence["observed_withholding_seconds"]
    recovery = evidence["recovery_after_gap_seconds"]
    assert isinstance(observed, float)
    assert isinstance(recovery, float)
    assert isinstance(observed, float)
    assert isinstance(recovery, float)
    assert observed >= 1.25
    assert recovery <= CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_SECONDS


def test_missing_sniffer_releases_startup_resources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scapy = MagicMock()
    scapy.AsyncSniffer.return_value = None
    monkeypatch.setitem(sys.modules, "scapy.all", scapy)
    peer = AlpineLossyIcmpPeerV1.ready_reserve()
    install = MagicMock()
    remove = MagicMock()
    monkeypatch.setattr(AlpineLossyIcmpPeerV1, "_install_drop_rule", install)
    monkeypatch.setattr(AlpineLossyIcmpPeerV1, "_remove_drop_rule", remove)
    with pytest.raises(RuntimeError, match="returned no sniffer"), peer:
        pytest.fail("missing sniffer admitted")
    install.assert_called_once()
    remove.assert_called_once()
    scapy.resolve_iface.return_value.l3socket.return_value.return_value.close.assert_called_once_with()

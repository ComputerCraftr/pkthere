"""Harness-owned lossy ICMP negotiation peer for Alpine authority stress."""

from __future__ import annotations

import importlib
import json
import os
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum, auto
from types import TracebackType
from typing import Any, Literal, Self, cast

from ci.pkthere_ci.command_runner import linux_process_start_ticks
from ci.pkthere_ci.timing import (
    DOCKER_CONTROL_TIMEOUT_SECONDS,
    LOSSY_PEER_READY_TIMEOUT_SECONDS,
)
from docker.alpine.pkthere_harness.config import LOG_DIR
from docker.alpine.pkthere_harness.processes import RUNNER

LOSSY_ICMP_PEER_ENV = "PKTHERE_LOSSY_ICMP_PEER_IPV4"
LOSSY_ICMP_PEER_IPV4 = "127.0.0.2"
ICMP_CONTROL_VERSION = 3
ICMP_CONTROL_NEGOTIATE = 1
ICMP_CONTROL_NEGOTIATE_ACK = 2
SHIM_SOURCE_ID_EQUALS_HEADER = 0x10
SESSION_KEY_GENERATION_OFFSET = 4
SESSION_KEY_ORDINAL_OFFSET = 12
SESSION_KEY_ORDINAL_END = 16
LOSSY_INITIAL_DROPS = 2
LOSSY_EXPIRING_CANDIDATE_DROPS = 16
LAST_SCRIPTED_RESERVE_ORDINAL = 5
EXPECTED_STRESS_GENERATIONS = 8
SEEN_PACKET_CAPACITY = 4_096
CERTIFIED_HANDSHAKE_TIMEOUT_SECONDS = 1.0
CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_SECONDS = 0.250
CERTIFIED_READY_PUBLICATION_GAP_SECONDS = (
    CERTIFIED_HANDSHAKE_TIMEOUT_SECONDS + CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_SECONDS
)
LOSSY_PEER_OPERATION_ERRORS = (
    AttributeError,
    ImportError,
    KeyError,
    OSError,
    RuntimeError,
    subprocess.SubprocessError,
    TypeError,
    ValueError,
)

_CONTROL_REPLY_DROP_RULE = (
    "-p",
    "icmp",
    "--icmp-type",
    "echo-reply",
    "-s",
    LOSSY_ICMP_PEER_IPV4,
    "-m",
    "string",
    "--algo",
    "bm",
    "--from",
    "29",
    "--to",
    "33",
    "--hex-string",
    "|0301|",
    "-j",
    "DROP",
)


@dataclass(frozen=True)
class ParsedNegotiationV1:
    generation: int
    ordinal: int


@dataclass
class CandidateFaultStateV1:
    attempts: int = 0
    dropped: int = 0
    acknowledged: int = 0
    step_index: int = 0
    step_progress: int = 0
    retained_ack: bytes | None = None


class FaultActionV1(Enum):
    DROP_FIRST_N = auto()
    DELAY_UNTIL_RELEASED = auto()
    DUPLICATE_NEXT = auto()
    REORDER_NEXT_PAIR = auto()
    PASS = auto()


class PeerEvidenceProfileV1(Enum):
    CERTIFIED_LOSS_STRESS = "certified-loss-stress"
    READY_RESERVE = "ready-reserve"


@dataclass(frozen=True)
class PeerExecutionIdentityV1:
    generation: int
    process_id: int
    thread_id: int
    start_ticks: int
    profile: str


@dataclass(frozen=True)
class FaultStepV1:
    action: FaultActionV1
    count: int = 0

    @classmethod
    def drop_first_n(cls, count: int) -> FaultStepV1:
        if count <= 0:
            raise ValueError("DropFirstN requires a positive bounded count")
        return cls(FaultActionV1.DROP_FIRST_N, count)

    @classmethod
    def delay_until_released(cls) -> FaultStepV1:
        return cls(FaultActionV1.DELAY_UNTIL_RELEASED)

    @classmethod
    def duplicate_next(cls) -> FaultStepV1:
        return cls(FaultActionV1.DUPLICATE_NEXT)

    @classmethod
    def reorder_next_pair(cls) -> FaultStepV1:
        return cls(FaultActionV1.REORDER_NEXT_PAIR)

    @classmethod
    def pass_controls(cls) -> FaultStepV1:
        return cls(FaultActionV1.PASS)


def parse_negotiation(payload: bytes) -> ParsedNegotiationV1 | None:
    """Parse the exact compact or explicit-source V1 negotiation prefix."""

    if not payload:
        return None
    body_offset = 1 if payload[0] & SHIM_SOURCE_ID_EQUALS_HEADER else 3
    body_end = body_offset + SESSION_KEY_ORDINAL_END
    if len(payload) < body_end:
        return None
    body = payload[body_offset:]
    if body[0] != ICMP_CONTROL_VERSION or body[1] != ICMP_CONTROL_NEGOTIATE:
        return None
    generation = int.from_bytes(
        body[SESSION_KEY_GENERATION_OFFSET:SESSION_KEY_ORDINAL_OFFSET], "big"
    )
    ordinal = int.from_bytes(
        body[SESSION_KEY_ORDINAL_OFFSET:SESSION_KEY_ORDINAL_END], "big"
    )
    if generation == 0:
        return None
    return ParsedNegotiationV1(generation=generation, ordinal=ordinal)


def acknowledge_negotiation(payload: bytes) -> bytes:
    """Convert one validated negotiation into its wire ACK representation."""

    parsed = parse_negotiation(payload)
    if parsed is None:
        raise ValueError("lossy ICMP peer received a non-negotiation payload")
    body_offset = 1 if payload[0] & SHIM_SOURCE_ID_EQUALS_HEADER else 3
    acknowledged = bytearray(payload)
    acknowledged[body_offset + 1] = ICMP_CONTROL_NEGOTIATE_ACK
    return bytes(acknowledged)


def require_ordinal_zero_pass_smoke() -> None:
    """Prove the staged loss script cannot drop the activation candidate."""

    generation = 1
    body = bytearray([ICMP_CONTROL_VERSION, ICMP_CONTROL_NEGOTIATE, 32, 2])
    body.extend(generation.to_bytes(8, "big"))
    body.extend((0).to_bytes(4, "big"))
    body.extend((generation + 1).to_bytes(8, "big"))
    wire = bytes([SHIM_SOURCE_ID_EQUALS_HEADER]) + bytes(body)
    script = LossyNegotiationScriptV1(
        certified_ready_gap_seconds=CERTIFIED_READY_PUBLICATION_GAP_SECONDS
    )
    observed = script.observe(wire)
    expected = (acknowledge_negotiation(wire),)
    if observed != expected:
        raise RuntimeError(
            "staged lossy-peer ordinal-zero smoke did not pass the activation candidate"
        )
    evidence = script.evidence()
    if evidence["dropped"] != 0 or evidence["acknowledged"] != 1:
        raise RuntimeError(
            "staged lossy-peer ordinal-zero smoke evidence is inconsistent"
        )
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    (LOG_DIR / "lossy-ordinal-zero-smoke.json").write_text(
        json.dumps(
            {
                "acknowledged": 1,
                "dropped": 0,
                "generation": generation,
                "ordinal": 0,
                "schema": 1,
                "terminal": "ExecutedPass",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


class LossyNegotiationScriptV1:
    """Bounded per-candidate loss with eventual progress in every generation."""

    def __init__(
        self,
        steps: tuple[FaultStepV1, ...] | None = None,
        *,
        certified_ready_gap_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._candidates: dict[ParsedNegotiationV1, CandidateFaultStateV1] = {}
        self._fixed_steps = steps
        self._certified_ready_gap_seconds = certified_ready_gap_seconds
        self._clock = clock
        self._gap_started_at: float | None = None
        self._gap_recovered_at: float | None = None

    def observe(self, payload: bytes) -> tuple[bytes, ...]:
        parsed = parse_negotiation(payload)
        if parsed is None:
            raise ValueError("lossy negotiation script received unrelated wire data")
        state = self._candidates.setdefault(parsed, CandidateFaultStateV1())
        state.attempts += 1
        acknowledged = acknowledge_negotiation(payload)
        # Ordinal zero is the primary activation handshake.  The certified
        # loss transaction is a ready-reserve replacement contract: service
        # must first acquire its active generation before one complete reserve
        # candidate timeout can be followed by a bounded successor.  Applying
        # the gap to ordinal zero tears down admission at the primary handshake
        # deadline and never creates the replacement candidate the model is
        # intended to measure.
        if self._certified_ready_gap_seconds is not None and parsed.ordinal != 0:
            now = self._clock()
            if self._gap_started_at is None:
                self._gap_started_at = now
            release_at = self._gap_started_at + self._certified_ready_gap_seconds
            if now < release_at:
                state.dropped += 1
                return ()
            if self._gap_recovered_at is None:
                self._gap_recovered_at = now
                state.acknowledged += 1
                return (acknowledged,)
        return self._apply_step(parsed, state, acknowledged)

    def release_delayed(self, candidate: ParsedNegotiationV1) -> tuple[bytes, ...]:
        state = self._candidates.get(candidate)
        if state is None or state.retained_ack is None:
            return ()
        acknowledged = state.retained_ack
        state.retained_ack = None
        state.step_index += 1
        state.step_progress = 0
        state.acknowledged += 1
        return (acknowledged,)

    def _apply_step(
        self,
        candidate: ParsedNegotiationV1,
        state: CandidateFaultStateV1,
        acknowledged: bytes,
    ) -> tuple[bytes, ...]:
        steps = self._steps_for(candidate)
        step = steps[min(state.step_index, len(steps) - 1)]
        if step.action == FaultActionV1.DROP_FIRST_N:
            if state.step_progress < step.count:
                state.step_progress += 1
                state.dropped += 1
                return ()
            state.step_index += 1
            state.step_progress = 0
            return self._apply_step(candidate, state, acknowledged)
        if step.action == FaultActionV1.DELAY_UNTIL_RELEASED:
            if state.retained_ack is None:
                state.retained_ack = acknowledged
            state.dropped += 1
            return ()
        if step.action == FaultActionV1.DUPLICATE_NEXT:
            state.step_index += 1
            state.acknowledged += 2
            return (acknowledged, acknowledged)
        if step.action == FaultActionV1.REORDER_NEXT_PAIR:
            if state.retained_ack is None:
                state.retained_ack = acknowledged
                state.dropped += 1
                return ()
            retained = state.retained_ack
            state.retained_ack = None
            state.step_index += 1
            state.acknowledged += 2
            return (acknowledged, retained)
        state.acknowledged += 1
        return (acknowledged,)

    def _steps_for(self, candidate: ParsedNegotiationV1) -> tuple[FaultStepV1, ...]:
        if self._fixed_steps is not None:
            if not self._fixed_steps:
                raise ValueError("fault script must contain at least one step")
            return self._fixed_steps
        if candidate.ordinal == 0:
            return (FaultStepV1.pass_controls(),)
        # Ordinals 1..5 are the three reserve-pool loss/recovery pairs needed
        # to cross three complete sequence spaces. A later ordinal belongs to
        # the one-payload depletion recovery transaction. Reserve handshakes
        # already supply the repeated loss; recovery itself must eventually
        # pass regardless of the random ordinal's parity.
        if candidate.ordinal > LAST_SCRIPTED_RESERVE_ORDINAL:
            return (FaultStepV1.pass_controls(),)
        if candidate.ordinal % 2 == 1:
            return (
                FaultStepV1.drop_first_n(LOSSY_EXPIRING_CANDIDATE_DROPS),
                FaultStepV1.pass_controls(),
            )
        return (
            FaultStepV1.drop_first_n(LOSSY_INITIAL_DROPS),
            FaultStepV1.pass_controls(),
        )

    def evidence(self) -> dict[str, object]:
        candidates = [
            {
                "generation": parsed.generation,
                "ordinal": parsed.ordinal,
                "attempts": state.attempts,
                "dropped": state.dropped,
                "acknowledged": state.acknowledged,
            }
            for parsed, state in sorted(
                self._candidates.items(),
                key=lambda item: (item[0].generation, item[0].ordinal),
            )
        ]
        return {
            "schema": 1,
            "candidate_count": len(candidates),
            "generations": len({item["generation"] for item in candidates}),
            "dropped": sum(int(item["dropped"]) for item in candidates),
            "acknowledged": sum(int(item["acknowledged"]) for item in candidates),
            "certified_ready_gap_seconds": self._certified_ready_gap_seconds,
            "observed_withholding_seconds": (
                None
                if self._gap_started_at is None or self._gap_recovered_at is None
                else self._gap_recovered_at - self._gap_started_at
            ),
            "recovery_after_gap_seconds": (
                None
                if self._gap_started_at is None
                or self._gap_recovered_at is None
                or self._certified_ready_gap_seconds is None
                else self._gap_recovered_at
                - (self._gap_started_at + self._certified_ready_gap_seconds)
            ),
            "candidates": candidates,
        }

    def validate_complete_stress(self) -> None:
        evidence = self.evidence()
        if evidence["generations"] != EXPECTED_STRESS_GENERATIONS:
            raise RuntimeError(
                "lossy ICMP peer did not observe every worker generation: "
                f"{evidence['generations']}"
            )
        if not evidence["dropped"] or not evidence["acknowledged"]:
            raise RuntimeError(
                "lossy ICMP peer must record both dropped and acknowledged negotiations"
            )
        if self._certified_ready_gap_seconds is not None:
            observed = evidence["observed_withholding_seconds"]
            recovery = evidence["recovery_after_gap_seconds"]
            if (
                not isinstance(observed, float)
                or observed < self._certified_ready_gap_seconds
            ):
                raise RuntimeError(
                    "lossy ICMP peer did not withhold usable publication for the complete certified gap"
                )
            if (
                not isinstance(recovery, float)
                or recovery < 0
                or recovery > CERTIFIED_SUCCESSFUL_REPLACEMENT_BOUND_SECONDS
            ):
                raise RuntimeError(
                    "lossy ICMP peer did not recover inside the certified 250 ms end-to-end bound"
                )

    def validate_ready_transport(self) -> None:
        """Validate this peer, not the application's usable-pool capacity.

        An ACK is not ready-publication evidence. The Rust execution owner
        checks actual ready capacity against its shared reserve plan. This
        transport fixture must not reintroduce an ordinary/sync sizing policy.
        """
        evidence = self.evidence()
        candidates = evidence["candidates"]
        if not isinstance(candidates, list) or not candidates:
            raise RuntimeError(
                "ready-reserve ICMP peer did not observe any session generation"
            )
        if evidence["dropped"] != 0:
            raise RuntimeError(
                "ready-reserve ICMP peer unexpectedly dropped a negotiation"
            )
        by_generation: dict[int, dict[int, int]] = {}
        for value in cast(list[object], candidates):
            if not isinstance(value, dict):
                raise TypeError("ready-reserve ICMP peer emitted malformed evidence")
            candidate = cast(dict[str, object], value)
            generation = candidate.get("generation")
            ordinal = candidate.get("ordinal")
            acknowledged = candidate.get("acknowledged")
            if (
                not isinstance(generation, int)
                or not isinstance(ordinal, int)
                or not isinstance(acknowledged, int)
            ):
                raise TypeError(
                    "ready-reserve ICMP peer emitted malformed candidate evidence"
                )
            by_generation.setdefault(generation, {})[ordinal] = acknowledged
        for generation, ordinals in by_generation.items():
            if ordinals.get(0, 0) <= 0:
                raise RuntimeError(
                    "ready-reserve ICMP peer did not acknowledge the active session for "
                    f"generation {generation}"
                )
            if not any(ordinal > 0 for ordinal in ordinals):
                raise RuntimeError(
                    "ready-reserve ICMP peer did not exercise reserve negotiation for "
                    f"generation {generation}"
                )
            if any(count <= 0 for count in ordinals.values()):
                raise RuntimeError(
                    "ready-reserve ICMP peer left an observed candidate unacknowledged "
                    f"in generation {generation}"
                )


class AlpineLossyIcmpPeerV1:
    """Root-owned packet interceptor kept outside the production process."""

    def __init__(
        self,
        profile: PeerEvidenceProfileV1 = PeerEvidenceProfileV1.CERTIFIED_LOSS_STRESS,
    ) -> None:
        self._profile = profile
        self._script = (
            LossyNegotiationScriptV1(
                certified_ready_gap_seconds=CERTIFIED_READY_PUBLICATION_GAP_SECONDS
            )
            if profile is PeerEvidenceProfileV1.CERTIFIED_LOSS_STRESS
            else LossyNegotiationScriptV1((FaultStepV1.pass_controls(),))
        )
        self._ready = threading.Event()
        self._sniffer: Any | None = None
        self._reply_socket: Any | None = None
        self._callback_error: Exception | None = None
        self._rule_installed = False
        self._seen_packet_order: deque[tuple[int, int, int, bytes]] = deque()
        self._seen_packets: set[tuple[int, int, int, bytes]] = set()

    @classmethod
    def ready_reserve(cls) -> Self:
        return cls(PeerEvidenceProfileV1.READY_RESERVE)

    def __enter__(self) -> Self:
        self._install_drop_rule()
        try:
            self._start_sniffer()
        except BaseException:
            try:
                self._stop_sniffer()
            finally:
                self._remove_drop_rule()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> Literal[False]:
        cleanup_error: Exception | None = None
        try:
            self._stop_sniffer()
        except LOSSY_PEER_OPERATION_ERRORS as error:
            cleanup_error = error
        try:
            self._remove_drop_rule()
        except LOSSY_PEER_OPERATION_ERRORS as error:
            if cleanup_error is None:
                cleanup_error = error
            else:
                cleanup_error.add_note(f"drop-rule cleanup also failed: {error}")
        self._write_evidence()
        callback_error = self._callback_error
        if exc is not None:
            if callback_error is not None:
                exc.add_note(f"lossy ICMP peer callback failed: {callback_error}")
            if cleanup_error is not None:
                exc.add_note(f"lossy ICMP peer cleanup failed: {cleanup_error}")
            return False
        if callback_error is not None:
            raise RuntimeError("lossy ICMP peer callback failed") from callback_error
        if cleanup_error is not None:
            raise cleanup_error
        if self._profile is PeerEvidenceProfileV1.CERTIFIED_LOSS_STRESS:
            self._script.validate_complete_stress()
        else:
            self._script.validate_ready_transport()
        return False

    def environment(self, base: Mapping[str, str]) -> dict[str, str]:
        return {**base, LOSSY_ICMP_PEER_ENV: LOSSY_ICMP_PEER_IPV4}

    def execution_identity(self) -> PeerExecutionIdentityV1:
        sniffer = self._sniffer
        thread = getattr(sniffer, "thread", None)
        thread_id = getattr(thread, "native_id", None)
        if not isinstance(thread_id, int):
            raise TypeError("lossy ICMP peer has no launched thread identity")
        process_id = os.getpid()
        start_ticks = linux_process_start_ticks(process_id, thread_id)
        if start_ticks is None:
            raise RuntimeError("lossy ICMP peer has no Linux start identity")
        return PeerExecutionIdentityV1(
            generation=1,
            process_id=process_id,
            thread_id=thread_id,
            start_ticks=start_ticks,
            profile=self._profile.value,
        )

    def _install_drop_rule(self) -> None:
        RUNNER.run(
            ["iptables", "-I", "OUTPUT", "1", *_CONTROL_REPLY_DROP_RULE],
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        self._rule_installed = True

    def _remove_drop_rule(self) -> None:
        if not self._rule_installed:
            return
        RUNNER.run(
            ["iptables", "-D", "OUTPUT", *_CONTROL_REPLY_DROP_RULE],
            timeout_seconds=DOCKER_CONTROL_TIMEOUT_SECONDS,
        )
        self._rule_installed = False

    def _start_sniffer(self) -> None:
        scapy = importlib.import_module("scapy.all")
        # Opening/closing an L3 socket for every ACK makes the fixture queue
        # obsolete negotiations faster than it can acknowledge them. Keep one
        # explicit socket for the sniffer's lifetime: fault-script delay is the
        # only intentional delay, not per-packet socket setup and teardown.
        self._reply_socket = scapy.resolve_iface("lo").l3socket()(iface="lo")
        self._sniffer = scapy.AsyncSniffer(
            iface="lo",
            filter=(
                "icmp[0] = 8 and ((icmp[8] = 0x10 and icmp[9:2] = 0x0301) "
                "or (icmp[8] = 0x00 and icmp[11:2] = 0x0301))"
            ),
            store=False,
            prn=self._observe_packet,
            started_callback=self._ready.set,
        )
        if self._sniffer is None:
            raise RuntimeError("lossy peer returned no sniffer")
        self._sniffer.start()
        if not self._ready.wait(LOSSY_PEER_READY_TIMEOUT_SECONDS):
            raise TimeoutError("lossy ICMP peer sniffer did not become ready")

    def _stop_sniffer(self) -> None:
        try:
            if self._sniffer is not None and self._sniffer.running:
                self._sniffer.stop(join=True)
        finally:
            self._sniffer = None
            if self._reply_socket is not None:
                self._reply_socket.close()
                self._reply_socket = None

    def _observe_packet(self, packet: Any) -> None:
        if self._callback_error is not None:
            return
        try:
            scapy = importlib.import_module("scapy.all")
            ICMP = scapy.ICMP
            IP = scapy.IP
            Raw = scapy.Raw

            if IP not in packet or ICMP not in packet or int(packet[ICMP].type) != 8:
                return
            if str(packet[IP].dst) != LOSSY_ICMP_PEER_IPV4:
                return
            payload = bytes(packet[ICMP].payload)
            packet_key = (
                int(packet[IP].id),
                int(packet[ICMP].id),
                int(packet[ICMP].seq),
                payload,
            )
            if packet_key in self._seen_packets:
                return
            self._seen_packets.add(packet_key)
            self._seen_packet_order.append(packet_key)
            if len(self._seen_packet_order) > SEEN_PACKET_CAPACITY:
                self._seen_packets.remove(self._seen_packet_order.popleft())
            acknowledgements = self._script.observe(payload)
            if not acknowledgements:
                return
            for acknowledged in acknowledgements:
                reply = (
                    IP(src=packet[IP].dst, dst=packet[IP].src, ttl=42)
                    / ICMP(
                        type="echo-reply",
                        code=0,
                        id=int(packet[ICMP].id),
                        seq=int(packet[ICMP].seq),
                    )
                    / Raw(load=acknowledged)
                )
                if self._reply_socket is None:
                    raise RuntimeError("lossy ICMP peer has no live ACK socket")
                self._reply_socket.send(reply)
        except LOSSY_PEER_OPERATION_ERRORS as error:
            self._callback_error = error

    def _write_evidence(self) -> None:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        evidence = self._script.evidence()
        evidence["profile"] = self._profile.value
        evidence["evidence_scope"] = "negotiation-transport-only"
        evidence["callback_error"] = (
            None if self._callback_error is None else repr(self._callback_error)
        )
        evidence_name = (
            "lossy-icmp-peer.json"
            if self._profile is PeerEvidenceProfileV1.CERTIFIED_LOSS_STRESS
            else "ready-reserve-icmp-peer.json"
        )
        (LOG_DIR / evidence_name).write_text(
            json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

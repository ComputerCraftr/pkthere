use crate::authority::{AuditDirection, WorkerAuditIdentity};
use crate::net::packet_transaction::PipelineStage;
use crate::net::packet_transaction::pipeline_audit::TestPipelinePause;
use crate::runtime_support::{
    ControlPlaneReadyV1, RuntimeConstructedV1, RuntimeServingV1, ShutdownControllerV1,
    WorkerBootstrapTokenV1,
};
use crate::test_timing::PIPELINE_READINESS_WAIT;
use std::net::UdpSocket;
use std::time::Instant;

pub(super) fn pipeline_readiness_tokens(
    shutdown: &ShutdownControllerV1,
) -> (
    RuntimeConstructedV1,
    ControlPlaneReadyV1,
    WorkerBootstrapTokenV1,
    WorkerBootstrapTokenV1,
) {
    let mut startup = RuntimeConstructedV1::new(1, Instant::now() + PIPELINE_READINESS_WAIT)
        .expect("pipeline readiness");
    let control_plane = startup
        .take_control_plane()
        .expect("pipeline control-plane readiness")
        .activate(shutdown)
        .expect("activate pipeline control plane");
    let c2u = startup
        .take_worker(WorkerAuditIdentity {
            worker: 0,
            direction: AuditDirection::ClientToUpstream,
        })
        .expect("pipeline C2U readiness");
    let u2c = startup
        .take_worker(WorkerAuditIdentity {
            worker: 0,
            direction: AuditDirection::UpstreamToClient,
        })
        .expect("pipeline U2C readiness");
    (startup, control_plane, c2u, u2c)
}

pub(super) fn await_pipeline_readiness(
    startup: RuntimeConstructedV1,
    control_plane: ControlPlaneReadyV1,
    shutdown: &ShutdownControllerV1,
    description: &str,
) -> RuntimeServingV1 {
    let serving = startup
        .workers_spawned()
        .unwrap_or_else(|error| panic!("{description} workers were not spawned: {error}"))
        .wait(shutdown)
        .unwrap_or_else(|error| panic!("{description} workers were not ready: {error}"))
        .serve(shutdown)
        .unwrap_or_else(|error| panic!("{description} runtime did not serve: {error}"));
    control_plane
        .wait_until_serving(shutdown)
        .unwrap_or_else(|error| panic!("{description} control plane did not serve: {error}"));
    serving
}

pub(super) fn receive_icmp_payload(socket: &UdpSocket, expected: &[u8]) -> std::io::Result<bool> {
    let mut packet = [0_u8; 512];
    loop {
        let (length, _) = socket.recv_from(&mut packet)?;
        if packet[..length].ends_with(expected) {
            return Ok(true);
        }
    }
}

pub(super) fn assert_opposite_sent(
    pause: &mut TestPipelinePause,
    paused_c2u: bool,
    stage: PipelineStage,
) {
    if !pause.wait_until_opposite_sent(PIPELINE_READINESS_WAIT) {
        pause.release();
        panic!(
            "opposite pipeline direction did not complete its send while {} was paused at {stage:?}; opposite progress: {:?}",
            if paused_c2u { "C2U" } else { "U2C" },
            pause.opposite_progress(),
        );
    }
}

pub(super) fn receive_exact(socket: &UdpSocket, expected: &[u8]) {
    let mut payload = [0_u8; 64];
    let (length, _) = socket
        .recv_from(&mut payload)
        .expect("receive pipeline payload");
    assert_eq!(&payload[..length], expected);
}

#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use crate::atomic_core::{acquire_epoch_lane, close_epoch_gate, epoch_gate_is_closed};
use crate::control_plane::ModeledPublicationBatchV1;
use crate::control_plane::WorkerSendPublicationCoordinatorV1;
use crate::control_plane::modeled_begin_worker_publication_generation;
use crate::control_plane::modeled_bind_worker_publication_activation;
use crate::control_plane::modeled_complete_worker_publication_generation;
use crate::control_plane::weakened_into_activation_without_retirement;
use crate::net::sock_mgr::worker_publication::WorkerPublicationResourceV1;
use crate::net::sock_mgr::worker_publication::worker_publication_test_support::publish_abandonment_for_model;
use crate::net::sock_mgr::worker_publication::{
    WorkerPublicationControlV1, WorkerPublicationProgressV1, WorkerPublicationResponseV1,
    WorkerPublicationRetirementV1, WorkerPublicationTransactionV1, modeled_ready_resource_v1,
    modeled_staged_resource_v1, modeled_worker_publication_abandonment_v1,
    modeled_worker_publication_v1,
};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use loom::sync::{Mutex, mpsc};
use loom::thread;

// These schedules move and drop the exact production publication endpoints,
// including three bounded deferred-SPSC arenas. Loom's default coroutine stack
// is too small for that real state. Keep the enlarged stack local to the single
// model actor so the state space and every publication interleaving remain
// unchanged.
const MODELED_PUBLICATION_STACK_BYTES: usize = 1 << 20;

impl WorkerPublicationResourceV1 for u64 {
    type Staged = Self;
    type Retired = Self;

    fn install_staged(&mut self, staged: Self::Staged) -> Self::Retired {
        std::mem::replace(self, staged)
    }
}

#[test]
#[doc = "pkthere-evidence|publication-actual-batch-retirement-before-gate|MANAGER-ACK-FINALITY-001|production-core|loom|net::sock_mgr::worker_publication_loom::actual_participant_batch_retires_both_resources_before_gate_visibility"]
fn actual_participant_batch_retires_both_resources_before_gate_visibility() {
    publication_model(actual_batch_visibility::<false>);
}

#[test]
#[should_panic(expected = "flow visibility preceded actual worker resource retirement")]
#[doc = "pkthere-evidence|publication-actual-batch-retirement-skipped|MANAGER-ACK-FINALITY-001|negative-control|loom|net::sock_mgr::worker_publication_loom::weakened_actual_participant_batch_opens_gate_before_resource_retirement"]
fn weakened_actual_participant_batch_opens_gate_before_resource_retirement() {
    publication_model(actual_batch_visibility::<true>);
}

// This proves the production batch's ACK/returned-resource/gate ordering, not
// listener socket topology or independently supplied Handshake activation.
fn actual_batch_visibility<const WEAK: bool>() {
    let retired = Arc::new(AtomicUsize::new(0));
    let replacement = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(AtomicU64::new(0));
    let closed = close_epoch_gate(Arc::clone(&gate))
        .expect("close actual epoch gate")
        .finish()
        .expect("drain actual gate");
    let endpoints = (0..2)
        .map(|_| {
            modeled_worker_publication_v1(
                1,
                modeled_ready_resource_v1(DropResource(Arc::clone(&retired))),
            )
            .expect("real worker publication endpoints")
        })
        .collect();
    let resources = (0..2)
        .map(|_| DropResource(Arc::clone(&replacement)))
        .collect();
    let (mut batch, workers) = ModeledPublicationBatchV1::prepare(endpoints, resources, closed);
    assert!(batch.pending());
    let mut workers = workers.into_iter();
    let first = workers.next().expect("first worker");
    let second = workers.next().expect("second worker");
    let install = thread::spawn(move || {
        let mut permit = first
            .begin_serving_iteration()
            .expect_for_model("first install");
        assert_eq!(
            permit.access().expect("actual first resource").generation(),
            2
        );
        permit.finish()
    });
    batch.service();
    let first = install.join().expect("first ACK actor");
    batch.service();
    assert!(
        batch.pending(),
        "first ACK cannot complete two-worker generation"
    );
    assert!(epoch_gate_is_closed(gate.load(Ordering::Acquire)));
    assert_eq!(retired.load(Ordering::Relaxed), 0);
    let install = thread::spawn(move || {
        let mut permit = second
            .begin_serving_iteration()
            .expect_for_model("second install");
        assert_eq!(
            permit
                .access()
                .expect("actual second resource")
                .generation(),
            2
        );
        permit.finish()
    });
    batch.service();
    let second = install.join().expect("second ACK actor");
    batch.service();
    assert!(!batch.pending());
    assert!(epoch_gate_is_closed(gate.load(Ordering::Acquire)));
    assert_eq!(retired.load(Ordering::Relaxed), 0);

    let reader_gate = Arc::clone(&gate);
    let reader_retired = Arc::clone(&retired);
    let reader = thread::spawn(move || {
        let lane = Arc::new(AtomicU64::new(1));
        match acquire_epoch_lane(reader_gate, lane) {
            Ok(permit) => {
                let observed = reader_retired.load(Ordering::Relaxed);
                permit.release().expect("release actual observer lane");
                Some(observed)
            }
            Err(_) => None,
        }
    });
    if WEAK {
        batch.complete_without_resource_retirement();
    } else {
        batch.complete();
    }
    let concurrent_observation = reader.join().expect("actual gate visibility reader");
    let permit = acquire_epoch_lane(Arc::clone(&gate), Arc::new(AtomicU64::new(1)))
        .expect("gate visible after consuming completion");
    let after_completion = retired.load(Ordering::Relaxed);
    permit
        .release()
        .expect("release actual postcompletion reader");
    first.exit_to_control_plane().expect("first normal exit");
    second.exit_to_control_plane().expect("second normal exit");
    batch.finish();
    assert_eq!(retired.load(Ordering::Relaxed), 2);
    assert_eq!(replacement.load(Ordering::Relaxed), 2);
    // Cleanup precedes the exact weak assertion, so Arc-leak panics cannot
    // masquerade as evidence that the retirement boundary is necessary.
    assert!(
        after_completion == 2 && concurrent_observation.is_none_or(|count| count == 2),
        "flow visibility preceded actual worker resource retirement"
    );
}

fn publication_model(body: fn()) {
    loom::model(move || {
        let result = thread::Builder::new()
            .stack_size(MODELED_PUBLICATION_STACK_BYTES)
            .spawn(body)
            .expect("spawn publication model owner")
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    });
}

#[derive(Debug)]
#[must_use]
pub(crate) struct DropResource(Arc<AtomicUsize>);

impl Drop for DropResource {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl WorkerPublicationResourceV1 for DropResource {
    type Staged = Self;
    type Retired = Self;

    fn install_staged(&mut self, staged: Self::Staged) -> Self::Retired {
        std::mem::replace(self, staged)
    }
}

#[must_use]
struct PublicationActivationProbeV1 {
    retired: Arc<AtomicUsize>,
    activated: Arc<AtomicUsize>,
}

impl PublicationActivationProbeV1 {
    fn complete(self) {
        assert_eq!(
            self.retired.load(Ordering::Acquire),
            1,
            "weakened publication exposed payload before ACK"
        );
        self.activated.fetch_add(1, Ordering::Release);
    }
}

fn complete_publication<Resource: WorkerPublicationResourceV1>(
    transaction: WorkerPublicationTransactionV1<Resource>,
) -> (
    WorkerPublicationControlV1<Resource>,
    WorkerPublicationResponseV1<Resource>,
) {
    match transaction.try_complete().into_result() {
        Ok(WorkerPublicationProgressV1::Complete { control, response }) => (control, response),
        Ok(WorkerPublicationProgressV1::Pending(_)) => panic!("publication response expected"),
        Err((_, error)) => panic!("publication completion failed: {error:?}"),
    }
}

fn begin_publication<Resource>(
    control: WorkerPublicationControlV1<Resource>,
    resource: Resource,
) -> WorkerPublicationTransactionV1<Resource>
where
    Resource: WorkerPublicationResourceV1<Staged = Resource>,
{
    match control.begin(modeled_staged_resource_v1(resource)) {
        Ok(transaction) => transaction,
        Err(failure) => {
            let error = failure.error;
            drop(failure.control);
            drop(failure.resource);
            panic!("publication begin failed: {error:?}");
        }
    }
}

fn collect_response<Resource: WorkerPublicationResourceV1>(
    mut control: WorkerPublicationControlV1<Resource>,
) -> (
    WorkerPublicationControlV1<Resource>,
    WorkerPublicationResponseV1<Resource>,
) {
    match control.try_collect_response() {
        Ok(Some(response)) => (control, response),
        Ok(None) => panic!("terminal response expected"),
        Err(error) => panic!("terminal response failed: {error:?}"),
    }
}

fn collect_terminal<Resource: WorkerPublicationResourceV1>(
    control: WorkerPublicationControlV1<Resource>,
    retirement: &mut WorkerPublicationRetirementV1<Resource>,
) -> WorkerPublicationResponseV1<Resource> {
    let (control, response) = collect_response(control);
    control.terminal_release();
    retirement.terminal_release();
    response
}

#[test]
#[doc = "pkthere-evidence|receiver-publication-physical-ack|RECEIVER-TRANSFER-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_worker_publication_returns_old_physical_resource"]
fn production_worker_publication_returns_old_physical_resource() {
    publication_model(|| {
        let (control, worker, mut retirement) =
            modeled_worker_publication_v1(1, modeled_ready_resource_v1(11_u64))
                .expect("core")
                .into_parts();
        let published = begin_publication(control, 22);
        assert_eq!(published.generation(), 2);
        let worker = thread::spawn(move || {
            let mut permit = worker.begin_serving_iteration().expect_for_model("install");
            let access = permit.access().expect("installed generation");
            assert_eq!(access.generation(), 2);
            assert_eq!(*access.modeled_resource(), 22);
            permit.finish()
        });
        let worker = worker.join().expect("worker");
        let (control, ack) = complete_publication(published);
        let WorkerPublicationResponseV1::Installed(ack) = ack else {
            panic!("installation acknowledgement expected");
        };
        assert_eq!(ack.into_retired_resource(), 11);
        worker.exit_to_control_plane().expect("worker exit");
        let response = collect_terminal(control, &mut retirement);
        let WorkerPublicationResponseV1::Exited(exit) = response else {
            panic!("worker exit expected");
        };
        assert_eq!(exit.generation(), 2);
        assert_eq!(exit.into_resources(), [Some(22), None, None]);
    });
}

#[test]
#[doc = "pkthere-evidence|worker-publication-boundary-service|WORKER-SEND-PUBLICATION-001|production-core|loom|net::sock_mgr::worker_publication_loom::installed_resource_borrow_cannot_install_a_pending_generation"]
fn installed_resource_borrow_cannot_install_a_pending_generation() {
    publication_model(|| {
        let initial_drops = Arc::new(AtomicUsize::new(0));
        let replacement_drops = Arc::new(AtomicUsize::new(0));
        let (control, worker, mut retirement) = modeled_worker_publication_v1(
            1,
            modeled_ready_resource_v1(DropResource(Arc::clone(&initial_drops))),
        )
        .expect("core")
        .into_parts();
        let mut initial_permit = worker
            .begin_serving_iteration()
            .expect_for_model("mint initial serving permit before replacement publication");
        let transaction = begin_publication(control, DropResource(Arc::clone(&replacement_drops)));
        let worker_initial_drops = Arc::clone(&initial_drops);
        let worker_replacement_drops = Arc::clone(&replacement_drops);
        let (borrowed_tx, borrowed_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let installed = initial_permit.access().expect("installed resource");
            assert_eq!(installed.generation(), 1);
            assert_eq!(worker_initial_drops.load(Ordering::Relaxed), 0);
            assert_eq!(installed.modeled_resource().0.load(Ordering::Relaxed), 0);
            borrowed_tx.send(()).expect("publish installed borrow");
            resume_rx.recv().expect("resume boundary service");
            let worker = initial_permit.finish();
            let mut permit = worker
                .begin_serving_iteration()
                .expect_for_model("service publication boundary");
            let installed = permit.access().expect("replacement resource");
            assert_eq!(installed.generation(), 2);
            assert_eq!(worker_replacement_drops.load(Ordering::Relaxed), 0);
            assert_eq!(installed.modeled_resource().0.load(Ordering::Relaxed), 0);
            permit.finish()
        });
        borrowed_rx.recv().expect("observe installed borrow");
        let transaction = match transaction.try_complete().into_result() {
            Ok(WorkerPublicationProgressV1::Pending(transaction)) => transaction,
            _ => panic!("installed resource borrow completed pending publication"),
        };
        resume_tx.send(()).expect("allow boundary service");
        let worker = worker.join().expect("worker");
        let (control, response) = complete_publication(transaction);
        let WorkerPublicationResponseV1::Installed(ack) = response else {
            panic!("installation acknowledgement expected");
        };
        drop(ack.into_retired_resource());
        assert_eq!(initial_drops.load(Ordering::Relaxed), 1);
        worker.exit_to_control_plane().expect("worker exit");
        let response = collect_terminal(control, &mut retirement);
        let WorkerPublicationResponseV1::Exited(exit) = response else {
            panic!("worker exit expected");
        };
        drop(exit.into_resources());
        assert_eq!(replacement_drops.load(Ordering::Relaxed), 1);
    });
}

#[test]
#[doc = "pkthere-evidence|receiver-publication-pending-generation|RECEIVER-TRANSFER-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_worker_publication_never_accepts_a_second_unacked_generation"]
fn production_worker_publication_never_accepts_a_second_unacked_generation() {
    publication_model(|| {
        let (control, worker, mut retirement) =
            modeled_worker_publication_v1(1, modeled_ready_resource_v1(1_u64))
                .expect("core")
                .into_parts();
        let published = begin_publication(control, 2);
        assert_eq!(published.generation(), 2);
        // The control endpoint is physically owned by `published`, so a
        // second publication cannot be expressed before this generation has
        // one terminal response.
        let mut permit = worker.begin_serving_iteration().expect_for_model("install");
        assert_eq!(permit.access().expect("resource").generation(), 2);
        let worker = permit.finish();
        let (control, response) = complete_publication(published);
        assert!(matches!(
            response,
            WorkerPublicationResponseV1::Installed(_)
        ));
        worker.exit_to_control_plane().expect("exit");
        let exit = collect_terminal(control, &mut retirement);
        assert!(matches!(exit, WorkerPublicationResponseV1::Exited(_)));
    });
}

#[test]
#[doc = "pkthere-evidence|worker-publication-stale-serving-permit|WORKER-SEND-PUBLICATION-001|production-core|loom|net::sock_mgr::worker_publication_loom::production_stale_serving_permit_cannot_borrow_a_new_generation"]
fn production_stale_serving_permit_cannot_borrow_a_new_generation() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let (control, worker, mut retirement) =
                    modeled_worker_publication_v1(1, modeled_ready_resource_v1(11_u64))
                        .expect("core")
                        .into_parts();
                let mut first = worker
                    .begin_serving_iteration()
                    .expect_for_model("mint first-generation transaction");
                assert_eq!(first.access().expect("first resource").generation(), 1);
                let publication = begin_publication(control, 22);
                let worker = first.finish();
                let mut current = worker
                    .begin_serving_iteration()
                    .expect_for_model("install second generation");
                assert_eq!(current.access().expect("current permit").generation(), 2);
                let worker = current.finish();
                let (control, response) = complete_publication(publication);
                assert!(matches!(
                    response,
                    WorkerPublicationResponseV1::Installed(_)
                ));
                worker.exit_to_control_plane().expect("worker exit");
                let response = collect_terminal(control, &mut retirement);
                assert!(matches!(response, WorkerPublicationResponseV1::Exited(_)));
            })
            .unwrap_or_else(|_| panic!("spawn serving transaction owner"))
            .join()
            .unwrap_or_else(|_| panic!("serving transaction owner"));
    });
}

#[test]
#[doc = "pkthere-evidence|worker-publication-ready-before-ack|WORKER-SEND-PUBLICATION-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_worker_publication_cannot_ack_before_consuming_a_ready_resource"]
fn production_worker_publication_cannot_ack_before_consuming_a_ready_resource() {
    publication_model(|| {
        let (control, worker, mut retirement) =
            modeled_worker_publication_v1(1, modeled_ready_resource_v1(11_u64))
                .expect("core")
                .into_parts();
        let publication = begin_publication(control, 22);
        let install = thread::spawn(move || {
            let mut permit = worker
                .begin_serving_iteration()
                .expect_for_model("install ready resource");
            let generation = permit.access().expect("installed resource").generation();
            (permit.finish(), generation)
        });
        let progress = publication.try_complete().into_result();
        // The only operation that can consume the sealed ready token is the
        // participant's concrete service transaction. The control-plane poll
        // may race before or after that linearization point.
        let (worker, generation) = install.join().expect("worker installation actor");
        assert_eq!(generation, 2);
        let (control, response) = match progress {
            Ok(WorkerPublicationProgressV1::Pending(publication)) => {
                complete_publication(publication)
            }
            Ok(WorkerPublicationProgressV1::Complete { control, response }) => (control, response),
            Err((_, error)) => panic!("publication collection failed: {error:?}"),
        };
        let WorkerPublicationResponseV1::Installed(ack) = response else {
            panic!("only an installed resource can acknowledge publication")
        };
        assert_eq!(ack.into_retired_resource(), 11);
        worker.exit_to_control_plane().expect("worker exit");
        let terminal = collect_terminal(control, &mut retirement);
        assert!(matches!(terminal, WorkerPublicationResponseV1::Exited(_)));
    });
}

#[test]
#[doc = "pkthere-evidence|handshake-payload-publication-race|MANAGER-ACK-FINALITY-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_payload_activation_waits_for_ack_collection_and_retirement"]
fn production_payload_activation_waits_for_ack_collection_and_retirement() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let retired_drops = Arc::new(AtomicUsize::new(0));
                let replacement_drops = Arc::new(AtomicUsize::new(0));
                let activated = Arc::new(AtomicUsize::new(0));
                let mut coordinator = WorkerSendPublicationCoordinatorV1::modeled_new(1);
                modeled_begin_worker_publication_generation(&mut coordinator)
                    .expect("begin exact coordinator generation");
                let pending_activation = modeled_bind_worker_publication_activation(
                    &mut coordinator,
                    PublicationActivationProbeV1 {
                        retired: Arc::clone(&retired_drops),
                        activated: Arc::clone(&activated),
                    },
                )
                .expect("bind activation to exact coordinator generation");
                let (control, worker, mut retirement) = modeled_worker_publication_v1(
                    1,
                    modeled_ready_resource_v1(DropResource(Arc::clone(&retired_drops))),
                )
                .expect("core")
                .into_parts();
                let publication =
                    begin_publication(control, DropResource(Arc::clone(&replacement_drops)));
                let worker = thread::Builder::new()
                    .stack_size(1 << 20)
                    .spawn(move || {
                        let mut permit = worker
                            .begin_serving_iteration()
                            .expect_for_model("install replacement publication");
                        let installed = permit.access().expect("installed publication");
                        assert_eq!(installed.generation(), 2);
                        permit.finish()
                    })
                    .expect("spawn publication participant");

                let progress = publication.try_complete().into_result();
                assert_eq!(activated.load(Ordering::Acquire), 0);
                let worker = worker.join().expect("worker publication service");
                let (control, response) = match progress {
                    Ok(WorkerPublicationProgressV1::Pending(publication)) => {
                        complete_publication(publication)
                    }
                    Ok(WorkerPublicationProgressV1::Complete { control, response }) => {
                        (control, response)
                    }
                    Err((_, error)) => panic!("publication collection failed: {error:?}"),
                };
                let WorkerPublicationResponseV1::Installed(ack) = response else {
                    panic!("installed publication ACK expected")
                };
                drop(ack.into_retired_resource());
                let retired = modeled_complete_worker_publication_generation(&mut coordinator)
                    .expect("complete exact coordinator retirement");
                pending_activation
                    .authorize_after_retirement(retired)
                    .into_activation()
                    .complete();
                assert_eq!(activated.load(Ordering::Acquire), 1);

                worker.exit_to_control_plane().expect("worker exit");
                let terminal = collect_terminal(control, &mut retirement);
                let WorkerPublicationResponseV1::Exited(exit) = terminal else {
                    panic!("worker exit expected")
                };
                drop(exit.into_resources());
                assert_eq!(replacement_drops.load(Ordering::Acquire), 1);
            })
            .expect("spawn publication controller")
            .join()
            .expect("publication controller");
    });
}

#[test]
#[should_panic(expected = "weakened publication exposed payload before ACK")]
#[doc = "pkthere-evidence|handshake-payload-publication-race-weakened|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::sock_mgr::worker_publication_loom::weakened_payload_activation_before_ack_is_detected"]
fn weakened_payload_activation_before_ack_is_detected() {
    loom::model(|| {
        thread::Builder::new()
            .stack_size(1 << 20)
            .spawn(|| {
                let retired_drops = Arc::new(AtomicUsize::new(0));
                let activated = Arc::new(AtomicUsize::new(0));
                let mut coordinator = WorkerSendPublicationCoordinatorV1::modeled_new(1);
                modeled_begin_worker_publication_generation(&mut coordinator)
                    .expect("begin exact coordinator generation");
                let pending_activation = modeled_bind_worker_publication_activation(
                    &mut coordinator,
                    PublicationActivationProbeV1 {
                        retired: Arc::clone(&retired_drops),
                        activated,
                    },
                )
                .expect("bind activation to exact coordinator generation");
                let (control, _worker, _retirement) = modeled_worker_publication_v1(
                    1,
                    modeled_ready_resource_v1(DropResource(Arc::clone(&retired_drops))),
                )
                .expect("core")
                .into_parts();
                let publication =
                    begin_publication(control, DropResource(Arc::new(AtomicUsize::new(0))));
                let activation = weakened_into_activation_without_retirement(pending_activation);
                activation.complete();
                drop(publication);
            })
            .expect("spawn weakened publication controller")
            .join()
            .unwrap_or_else(|_| panic!("weakened publication exposed payload before ACK"));
    });
}

#[test]
#[should_panic(expected = "handshake activation received a foreign publication retirement")]
#[doc = "pkthere-evidence|handshake-payload-publication-foreign-permit|WORKER-SEND-PUBLICATION-001|negative-control|loom|net::sock_mgr::worker_publication_loom::foreign_publication_retirement_cannot_authorize_activation"]
fn foreign_publication_retirement_cannot_authorize_activation() {
    loom::model(|| {
        let mut owner = WorkerSendPublicationCoordinatorV1::modeled_new(1);
        modeled_begin_worker_publication_generation(&mut owner).expect("begin owner generation");
        let pending = modeled_bind_worker_publication_activation(&mut owner, ())
            .expect("bind owner activation");
        let mut foreign = WorkerSendPublicationCoordinatorV1::modeled_new(2);
        modeled_begin_worker_publication_generation(&mut foreign)
            .expect("begin foreign generation");
        let foreign_retirement = modeled_complete_worker_publication_generation(&mut foreign)
            .expect("complete foreign retirement");
        let _authorized = pending.authorize_after_retirement(foreign_retirement);
    });
}

#[test]
#[doc = "pkthere-evidence|receiver-publication-worker-exit|RECEIVER-TRANSFER-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_worker_exit_transfers_installed_resource_to_control_plane"]
fn production_worker_exit_transfers_installed_resource_to_control_plane() {
    publication_model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let (control, worker, mut retirement) = modeled_worker_publication_v1(
            1,
            modeled_ready_resource_v1(DropResource(Arc::clone(&drops))),
        )
        .expect("core")
        .into_parts();
        worker.exit_to_control_plane().expect("publish exit");
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        let response = collect_terminal(control, &mut retirement);
        let WorkerPublicationResponseV1::Exited(exit) = response else {
            panic!("worker exit expected");
        };
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        drop(exit.into_resources());
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    });
}

#[test]
#[should_panic(expected = "Arc leaked.")]
#[doc = "pkthere-evidence|receiver-publication-lost-control-abandonment|RECEIVER-TRANSFER-001|negative-control|loom|net::sock_mgr::worker_publication_loom::abandonment_control_drop_retains_response_lane_and_physical_owner"]
fn abandonment_control_drop_retains_response_lane_and_physical_owner() {
    publication_model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let (control, worker, mut retirement) = modeled_worker_publication_v1(
            1,
            modeled_ready_resource_v1(DropResource(Arc::clone(&drops))),
        )
        .expect("core")
        .into_parts();
        drop(control);
        worker
            .exit_to_control_plane()
            .expect("publish worker terminal");
        assert!(retirement.try_collect().expect("retirement lane").is_none());
        retirement.terminal_release();
        assert_eq!(
            drops.load(Ordering::Relaxed),
            0,
            "armed control Drop must retain its response lane and physical owner"
        );
    });
}

#[test]
#[doc = "pkthere-evidence|receiver-publication-exit-before-install|RECEIVER-TRANSFER-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_worker_exit_returns_uninstalled_staged_resource_to_control_plane"]
fn production_worker_exit_returns_uninstalled_staged_resource_to_control_plane() {
    publication_model(|| {
        let (control, worker, mut retirement) =
            modeled_worker_publication_v1(1, modeled_ready_resource_v1(11_u64))
                .expect("core")
                .into_parts();
        let publication = begin_publication(control, 22);
        assert_eq!(publication.generation(), 2);
        worker
            .exit_to_control_plane()
            .expect("publish terminal participation");
        let (control, response) = complete_publication(publication);
        let WorkerPublicationResponseV1::Exited(exit) = response else {
            panic!("worker exit expected");
        };
        assert_eq!(exit.generation(), 1);
        assert_eq!(exit.staged_generation(), Some(2));
        assert_eq!(exit.into_resources(), [Some(11), Some(22), None]);
        control.terminal_release();
        retirement.terminal_release();
    });
}

#[test]
#[doc = "pkthere-evidence|receiver-publication-exit-after-ack|RECEIVER-TRANSFER-001|primitive-only|loom|net::sock_mgr::worker_publication_loom::production_worker_exit_preserves_resources_after_uncollected_install_ack"]
fn production_worker_exit_preserves_resources_after_uncollected_install_ack() {
    let model_completed = run_worker_exit_after_uncollected_install_ack_model();
    assert!(
        model_completed,
        "all modeled exit-after-ACK schedules must preserve both physical owners"
    );
}

fn run_worker_exit_after_uncollected_install_ack_model() -> bool {
    publication_model(|| {
        let (control, worker, mut retirement) =
            modeled_worker_publication_v1(1, modeled_ready_resource_v1(11_u64))
                .expect("core")
                .into_parts();
        let publication = begin_publication(control, 22);
        let mut permit = worker.begin_serving_iteration().expect_for_model("install");
        assert_eq!(permit.access().expect("resource").generation(), 2);
        let worker = permit.finish();

        // Leave the install ACK uncollected. The capacity-two response lane
        // must preserve both the old-resource ACK and terminal installed
        // resource without dropping either physical owner on the worker.
        worker
            .exit_to_control_plane()
            .expect("terminal response fits response lane");
        let (control, installed) = complete_publication(publication);
        let WorkerPublicationResponseV1::Installed(ack) = installed else {
            panic!("installation acknowledgement expected");
        };
        assert_eq!(ack.into_retired_resource(), 11);
        let exited = collect_terminal(control, &mut retirement);
        let WorkerPublicationResponseV1::Exited(exit) = exited else {
            panic!("worker exit expected");
        };
        assert_eq!(exit.into_resources(), [Some(22), None, None]);
    });
    true
}

#[test]
#[should_panic(expected = "Arc leaked.")]
#[doc = "pkthere-evidence|receiver-publication-unwind-retention|RECEIVER-TRANSFER-001|negative-control|loom|net::sock_mgr::worker_publication_loom::abandonment_worker_unwind_retains_resources_without_protocol_cleanup"]
fn abandonment_worker_unwind_retains_resources_without_protocol_cleanup() {
    publication_model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut control, abandonment, mut retirement) = modeled_worker_publication_abandonment_v1(
            1,
            modeled_ready_resource_v1(DropResource(Arc::clone(&drops))),
        )
        .expect("core")
        .into_parts();
        let worker = thread::spawn(move || abandonment.publish_fixed_evidence());
        let retained = worker.join().expect("retaining abandoned worker state");
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        assert!(
            control
                .try_collect_response()
                .expect("response lane remains valid")
                .is_none()
        );
        assert!(
            retirement
                .try_collect()
                .expect("retirement lane remains valid")
                .is_none()
        );
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        retained.release_after_observation();
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    });
}

#[test]
#[should_panic(expected = "Arc leaked.")]
#[doc = "pkthere-evidence|receiver-publication-control-unwind-retention|WORKER-SEND-PUBLICATION-001|negative-control|loom|net::sock_mgr::worker_publication_loom::abandonment_control_transaction_never_closes_or_cleans_publication_state"]
fn abandonment_control_transaction_never_closes_or_cleans_publication_state() {
    publication_model(|| {
        let initial_drops = Arc::new(AtomicUsize::new(0));
        let replacement_drops = Arc::new(AtomicUsize::new(0));
        let (control, worker, mut retirement) = modeled_worker_publication_v1(
            1,
            modeled_ready_resource_v1(DropResource(Arc::clone(&initial_drops))),
        )
        .expect("core")
        .into_parts();
        let transaction = begin_publication(control, DropResource(Arc::clone(&replacement_drops)));

        let abandon = thread::spawn(move || publish_abandonment_for_model(transaction));
        let install = thread::spawn(move || {
            let mut permit = worker
                .begin_serving_iteration()
                .expect_for_model("publication remains installable after control abandonment");
            assert_eq!(permit.access().expect("installed resource").generation(), 2);
            permit.finish()
        });
        let retained_control = abandon.join().expect("abandon transaction");
        let _retained_worker = install.join().expect("install publication");

        assert_eq!(initial_drops.load(Ordering::Relaxed), 0);
        assert_eq!(replacement_drops.load(Ordering::Relaxed), 0);
        assert!(retained_control.is_retained_for_observation());
        assert!(retirement.try_collect().expect("retirement lane").is_none());
    });
}

#[test]
#[should_panic(expected = "Arc leaked.")]
#[doc = "pkthere-evidence|receiver-publication-unwind-after-control-loss|RECEIVER-TRANSFER-001|negative-control|loom|net::sock_mgr::worker_publication_loom::abandonment_worker_unwind_after_control_loss_never_finalizes_physical_resources"]
fn abandonment_worker_unwind_after_control_loss_never_finalizes_physical_resources() {
    publication_model(|| {
        let drops = Arc::new(AtomicUsize::new(0));
        let (control, abandonment, mut retirement) = modeled_worker_publication_abandonment_v1(
            1,
            modeled_ready_resource_v1(DropResource(Arc::clone(&drops))),
        )
        .expect("core")
        .into_parts();
        drop(control);
        let retained = thread::spawn(move || abandonment.publish_fixed_evidence())
            .join()
            .expect("retaining abandoned worker state");
        assert_eq!(
            drops.load(Ordering::Relaxed),
            0,
            "a worker must retain bounded ownership after losing its retirement owner"
        );
        assert!(retirement.try_collect().expect("retirement lane").is_none());
        assert_eq!(drops.load(Ordering::Relaxed), 0);
        retained.release_after_observation();
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    });
}

#[test]
#[should_panic(
    expected = "weakened receiver publication exposed a generation without its resource"
)]
#[doc = "pkthere-evidence|receiver-publication-weakened-split|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::sock_mgr::worker_publication_loom::weakened_split_receiver_generation_exposes_missing_resource"]
fn weakened_split_receiver_generation_exposes_missing_resource() {
    loom::model(|| {
        let generation = Arc::new(AtomicU64::new(1));
        let resource = Arc::new(Mutex::new(None::<u64>));
        let (generation_ready, observe_generation) = mpsc::channel();
        let (observed, finish_publication) = mpsc::channel();

        let writer_generation = Arc::clone(&generation);
        let writer_resource = Arc::clone(&resource);
        let writer = thread::spawn(move || {
            writer_generation.store(2, Ordering::Release);
            generation_ready
                .send(())
                .expect("publish scalar generation");
            finish_publication.recv().expect("reader observation");
            *writer_resource.lock().expect("late resource publication") = Some(2);
        });

        let reader_generation = Arc::clone(&generation);
        let reader_resource = Arc::clone(&resource);
        let reader = thread::spawn(move || {
            observe_generation.recv().expect("generation publication");
            let published = reader_generation.load(Ordering::Acquire);
            let receiver = *reader_resource.lock().expect("resource observation");
            observed.send(()).expect("release weakened writer");
            assert!(
                published != 2 || receiver == Some(2),
                "weakened receiver publication exposed a generation without its resource"
            );
        });

        reader.join().expect("reader actor");
        writer.join().expect("writer actor");
    });
}

use crate::atomic_core::ActiveSinkTransactionCoreV1;
use crate::atomic_core::DeferredSinkResourceV1;
use crate::atomic_core::PrinterSinkBootstrapCoreV1;
use crate::atomic_core::SinkDegradationCapabilityV1;
use crate::atomic_core::SinkHandoffResultV1::Active;
use crate::atomic_core::SinkHandoffResultV1::Degraded;
use crate::atomic_core::StartupSinkTransactionCoreV1;
use crate::authority::AtomicProtocolId::DiagnosticOutputFailure;
use crate::authority::AtomicProtocolId::DiagnosticSinkLifecycleV1;
use crate::authority::AtomicProtocolId::PrinterReadinessPublicationV1;
use crate::authority::AtomicProtocolId::StartupOutputLifecycle;
use crate::authority::AuditedOperationScope;
use crate::authority::AuthorityAtomic;
use crate::authority::AuthorityOnceLock;
use crate::authority::OperationId::DiagnosticDeadlineWait;
use crate::authority::OperationId::DiagnosticReadinessPublish;
use crate::authority::OperationId::DiagnosticSinkWrite;
use crate::authority::ReviewedSynchronizationOwnerV1;
use crate::authority::SealedConsumingTransactionV1;
use crate::authority::audited_operation;
use crate::authority::clone_shared_owner;
#[cfg(not(test))]
use crate::authority::deferred_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::authority::tags::Diagnostic;
use crate::authority::tags::DiagnosticCounter;
use crate::deferred_observability::DiagnosticConsumerBootstrapV1;
use crate::deferred_observability::DiagnosticLevelV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticSinkRouteV1;
use crate::deferred_observability::DiagnosticSinkRouteV1::Stderr;
use crate::deferred_observability::DiagnosticSinkRouteV1::Stdout;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::fmt;
use std::io::{self, Write};
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

static STDOUT_BROKEN: StdoutFailureLatchV1 = StdoutFailureLatchV1 {
    inner: AuthorityAtomic::new_bool(false, DiagnosticOutputFailure),
};
static STARTUP_OUTPUT_OPEN: StartupOutputGateV1 = StartupOutputGateV1 {
    inner: AuthorityAtomic::new_bool(true, StartupOutputLifecycle),
};

struct StdoutFailureLatchV1 {
    inner: AuthorityAtomic<DiagnosticCounter, AtomicBool>,
}

impl ReviewedSynchronizationOwnerV1 for StdoutFailureLatchV1 {}

impl Deref for StdoutFailureLatchV1 {
    type Target = AuthorityAtomic<DiagnosticCounter, AtomicBool>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

struct StartupOutputGateV1 {
    inner: AuthorityAtomic<Diagnostic, AtomicBool>,
}

impl ReviewedSynchronizationOwnerV1 for StartupOutputGateV1 {}

impl Deref for StartupOutputGateV1 {
    type Target = AuthorityAtomic<Diagnostic, AtomicBool>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

#[must_use]
pub(crate) struct StartupSinkTransactionV1 {
    transaction: StartupSinkCoreV1,
}

#[must_use]
pub(crate) struct DiagnosticPrinterV1 {
    transaction: ActiveSinkCoreV1,
}

#[must_use = "printer bootstrap must transfer exclusive sink ownership or degrade"]
pub(crate) struct PrinterBootstrapV1 {
    transaction: std::mem::ManuallyDrop<Option<PrinterSinkBootstrapStateV1>>,
    ready: std::mem::ManuallyDrop<Option<PrinterReadinessProducerV1>>,
}

#[must_use = "bound printer bootstrap must publish readiness and terminalize its sink"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundPrinterBootstrapV1 {
    printer: Option<std::mem::ManuallyDrop<PrinterBootstrapV1>>,
    consumer: Option<std::mem::ManuallyDrop<DiagnosticConsumerBootstrapV1>>,
    active: bool,
}

#[must_use]
pub(crate) struct SupervisorReadinessV1 {
    ready: PrinterReadinessConsumerV1,
    degradation: SinkDegradationStateV1,
}

struct PrinterReadinessSharedV1 {
    published: AuthorityAtomic<Diagnostic, AtomicBool>,
    thread: AuthorityOnceLock<Diagnostic, std::thread::Thread>,
}

#[cfg(test)]
std::thread_local! {
    static TEST_PRINTER_READINESS_PRODUCER_ABANDONMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TEST_PRINTER_READINESS_CONSUMER_ABANDONMENTS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_printer_readiness_producer_abandonment() {
    #[cfg(test)]
    TEST_PRINTER_READINESS_PRODUCER_ABANDONMENTS
        .with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(11));
}

fn record_printer_readiness_consumer_abandonment() {
    #[cfg(test)]
    TEST_PRINTER_READINESS_CONSUMER_ABANDONMENTS
        .with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(12));
}

#[cfg(test)]
fn reset_printer_readiness_abandonments_for_test() {
    TEST_PRINTER_READINESS_PRODUCER_ABANDONMENTS.with(|count| count.set(0));
    TEST_PRINTER_READINESS_CONSUMER_ABANDONMENTS.with(|count| count.set(0));
}

#[cfg(test)]
fn printer_readiness_abandonments_for_test() -> (u64, u64) {
    (
        TEST_PRINTER_READINESS_PRODUCER_ABANDONMENTS.with(std::cell::Cell::get),
        TEST_PRINTER_READINESS_CONSUMER_ABANDONMENTS.with(std::cell::Cell::get),
    )
}

#[must_use]
struct PrinterReadinessProducerV1 {
    shared: Option<std::mem::ManuallyDrop<Arc<PrinterReadinessSharedV1>>>,
}

#[must_use]
struct PrinterReadinessConsumerV1 {
    shared: Option<std::mem::ManuallyDrop<Arc<PrinterReadinessSharedV1>>>,
}

fn printer_readiness_v1() -> (PrinterReadinessProducerV1, PrinterReadinessConsumerV1) {
    let shared = Arc::new(PrinterReadinessSharedV1 {
        published: AuthorityAtomic::new_bool(false, PrinterReadinessPublicationV1),
        thread: AuthorityOnceLock::new(),
    });
    (
        PrinterReadinessProducerV1 {
            shared: Some(std::mem::ManuallyDrop::new(clone_shared_owner(&shared))),
        },
        PrinterReadinessConsumerV1 {
            shared: Some(std::mem::ManuallyDrop::new(shared)),
        },
    )
}

impl PrinterReadinessProducerV1 {
    fn shared(&self) -> &Arc<PrinterReadinessSharedV1> {
        self.shared.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "printer readiness producer lost its exact shared owner",
            )
        })
    }

    fn release(mut self) {
        let shared = self.shared.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "printer readiness producer released its shared owner twice",
            )
        });
        drop(std::mem::ManuallyDrop::into_inner(shared));
    }
}

impl Drop for PrinterReadinessProducerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-logging-printerreadinessproducer-drop|drop"]
    fn drop(&mut self) {
        if self.shared.is_some() {
            record_printer_readiness_producer_abandonment();
        }
    }
}

impl PrinterReadinessConsumerV1 {
    fn shared(&self) -> &Arc<PrinterReadinessSharedV1> {
        self.shared.as_deref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "printer readiness consumer lost its exact shared owner",
            )
        })
    }

    fn release(mut self) {
        let shared = self.shared.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "printer readiness consumer released its shared owner twice",
            )
        });
        drop(std::mem::ManuallyDrop::into_inner(shared));
    }
}

impl Drop for PrinterReadinessConsumerV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-logging-printerreadinessconsumer-drop|drop"]
    fn drop(&mut self) {
        if self.shared.is_some() {
            record_printer_readiness_consumer_abandonment();
        }
    }
}

type SinkStateV1 = AuthorityAtomic<Diagnostic, AtomicU8>;
type StartupSinkCoreV1 =
    StartupSinkTransactionCoreV1<SinkStateV1, Box<dyn DiagnosticSinkBackendV1>>;
type PrinterSinkBootstrapStateV1 =
    PrinterSinkBootstrapCoreV1<SinkStateV1, Box<dyn DiagnosticSinkBackendV1>>;
type SinkDegradationStateV1 = SinkDegradationCapabilityV1<SinkStateV1>;
type ActiveSinkCoreV1 = ActiveSinkTransactionCoreV1<SinkStateV1, Box<dyn DiagnosticSinkBackendV1>>;

#[doc = "pkthere-output-protocol|backend"]
trait DiagnosticSinkBackendV1: Send {
    fn emit_stdout(&mut self, arguments: fmt::Arguments<'_>);
    fn emit_stderr(&mut self, arguments: fmt::Arguments<'_>);
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct DiagnosticEmissionObserverV1 {
    frames: Arc<std::sync::Mutex<Vec<String>>>,
}

#[cfg(test)]
impl DiagnosticEmissionObserverV1 {
    pub(crate) fn frames(&self) -> Vec<String> {
        self.frames
            .lock()
            .expect("diagnostic frame observer")
            .clone()
    }
}

#[cfg(test)]
struct ObservedDiagnosticSinkV1 {
    frames: Arc<std::sync::Mutex<Vec<String>>>,
}

#[cfg(test)]
impl DiagnosticSinkBackendV1 for ObservedDiagnosticSinkV1 {
    fn emit_stdout(&mut self, arguments: fmt::Arguments<'_>) {
        self.frames
            .lock()
            .expect("diagnostic frame observer")
            .push(arguments.to_string());
    }

    fn emit_stderr(&mut self, arguments: fmt::Arguments<'_>) {
        self.frames
            .lock()
            .expect("diagnostic frame observer")
            .push(arguments.to_string());
    }
}

struct ProcessDiagnosticSinkV1;

#[doc = "pkthere-output-sink|frame"]
struct DiagnosticSinkFrameV1<'a> {
    route: DiagnosticSinkRouteV1,
    arguments: fmt::Arguments<'a>,
}

#[doc = "pkthere-output-sink|physical-backend"]
impl DiagnosticSinkBackendV1 for ProcessDiagnosticSinkV1 {
    fn emit_stdout(&mut self, arguments: fmt::Arguments<'_>) {
        Self::write_stdout(arguments);
    }

    fn emit_stderr(&mut self, arguments: fmt::Arguments<'_>) {
        Self::write_stderr(arguments);
    }
}

impl DeferredSinkResourceV1<DiagnosticSinkFrameV1<'_>>
    for std::boxed::Box<dyn DiagnosticSinkBackendV1>
{
    fn emit(&mut self, frame: DiagnosticSinkFrameV1<'_>) {
        match frame.route {
            Stdout => {
                self.emit_stdout(frame.arguments);
            }
            Stderr => {
                self.emit_stderr(frame.arguments);
            }
        }
    }
}

impl StartupSinkTransactionV1 {
    pub(crate) fn new() -> Self {
        Self {
            transaction: StartupSinkTransactionCoreV1::new(
                AuthorityAtomic::new_u8(0, DiagnosticSinkLifecycleV1),
                Box::new(ProcessDiagnosticSinkV1),
            ),
        }
    }

    #[cfg(test)]
    fn new_with_sink_for_test(sink: Box<dyn DiagnosticSinkBackendV1>) -> Self {
        Self {
            transaction: StartupSinkTransactionCoreV1::new(
                AuthorityAtomic::new_u8(0, DiagnosticSinkLifecycleV1),
                sink,
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn active_printer_for_test() -> DiagnosticPrinterV1 {
        let transaction = StartupSinkTransactionCoreV1::new(
            AuthorityAtomic::new_u8(0, DiagnosticSinkLifecycleV1),
            Box::new(ProcessDiagnosticSinkV1) as Box<dyn DiagnosticSinkBackendV1>,
        );
        let (bootstrap, degradation) = transaction.prepare();
        match bootstrap.handoff() {
            Active(transaction) => {
                degradation.release();
                DiagnosticPrinterV1 { transaction }
            }
            Degraded => {
                degradation.release();
                panic!("fresh diagnostic printer degraded before test binding")
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn observed_active_printer_for_test()
    -> (DiagnosticPrinterV1, DiagnosticEmissionObserverV1) {
        let frames = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observer = DiagnosticEmissionObserverV1 {
            frames: Arc::clone(&frames),
        };
        let transaction = StartupSinkTransactionCoreV1::new(
            AuthorityAtomic::new_u8(0, DiagnosticSinkLifecycleV1),
            Box::new(ObservedDiagnosticSinkV1 { frames }) as Box<dyn DiagnosticSinkBackendV1>,
        );
        let (bootstrap, degradation) = transaction.prepare();
        let printer = match bootstrap.handoff() {
            Active(transaction) => {
                degradation.release();
                DiagnosticPrinterV1 { transaction }
            }
            Degraded => {
                degradation.release();
                panic!("fresh observed diagnostic printer degraded before test binding")
            }
        };
        (printer, observer)
    }

    pub(crate) fn prepare(self) -> (PrinterBootstrapV1, SupervisorReadinessV1) {
        STARTUP_OUTPUT_OPEN.store(false, Ordering::Release);
        let (ready, wait) = printer_readiness_v1();
        let (transaction, degradation) = self.transaction.prepare();
        (
            PrinterBootstrapV1 {
                transaction: std::mem::ManuallyDrop::new(Some(transaction)),
                ready: std::mem::ManuallyDrop::new(Some(ready)),
            },
            SupervisorReadinessV1 {
                ready: wait,
                degradation,
            },
        )
    }
}

impl PrinterBootstrapV1 {
    pub(crate) fn cancel_before_start(mut self) {
        if let Some(transaction) = self.transaction.take() {
            transaction.cancel_before_start();
        }
        // Cancellation must not publish successful printer readiness.
        if let Some(ready) = self.ready.take() {
            ready.release();
        }
    }

    pub(crate) fn bind_consumer(
        self,
        consumer: DiagnosticConsumerBootstrapV1,
    ) -> BoundPrinterBootstrapV1 {
        BoundPrinterBootstrapV1 {
            printer: Some(std::mem::ManuallyDrop::new(self)),
            consumer: Some(std::mem::ManuallyDrop::new(consumer)),
            active: true,
        }
    }

    fn run_bound(mut self, consumer: DiagnosticConsumerBootstrapV1) {
        let transaction = self.transaction.take();
        match transaction.map(PrinterSinkBootstrapCoreV1::handoff) {
            Some(Active(transaction)) => {
                if let Some(ready) = self.ready.take() {
                    publish_printer_readiness(ready);
                }
                consumer
                    .bind_sink(DiagnosticPrinterV1 { transaction })
                    .run();
            }
            Some(Degraded) | None => {
                consumer.cancel_before_start();
                if let Some(ready) = self.ready.take() {
                    publish_printer_readiness(ready);
                }
            }
        }
    }
}

impl BoundPrinterBootstrapV1 {
    pub(crate) fn run(mut self) {
        let printer =
            std::mem::ManuallyDrop::into_inner(self.printer.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound printer transaction lost its exact bootstrap owner",
                )
            }));
        let consumer =
            std::mem::ManuallyDrop::into_inner(self.consumer.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "bound printer transaction lost its exact diagnostic consumer",
                )
            }));
        self.active = false;
        printer.run_bound(consumer);
    }
}

impl SealedConsumingTransactionV1 for BoundPrinterBootstrapV1 {}

impl Drop for BoundPrinterBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-logging-boundprinterbootstrap-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(7));
        }
    }
}

fn publish_printer_readiness(ready: PrinterReadinessProducerV1) {
    let operation = audited_operation(DiagnosticReadinessPublish);
    ready.shared().published.store(true, Ordering::Release);
    if let Some(thread) = ready.shared().thread.get() {
        thread.unpark();
    }
    operation.terminal_release();
    ready.release();
}

impl Drop for PrinterBootstrapV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-logging-printerbootstrap-drop|drop"]
    fn drop(&mut self) {
        if self.transaction.is_some() || self.ready.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(3));
        }
    }
}

impl SupervisorReadinessV1 {
    pub(crate) fn cancel_before_start(self) {
        let Self { ready, degradation } = self;
        degradation.degrade();
        ready.release();
    }

    pub(crate) fn wait(self) -> io::Result<()> {
        let Self { ready, degradation } = self;
        if ready.shared().thread.set(std::thread::current()).is_err() {
            degradation.degrade();
            ready.release();
            return Err(io::Error::other(
                "printer readiness consumer registered twice",
            ));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while !ready.shared().published.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                degradation.degrade();
                ready.release();
                return Err(io::Error::other(
                    "diagnostic printer did not accept sink ownership before startup deadline",
                ));
            }
            let wait = audited_operation(DiagnosticDeadlineWait);
            std::thread::park_timeout(remaining);
            wait.terminal_release();
        }
        degradation.release();
        ready.release();
        Ok(())
    }
}

impl DiagnosticPrinterV1 {
    pub(crate) fn emit(&mut self, level: DiagnosticLevelV1, arguments: fmt::Arguments<'_>) {
        let Ok(scope) = AuditedOperationScope::enter(DiagnosticSinkWrite) else {
            return;
        };
        self.transaction.emit(DiagnosticSinkFrameV1 {
            route: level.route(),
            arguments: format_args!("[{}] {}", level.prefix(), arguments),
        });
        scope.terminal_release();
    }

    pub(crate) fn finish(self) {
        self.transaction.finish();
    }
}

#[doc(hidden)]
pub(crate) fn startup_output_is_open() -> bool {
    STARTUP_OUTPUT_OPEN.load(Ordering::Acquire)
}

impl ProcessDiagnosticSinkV1 {
    fn write_stdout(args: fmt::Arguments<'_>) {
        // Independent sticky hint: this flag publishes no associated output
        // data; a stale false can only cause one extra best-effort write.
        if STDOUT_BROKEN.load(Ordering::Relaxed) {
            return;
        }

        let mut stdout = io::stdout().lock();
        if let Err(error) = writeln!(stdout, "{args}")
            && error.kind() == io::ErrorKind::BrokenPipe
        {
            STDOUT_BROKEN.store(true, Ordering::Relaxed);
        }
    }

    fn write_stderr(args: fmt::Arguments<'_>) {
        if writeln!(io::stderr().lock(), "{args}").is_err() {
            // Stderr diagnostics are best-effort and must not affect forwarding.
        }
    }
}

#[doc(hidden)]
pub(crate) fn emit_startup(level: DiagnosticLevelV1, arguments: fmt::Arguments<'_>) {
    if !startup_output_is_open() {
        return;
    }
    match level.route() {
        Stdout => {
            ProcessDiagnosticSinkV1::write_stdout(format_args!(
                "[{}] {}",
                level.prefix(),
                arguments
            ));
        }
        Stderr => {
            ProcessDiagnosticSinkV1::write_stderr(format_args!(
                "[{}] {}",
                level.prefix(),
                arguments
            ));
        }
    }
}

/// Terminal pre-handoff output. This operation cannot return to a path that
/// starts forwarding, and the startup-output gate prevents it from becoming a
/// second sink owner after handoff.
pub(crate) fn terminate_startup(
    level: DiagnosticLevelV1,
    arguments: fmt::Arguments<'_>,
    exit_code: i32,
) -> ! {
    emit_startup(level, arguments);
    std::process::exit(exit_code)
}

/// Terminal CLI output with a bounded second frame for usage text. Both writes
/// occur before sink handoff, and this function never returns to startup.
pub(crate) fn terminate_startup_with_usage(
    arguments: fmt::Arguments<'_>,
    usage: fmt::Arguments<'_>,
    exit_code: i32,
) -> ! {
    emit_startup(Error, arguments);
    emit_startup(Error, usage);
    std::process::exit(exit_code)
}

#[cfg(test)]
mod tests;

//! Bounded child-process ownership and concurrent output capture for tests.

mod capture;

use capture::{CaptureBuffer, OutputStream, StreamKind, spawn_capture};
pub use capture::{CapturedOutput, OutputCursor, StderrCapturePauseGuard};

#[cfg(not(unix))]
use crate::runtime_io::acknowledge_unavailable_target_input;
use crate::timing::{
    CAPTURE_DRAIN_WAIT, CHILD_FORCED_REAP_WAIT, CHILD_TERMINATION_GRACE, TEST_POLL_INTERVAL,
};
use std::fmt;
use std::io;
#[cfg(windows)]
use std::mem::{size_of, zeroed};
#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(windows)]
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(windows)]
use std::ptr::null;
use std::sync::{Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::Foundation::HANDLE;
#[cfg(windows)]
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessExit {
    pub success: bool,
    pub code: Option<i32>,
    #[cfg(unix)]
    pub signal: Option<i32>,
}

impl ProcessExit {
    fn from_status(status: ExitStatus) -> Self {
        Self {
            success: status.success(),
            code: status.code(),
            #[cfg(unix)]
            signal: status.signal(),
        }
    }
}

impl fmt::Display for ProcessExit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(unix)]
        if let Some(signal) = self.signal {
            return write!(formatter, "signal {signal}");
        }
        match self.code {
            Some(code) => write!(formatter, "exit code {code}"),
            None => formatter.write_str("abnormal platform exit"),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompletedChild {
    pub exit: ProcessExit,
    pub output: CapturedOutput,
}

#[derive(Debug)]
pub enum ChildHarnessError {
    Spawn {
        context: String,
        source: io::Error,
    },
    Wait {
        context: String,
        source: io::Error,
    },
    DeadlineExpired {
        context: String,
        output: Box<CapturedOutput>,
    },
    UnexpectedExit {
        context: String,
        exit: ProcessExit,
        output: Box<CapturedOutput>,
    },
    TerminationFailed {
        context: String,
        detail: String,
        output: Box<CapturedOutput>,
    },
    CaptureIncomplete {
        context: String,
        output: Box<CapturedOutput>,
    },
}

impl ChildHarnessError {
    pub fn output(&self) -> Option<&CapturedOutput> {
        match self {
            Self::Spawn { .. } | Self::Wait { .. } => None,
            Self::DeadlineExpired { output, .. }
            | Self::UnexpectedExit { output, .. }
            | Self::TerminationFailed { output, .. }
            | Self::CaptureIncomplete { output, .. } => Some(output),
        }
    }
}

impl fmt::Display for ChildHarnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn { context, source } => write!(formatter, "spawn {context}: {source}"),
            Self::Wait { context, source } => write!(formatter, "wait for {context}: {source}"),
            Self::DeadlineExpired { context, .. } => {
                write!(formatter, "deadline expired while waiting for {context}")
            }
            Self::UnexpectedExit { context, exit, .. } => {
                write!(
                    formatter,
                    "{context} exited before the expected event ({exit})"
                )
            }
            Self::TerminationFailed {
                context, detail, ..
            } => write!(formatter, "could not terminate {context}: {detail}"),
            Self::CaptureIncomplete { context, .. } => {
                write!(
                    formatter,
                    "output capture for {context} did not close by its deadline"
                )
            }
        }
    }
}

impl std::error::Error for ChildHarnessError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn { source, .. } | Self::Wait { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ChildIdentity {
    pub context: String,
}

/// Physical ownership for descendants intentionally detached by the child-process fixture.
///
/// Keeping this exceptional lifecycle here prevents fixture binaries from gaining direct
/// `std::process::Child` access.
#[must_use]
pub struct DetachedFixtureChildV1 {
    child: Child,
}

impl DetachedFixtureChildV1 {
    pub fn spawn_current(mode: &str) -> io::Result<Self> {
        let executable = std::env::current_exe()?;
        let child = Command::new(executable).arg(mode).spawn()?;
        Ok(Self { child })
    }

    #[cfg(unix)]
    pub fn spawn_current_in_new_process_group(mode: &str) -> io::Result<Self> {
        let executable = std::env::current_exe()?;
        let mut command = Command::new(executable);
        command.arg(mode).process_group(0);
        Ok(Self {
            child: command.spawn()?,
        })
    }

    #[must_use]
    pub fn detach(self) -> u32 {
        self.child.id()
    }
}

impl ChildIdentity {
    pub fn new(context: impl Into<String>) -> Self {
        Self {
            context: context.into(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ChildLimits {
    pub poll_interval: Duration,
    pub termination_grace: Duration,
    pub forced_reap_wait: Duration,
    pub capture_drain_wait: Duration,
}

impl Default for ChildLimits {
    fn default() -> Self {
        Self {
            poll_interval: TEST_POLL_INTERVAL,
            termination_grace: CHILD_TERMINATION_GRACE,
            forced_reap_wait: CHILD_FORCED_REAP_WAIT,
            capture_drain_wait: CAPTURE_DRAIN_WAIT,
        }
    }
}

#[must_use]
pub struct ManagedChild {
    child: Option<Child>,
    identity: ChildIdentity,
    limits: ChildLimits,
    capture: CaptureBuffer,
    capture_threads: Vec<thread::JoinHandle<()>>,
    exit: Option<ProcessExit>,
    process_tree: Option<ProcessTree>,
}

// The error deliberately owns complete diagnostic output so a failed lifecycle
// operation remains self-contained after the process owner is consumed.
impl ManagedChild {
    /// Send one actual Unix signal to this owned child, without cleanup escalation.
    #[cfg(unix)]
    pub fn send_unix_signal(&self, signal: i32) -> io::Result<()> {
        let child = self
            .child
            .as_ref()
            .ok_or_else(|| io::Error::other("cannot signal a reaped child"))?;
        let pid = i32::try_from(child.id()).map_err(|_| io::Error::other("child PID overflow"))?;
        let signal = nix::sys::signal::Signal::try_from(signal).map_err(io::Error::from)?;
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal).map_err(io::Error::from)
    }

    pub fn spawn(
        command: &mut Command,
        identity: ChildIdentity,
        limits: ChildLimits,
    ) -> Result<Self, ChildHarnessError> {
        // Process creation is serialized only for the short spawn/containment window. This
        // prevents concurrently-created children from inheriting another child's transient
        // pipe or containment handles on platforms where inheritance setup is process-global.
        static CHILD_SPAWN_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _spawn_guard = CHILD_SPAWN_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        configure_process_tree(command);
        let mut child = command.spawn().map_err(|source| ChildHarnessError::Spawn {
            context: identity.context.clone(),
            source,
        })?;
        let process_tree = match ProcessTree::new(&mut child) {
            Ok(process_tree) => process_tree,
            Err(source) => {
                abandon_spawned_child(
                    child,
                    None,
                    format!("{} after containment failure", identity.context),
                );
                return Err(ChildHarnessError::Spawn {
                    context: format!("{} process-tree containment", identity.context),
                    source,
                });
            }
        };
        let Some(stdout) = child.stdout.take() else {
            abandon_spawned_child(
                child,
                Some(process_tree),
                format!("{} after missing stdout pipe", identity.context),
            );
            return Err(ChildHarnessError::Spawn {
                context: identity.context.clone(),
                source: io::Error::other("managed child stdout pipe missing"),
            });
        };
        let Some(stderr) = child.stderr.take() else {
            abandon_spawned_child(
                child,
                Some(process_tree),
                format!("{} after missing stderr pipe", identity.context),
            );
            return Err(ChildHarnessError::Spawn {
                context: identity.context.clone(),
                source: io::Error::other("managed child stderr pipe missing"),
            });
        };
        let capture = CaptureBuffer::default();
        let stdout_capture = match spawn_capture(stdout, StreamKind::Stdout, capture.clone()) {
            Ok(thread) => thread,
            Err(source) => {
                abandon_spawned_child(
                    child,
                    Some(process_tree),
                    format!("{} after stdout capture failure", identity.context),
                );
                return Err(ChildHarnessError::Spawn {
                    context: format!("{} stdout capture", identity.context),
                    source,
                });
            }
        };
        let stderr_capture = match spawn_capture(stderr, StreamKind::Stderr, capture.clone()) {
            Ok(thread) => thread,
            Err(source) => {
                abandon_spawned_child(
                    child,
                    Some(process_tree),
                    format!("{} after stderr capture failure", identity.context),
                );
                drop(stdout_capture);
                return Err(ChildHarnessError::Spawn {
                    context: format!("{} stderr capture", identity.context),
                    source,
                });
            }
        };
        Ok(Self {
            child: Some(child),
            identity,
            limits,
            capture,
            capture_threads: vec![stdout_capture, stderr_capture],
            exit: None,
            process_tree: Some(process_tree),
        })
    }

    pub fn output_cursor(&self) -> OutputCursor {
        OutputCursor::default()
    }

    pub fn stderr_cursor(&self) -> OutputCursor {
        OutputCursor {
            stream: OutputStream::Stderr,
            ..OutputCursor::default()
        }
    }

    pub fn output_cursor_at_end(&self) -> OutputCursor {
        OutputCursor {
            stream: OutputStream::Stdout,
            byte_offset: self.capture.snapshot().stdout.len(),
            ..OutputCursor::default()
        }
    }

    pub fn output_snapshot(&self) -> CapturedOutput {
        self.capture.snapshot()
    }

    pub fn output_generation(&self) -> u64 {
        self.capture.generation()
    }

    pub fn pause_stderr_capture(&self, deadline: Instant) -> io::Result<StderrCapturePauseGuard> {
        self.capture.pause_stderr(deadline)
    }

    pub fn try_status(&mut self) -> Result<Option<ProcessExit>, ChildHarnessError> {
        if let Some(exit) = &self.exit {
            return Ok(Some(exit.clone()));
        }
        let Some(child) = self.child.as_mut() else {
            return Ok(self.exit.clone());
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                let exit = ProcessExit::from_status(status);
                self.exit = Some(exit.clone());
                self.child.take();
                Ok(Some(exit))
            }
            Ok(None) => Ok(None),
            Err(source) => Err(ChildHarnessError::Wait {
                context: self.identity.context.clone(),
                source,
            }),
        }
    }

    pub fn wait_for_line<T>(
        &mut self,
        cursor: &mut OutputCursor,
        deadline: Instant,
        event: &str,
        mut parser: impl FnMut(&str) -> Option<T>,
    ) -> Result<T, ChildHarnessError> {
        let mut observed_exit: Option<(ProcessExit, Instant)> = None;
        loop {
            let snapshot = self.capture.snapshot();
            while let Some(line) = cursor.next_line(&snapshot) {
                if let Some(value) = parser(&line) {
                    return Ok(value);
                }
            }

            if !snapshot.capture_errors.is_empty() {
                return Err(ChildHarnessError::CaptureIncomplete {
                    context: format!("{} while waiting for {event}", self.identity.context),
                    output: Box::new(snapshot),
                });
            }
            if observed_exit.is_none()
                && let Some(exit) = self.try_status()?
            {
                observed_exit = Some((exit, Instant::now()));
                continue;
            }
            if let Some((exit, observed_at)) = &observed_exit {
                let drain_deadline = deadline.min(*observed_at + self.limits.capture_drain_wait);
                if snapshot.stdout_closed || Instant::now() >= drain_deadline {
                    return Err(ChildHarnessError::UnexpectedExit {
                        context: format!("{} while waiting for {event}", self.identity.context),
                        exit: exit.clone(),
                        output: Box::new(self.capture.snapshot()),
                    });
                }
            }
            if Instant::now() >= deadline {
                return Err(ChildHarnessError::DeadlineExpired {
                    context: format!("{}: {event}", self.identity.context),
                    output: Box::new(self.capture.snapshot()),
                });
            }
            let generation = self.capture.generation();
            self.capture
                .wait_for_change(generation, deadline, self.limits.poll_interval);
        }
    }

    pub fn wait_for_json_record<T>(
        &mut self,
        cursor: &mut OutputCursor,
        deadline: Instant,
        event: &str,
        mut parser: impl FnMut(&serde_json::Value) -> Option<T>,
    ) -> Result<T, ChildHarnessError> {
        self.wait_for_line(cursor, deadline, event, |line| {
            let record = serde_json::from_str(line.trim()).ok()?;
            parser(&record)
        })
    }

    pub fn wait_for_output_snapshot(
        &mut self,
        deadline: Instant,
        event: &str,
        mut predicate: impl FnMut(&CapturedOutput) -> bool,
    ) -> Result<CapturedOutput, ChildHarnessError> {
        loop {
            let (snapshot, generation) = self.capture.snapshot_with_generation();
            if predicate(&snapshot) {
                return Ok(snapshot);
            }
            if !snapshot.capture_errors.is_empty() {
                return Err(ChildHarnessError::CaptureIncomplete {
                    context: format!("{} while waiting for {event}", self.identity.context),
                    output: Box::new(snapshot),
                });
            }
            if let Some(exit) = self.try_status()? {
                return Err(ChildHarnessError::UnexpectedExit {
                    context: format!("{} while waiting for {event}", self.identity.context),
                    exit,
                    output: Box::new(self.capture.snapshot()),
                });
            }
            if Instant::now() >= deadline {
                return Err(ChildHarnessError::DeadlineExpired {
                    context: format!("{}: {event}", self.identity.context),
                    output: Box::new(self.capture.snapshot()),
                });
            }
            self.capture
                .wait_for_change(generation, deadline, self.limits.poll_interval);
        }
    }

    pub fn wait_for_output_change(
        &mut self,
        generation: u64,
        deadline: Instant,
    ) -> Result<u64, ChildHarnessError> {
        loop {
            let snapshot = self.capture.snapshot();
            if !snapshot.capture_errors.is_empty() {
                return Err(ChildHarnessError::CaptureIncomplete {
                    context: format!("{} while waiting for output", self.identity.context),
                    output: Box::new(snapshot),
                });
            }
            let current = self.capture.generation();
            if current != generation {
                return Ok(current);
            }
            if let Some(exit) = self.try_status()? {
                return Err(ChildHarnessError::UnexpectedExit {
                    context: format!("{} while waiting for output", self.identity.context),
                    exit,
                    output: Box::new(self.capture.snapshot()),
                });
            }
            if Instant::now() >= deadline {
                return Err(ChildHarnessError::DeadlineExpired {
                    context: format!("{} output change", self.identity.context),
                    output: Box::new(self.capture.snapshot()),
                });
            }
            self.capture
                .wait_for_change(current, deadline, self.limits.poll_interval);
        }
    }

    pub fn wait_until(mut self, deadline: Instant) -> Result<CompletedChild, ChildHarnessError> {
        if let Some(exit) = self.poll_for_exit(deadline)? {
            return self.complete(exit, deadline);
        }

        let context = self.identity.context.clone();
        let cleanup_deadline = Instant::now()
            + self
                .limits
                .termination_grace
                .saturating_add(self.limits.forced_reap_wait)
                .saturating_add(self.limits.capture_drain_wait);
        match self.terminate_and_reap(cleanup_deadline) {
            Ok(completed) => Err(ChildHarnessError::DeadlineExpired {
                context,
                output: Box::new(completed.output),
            }),
            Err(error) => Err(error),
        }
    }

    pub fn terminate_and_reap(
        mut self,
        deadline: Instant,
    ) -> Result<CompletedChild, ChildHarnessError> {
        if let Some(exit) = self.try_status()? {
            return self.complete(exit, deadline);
        }

        let mut failures = Vec::new();
        if let Err(error) = self.signal_tree(TerminationKind::Graceful) {
            failures.push(error.to_string());
        }
        let graceful_deadline = deadline.min(Instant::now() + self.limits.termination_grace);
        if let Some(exit) = self.poll_for_exit(graceful_deadline)? {
            return self.complete(exit, deadline);
        }

        if let Err(error) = self.signal_tree(TerminationKind::Forced) {
            failures.push(error.to_string());
        }
        let forced_deadline = deadline.min(Instant::now() + self.limits.forced_reap_wait);
        if let Some(exit) = self.poll_for_exit(forced_deadline)? {
            return self.complete(exit, deadline);
        }

        self.transfer_to_reaper();
        Err(ChildHarnessError::TerminationFailed {
            context: self.identity.context.clone(),
            detail: if failures.is_empty() {
                "process remained alive through the forced-reap deadline".to_string()
            } else {
                failures.join("; ")
            },
            output: Box::new(self.capture.snapshot()),
        })
    }

    fn poll_for_exit(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ProcessExit>, ChildHarnessError> {
        loop {
            if let Some(exit) = self.try_status()? {
                return Ok(Some(exit));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(
                self.limits
                    .poll_interval
                    .min(deadline.saturating_duration_since(Instant::now())),
            );
        }
    }

    fn complete(
        mut self,
        exit: ProcessExit,
        outer_deadline: Instant,
    ) -> Result<CompletedChild, ChildHarnessError> {
        let capture_deadline = outer_deadline.min(Instant::now() + self.limits.capture_drain_wait);
        loop {
            let output = self.capture.snapshot();
            if !output.capture_errors.is_empty() {
                self.force_remaining_process_tree();
                return Err(ChildHarnessError::CaptureIncomplete {
                    context: self.identity.context.clone(),
                    output: Box::new(output),
                });
            }
            if output.stdout_closed && output.stderr_closed {
                for capture_thread in self.capture_threads.drain(..) {
                    if capture_thread.join().is_err() {
                        return Err(ChildHarnessError::CaptureIncomplete {
                            context: format!(
                                "{} because an output reader panicked",
                                self.identity.context
                            ),
                            output: Box::new(self.capture.snapshot()),
                        });
                    }
                }
                return Ok(CompletedChild {
                    exit,
                    output: self.capture.snapshot(),
                });
            }
            if Instant::now() >= capture_deadline {
                self.force_remaining_process_tree();
                return Err(ChildHarnessError::CaptureIncomplete {
                    context: self.identity.context.clone(),
                    output: Box::new(output),
                });
            }
            let generation = self.capture.generation();
            self.capture
                .wait_for_change(generation, capture_deadline, self.limits.poll_interval);
        }
    }

    fn force_remaining_process_tree(&mut self) {
        if let Some(process_tree) = &self.process_tree
            && let Err(error) = process_tree.terminate(TerminationKind::Forced)
        {
            eprintln!(
                "could not terminate descendants retaining capture pipes for {}: {error}",
                self.identity.context
            );
        }
    }

    fn signal_tree(&mut self, kind: TerminationKind) -> io::Result<()> {
        let Some(process_tree) = self.process_tree.as_ref() else {
            return Ok(());
        };
        process_tree.terminate(kind)
    }

    fn transfer_to_reaper(&mut self) {
        if let (Some(child), Some(process_tree)) = (self.child.take(), self.process_tree.take()) {
            reaper().send(ReaperItem {
                child,
                _process_tree: Some(process_tree),
                context: self.identity.context.clone(),
            });
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // A child may have exited since the last harness observation. Reap it
        // before signaling: on Darwin, signaling an unreaped exited process
        // group can report EPERM even though no live child remains.
        if let Err(error) = self.try_status() {
            eprintln!(
                "emergency initial reap observation failed for {}: {error}",
                self.identity.context
            );
        }
        if self.child.is_none() {
            let output = self.capture.snapshot();
            if !output.stdout_closed || !output.stderr_closed {
                self.force_remaining_process_tree();
            }
            return;
        }
        let deadline =
            Instant::now() + self.limits.termination_grace + self.limits.forced_reap_wait;
        if let Err(error) = self.signal_tree(TerminationKind::Graceful) {
            eprintln!(
                "emergency graceful termination failed for {}: {error}",
                self.identity.context
            );
        }
        let exited = match self.poll_for_exit(Instant::now() + self.limits.termination_grace) {
            Ok(exit) => exit.is_some(),
            Err(error) => {
                eprintln!(
                    "emergency reap observation failed for {}: {error}",
                    self.identity.context
                );
                false
            }
        };
        if !exited {
            if let Err(error) = self.signal_tree(TerminationKind::Forced) {
                eprintln!(
                    "emergency forced termination failed for {}: {error}",
                    self.identity.context
                );
            }
            if let Err(error) = self.poll_for_exit(deadline) {
                eprintln!(
                    "emergency forced reap observation failed for {}: {error}",
                    self.identity.context
                );
            }
        }
        self.transfer_to_reaper();
    }
}

#[derive(Clone, Copy)]
enum TerminationKind {
    Graceful,
    Forced,
}

struct ReaperItem {
    child: Child,
    _process_tree: Option<ProcessTree>,
    context: String,
}

struct Reaper {
    sender: mpsc::Sender<ReaperItem>,
}

impl Reaper {
    fn send(&self, item: ReaperItem) {
        if let Err(error) = self.sender.send(item) {
            eprintln!("could not transfer child to background reaper: {error}");
        }
    }
}

fn reaper() -> &'static Reaper {
    static REAPER: OnceLock<Reaper> = OnceLock::new();
    REAPER.get_or_init(|| {
        let (sender, receiver) = mpsc::channel::<ReaperItem>();
        thread::Builder::new()
            .name("pkthere-test-child-reaper".to_string())
            .spawn(move || {
                let mut children = Vec::new();
                loop {
                    match receiver.recv_timeout(TEST_POLL_INTERVAL) {
                        Ok(item) => children.push(item),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) if children.is_empty() => return,
                        Err(mpsc::RecvTimeoutError::Disconnected) => {}
                    }
                    children.retain_mut(|item| match item.child.try_wait() {
                        Ok(Some(_)) => false,
                        Ok(None) => true,
                        Err(error) => {
                            eprintln!("background reap failed for {}: {error}", item.context);
                            true
                        }
                    });
                }
            })
            .expect("spawn managed child reaper");
        Reaper { sender }
    })
}

fn abandon_spawned_child(mut child: Child, process_tree: Option<ProcessTree>, context: String) {
    let termination = if let Some(process_tree) = &process_tree {
        process_tree.terminate(TerminationKind::Forced)
    } else {
        child.kill()
    };
    if let Err(error) = termination {
        eprintln!("emergency termination failed for {context}: {error}");
    }
    reaper().send(ReaperItem {
        child,
        _process_tree: process_tree,
        context,
    });
}

#[cfg(unix)]
fn configure_process_tree(command: &mut Command) {
    command.process_group(0);
}

#[cfg(not(unix))]
fn configure_process_tree(command: &mut Command) {
    acknowledge_unavailable_target_input(command);
}

#[cfg(unix)]
struct ProcessTree {
    process_group: i32,
}

#[cfg(unix)]
impl ProcessTree {
    fn new(child: &mut Child) -> io::Result<Self> {
        let process_group = i32::try_from(child.id())
            .map_err(|_| io::Error::other("child process id exceeds i32"))?;
        Ok(Self { process_group })
    }

    fn terminate(&self, kind: TerminationKind) -> io::Result<()> {
        let signal = match kind {
            TerminationKind::Graceful => libc::SIGTERM,
            TerminationKind::Forced => libc::SIGKILL,
        };
        // SAFETY: the negative process-group ID targets the group created for
        // this child, and `signal` is one of the two valid termination values.
        let result = unsafe { libc::kill(-self.process_group, signal) };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        }
    }
}

#[cfg(windows)]
struct ProcessTree {
    job: OwnedHandle,
}

#[cfg(windows)]
impl ProcessTree {
    fn new(child: &mut Child) -> io::Result<Self> {
        // SAFETY: both optional name and security-attribute pointers are null;
        // the returned handle is checked before ownership is constructed.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateJobObjectW returned a non-null owned HANDLE. This is
        // the sole conversion into an owning Rust value, and OwnedHandle
        // closes it exactly once on every success and error path.
        let job = unsafe { OwnedHandle::from_raw_handle(job.cast()) };
        // SAFETY: the Windows structure is plain C data for which all-zero is
        // a valid initialization before setting the documented limit flags.
        let mut information: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        information.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `job` is live and `information` remains initialized and
        // immutably borrowed for the complete synchronous configuration call.
        let configured = unsafe {
            SetInformationJobObject(
                job.as_raw_handle() as HANDLE,
                JobObjectExtendedLimitInformation,
                &information as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        let assigned = configured != 0 && {
            // SAFETY: both handles are live during this synchronous call; the
            // job remains owned by `self` after successful assignment.
            (unsafe {
                AssignProcessToJobObject(
                    job.as_raw_handle() as HANDLE,
                    child.as_raw_handle() as HANDLE,
                )
            }) != 0
        };
        if !assigned {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { job })
    }

    fn terminate(&self, kind: TerminationKind) -> io::Result<()> {
        assert!(matches!(kind, TerminationKind::Forced));
        // SAFETY: `self.job` is a live owned job handle and no pointer
        // arguments are passed to this synchronous termination call.
        if unsafe { TerminateJobObject(self.job.as_raw_handle() as _, 1) } != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(not(any(unix, windows)))]
struct ProcessTree;

#[cfg(not(any(unix, windows)))]
impl ProcessTree {
    fn new(child: &mut Child) -> io::Result<Self> {
        acknowledge_unavailable_target_input(child);
        Ok(Self)
    }

    fn terminate(&self, kind: TerminationKind) -> io::Result<()> {
        acknowledge_unavailable_target_input((self, kind));
        Ok(())
    }
}

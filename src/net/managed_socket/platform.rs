use crate::authority::AuditedPollWait;
#[cfg(all(test, not(miri)))]
use crate::authority::OperationId::AllowedIngressWait;
use crate::authority::OperationId::AllowedReadinessWait;
use crate::authority::OperationId::SocketDisconnect;
#[cfg(windows)]
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::audited_operation;
#[cfg(windows)]
use socket2::SockAddr;
use socket2::Socket;
use std::io;
use std::net::UdpSocket;
#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
#[cfg(windows)]
use std::ptr::{addr_of, addr_of_mut, null_mut};
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    self, FD_SET, FD_SETSIZE, POLLRDNORM, SOCKET_ERROR, TIMEVAL, WSAGetLastError, WSAPOLLFD,
    WSAPoll,
};

#[must_use]
struct PollWaitScopeV1 {
    wait: AuditedPollWait,
}

impl PollWaitScopeV1 {
    #[cfg(all(test, not(miri)))]
    fn ingress() -> Self {
        let operation = audited_operation(AllowedIngressWait);
        let wait = operation.begin_poll_wait();
        Self { wait }
    }

    fn readiness() -> Self {
        let operation = audited_operation(AllowedReadinessWait);
        let wait = operation.begin_poll_wait();
        Self { wait }
    }

    fn terminal_release(self) {
        self.wait.terminal_release();
    }

    #[cfg(target_vendor = "apple")]
    fn wait_fractional_tail(&self, deadline: Instant) -> TimerRequestEvidenceV1 {
        let observed_at = Instant::now();
        let remaining = deadline.saturating_duration_since(observed_at);
        if remaining.is_zero() {
            return TimerRequestEvidenceV1::DeadlineElapsed { observed_at };
        }
        std::thread::sleep(remaining);
        TimerRequestEvidenceV1::Requested
    }
}

#[cfg(any(test, windows, target_vendor = "apple"))]
fn poll_timeout_millis(timeout: Duration) -> i32 {
    // This is an upper wait budget, not a minimum sleep. Rounding a sub-ms
    // wake lead up to one millisecond crosses a 1-kHz slot before the worker
    // can prepare or revalidate it. Apple handles a fractional tail separately
    // with a bounded real timer; Windows uses a microsecond wake-socket wait.
    // Neither path introduces a packet/socket-authority exclusion interval.
    i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX)
}

/// Poll registration is advisory. The caller pins its descriptor epoch until
/// the kernel wait returns, and must revalidate before receiving any bytes.
#[must_use]
pub(super) struct PreparedReadinessPollV1 {
    #[cfg(unix)]
    socket: std::os::fd::RawFd,
    #[cfg(windows)]
    socket: std::os::windows::io::RawSocket,
}

impl PreparedReadinessPollV1 {
    pub(super) fn capture(socket: &Socket) -> Self {
        Self {
            #[cfg(unix)]
            socket: socket.as_raw_fd(),
            #[cfg(windows)]
            socket: socket.as_raw_socket(),
        }
    }

    pub(super) fn wait_until(
        self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<(bool, bool)> {
        let scope = PollWaitScopeV1::readiness();
        let result = self.poll_until(wake, deadline, &scope);
        scope.terminal_release();
        result
    }

    fn poll_until(
        self,
        wake: &UdpSocket,
        deadline: Instant,
        scope: &PollWaitScopeV1,
    ) -> io::Result<(bool, bool)> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return poll_readable_or_wake_once(&self, wake, deadline, scope);
            }
            let result = poll_readable_or_wake_once(&self, wake, deadline, scope);
            match result {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }
}

#[cfg(all(test, not(miri)))]
pub(super) fn wait_until_readable_or_wake(
    socket: &Socket,
    wake: &UdpSocket,
    timeout: Duration,
) -> io::Result<(bool, bool)> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let scope = PollWaitScopeV1::ingress();
    let result = PreparedReadinessPollV1::capture(socket).poll_until(wake, deadline, &scope);
    scope.terminal_release();
    result
}

pub(crate) fn wait_until_wake(wake: &UdpSocket, timeout: Duration) -> io::Result<bool> {
    observe_wake_wait(wake, timeout).map(|completion| completion.signalled())
}

/// Observations of one actual wait, not externally constructible timing proof.
#[must_use]
pub(in crate::net) struct WakeWaitCompletionV1 {
    target: Instant,
    resumed: Instant,
    signalled: bool,
    timer: TimerRequestEvidenceV1,
}

/// Minted at the backend's last timer-decision boundary, never inferred from
/// how late its caller resumes. Non-timer causes earn no calibration credit.
#[must_use = "timer request evidence must be recorded by the exact wait completion"]
enum TimerRequestEvidenceV1 {
    Requested,
    #[cfg(any(windows, target_vendor = "apple"))]
    ReadinessWithoutTimer,
    DeadlineElapsed {
        observed_at: Instant,
    },
    #[cfg(windows)]
    BelowTimerResolution {
        observed_at: Instant,
    },
}

impl TimerRequestEvidenceV1 {
    /// Ingress/readiness polling is not a calibration sample. Consuming the
    /// timer decision here prevents it from being silently reused as timing
    /// credit while still proving that every backend result was handled.
    fn terminalize_noncalibrating(self) {}
}

impl WakeWaitCompletionV1 {
    fn from_backend(
        target: Instant,
        resumed: Instant,
        signalled: bool,
        timer: TimerRequestEvidenceV1,
    ) -> io::Result<Self> {
        let valid = match &timer {
            TimerRequestEvidenceV1::Requested => true,
            #[cfg(any(windows, target_vendor = "apple"))]
            TimerRequestEvidenceV1::ReadinessWithoutTimer => signalled,
            TimerRequestEvidenceV1::DeadlineElapsed { observed_at } => {
                *observed_at >= target && *observed_at <= resumed
            }
            #[cfg(windows)]
            TimerRequestEvidenceV1::BelowTimerResolution { observed_at } => {
                *observed_at <= resumed
                    && target
                        .checked_duration_since(*observed_at)
                        .is_some_and(|remaining| {
                            !remaining.is_zero() && remaining < Duration::from_micros(1)
                        })
            }
        };
        if !valid {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            target,
            resumed,
            signalled,
            timer,
        })
    }

    pub(in crate::net) const fn signalled(&self) -> bool {
        self.signalled
    }

    pub(in crate::net) fn timed_overshoot(&self) -> Option<Duration> {
        if self.signalled || !matches!(self.timer, TimerRequestEvidenceV1::Requested) {
            return None;
        }
        self.resumed.checked_duration_since(self.target)
    }
}

/// The ordinary wake API and calibration share this exact EINTR/deadline core.
/// A signalled hint or a coarse nonblocking tail is not a timer sample.
pub(in crate::net) fn observe_wake_wait(
    wake: &UdpSocket,
    timeout: Duration,
) -> io::Result<WakeWaitCompletionV1> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    observe_wake_until(wake, deadline)
}

pub(in crate::net) fn wait_until_wake_deadline(
    wake: &UdpSocket,
    deadline: Instant,
) -> io::Result<bool> {
    observe_wake_until(wake, deadline).map(|completion| completion.signalled())
}

fn observe_wake_until(wake: &UdpSocket, deadline: Instant) -> io::Result<WakeWaitCompletionV1> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let result = poll_wake_once(wake, deadline);
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && !remaining.is_zero() => {}
            result => {
                let resumed = Instant::now();
                let (signalled, timer) = result?;
                return WakeWaitCompletionV1::from_backend(deadline, resumed, signalled, timer);
            }
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod wake_observation_tests {
    use super::{
        TimerRequestEvidenceV1, WakeWaitCompletionV1, observe_wake_until, observe_wake_wait,
    };
    use crate::allocation_test_support::count_allocations;
    use crate::authority::audit_failed_for_test;
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    #[cfg(any(windows, target_vendor = "apple"))]
    #[test]
    #[doc = "pkthere-allocation-supplement|managed-socket-bounded-timer-probe-v1"]
    fn unsignalled_submillisecond_probe_uses_an_actual_bounded_timer() {
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let chunk = Duration::from_nanos(
            pkthere_runtime_profile::IcmpTimingTuningProfileV1::TIMER_CHUNK_NS,
        );
        let (outcome, allocations) = count_allocations(|| observe_wake_wait(&wake, chunk).unwrap());
        assert_eq!(allocations, 0);
        assert!(!outcome.signalled());
        match outcome.timer {
            TimerRequestEvidenceV1::Requested => assert!(
                outcome.timed_overshoot().is_some(),
                "timer probe returned before its actual target"
            ),
            TimerRequestEvidenceV1::DeadlineElapsed { observed_at } => {
                // Descheduling before the final timer decision may consume
                // the entire budget. It must not extend the absolute target
                // or earn the calibration credit of an actual timer request.
                assert!(observed_at >= outcome.target && observed_at <= outcome.resumed);
                assert!(outcome.timed_overshoot().is_none());
            }
            #[cfg(windows)]
            TimerRequestEvidenceV1::BelowTimerResolution { observed_at } => {
                let remaining = outcome.target.duration_since(observed_at);
                assert!(!remaining.is_zero() && remaining < Duration::from_micros(1));
                assert!(outcome.timed_overshoot().is_none());
            }
            TimerRequestEvidenceV1::ReadinessWithoutTimer => {
                panic!("unsignalled calibration silently became a zero poll");
            }
        }
        assert!(!audit_failed_for_test());
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|managed-socket-expired-target-observation-v1"]
    fn expired_target_has_causal_backend_evidence_but_no_timer_credit() {
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        let (outcome, allocations) =
            count_allocations(|| observe_wake_until(&wake, target).unwrap());
        assert_eq!(allocations, 0);
        let TimerRequestEvidenceV1::DeadlineElapsed { observed_at } = outcome.timer else {
            panic!("expired target requested a new wait or fabricated readiness");
        };
        assert!(observed_at >= target && observed_at <= outcome.resumed);
        assert!(!outcome.signalled());
        assert!(outcome.timed_overshoot().is_none());
        assert!(!audit_failed_for_test());
    }

    #[test]
    fn late_resumption_cannot_forge_an_expired_timer_decision() {
        let target = Instant::now();
        let observed_at = target.checked_sub(Duration::from_nanos(1)).unwrap();
        let resumed = target.checked_add(Duration::from_secs(1)).unwrap();
        let result = WakeWaitCompletionV1::from_backend(
            target,
            resumed,
            false,
            TimerRequestEvidenceV1::DeadlineElapsed { observed_at },
        );
        assert!(matches!(result, Err(error) if error.kind() == ErrorKind::InvalidData));
    }

    #[test]
    #[doc = "pkthere-allocation-supplement|managed-socket-nontimer-wake-observation-v1"]
    fn signalled_and_nonblocking_wakes_cannot_become_timed_calibration_samples() {
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (empty, allocations) =
            count_allocations(|| observe_wake_wait(&wake, Duration::ZERO).unwrap());
        assert_eq!(allocations, 0);
        assert!(!empty.signalled());
        assert!(empty.timed_overshoot().is_none());
        wake.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        wake.send_to(b"wake", wake.local_addr().unwrap()).unwrap();
        let mut bytes = [0; 4];
        assert_eq!(wake.peek(&mut bytes).unwrap(), 4);
        let (signalled, allocations) =
            count_allocations(|| observe_wake_wait(&wake, Duration::from_millis(2)).unwrap());
        assert_eq!(allocations, 0);
        assert!(signalled.signalled());
        assert!(signalled.timed_overshoot().is_none());
        assert_eq!(wake.recv(&mut bytes).unwrap(), 4);
        assert!(!audit_failed_for_test());
    }
}

#[cfg(unix)]
fn poll_readable_or_wake_once(
    registration: &PreparedReadinessPollV1,
    wake: &UdpSocket,
    deadline: Instant,
    wait: &PollWaitScopeV1,
) -> io::Result<(bool, bool)> {
    let mut descriptors = [
        libc::pollfd {
            fd: registration.socket,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let (_, timer_request) = wait.poll_descriptors(&mut descriptors, deadline)?;
    timer_request.terminalize_noncalibrating();
    Ok((
        descriptors[0].revents & libc::POLLIN != 0,
        descriptors[1].revents & libc::POLLIN != 0,
    ))
}

#[cfg(unix)]
fn poll_wake_once(
    wake: &UdpSocket,
    deadline: Instant,
) -> io::Result<(bool, TimerRequestEvidenceV1)> {
    let wait = PollWaitScopeV1::readiness();
    let mut descriptor = libc::pollfd {
        fd: wake.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = wait.poll_descriptors(std::slice::from_mut(&mut descriptor), deadline);
    wait.terminal_release();
    let (result, timer_requested) = result?;
    if result > 1 {
        return Err(io::Error::from(io::ErrorKind::Other));
    }
    Ok((descriptor.revents & libc::POLLIN != 0, timer_requested))
}

#[cfg(all(unix, not(target_vendor = "apple")))]
impl PollWaitScopeV1 {
    fn poll_descriptors(
        &self,
        descriptors: &mut [libc::pollfd],
        deadline: Instant,
    ) -> io::Result<(i32, TimerRequestEvidenceV1)> {
        let observed_at = Instant::now();
        let timeout = deadline.saturating_duration_since(observed_at);
        let timer_requested = if timeout.is_zero() {
            TimerRequestEvidenceV1::DeadlineElapsed { observed_at }
        } else {
            TimerRequestEvidenceV1::Requested
        };
        let timeout = libc::timespec {
            tv_sec: timeout
                .as_secs()
                .try_into()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
            tv_nsec: libc::c_long::from(timeout.subsec_nanos()),
        };
        // SAFETY: this method is callable only through a live scope owning the
        // audited operation and poll-wait tokens. The mutable numeric-descriptor
        // slice remains valid for `nfds` and `timeout` is a valid timespec. A
        // closed/reused descriptor is advisory only, never a memory reference
        // or permission to consume bytes from the descriptor it now identifies.
        let result = unsafe {
            libc::ppoll(
                descriptors.as_mut_ptr(),
                libc::nfds_t::try_from(descriptors.len())
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                std::ptr::addr_of!(timeout),
                std::ptr::null(),
            )
        };
        if result >= 0 {
            Ok((result, timer_requested))
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(all(unix, target_vendor = "apple"))]
impl PollWaitScopeV1 {
    fn poll_descriptors(
        &self,
        descriptors: &mut [libc::pollfd],
        deadline: Instant,
    ) -> io::Result<(i32, TimerRequestEvidenceV1)> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let millis = poll_timeout_millis(timeout);
        let result = self.poll_apple_once(descriptors, millis)?;
        if result != 0 || millis != 0 {
            return Ok((
                result,
                if millis > 0 {
                    TimerRequestEvidenceV1::Requested
                } else {
                    TimerRequestEvidenceV1::ReadinessWithoutTimer
                },
            ));
        }
        // Darwin poll has millisecond resolution. A fractional tail needs a
        // real timer, not a zero poll relabeled as a timed sample. Readiness is
        // checked first, then one bounded sleep uses only the original deadline
        // remainder, and a final zero poll observes hints arriving during it.
        // This scope owns no socket/publication lease; it returns to the worker
        // between timer chunks instead of spinning or widening the slot guard.
        let timer = self.wait_fractional_tail(deadline);
        if !matches!(timer, TimerRequestEvidenceV1::Requested) {
            return Ok((0, timer));
        }
        self.poll_apple_once(descriptors, 0)
            .map(|ready| (ready, timer))
    }

    fn poll_apple_once(&self, descriptors: &mut [libc::pollfd], millis: i32) -> io::Result<i32> {
        // SAFETY: this method is callable only through a live scope owning the
        // audited operation and poll-wait tokens. The mutable numeric-descriptor
        // slice remains valid for `nfds`. Closed/reused handles may produce a
        // stale hint, but are not memory references or receive authority.
        let result = unsafe {
            libc::poll(
                descriptors.as_mut_ptr(),
                libc::nfds_t::try_from(descriptors.len())
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                millis,
            )
        };
        if result >= 0 {
            Ok(result)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
fn poll_readable_or_wake_once(
    registration: &PreparedReadinessPollV1,
    wake: &UdpSocket,
    deadline: Instant,
    wait: &PollWaitScopeV1,
) -> io::Result<(bool, bool)> {
    let mut descriptors = [
        WSAPOLLFD {
            fd: registration.socket as usize,
            events: POLLRDNORM,
            revents: 0,
        },
        WSAPOLLFD {
            fd: wake.as_raw_socket() as usize,
            events: POLLRDNORM,
            revents: 0,
        },
    ];
    let (_, timer_request) = wait.poll_descriptors(&mut descriptors, wake, deadline)?;
    timer_request.terminalize_noncalibrating();
    Ok((
        descriptors[0].revents & POLLRDNORM != 0,
        descriptors[1].revents & POLLRDNORM != 0,
    ))
}

#[cfg(windows)]
fn poll_wake_once(
    wake: &UdpSocket,
    deadline: Instant,
) -> io::Result<(bool, TimerRequestEvidenceV1)> {
    let wait = PollWaitScopeV1::readiness();
    let mut descriptor = WSAPOLLFD {
        fd: wake.as_raw_socket() as usize,
        events: POLLRDNORM,
        revents: 0,
    };
    let result = wait.poll_descriptors(std::slice::from_mut(&mut descriptor), wake, deadline);
    wait.terminal_release();
    let (_, timer_requested) = result?;
    Ok((descriptor.revents & POLLRDNORM != 0, timer_requested))
}

#[cfg(windows)]
impl PollWaitScopeV1 {
    fn poll_descriptors(
        &self,
        descriptors: &mut [WSAPOLLFD],
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<(i32, TimerRequestEvidenceV1)> {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let millis = poll_timeout_millis(timeout);
        let result = self.poll_windows_once(descriptors, millis)?;
        if result != 0 || millis != 0 {
            return Ok((
                result,
                if millis > 0 {
                    TimerRequestEvidenceV1::Requested
                } else {
                    TimerRequestEvidenceV1::ReadinessWithoutTimer
                },
            ));
        }
        let timer_requested = self.wait_windows_fractional_tail(wake, deadline)?;
        self.poll_windows_once(descriptors, 0)
            .map(|ready| (ready, timer_requested))
    }

    fn wait_windows_fractional_tail(
        &self,
        wake: &UdpSocket,
        deadline: Instant,
    ) -> io::Result<TimerRequestEvidenceV1> {
        let observed_at = Instant::now();
        let remaining = deadline.saturating_duration_since(observed_at);
        if remaining.is_zero() {
            return Ok(TimerRequestEvidenceV1::DeadlineElapsed { observed_at });
        }
        if remaining >= Duration::from_millis(1) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let timeout = TIMEVAL {
            tv_sec: 0,
            tv_usec: remaining.subsec_micros() as i32,
        };
        if timeout.tv_usec == 0 {
            return Ok(TimerRequestEvidenceV1::BelowTimerResolution { observed_at });
        }
        let mut readers = FD_SET {
            fd_count: 1,
            fd_array: [0; FD_SETSIZE as usize],
        };
        readers.fd_array[0] = wake.as_raw_socket() as usize;
        // SAFETY: the live audited wait owns this bounded call. The initialized
        // one-socket set and immutable timeval remain on this stack. Windows
        // ignores nfds. Only the wake socket is selected, avoiding mixed
        // service-provider sets; the existing zero-poll observes all hints
        // afterward. No waitable timer or other kernel owner is constructed.
        let result = unsafe {
            WinSock::select(
                0,
                addr_of_mut!(readers),
                null_mut(),
                null_mut(),
                addr_of!(timeout),
            )
        };
        if result == SOCKET_ERROR {
            return Err(windows_poll_error(result));
        }
        if !(0..=1).contains(&result) || readers.fd_count > 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(TimerRequestEvidenceV1::Requested)
    }

    fn poll_windows_once(&self, descriptors: &mut [WSAPOLLFD], millis: i32) -> io::Result<i32> {
        let count = u32::try_from(descriptors.len())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: this method requires a live scope owning the audited wait.
        // The mutable numeric-socket slice remains valid for the checked count.
        // Closed/reused handles yield advisory hints or errors, not receive
        // authority. Read the thread-local error before releasing the scope.
        let result = unsafe { WSAPoll(descriptors.as_mut_ptr(), count, millis) };
        if result >= 0 {
            Ok(result)
        } else {
            Err(windows_poll_error(result))
        }
    }
}

#[cfg(windows)]
fn windows_poll_error(result: i32) -> io::Error {
    // SAFETY: WSAGetLastError has no pointer preconditions and is queried on
    // the same thread immediately after the failed WSAPoll call.
    let error = unsafe { WSAGetLastError() };
    if result == SOCKET_ERROR {
        io::Error::from_raw_os_error(error)
    } else {
        io::Error::from(io::ErrorKind::Other)
    }
}

#[cfg(not(any(unix, windows)))]
fn poll_readable_or_wake_once(
    registration: &PreparedReadinessPollV1,
    wake: &UdpSocket,
    deadline: Instant,
    scope: &PollWaitScopeV1,
) -> io::Result<(bool, bool)> {
    crate::runtime_support::acknowledge_unavailable_target_input((
        registration,
        wake,
        deadline,
        scope,
    ));
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(not(any(unix, windows)))]
fn poll_wake_once(
    wake: &UdpSocket,
    deadline: Instant,
) -> io::Result<(bool, TimerRequestEvidenceV1)> {
    crate::runtime_support::acknowledge_unavailable_target_input((wake, deadline));
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

/// Disconnect-before-reconnect is a pkthere portability invariant.
#[cfg(unix)]
pub(super) fn disconnect(socket: &Socket) -> io::Result<()> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    let address = libc::sockaddr {
        sa_len: u8::try_from(std::mem::size_of::<libc::sockaddr>())
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        sa_family: libc::sa_family_t::try_from(libc::AF_UNSPEC)
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        sa_data: [0; 14],
    };
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    let address = libc::sockaddr {
        sa_family: libc::sa_family_t::try_from(libc::AF_UNSPEC)
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        sa_data: [0; 14],
    };
    let address_size = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr>())
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let operation = audited_operation(SocketDisconnect);
    // SAFETY: `address` is a fully initialized AF_UNSPEC sockaddr and both
    // pointer and length remain valid for the duration of connect.
    let result = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            &address as *const libc::sockaddr,
            address_size,
        )
    };
    operation.terminal_release();
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
pub(super) fn disconnect(socket: &Socket) -> io::Result<()> {
    let operation = audited_operation(SocketDisconnect);
    let result = (|| {
        let unspecified = match {
            let inspection = audited_operation(SocketLocalInspection);
            let result = socket.local_addr();
            inspection.terminal_release();
            result?
        }
        .as_socket()
        {
            Some(SocketAddr::V6(_)) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        socket.connect(&SockAddr::from(unspecified))
    })();
    operation.terminal_release();
    result
}

#[cfg(all(not(unix), not(windows)))]
pub(super) fn disconnect(socket: &Socket) -> io::Result<()> {
    acknowledge_unavailable_target_input(socket);
    let operation = audited_operation(SocketDisconnect);
    operation.terminal_release();
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(test)]
mod budget_tests {
    use super::poll_timeout_millis;
    use std::time::Duration;

    #[test]
    #[doc = "pkthere-evidence|coarse-readiness-wait-slot-budget|ICMP-TIMING-CERTIFICATION-001|production-core|native"]
    fn coarse_poll_never_rounds_beyond_the_absolute_wait_budget() {
        for nanos in [
            0, 1, 62_500, 250_000, 999_999, 1_000_000, 1_000_001, 3_500_000,
        ] {
            let budget = Duration::from_nanos(nanos);
            let actual = poll_timeout_millis(budget);
            assert!(Duration::from_millis(actual as u64) <= budget);
            if budget < Duration::from_millis(1) {
                assert_eq!(actual, 0);
            }
        }
        assert_eq!(
            poll_timeout_millis(Duration::from_millis(i32::MAX as u64)),
            i32::MAX
        );
        assert_eq!(poll_timeout_millis(Duration::MAX), i32::MAX);
    }

    #[test]
    fn rounding_fractional_budget_up_would_cross_the_deadline() {
        let budget = Duration::from_nanos(62_500);
        let weakened_rounded_up = Duration::from_millis(1);
        assert!(weakened_rounded_up > budget);
        assert_eq!(poll_timeout_millis(budget), 0);
    }
}

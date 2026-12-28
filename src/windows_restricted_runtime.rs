//! Restricted Windows serving process and privileged socket broker.
//!
//! The broker retains every source socket until the restricted child proves
//! that the duplicated descriptor completed the full production realization
//! path.  Serving code never receives a direct socket-creation capability.

use crate::authority::OperationId::SleepWithRunnableWork;
use crate::authority::OperationId::SocketConfigure;
use crate::authority::OperationId::SocketCreate;
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::OperationId::SocketPeerInspection;
use crate::authority::audited_operation;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
use pkthere_socket_policy::v1::{ResolvedSocketPolicy, SocketCreateSpec, SocketRole};
use socket2::{Domain, Protocol, Socket, Type};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::process;
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PRIVILEGE_NOT_HELD, GetLastError, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinSock::{
    FROM_PROTOCOL_INFO, INVALID_SOCKET, IPPROTO_ICMP, SOCKET_ERROR, WSA_FLAG_OVERLAPPED,
    WSADuplicateSocketW, WSAEACCES, WSAGetLastError, WSAPROTOCOL_INFOW, WSASocketW,
};
use windows_sys::Win32::Security::{
    CheckTokenMembership, CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE,
    DuplicateToken, SID_AND_ATTRIBUTES, SecurityIdentification, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_QUERY, WinBuiltinAdministratorsSid,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_USE_FOR_DENY_ONLY;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CreateProcessAsUserW, CreateProcessWithTokenW, GetCurrentProcess,
    GetExitCodeProcess, LOGON_WITH_PROFILE, OpenProcessToken, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

const BROKER_ENV: &str = "PKTHERE_WINDOWS_RESTRICTED_BROKER_V1";
const BROKER_MAGIC: u32 = 0x3152_4257;
const BROKER_TIMEOUT: Duration = Duration::from_secs(30);
const OP_CREATE: u8 = 1;
const OP_ACK: u8 = 2;
const OP_CANCEL: u8 = 3;

thread_local! {
    /// The restricted child performs socket realization on its bootstrap
    /// thread. Keeping the authenticated client here makes that ownership
    /// structural and removes the process-global mutex registry.
    static BROKER_CLIENT: RefCell<Option<BrokerClientV1>> = const { RefCell::new(None) };
}

/// Physical ownership proof returned with one duplicated descriptor.
#[derive(Debug)]
#[must_use = "a transferred Windows socket must be revalidated and acknowledged"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct WindowsSocketTransferV1 {
    identity: u64,
    spec: SocketCreateSpec,
    armed: bool,
}

#[must_use = "expected socket identity must be revalidated and acknowledged"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ExpectedWindowsSocketTransferV1 {
    transfer: WindowsSocketTransferV1,
    role: SocketRole,
    expected_local: SocketAddr,
    expected_peer: Option<SocketAddr>,
    policy: ResolvedSocketPolicy,
}

#[must_use = "a bound Windows socket transfer must be revalidated and acknowledged"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundExpectedWindowsSocketTransferV1<'socket> {
    expected: ExpectedWindowsSocketTransferV1,
    socket: &'socket Socket,
}

impl WindowsSocketTransferV1 {
    pub(crate) const fn bind_expected_identity(
        self,
        role: SocketRole,
        expected_local: SocketAddr,
        expected_peer: Option<SocketAddr>,
        policy: ResolvedSocketPolicy,
    ) -> ExpectedWindowsSocketTransferV1 {
        ExpectedWindowsSocketTransferV1 {
            transfer: self,
            role,
            expected_local,
            expected_peer,
            policy,
        }
    }

    /// Explicitly retires a duplicated descriptor that never reached worker
    /// publication. The broker's retained source socket is released by the
    /// same identity that created this transfer; `Drop` remains evidence-only.
    pub(crate) fn cancel_unpublished(mut self) -> io::Result<()> {
        broker_cancel_socket(self.identity)?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for WindowsSocketTransferV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-windows-restricted-runtime-windowssockettransfer-drop|drop|windows"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(81));
        }
    }
}

#[must_use = "the authenticated broker connection owns the restricted socket capability"]
struct BrokerClientV1 {
    stream: TcpStream,
}

#[must_use = "the Windows handle owner must remain live through its terminal operation"]
struct OwnedHandleV1 {
    handle: HANDLE,
    armed: bool,
}

impl OwnedHandleV1 {
    const fn new(handle: HANDLE) -> Self {
        Self {
            handle,
            armed: true,
        }
    }

    const fn raw(&self) -> HANDLE {
        self.handle
    }

    fn close(mut self) {
        if !self.handle.is_null() {
            // SAFETY: this consuming terminal owns the one live Win32 HANDLE.
            unsafe { CloseHandle(self.handle) };
        }
        self.handle = std::ptr::null_mut();
        self.armed = false;
    }
}

impl Drop for OwnedHandleV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-windows-restricted-runtime-ownedhandle-drop|drop|windows"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(runtime_fatal_emergency_failure_code(82));
        }
    }
}

/// Enter the restricted child or, for the initial process, supervise one.
pub(crate) fn enter_restricted_runtime_v1() -> io::Result<()> {
    if let Some(configuration) = std::env::var_os(BROKER_ENV) {
        let mut client = connect_child(configuration)?;
        prove_direct_raw_creation_is_denied()?;
        client.stream.write_all(&BROKER_MAGIC.to_le_bytes())?;
        client.stream.write_all(&process::id().to_le_bytes())?;
        BROKER_CLIENT.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_some() {
                return Err(io::Error::other("Windows socket broker installed twice"));
            }
            *slot = Some(client);
            Ok(())
        })?;
        return Ok(());
    }

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let address = listener.local_addr()?;
    let mut secret = [0_u8; 32];
    getrandom::fill(&mut secret).map_err(io::Error::other)?;
    let encoded = encode_configuration(address, secret);
    let process = spawn_restricted_child(&encoded)?;
    let exit = serve_parent(listener, process, secret)?;
    process::exit(i32::try_from(exit).unwrap_or(1));
}

pub(crate) fn create_socket_v1(
    spec: SocketCreateSpec,
) -> io::Result<(Socket, WindowsSocketTransferV1)> {
    BROKER_CLIENT.with(|slot| {
        let mut slot = slot.borrow_mut();
        let client = slot
            .as_mut()
            .ok_or_else(|| io::Error::other("restricted Windows socket broker is unavailable"))?;
        client.stream.write_all(&[OP_CREATE])?;
        client
            .stream
            .write_all(&i32::from(spec.domain).to_le_bytes())?;
        client
            .stream
            .write_all(&i32::from(spec.socket_type).to_le_bytes())?;
        client
            .stream
            .write_all(&spec.protocol.map_or(-1, i32::from).to_le_bytes())?;
        client.stream.write_all(&[spec.path as u8])?;

        let status = read_u8(&mut client.stream)?;
        let error = read_i32(&mut client.stream)?;
        if status == 0 {
            return Err(io::Error::from_raw_os_error(error));
        }
        if status != 1 {
            return Err(io::Error::other("invalid Windows socket-broker response"));
        }
        let identity = read_u64(&mut client.stream)?;
        let info = read_protocol_info(&mut client.stream)?;
        // SAFETY: `info` was produced by WSADuplicateSocketW for this child PID;
        // success returns one newly owned socket handle.
        let raw = unsafe {
            WSASocketW(
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                FROM_PROTOCOL_INFO,
                &info,
                0,
                WSA_FLAG_OVERLAPPED,
            )
        };
        if raw == INVALID_SOCKET {
            // SAFETY: WSAGetLastError has no pointer preconditions and follows the
            // failed WSASocketW call on this thread.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        // SAFETY: WSASocketW returned a fresh owned SOCKET and ownership is moved
        // exactly once into socket2::Socket.
        let socket = unsafe { Socket::from_raw_socket(raw as _) };
        Ok((
            socket,
            WindowsSocketTransferV1 {
                identity,
                spec,
                armed: true,
            },
        ))
    })
}

impl ExpectedWindowsSocketTransferV1 {
    pub(crate) fn bind_descriptor(
        self,
        socket: &Socket,
    ) -> BoundExpectedWindowsSocketTransferV1<'_> {
        BoundExpectedWindowsSocketTransferV1 {
            expected: self,
            socket,
        }
    }
}

impl BoundExpectedWindowsSocketTransferV1<'_> {
    pub(crate) fn execute(mut self) -> io::Result<()> {
        let socket = self.socket;
        let expected = &mut self.expected;
        let transfer = &mut expected.transfer;
        let observed_type = socket.r#type()?;
        if observed_type != transfer.spec.socket_type {
            return Err(io::Error::other(
                "transferred Windows socket type changed before ACK",
            ));
        }
        let observed_local = {
            let operation = audited_operation(SocketLocalInspection);
            let result = socket.local_addr().and_then(|address| {
                address
                    .as_socket()
                    .ok_or_else(|| io::Error::other("transferred Windows socket is not INET"))
            });
            operation.terminal_release();
            result?
        };
        if observed_local != expected.expected_local {
            return Err(io::Error::other(
                "transferred Windows socket local endpoint changed before ACK",
            ));
        }
        let observed_peer = {
            let operation = audited_operation(SocketPeerInspection);
            let result = match socket.peer_addr() {
                Ok(peer) => Ok(peer.as_socket()),
                Err(error) if is_not_connected(&error) => Ok(None),
                Err(error) => Err(error),
            };
            operation.terminal_release();
            result?
        };
        if !expected
            .policy
            .peer_verification
            .accepts_observation(expected.expected_peer, observed_peer)
        {
            return Err(io::Error::other(
                "transferred Windows socket peer postcondition failed",
            ));
        }

        broker_acknowledge_socket(
            transfer.identity,
            expected.role,
            expected.expected_peer.is_some(),
            socket_identity_fingerprint(transfer.spec, expected.policy),
        )?;
        transfer.armed = false;
        Ok(())
    }
}

fn broker_acknowledge_socket(
    identity: u64,
    role: SocketRole,
    has_expected_peer: bool,
    fingerprint: u64,
) -> io::Result<()> {
    BROKER_CLIENT.with(|slot| {
        let mut slot = slot.borrow_mut();
        let client = slot
            .as_mut()
            .ok_or_else(|| io::Error::other("restricted Windows socket broker is unavailable"))?;
        client.stream.write_all(&[OP_ACK])?;
        client.stream.write_all(&identity.to_le_bytes())?;
        client.stream.write_all(&[match role {
            SocketRole::Listener => 0,
            SocketRole::Upstream => 1,
        }])?;
        client.stream.write_all(&[u8::from(has_expected_peer)])?;
        client.stream.write_all(&[1])?;
        client.stream.write_all(&fingerprint.to_le_bytes())?;
        if read_u8(&mut client.stream)? != 1 {
            return Err(io::Error::other("Windows socket transfer ACK was rejected"));
        }
        Ok(())
    })
}

fn broker_cancel_socket(identity: u64) -> io::Result<()> {
    BROKER_CLIENT.with(|slot| {
        let mut slot = slot.borrow_mut();
        let client = slot
            .as_mut()
            .ok_or_else(|| io::Error::other("restricted Windows socket broker is unavailable"))?;
        client.stream.write_all(&[OP_CANCEL])?;
        client.stream.write_all(&identity.to_le_bytes())?;
        if read_u8(&mut client.stream)? != 1 {
            return Err(io::Error::other(
                "Windows socket transfer cancellation was rejected",
            ));
        }
        Ok(())
    })
}

fn connect_child(configuration: OsString) -> io::Result<BrokerClientV1> {
    let rendered = configuration
        .into_string()
        .map_err(|_| io::Error::other("Windows broker configuration is not Unicode"))?;
    let (address, secret) = decode_configuration(&rendered)?;
    let stream = TcpStream::connect_timeout(&address, BROKER_TIMEOUT)?;
    let operation = audited_operation(SocketConfigure);
    let configured = stream.set_read_timeout(Some(BROKER_TIMEOUT));
    operation.terminal_release();
    configured?;
    let operation = audited_operation(SocketConfigure);
    let configured = stream.set_write_timeout(Some(BROKER_TIMEOUT));
    operation.terminal_release();
    configured?;
    let mut stream = stream;
    stream.write_all(&secret)?;
    Ok(BrokerClientV1 { stream })
}

fn serve_parent(
    listener: TcpListener,
    process: PROCESS_INFORMATION,
    expected_secret: [u8; 32],
) -> io::Result<u32> {
    let process_handle = OwnedHandleV1::new(process.hProcess);
    let thread_handle = OwnedHandleV1::new(process.hThread);
    let operation = audited_operation(SocketConfigure);
    let configured = listener.set_nonblocking(true);
    operation.terminal_release();
    configured?;
    let accept_deadline = std::time::Instant::now()
        .checked_add(BROKER_TIMEOUT)
        .ok_or_else(|| io::Error::other("Windows broker accept deadline overflow"))?;
    let (mut stream, peer) = loop {
        match listener.accept() {
            Ok(connection) => break connection,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        // SAFETY: the child process HANDLE is live and a zero timeout is a
        // nonblocking liveness query.
        if unsafe { WaitForSingleObject(process_handle.raw(), 0) } == WAIT_OBJECT_0 {
            return Err(io::Error::other(
                "restricted Windows child exited before broker authentication",
            ));
        }
        if std::time::Instant::now() >= accept_deadline {
            // SAFETY: the process HANDLE is live; timeout owns the terminal
            // disposition and waits for termination before dropping handles.
            unsafe { TerminateProcess(process_handle.raw(), 1) };
            // SAFETY: the same live process HANDLE is awaited after terminate.
            unsafe { WaitForSingleObject(process_handle.raw(), 5_000) };
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "restricted Windows child did not authenticate before deadline",
            ));
        }
        {
            let operation = audited_operation(SleepWithRunnableWork);
            std::thread::sleep(Duration::from_millis(10));
            operation.terminal_release();
        }
    };
    if !peer.ip().is_loopback() {
        return Err(io::Error::other(
            "Windows socket broker rejected non-loopback peer",
        ));
    }
    let operation = audited_operation(SocketConfigure);
    let configured = stream.set_write_timeout(Some(BROKER_TIMEOUT));
    operation.terminal_release();
    configured?;
    let mut supplied_secret = [0_u8; 32];
    stream.read_exact(&mut supplied_secret)?;
    if supplied_secret != expected_secret {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows socket broker authentication failed",
        ));
    }
    if read_u32(&mut stream)? != BROKER_MAGIC {
        return Err(io::Error::other("Windows socket broker protocol mismatch"));
    }
    let child_pid = read_u32(&mut stream)?;
    if child_pid != process.dwProcessId {
        return Err(io::Error::other(
            "Windows socket broker child identity mismatch",
        ));
    }

    let mut next_identity = 1_u64;
    let mut pending = BTreeMap::<u64, Socket>::new();
    loop {
        match read_u8(&mut stream) {
            Ok(OP_CREATE) => {
                let domain = Domain::from(read_i32(&mut stream)?);
                let socket_type = Type::from(read_i32(&mut stream)?);
                let protocol_raw = read_i32(&mut stream)?;
                let _path = read_u8(&mut stream)?;
                let protocol = (protocol_raw >= 0).then(|| Protocol::from(protocol_raw));
                let created = {
                    let operation = audited_operation(SocketCreate);
                    let result = Socket::new(domain, socket_type, protocol);
                    operation.terminal_release();
                    result
                };
                match created {
                    Ok(socket) => {
                        let mut info = WSAPROTOCOL_INFOW::default();
                        // SAFETY: the socket is live, the child PID is exact,
                        // and `info` is writable for the duration of the call.
                        let result = unsafe {
                            WSADuplicateSocketW(socket.as_raw_socket() as _, child_pid, &mut info)
                        };
                        if result == SOCKET_ERROR {
                            // SAFETY: queried immediately after the failed WSA call.
                            let error = unsafe { WSAGetLastError() };
                            write_create_error(&mut stream, error)?;
                            continue;
                        }
                        if info.iAddressFamily != i32::from(domain)
                            || info.iSocketType != i32::from(socket_type)
                            || (protocol_raw >= 0 && info.iProtocol != protocol_raw)
                        {
                            write_create_error(&mut stream, 10022)?;
                            continue;
                        }
                        let identity = next_identity;
                        next_identity = next_identity.checked_add(1).ok_or_else(|| {
                            io::Error::other("Windows socket transfer identity exhausted")
                        })?;
                        pending.insert(identity, socket);
                        stream.write_all(&[1])?;
                        stream.write_all(&0_i32.to_le_bytes())?;
                        stream.write_all(&identity.to_le_bytes())?;
                        write_protocol_info(&mut stream, &info)?;
                    }
                    Err(error) => {
                        write_create_error(&mut stream, error.raw_os_error().unwrap_or(1))?
                    }
                }
            }
            Ok(OP_ACK) => {
                let identity = read_u64(&mut stream)?;
                let role = read_u8(&mut stream)?;
                let connected = read_u8(&mut stream)?;
                let nonblocking = read_u8(&mut stream)?;
                let fingerprint = read_u64(&mut stream)?;
                let valid = role <= 1
                    && connected <= 1
                    && nonblocking == 1
                    && fingerprint != 0
                    && pending.remove(&identity).is_some();
                stream.write_all(&[u8::from(valid)])?;
                if !valid {
                    return Err(io::Error::other(
                        "Windows socket transfer received stale or invalid ACK",
                    ));
                }
            }
            Ok(OP_CANCEL) => {
                let identity = read_u64(&mut stream)?;
                let valid = pending.remove(&identity).is_some();
                stream.write_all(&[u8::from(valid)])?;
                if !valid {
                    return Err(io::Error::other(
                        "Windows socket transfer received stale or invalid cancellation",
                    ));
                }
            }
            Ok(_) => return Err(io::Error::other("unknown Windows socket broker operation")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                break;
            }
            Err(error) => return Err(error),
        }
    }
    drop(pending);
    // SAFETY: the process HANDLE remains owned by `process_handle` throughout
    // the wait and exit-code query.
    if unsafe { WaitForSingleObject(process_handle.raw(), u32::MAX) } != WAIT_OBJECT_0 {
        return Err(last_windows_error("WaitForSingleObject"));
    }
    let mut exit = 0_u32;
    // SAFETY: `exit` is writable and the process HANDLE is live.
    if unsafe { GetExitCodeProcess(process_handle.raw(), &mut exit) } == 0 {
        return Err(last_windows_error("GetExitCodeProcess"));
    }
    thread_handle.close();
    process_handle.close();
    Ok(exit)
}

fn spawn_restricted_child(configuration: &str) -> io::Result<PROCESS_INFORMATION> {
    let token = create_restricted_token()?;
    let executable = std::env::current_exe()?;
    let mut command_line = quote_windows_argument(executable.as_os_str());
    for argument in std::env::args_os().skip(1) {
        command_line.push(' ');
        command_line.push_str(&quote_windows_argument(&argument));
    }
    let mut wide: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
    // SAFETY: process bootstrap is single-threaded, and the variable is
    // restored immediately after CreateProcess snapshots the environment.
    unsafe { std::env::set_var(BROKER_ENV, configuration) };
    let startup = STARTUPINFOW {
        cb: u32::try_from(std::mem::size_of::<STARTUPINFOW>())
            .map_err(|_| io::Error::other("STARTUPINFOW size overflow"))?,
        dwFlags: STARTF_USESTDHANDLES,
        // SAFETY: standard-handle selectors have no pointer preconditions.
        hStdInput: unsafe { GetStdHandle(STD_INPUT_HANDLE) },
        // SAFETY: standard-handle selectors have no pointer preconditions.
        hStdOutput: unsafe { GetStdHandle(STD_OUTPUT_HANDLE) },
        // SAFETY: standard-handle selectors have no pointer preconditions.
        hStdError: unsafe { GetStdHandle(STD_ERROR_HANDLE) },
        ..STARTUPINFOW::default()
    };
    let mut child = PROCESS_INFORMATION::default();
    // SAFETY: all pointers reference live mutable command/startup storage;
    // inherited standard handles are intentional and no other handles are
    // transferred as product capabilities.
    let mut created = unsafe {
        CreateProcessAsUserW(
            token.raw(),
            std::ptr::null(),
            wide.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1,
            CREATE_NEW_PROCESS_GROUP,
            std::ptr::null(),
            std::ptr::null(),
            &startup,
            &mut child,
        )
    };
    // SAFETY: GetLastError has no pointer preconditions and follows the failed
    // process creation on this thread.
    if created == 0 && unsafe { GetLastError() } == ERROR_PRIVILEGE_NOT_HELD {
        let mut retry: Vec<u16> = command_line.encode_utf16().chain([0]).collect();
        // SAFETY: arguments satisfy CreateProcessWithTokenW's synchronous
        // pointer-lifetime contract as above.
        created = unsafe {
            CreateProcessWithTokenW(
                token.raw(),
                LOGON_WITH_PROFILE,
                std::ptr::null(),
                retry.as_mut_ptr(),
                CREATE_NEW_PROCESS_GROUP,
                std::ptr::null(),
                std::ptr::null(),
                &startup,
                &mut child,
            )
        };
    }
    // SAFETY: this is still single-threaded process bootstrap.
    unsafe { std::env::remove_var(BROKER_ENV) };
    token.close();
    if created == 0 {
        return Err(last_windows_error("restricted process creation"));
    }
    Ok(child)
}

fn create_restricted_token() -> io::Result<OwnedHandleV1> {
    let mut current = std::ptr::null_mut();
    // SAFETY: `current` is writable and GetCurrentProcess is a valid pseudo handle.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut current,
        )
    } == 0
    {
        return Err(last_windows_error("OpenProcessToken"));
    }
    let current = OwnedHandleV1::new(current);
    let mut sid = [0_u8; 68];
    let mut sid_size = u32::try_from(sid.len()).unwrap_or(u32::MAX);
    // SAFETY: the fixed SID buffer and length are valid writable storage.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
        )
    } == 0
    {
        return Err(last_windows_error("CreateWellKnownSid"));
    }
    let disabled = SID_AND_ATTRIBUTES {
        Sid: sid.as_mut_ptr().cast(),
        Attributes: SE_GROUP_USE_FOR_DENY_ONLY as u32,
    };
    let mut restricted = std::ptr::null_mut();
    // SAFETY: the source token and one-element SID array remain live for this
    // synchronous token construction.
    if unsafe {
        CreateRestrictedToken(
            current.raw(),
            DISABLE_MAX_PRIVILEGE,
            1,
            &disabled,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
            &mut restricted,
        )
    } == 0
    {
        return Err(last_windows_error("CreateRestrictedToken"));
    }
    let restricted = OwnedHandleV1::new(restricted);
    let mut membership = std::ptr::null_mut();
    // SAFETY: the restricted primary token is live and `membership` is a
    // writable output slot for one identification-level impersonation token.
    if unsafe { DuplicateToken(restricted.raw(), SecurityIdentification, &mut membership) } == 0 {
        return Err(last_windows_error("DuplicateToken"));
    }
    let membership = OwnedHandleV1::new(membership);
    let mut administrator_enabled = 0;
    // SAFETY: the membership token, SID, and result pointer remain live.
    if unsafe {
        CheckTokenMembership(
            membership.raw(),
            sid.as_mut_ptr().cast(),
            &mut administrator_enabled,
        )
    } == 0
    {
        return Err(last_windows_error("CheckTokenMembership"));
    }
    if administrator_enabled != 0 {
        return Err(io::Error::other(
            "restricted Windows token retained administrator membership",
        ));
    }
    membership.close();
    current.close();
    Ok(restricted)
}

fn prove_direct_raw_creation_is_denied() -> io::Result<()> {
    let created = {
        let operation = audited_operation(SocketCreate);
        let result = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(IPPROTO_ICMP)));
        operation.terminal_release();
        result
    };
    match created {
        Ok(socket) => {
            drop(socket);
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "restricted Windows child created a new RAW socket",
            ))
        }
        Err(error) if error.raw_os_error() == Some(WSAEACCES) => Ok(()),
        Err(error) => Err(io::Error::other(format!(
            "restricted Windows RAW denial returned unexpected error: {error}"
        ))),
    }
}

fn is_not_connected(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(10057 | 10022))
}

fn socket_identity_fingerprint(spec: SocketCreateSpec, policy: ResolvedSocketPolicy) -> u64 {
    let mut value = u64::from(u32::from_ne_bytes(i32::from(spec.domain).to_ne_bytes())) | 1;
    value = value.rotate_left(11)
        ^ u64::from(u32::from_ne_bytes(
            i32::from(spec.socket_type).to_ne_bytes(),
        ));
    value = value.rotate_left(11)
        ^ u64::from(u32::from_ne_bytes(
            spec.protocol.map_or(-1, i32::from).to_ne_bytes(),
        ));
    value = value.rotate_left(11)
        ^ (policy.creation_path as u64)
        ^ ((policy.receive_header as u64) << 8)
        ^ ((policy.receive_capture_scope as u64) << 16);
    let icmp_evidence = policy
        .icmp
        .and_then(|icmp| icmp.reality_evidence)
        .map_or(0, |evidence| evidence as u64 + 1);
    let disconnect_evidence = match policy.disconnect.evidence {
        pkthere_socket_policy::v1::CapabilityEvidence::Measured { evidence_id, .. } => {
            evidence_id as u64 + 1
        }
        pkthere_socket_policy::v1::CapabilityEvidence::Unsupported(_) => u64::MAX - 1,
        pkthere_socket_policy::v1::CapabilityEvidence::Unverified(_) => u64::MAX,
    };
    value.rotate_left(11) ^ icmp_evidence ^ disconnect_evidence.rotate_left(23)
}

fn write_create_error(stream: &mut TcpStream, error: i32) -> io::Result<()> {
    stream.write_all(&[0])?;
    stream.write_all(&error.to_le_bytes())
}

fn write_protocol_info(stream: &mut TcpStream, info: &WSAPROTOCOL_INFOW) -> io::Result<()> {
    // SAFETY: WSAPROTOCOL_INFOW is a fully initialized Copy C record returned
    // by WinSock; this immutable byte view lasts only for the write call.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            std::ptr::from_ref(info).cast::<u8>(),
            std::mem::size_of::<WSAPROTOCOL_INFOW>(),
        )
    };
    stream.write_all(bytes)
}

fn read_protocol_info(stream: &mut TcpStream) -> io::Result<WSAPROTOCOL_INFOW> {
    let mut info = WSAPROTOCOL_INFOW::default();
    // SAFETY: `info` is exclusively owned initialized storage and the mutable
    // byte view covers exactly its size for the duration of read_exact.
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            std::ptr::from_mut(&mut info).cast::<u8>(),
            std::mem::size_of::<WSAPROTOCOL_INFOW>(),
        )
    };
    stream.read_exact(bytes)?;
    Ok(info)
}

fn encode_configuration(address: SocketAddr, secret: [u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = address.to_string();
    encoded.push('|');
    for byte in secret {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_configuration(value: &str) -> io::Result<(SocketAddr, [u8; 32])> {
    let (address, secret) = value
        .split_once('|')
        .ok_or_else(|| io::Error::other("invalid Windows broker configuration"))?;
    if secret.len() != 64 {
        return Err(io::Error::other("invalid Windows broker secret length"));
    }
    let mut decoded = [0_u8; 32];
    for (index, output) in decoded.iter_mut().enumerate() {
        *output = u8::from_str_radix(&secret[index * 2..index * 2 + 2], 16)
            .map_err(|_| io::Error::other("invalid Windows broker secret"))?;
    }
    Ok((
        address
            .parse()
            .map_err(|_| io::Error::other("invalid Windows broker address"))?,
        decoded,
    ))
}

fn quote_windows_argument(argument: &std::ffi::OsStr) -> String {
    let value = argument.to_string_lossy();
    if !value
        .chars()
        .any(|character| character.is_whitespace() || character == '"')
    {
        return value.into_owned();
    }
    let mut quoted = String::from("\"");
    let mut slashes = 0;
    for character in value.chars() {
        if character == '\\' {
            slashes += 1;
            continue;
        }
        if character == '"' {
            quoted.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
        } else {
            quoted.extend(std::iter::repeat_n('\\', slashes));
        }
        slashes = 0;
        quoted.push(character);
    }
    quoted.extend(std::iter::repeat_n('\\', slashes * 2));
    quoted.push('"');
    quoted
}

fn read_u8(stream: &mut TcpStream) -> io::Result<u8> {
    let mut bytes = [0_u8; 1];
    stream.read_exact(&mut bytes)?;
    Ok(bytes[0])
}

fn read_i32(stream: &mut TcpStream) -> io::Result<i32> {
    let mut bytes = [0_u8; 4];
    stream.read_exact(&mut bytes)?;
    Ok(i32::from_le_bytes(bytes))
}

fn read_u32(stream: &mut TcpStream) -> io::Result<u32> {
    let mut bytes = [0_u8; 4];
    stream.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(stream: &mut TcpStream) -> io::Result<u64> {
    let mut bytes = [0_u8; 8];
    stream.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn last_windows_error(operation: &'static str) -> io::Error {
    // SAFETY: GetLastError has no pointer preconditions and is read on the
    // thread where the preceding Win32 operation failed.
    let code = unsafe { GetLastError() };
    io::Error::other(format!(
        "{operation} failed: {}",
        io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX))
    ))
}

#[cfg(all(test, not(loom), not(miri)))]
mod allocation_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::windows_restricted_runtime::OwnedHandleV1;
    use pkthere_socket_policy::v1::{SocketCreateSpec, SocketCreationPath};
    use socket2::{Domain, Protocol, Type};
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-windows-restricted-runtime-ownedhandle-drop|drop|windows"]
    fn armed_windows_handle_drop_is_fixed_and_never_runs_close_handle_cleanup() {
        let owner = OwnedHandleV1::new(std::ptr::null_mut());
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-windows-restricted-runtime-windowssockettransfer-drop|drop|windows"]
    fn armed_windows_socket_transfer_drop_is_fixed_and_never_runs_broker_cleanup() {
        let owner = super::WindowsSocketTransferV1 {
            identity: 7,
            spec: SocketCreateSpec {
                domain: Domain::IPV4,
                socket_type: Type::DGRAM,
                protocol: Some(Protocol::UDP),
                path: SocketCreationPath::Datagram,
            },
            armed: true,
        };
        let ((), allocations) = count_allocations(|| drop(owner));
        assert_eq!(allocations, 0);
    }
}

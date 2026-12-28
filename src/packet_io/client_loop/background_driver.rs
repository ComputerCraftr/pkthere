//! One outstanding command drives real reset publication and kernel ingress.
//! Acknowledgements report completed test-driver operations, never packet or
//! publication authority. The worker still admits and terminalizes every packet.
use crate::authority::{audit_failed_for_test, first_audit_violation_code_for_test};
use crate::flow_state::send_transaction_core::sync_payload::ControlSyncPayloadsV1;
#[cfg(loom)]
use loom::sync::mpsc::{Receiver, Sender};
#[cfg(loom)]
use loom::thread::{Builder, JoinHandle};
use std::net::{SocketAddr, UdpSocket};
#[cfg(not(loom))]
use std::sync::mpsc::TryRecvError;
#[cfg(not(loom))]
use std::sync::mpsc::{Receiver, SyncSender as Sender};
#[cfg(not(loom))]
use std::thread::yield_now;
#[cfg(not(loom))]
use std::thread::{Builder, JoinHandle};
#[cfg(not(loom))]
use std::time::{Duration, Instant};

fn command_channel<T>() -> (Sender<T>, Receiver<T>) {
    #[cfg(not(loom))]
    {
        std::sync::mpsc::sync_channel(1)
    }
    #[cfg(loom)]
    {
        // Loom has no synchronous channel. The request/acknowledgement protocol
        // below still admits exactly one outstanding command at either end.
        loom::sync::mpsc::channel()
    }
}

enum Command {
    Warmup,
    Send(&'static [u8]),
    Reset,
    Finish,
}

fn receive<T>(receiver: &Receiver<T>) -> T {
    #[cfg(loom)]
    return receiver.recv().unwrap();
    #[cfg(not(loom))]
    {
        // std's blocking channel path lazily allocates a thread-local waiter.
        // A successful warmup exchange does not exercise that path reliably.
        // This is a test driver, outside the production worker iteration; use
        // its preallocated channel without introducing that hidden allocation.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match receiver.try_recv() {
                Ok(value) => return value,
                Err(TryRecvError::Disconnected) => {
                    panic!("background driver disconnected before explicit finality")
                }
                Err(TryRecvError::Empty) => {
                    assert!(Instant::now() < deadline, "background driver deadline");
                    yield_now();
                }
            }
        }
    }
}

#[must_use = "the background fixture must finish and join its driver"]
pub(super) struct BackgroundDriverV1 {
    requests: Sender<Command>,
    responses: Receiver<()>,
    thread: JoinHandle<ControlSyncPayloadsV1>,
}

impl BackgroundDriverV1 {
    pub(super) fn new(
        client: UdpSocket,
        destination: SocketAddr,
        mut reset: ControlSyncPayloadsV1,
    ) -> Self {
        let (requests, commands) = command_channel();
        let (acknowledge, responses) = command_channel();
        let thread = Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                while let Ok(command) = commands.recv() {
                    match command {
                        Command::Warmup => {}
                        Command::Send(bytes) => {
                            assert_eq!(client.send_to(bytes, destination).unwrap(), bytes.len());
                        }
                        Command::Reset => reset.reset_flow(0).unwrap(),
                        Command::Finish => {
                            assert!(
                                !audit_failed_for_test(),
                                "background driver audit violation: {:#x}",
                                first_audit_violation_code_for_test()
                            );
                            return reset;
                        }
                    }
                    acknowledge.send(()).unwrap();
                }
                panic!("background driver lost its explicit finish command")
            })
            .unwrap();
        let driver = Self {
            requests,
            responses,
            thread,
        };
        // Start both endpoints before the worker's audited serving scope.
        driver.operation(Command::Warmup);
        driver
    }

    fn operation(&self, command: Command) {
        self.requests.send(command).unwrap();
        receive(&self.responses);
    }

    pub(super) fn send(&self, bytes: &'static [u8]) {
        self.operation(Command::Send(bytes));
    }

    pub(super) fn reset(&self) {
        self.operation(Command::Reset);
    }

    pub(super) fn finish(self) -> ControlSyncPayloadsV1 {
        self.requests.send(Command::Finish).unwrap();
        self.thread.join().unwrap()
    }
}

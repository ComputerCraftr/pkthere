use super::{PolicyFinding, PolicyKind, analyze_rust_source};

fn findings_at(path: &str, source: &str) -> Vec<PolicyFinding> {
    analyze_rust_source(path, source)
        .findings
        .into_iter()
        .filter(|finding| finding.kind == PolicyKind::SocketLifecycleAuthority)
        .collect()
}

#[test]
fn receive_syscall_policy_resolves_the_receiver_type_instead_of_method_text() {
    let source = r#"
        use socket2::Socket;
        fn receive_socket(socket: &Socket, buffer: &mut [MaybeUninit<u8>]) {
            let _ = socket.recv(buffer);
        }
        fn receive_channel(receiver: &crossbeam_channel::Receiver<()>) {
            let _ = receiver.recv();
        }
    "#;
    let findings = findings_at("src/not_managed_receive.rs", source);
    assert_eq!(findings.len(), 1, "findings: {findings:?}");
    assert!(findings[0].detail.contains("production receive syscalls"));
}

#[test]
fn socket_authority_detects_ufcs_aliases_and_unsafe_prefix_conversion() {
    let source = r#"
        use socket2::Socket as RawSocket;
        fn receive(socket: &RawSocket, buffer: &mut [std::mem::MaybeUninit<u8>]) {
            drop(RawSocket::recv(socket, buffer));
            drop(unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), 1) });
        }
    "#;
    assert!(findings_at("src/fixture.rs", source).len() >= 2);
}

#[test]
fn socket_authority_rejects_descriptor_duplication_and_owned_raw_escape() {
    let source = r#"
        fn leak(socket: socket2::Socket) {
            drop(socket.try_clone());
            drop(socket.into_raw_fd());
            drop(libc::dup(7));
            drop(libc::dup2(7, 8));
            drop(libc::dup3(7, 8, 0));
        }
    "#;
    assert_eq!(findings_at("src/fixture.rs", source).len(), 5);
}

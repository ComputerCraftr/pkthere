use super::StatsWaitOutcome;
use super::{recv_legitimate_echo_with_retry, retryable_udp_probe};
use std::io::{Error, ErrorKind};
use std::net::{Ipv4Addr, UdpSocket};

#[test]
fn stats_timeout_diagnostics_preserve_last_seen_stats() {
    let outcome = StatsWaitOutcome {
        matched: false,
        last_seen: Some(serde_json::json!({"locked": true})),
        recent_stdout_tail: Some("last output".to_string()),
        recent_stderr_tail: None,
    };
    let details = outcome.failure_details();
    assert!(details.contains("\"locked\":true"));
    assert!(details.contains("last output"));
}

#[test]
fn replacement_probe_rejects_hard_errors_and_wrong_echoes() {
    for kind in [ErrorKind::ConnectionRefused, ErrorKind::ConnectionReset] {
        assert!(retryable_udp_probe(&Error::from(kind)));
    }
    for kind in [
        ErrorKind::PermissionDenied,
        ErrorKind::InvalidData,
        ErrorKind::NotConnected,
    ] {
        assert!(!retryable_udp_probe(&Error::from(kind)));
    }
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client.connect(peer.local_addr().unwrap()).unwrap();
    peer.send_to(b"other", client.local_addr().unwrap())
        .unwrap();
    let err =
        recv_legitimate_echo_with_retry(&client, b"right", &mut [0; 32], "replacement", "echo")
            .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}

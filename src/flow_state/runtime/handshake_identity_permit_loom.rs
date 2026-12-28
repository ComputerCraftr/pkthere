use crate::flow_state::runtime::handshake_runtime::PreparedTxSessionIdentityV1;
use crate::net::framing_shim::{SessionId, SessionKey};

fn session(value: u64) -> Result<SessionId, ()> {
    SessionId::new(value).ok_or(())
}
fn permit(replaces: u64, replacement: u64) -> Result<PreparedTxSessionIdentityV1, ()> {
    Ok(PreparedTxSessionIdentityV1::prepared_for_test(
        session(replaces)?,
        SessionKey::for_tests_with(session(replacement)?, 0),
    ))
}

#[test]
#[doc = "pkthere-evidence|tx-identity-permit-exact-owner|ATOMIC-RMW-HOTPATH-001|production-core|loom|net::flow_state::runtime::handshake_identity_permit_loom::production_tx_identity_permits_reject_crossed_replacement_owners"]
fn production_tx_identity_permits_reject_crossed_replacement_owners() {
    loom::model(|| {
        let first = loom::thread::spawn(|| {
            permit(11, 21)
                .expect("valid first modeled permit")
                .bind_owner(session(12).expect("valid crossed session"))
                .is_err()
        });
        let second = loom::thread::spawn(|| {
            permit(12, 22)
                .expect("valid second modeled permit")
                .bind_owner(session(11).expect("valid crossed session"))
                .is_err()
        });
        assert!(first.join().expect("first identity actor"));
        assert!(second.join().expect("second identity actor"));
    });
}

#[test]
#[should_panic(expected = "duplicated Tx identity permit authorized two replacements")]
#[doc = "pkthere-evidence|tx-identity-permit-duplicate-weakened|ATOMIC-RMW-HOTPATH-001|negative-control|loom|net::flow_state::runtime::handshake_identity_permit_loom::weakened_duplicate_tx_identity_permit_authorizes_two_replacements"]
fn weakened_duplicate_tx_identity_permit_authorizes_two_replacements() {
    loom::model(|| {
        let permit = permit(11, 21).expect("valid modeled permit");
        let duplicate = permit.weakened_duplicate_for_test();
        let first = permit
            .bind_owner(session(11).expect("valid modeled owner"))
            .expect("first permit")
            .consume();
        let second = duplicate
            .bind_owner(session(11).expect("valid duplicated modeled owner"))
            .expect("duplicate permit")
            .consume();
        assert_ne!(
            first, second,
            "duplicated Tx identity permit authorized two replacements"
        );
    });
}

use super::{
    IcmpPayloadMeta, MAX_TRACKED_RECEIVE_SESSIONS, SessionId, SharedIcmpSequenceState,
    activate_receive_session, admit_inbound_sequence, register_receive_candidate,
};

#[test]
fn full_table_promotion_preserves_candidate_and_draining_replay_claims() {
    for offset in [0, MAX_TRACKED_RECEIVE_SESSIONS - 2] {
        let state = SharedIcmpSequenceState::new();
        let mut cache = state.cache();
        let session = |index: usize| SessionId::new(u64::try_from(index).unwrap() + 1).unwrap();
        let frame = |id| IcmpPayloadMeta::new(1, 2, 7, id, None);
        let previous = session(MAX_TRACKED_RECEIVE_SESSIONS - 1);
        activate_receive_session(&state, &mut cache, previous);
        admit_inbound_sequence(false, &state, &frame(previous), None).unwrap();
        for index in 0..MAX_TRACKED_RECEIVE_SESSIONS - 1 {
            assert!(register_receive_candidate(&state, session(index)).unwrap());
        }
        let candidate = session(offset);
        admit_inbound_sequence(false, &state, &frame(candidate), None).unwrap();
        activate_receive_session(&state, &mut cache, candidate);
        assert!(
            admit_inbound_sequence(false, &state, &frame(candidate), None).is_err(),
            "promotion lost the replay claim at index {offset}"
        );
        assert_eq!(
            state.tracked_receive_session_count_for_tests(),
            MAX_TRACKED_RECEIVE_SESSIONS
        );
        assert!(admit_inbound_sequence(false, &state, &frame(previous), None).is_err());
        for id in [
            previous,
            candidate,
            session(MAX_TRACKED_RECEIVE_SESSIONS - 2 - offset),
        ] {
            let reordered = IcmpPayloadMeta::new(1, 2, 6, id, None);
            admit_inbound_sequence(false, &state, &reordered, None).unwrap();
            assert!(admit_inbound_sequence(false, &state, &reordered, None).is_err());
        }
    }
}

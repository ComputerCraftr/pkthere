use super::{DiagnosticConsumerBootstrapV1, DiagnosticRecordV1, TestDrainedDiagnosticV1};
use crate::worker_support::IcmpTimingSlotRecordV1;

impl DiagnosticConsumerBootstrapV1 {
    pub(crate) fn drain_record_values_for_test(&mut self) -> Vec<DiagnosticRecordV1> {
        drain_records(self)
            .into_iter()
            .map(|drained| drained.record)
            .collect()
    }

    pub(crate) fn finish_for_test(mut self) {
        self.release_terminal_resources();
    }

    pub(crate) fn drain_timing_records_for_test(&mut self) -> Vec<IcmpTimingSlotRecordV1> {
        let mut records = Vec::new();
        for slot in self.slots.iter_mut() {
            if let Some(lane) = slot.timing.as_mut() {
                while let Some(record) = lane.try_pop().expect("valid timing lane") {
                    records.push(record);
                }
            }
        }
        records
    }
}

pub(super) fn return_claimed(
    consumer: &mut DiagnosticConsumerBootstrapV1,
    mut claimed: super::ClaimedDiagnosticRecordV1,
) {
    let Some(detail) = claimed.detail.take() else {
        return;
    };
    let returned = super::return_detail(detail);
    let slot = &mut consumer.slots[claimed.slot];
    if let Err(rejected) = slot.returned_details.try_push(returned) {
        rejected.into_value().free().retire();
        slot.records.close();
    }
}

pub(super) fn drain_records(
    consumer: &mut DiagnosticConsumerBootstrapV1,
) -> Vec<TestDrainedDiagnosticV1> {
    let mut records = Vec::new();
    while let Some(claimed) = consumer.try_claim_next() {
        records.push(TestDrainedDiagnosticV1 {
            record: claimed.record,
            detail: claimed
                .detail
                .as_ref()
                .map(|detail| super::detail_bytes(detail).to_vec()),
            original_length: claimed.original_length,
        });
        return_claimed(consumer, claimed);
    }
    records
}

pub(super) fn discard_available(consumer: &mut DiagnosticConsumerBootstrapV1) {
    while let Some(claimed) = consumer.try_claim_next() {
        return_claimed(consumer, claimed);
    }
}

pub(super) fn panic_after_claim(consumer: &mut DiagnosticConsumerBootstrapV1) {
    let _claimed = consumer
        .try_claim_next()
        .expect("a queued diagnostic record must be available");
    panic!("injected consumer panic after detail ownership transfer");
}

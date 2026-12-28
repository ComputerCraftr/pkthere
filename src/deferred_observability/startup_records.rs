use super::{DiagnosticPublishResultV1, DiagnosticRecordV1, WorkerDiagnosticProducerV1};
use std::cell::RefCell;

const STARTUP_RECORD_CAPACITY: usize = 32;
#[cfg(test)]
pub(super) const STARTUP_RECORD_CAPACITY_FOR_TEST: usize = STARTUP_RECORD_CAPACITY;

struct StartupRecordBufferV1 {
    records: [Option<DiagnosticRecordV1>; STARTUP_RECORD_CAPACITY],
    length: usize,
}

impl StartupRecordBufferV1 {
    const fn new() -> Self {
        Self {
            records: [None; STARTUP_RECORD_CAPACITY],
            length: 0,
        }
    }

    fn try_push(&mut self, record: DiagnosticRecordV1) -> bool {
        let Some(slot) = self.records.get_mut(self.length) else {
            return false;
        };
        *slot = Some(record);
        self.length += 1;
        true
    }

    fn flush_into(&mut self, producer: &mut WorkerDiagnosticProducerV1) {
        let length = self.length;
        self.length = 0;
        for slot in &mut self.records[..length] {
            if let Some(record) = slot.take() {
                producer.try_publish(record, None).discard_observational();
            }
        }
    }
}

thread_local! {
    static STARTUP_RECORDS: RefCell<StartupRecordBufferV1> = const {
        RefCell::new(StartupRecordBufferV1::new())
    };
}

pub(super) fn try_publish(record: DiagnosticRecordV1) -> DiagnosticPublishResultV1 {
    STARTUP_RECORDS.with(|records| {
        if records.borrow_mut().try_push(record) {
            DiagnosticPublishResultV1::Published
        } else {
            DiagnosticPublishResultV1::DroppedFull
        }
    })
}

pub(super) fn flush_into(producer: &mut WorkerDiagnosticProducerV1) {
    STARTUP_RECORDS.with(|records| records.borrow_mut().flush_into(producer));
}
